interface AssetsBinding {
  fetch(request: Request): Promise<Response>;
}

interface Env {
  ASSETS: AssetsBinding;
  BACKEND_ORIGIN?: string;
  EDGE_SHARED_SECRET?: string;
  GATE_PASSCODE?: string;
  GATE_SIGNING_KEY?: string;
}

const GATE_COOKIE_NAME = "pqvault_gate";
const GATE_TTL_SECONDS = 7 * 24 * 60 * 60;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const gatePasscode = (env.GATE_PASSCODE || "").trim();
    const gateSigningKey = (env.GATE_SIGNING_KEY || "").trim();

    if (!gatePasscode || !gateSigningKey) {
      return new Response("Edge gate is not configured (set GATE_PASSCODE and GATE_SIGNING_KEY).", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    // Handle edge gate unlock / logout routes
    if (url.pathname === "/_gate" && request.method === "POST") {
      return handleGateSubmit(request, gatePasscode, gateSigningKey);
    }
    if (url.pathname === "/_gate/logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/",
          "Set-Cookie": `${GATE_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`,
          "Cache-Control": "no-store",
        },
      });
    }

    // Narrow machine pull exceptions:
    // 1. GET /v1/sdk/secrets — requires a pqv_ bearer/header token (verified by backend + edge secret).
    // 2. GET /v1/sdk/download/<token> — single-use expiring link (atomic claim on backend).
    // All UI assets, /health, and management APIs remain behind the browser edge gate cookie.
    const isMachinePull =
      request.method === "GET" &&
      url.pathname === "/v1/sdk/secrets" &&
      hasMachineToken(request);
    const isOneTimeDownload =
      request.method === "GET" &&
      /^\/v1\/sdk\/download\/pqdl_[A-Za-z0-9_-]{20,128}$/.test(url.pathname);

    if (isMachinePull || isOneTimeDownload) {
      return proxyToBackend(request, url, env);
    }

    // Verify valid HMAC-signed edge gate cookie on EVERY other request (UI + assets + API + health)
    const authorized = await verifyGateCookie(request.headers.get("Cookie") || "", gateSigningKey);
    if (!authorized) {
      if (request.method === "GET" && url.pathname === "/v1/sdk/secrets") {
        return Response.json(
          { error: "missing service token" },
          { status: 401, headers: { "Cache-Control": "no-store", "X-Robots-Tag": "noindex" } },
        );
      }
      if (url.pathname === "/health" || url.pathname.startsWith("/v1/")) {
        return Response.json(
          { error: "edge gate authentication required" },
          { status: 403, headers: { "Cache-Control": "no-store", "X-Robots-Tag": "noindex" } },
        );
      }
      return renderGatePage(false);
    }

    // Authenticated requests to /health or /v1/* are proxied to the private backend
    if (url.pathname === "/health" || url.pathname.startsWith("/v1/")) {
      return proxyToBackend(request, url, env);
    }

    return env.ASSETS.fetch(request);
  },
};

async function handleGateSubmit(
  request: Request,
  expectedPasscode: string,
  signingKey: string,
): Promise<Response> {
  let submitted = "";
  const contentType = request.headers.get("Content-Type") || "";
  if (contentType.includes("application/x-www-form-urlencoded")) {
    const form = await request.formData();
    submitted = String(form.get("passcode") || "").trim();
  } else if (contentType.includes("application/json")) {
    const body = (await request.json().catch(() => ({}))) as { passcode?: string };
    submitted = String(body.passcode || "").trim();
  }

  const ok = await constantTimeEqualDigest(submitted, expectedPasscode);
  if (!ok) {
    return renderGatePage(true);
  }

  const exp = Math.floor(Date.now() / 1000) + GATE_TTL_SECONDS;
  const sig = await signGatePayload(signingKey, `pqvault-gate:${exp}`);
  const cookieVal = `${exp}.${sig}`;

  return new Response(null, {
    status: 303,
    headers: {
      Location: "/",
      "Set-Cookie": `${GATE_COOKIE_NAME}=${cookieVal}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${GATE_TTL_SECONDS}`,
      "Cache-Control": "no-store",
    },
  });
}

function hasMachineToken(request: Request): boolean {
  const auth = (request.headers.get("Authorization") || "").trim();
  if (auth.toLowerCase().startsWith("bearer ")) {
    const tok = auth.slice(7).trim();
    if (tok.startsWith("pqv_")) return true;
  }
  const hdr = (request.headers.get("X-PQVault-Token") || "").trim();
  return hdr.startsWith("pqv_");
}

async function proxyToBackend(request: Request, url: URL, env: Env): Promise<Response> {
  const origin = (env.BACKEND_ORIGIN || "").trim().replace(/\/+$/, "");
  if (!origin) {
    return Response.json(
      { error: "BACKEND_ORIGIN is not configured on this Cloudflare Worker" },
      { status: 503 },
    );
  }

  const targetUrl = `${origin}${url.pathname}${url.search}`;
  const realClientIP = (request.headers.get("cf-connecting-ip") || "").trim();
  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("cf-connecting-ip");
  headers.delete("cookie");
  headers.delete("x-pqvault-edge-secret");
  headers.delete("x-pqvault-client-ip");

  if (realClientIP) {
    headers.set("X-PQVault-Client-IP", realClientIP);
  }
  const edgeSecret = (env.EDGE_SHARED_SECRET || "").trim();
  if (edgeSecret) {
    headers.set("X-PQVault-Edge-Secret", edgeSecret);
  }

  const upstreamReq = new Request(targetUrl, {
    method: request.method,
    headers,
    body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
    redirect: "manual",
  });

  const upstreamRes = await fetch(upstreamReq);
  const resHeaders = new Headers(upstreamRes.headers);
  resHeaders.set("Cache-Control", "no-store");

  return new Response(upstreamRes.body, {
    status: upstreamRes.status,
    statusText: upstreamRes.statusText,
    headers: resHeaders,
  });
}

async function constantTimeEqualDigest(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function signGatePayload(secret: string, payload: string): Promise<string> {
  const key = await importHmacKey(secret);
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return toBase64Url(new Uint8Array(sigBuf));
}

async function verifyGateCookie(cookieHeader: string, secret: string): Promise<boolean> {
  const raw = parseCookie(cookieHeader, GATE_COOKIE_NAME);
  if (!raw) return false;
  const dot = raw.indexOf(".");
  if (dot <= 0) return false;

  const expStr = raw.slice(0, dot);
  const sigStr = raw.slice(dot + 1);
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp <= Math.floor(Date.now() / 1000)) {
    return false;
  }

  const sigBytes = fromBase64Url(sigStr);
  if (!sigBytes) return false;

  const key = await importHmacKey(secret);
  return crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    new TextEncoder().encode(`pqvault-gate:${expStr}`),
  );
}

function parseCookie(header: string, name: string): string | null {
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf("=");
    if (eq > 0 && trimmed.slice(0, eq) === name) {
      return trimmed.slice(eq + 1);
    }
  }
  return null;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str: string): Uint8Array<ArrayBuffer> | null {
  try {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function renderGatePage(failed: boolean): Response {
  const errHtml = failed
    ? `<p style="color:#fca5a5;background:#450a0a;border:1px solid #7f1d1d;padding:0.75rem 0.875rem;border-radius:0.5rem;font-size:0.875rem;margin:0 0 1rem;">Invalid edge passcode.</p>`
    : "";

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Vault Edge Gate</title>
  <style>
    html { font-size: 100%; }
    @media (min-width: 1440px) { html { font-size: 106.25%; } }
    @media (min-width: 1920px) { html { font-size: 112.5%; } }
    @media (min-width: 2560px) { html { font-size: 125%; } }
    @media (min-width: 3200px) { html { font-size: 137.5%; } }
  </style>
</head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#09090b;color:#f4f4f5;font-family:system-ui,-apple-system,sans-serif;padding:1.25rem;box-sizing:border-box;">
  <form method="POST" action="/_gate" style="width:100%;max-width:26rem;background:#18181b;border:1px solid #27272a;border-radius:1rem;padding:1.75rem;box-sizing:border-box;">
    <h1 style="margin:0 0 0.5rem;font-size:1.25rem;font-weight:600;">Private Edge Gate</h1>
    <p style="margin:0 0 1.25rem;font-size:0.875rem;line-height:1.5;color:#a1a1aa;">Enter your Cloudflare Worker gate passcode to access Vault.</p>
    ${errHtml}
    <input type="password" name="passcode" required autofocus placeholder="Edge passcode"
      style="width:100%;box-sizing:border-box;padding:0.75rem 0.875rem;border-radius:0.5rem;border:1px solid #3f3f46;background:#09090b;color:#f4f4f5;font-size:0.9375rem;margin-bottom:0.875rem;" />
    <button type="submit"
      style="width:100%;padding:0.75rem 1rem;border-radius:0.5rem;border:0;background:#10b981;color:#052e16;font-weight:600;font-size:0.9375rem;cursor:pointer;">
      Unlock Edge Gate
    </button>
  </form>
</body>
</html>`;

  return new Response(html, {
    status: 401,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    },
  });
}
