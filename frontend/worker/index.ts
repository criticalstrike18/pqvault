interface AssetsBinding {
  fetch(request: Request): Promise<Response>;
}

interface Env {
  ASSETS: AssetsBinding;
  BACKEND_ORIGIN?: string;
  EDGE_SHARED_SECRET?: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/health" || url.pathname.startsWith("/v1/")) {
      const origin = (env.BACKEND_ORIGIN || "").trim().replace(/\/+$/, "");
      if (!origin) {
        return Response.json(
          { error: "BACKEND_ORIGIN is not configured on this Cloudflare Worker" },
          { status: 503 },
        );
      }

      const targetUrl = `${origin}${url.pathname}${url.search}`;
      const headers = new Headers(request.headers);
      headers.delete("host");
      headers.delete("cf-connecting-ip");
      headers.delete("x-pqvault-edge-secret");

      const edgeSecret = (env.EDGE_SHARED_SECRET || "").trim();
      if (edgeSecret) {
        headers.set("X-PQVault-Edge-Secret", edgeSecret);
      }

      const upstreamReq = new Request(targetUrl, {
        method: request.method,
        headers,
        body:
          request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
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

    return env.ASSETS.fetch(request);
  },
};
