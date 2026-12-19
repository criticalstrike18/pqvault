import type {
  AuditLog,
  Connection,
  ConnectionConfig,
  ConnectionProvider,
  DownloadLink,
  HealthInfo,
  HybridKeypair,
  PQBackupEnvelope,
  Project,
  SecretItem,
  SecretVersion,
  ServiceToken,
  User,
} from "./types";

const SESSION_KEY = "pqvault_session_token";
const API_URL_KEY = "pqvault_api_url";

export function getApiBaseUrl(): string {
  const saved = typeof window !== "undefined" ? localStorage.getItem(API_URL_KEY) : null;
  const envUrl = import.meta.env.VITE_API_BASE_URL as string | undefined;
  const chosen = (saved || envUrl || "").trim();
  return chosen.replace(/\/+$/, "");
}

export function setApiBaseUrl(url: string): void {
  const clean = url.trim().replace(/\/+$/, "");
  if (!clean) {
    localStorage.removeItem(API_URL_KEY);
    return;
  }
  const parsed = new URL(clean);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Backend URL must use https:// or http://");
  }
  localStorage.setItem(API_URL_KEY, parsed.origin + parsed.pathname.replace(/\/+$/, ""));
}

export function getSessionToken(): string | null {
  return localStorage.getItem(SESSION_KEY);
}

export function setSessionToken(token: string | null): void {
  if (token) {
    localStorage.setItem(SESSION_KEY, token);
  } else {
    localStorage.removeItem(SESSION_KEY);
  }
}

async function request<T>(path: string, init: RequestInit = {}, auth = true): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (auth) {
    const token = getSessionToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  const res = await fetch(`${getApiBaseUrl()}${path}`, {
    ...init,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message = typeof data?.error === "string" ? data.error : `Request failed (${res.status})`;
    throw new Error(message);
  }
  return data as T;
}

export const api = {
  health: () => request<HealthInfo>("/health", { method: "GET" }, false),
  register: (email: string, name: string, password: string) =>
    request<{ token: string; user: User }>(
      "/v1/auth/register",
      { method: "POST", body: JSON.stringify({ email, name, password }) },
      false,
    ),
  login: (email: string, password: string) =>
    request<{ token: string; user: User }>(
      "/v1/auth/login",
      { method: "POST", body: JSON.stringify({ email, password }) },
      false,
    ),
  me: () => request<{ user: User }>("/v1/auth/me"),

  listProjects: () => request<{ projects: Project[] }>("/v1/projects"),
  createProject: (name: string, slug: string, description: string) =>
    request<{ project: Project }>("/v1/projects", {
      method: "POST",
      body: JSON.stringify({ name, slug, description }),
    }),
  deleteProject: (projectId: string) =>
    request<{ deleted: boolean }>(`/v1/projects/${projectId}`, { method: "DELETE" }),

  listSecrets: (projectId: string, env: string) =>
    request<{ env: string; secrets: SecretItem[] }>(
      `/v1/projects/${projectId}/secrets?env=${encodeURIComponent(env)}`,
    ),
  upsertSecret: (projectId: string, env: string, key: string, value: string, comment: string) =>
    request<{ secret: SecretItem }>(`/v1/projects/${projectId}/secrets`, {
      method: "PUT",
      body: JSON.stringify({ env, key, value, comment }),
    }),
  bulkImport: (projectId: string, env: string, entries: Array<{ key: string; value: string }>) =>
    request<{ imported: number }>(`/v1/projects/${projectId}/secrets/bulk`, {
      method: "POST",
      body: JSON.stringify({ env, entries }),
    }),
  listSecretVersions: (projectId: string, env: string, key: string) =>
    request<{ versions: SecretVersion[] }>(
      `/v1/projects/${projectId}/secrets/${encodeURIComponent(key)}/versions?env=${encodeURIComponent(env)}`,
    ),
  rollbackSecret: (projectId: string, env: string, key: string, version: number) =>
    request<{ secret: SecretItem }>(
      `/v1/projects/${projectId}/secrets/${encodeURIComponent(key)}/rollback`,
      { method: "POST", body: JSON.stringify({ env, version }) },
    ),
  deleteSecret: (projectId: string, env: string, key: string) =>
    request<{ deleted: boolean }>(
      `/v1/projects/${projectId}/secrets/${encodeURIComponent(key)}?env=${encodeURIComponent(env)}`,
      { method: "DELETE" },
    ),

  listTokens: (projectId: string) =>
    request<{ tokens: ServiceToken[] }>(`/v1/projects/${projectId}/tokens`),
  createToken: (
    projectId: string,
    name: string,
    env: string,
    scopes: string,
    ttlDays: number,
    allowedIPs = "",
  ) =>
    request<{ plaintext_token: string; token: ServiceToken }>(`/v1/projects/${projectId}/tokens`, {
      method: "POST",
      body: JSON.stringify({ name, env, scopes, allowed_ips: allowedIPs, ttl_days: ttlDays }),
    }),
  rotateToken: (projectId: string, tokenId: string, graceHours: number) =>
    request<{ plaintext_token: string; token: ServiceToken; previous_token: ServiceToken }>(
      `/v1/projects/${projectId}/tokens/${tokenId}/rotate`,
      {
        method: "POST",
        body: JSON.stringify({ grace_hours: graceHours }),
      },
    ),
  revokeToken: (projectId: string, tokenId: string) =>
    request<{ revoked: boolean }>(`/v1/projects/${projectId}/tokens/${tokenId}`, {
      method: "DELETE",
    }),

  createDownloadLink: (projectId: string, env: string, format: "dotenv" | "json", ttlMinutes: number) =>
    request<{ token: string; download_path: string; link: DownloadLink }>(
      `/v1/projects/${projectId}/download-links`,
      {
        method: "POST",
        body: JSON.stringify({ env, format, ttl_minutes: ttlMinutes }),
      },
    ),

  listConnections: (projectId: string) =>
    request<{ connections: Connection[] }>(`/v1/projects/${projectId}/connections`),
  createConnection: (
    projectId: string,
    payload: {
      name: string;
      env: string;
      provider: ConnectionProvider;
      config: ConnectionConfig;
      api_token: string;
      auto_sync: boolean;
    },
  ) =>
    request<{ connection: Connection }>(`/v1/projects/${projectId}/connections`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateConnection: (
    projectId: string,
    connId: string,
    payload: {
      name: string;
      env: string;
      config: ConnectionConfig;
      api_token?: string;
      auto_sync: boolean;
    },
  ) =>
    request<{ connection: Connection }>(`/v1/projects/${projectId}/connections/${connId}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteConnection: (projectId: string, connId: string) =>
    request<{ deleted: boolean }>(`/v1/projects/${projectId}/connections/${connId}`, {
      method: "DELETE",
    }),
  syncConnection: (projectId: string, connId: string) =>
    request<{ synced: number; deleted: number; connection?: Connection }>(
      `/v1/projects/${projectId}/connections/${connId}/sync`,
      { method: "POST" },
    ),

  listProjectAudit: (projectId: string, actionPrefix = "") => {
    const qs = new URLSearchParams({ limit: "100" });
    if (actionPrefix) qs.set("action", actionPrefix);
    return request<{ audit_logs: AuditLog[] }>(`/v1/projects/${projectId}/audit?${qs.toString()}`);
  },

  syncCloudflare: (projectId: string, env: string, accountId: string, scriptName: string, apiToken: string) =>
    request<{ synced: number; script_name: string; env: string }>(
      `/v1/projects/${projectId}/sync/cloudflare`,
      {
        method: "POST",
        body: JSON.stringify({ env, account_id: accountId, script_name: scriptName, api_token: apiToken }),
      },
    ),

  pqKeygen: () => request<HybridKeypair>("/v1/crypto/pq-keygen", { method: "POST" }),
  pqSealBackup: (projectId: string, env: string, publicKey: string) =>
    request<PQBackupEnvelope>(`/v1/projects/${projectId}/backup/pq-seal`, {
      method: "POST",
      body: JSON.stringify({ env, public_key: publicKey }),
    }),
};
