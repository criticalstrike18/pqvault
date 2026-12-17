import { useState } from "react";
import { Lock, Server, ShieldCheck } from "lucide-react";
import { api, getApiBaseUrl, setApiBaseUrl, setSessionToken } from "../lib/api";
import type { HealthInfo, User } from "../lib/types";

interface AuthScreenProps {
  health: HealthInfo | null;
  healthError: string;
  onRefreshHealth: () => Promise<void>;
  onAuthenticated: (user: User) => void;
}

export function AuthScreen({
  health,
  healthError,
  onRefreshHealth,
  onAuthenticated,
}: AuthScreenProps) {
  const [mode, setMode] = useState<"login" | "setup" | "register">(
    health?.needs_setup ? "setup" : "login",
  );
  const [serverUrl, setServerUrl] = useState(() => getApiBaseUrl());
  const [showServerConfig, setShowServerConfig] = useState(() => Boolean(healthError));
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const effectiveMode = health?.needs_setup ? "setup" : mode;

  async function handleSaveServer(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      setApiBaseUrl(serverUrl);
      await onRefreshHealth();
      setShowServerConfig(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid backend URL");
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const res =
        effectiveMode === "setup"
          ? await api.setup(email, name || "Owner", password)
          : effectiveMode === "register"
            ? await api.register(email, name, password)
            : await api.login(email, password);
      setSessionToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="h-9 w-9 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight">PQVault</h1>
              <p className="text-xs text-zinc-400">Self-hosted secrets manager</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShowServerConfig((v) => !v)}
            className="inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200 px-2.5 py-1.5 rounded-md border border-zinc-800 bg-zinc-900"
          >
            <Server className="h-3.5 w-3.5" />
            Backend URL
          </button>
        </div>

        {showServerConfig && (
          <form
            onSubmit={handleSaveServer}
            className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4 space-y-3"
          >
            <label className="block text-xs font-medium text-zinc-300">
              Go Backend API Endpoint (leave empty for local dev proxy)
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                placeholder="https://vault-api.yourdomain.com"
                className="flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-emerald-500 focus:outline-none"
              />
              <button
                type="submit"
                className="rounded-lg bg-zinc-800 hover:bg-zinc-700 px-3 py-2 text-xs font-medium text-zinc-100"
              >
                Connect
              </button>
            </div>
          </form>
        )}

        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/60 p-6 space-y-5 shadow-xl">
          <div>
            <h2 className="text-base font-semibold">
              {effectiveMode === "setup"
                ? "Initial Owner Setup"
                : effectiveMode === "register"
                  ? "Create Account"
                  : "Sign in to your vault"}
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              {effectiveMode === "setup"
                ? "No users exist yet. Create the owner account for this instance."
                : "Encrypted with AES-256-GCM envelope keys & Go ML-KEM-768 PQC transport."}
            </p>
          </div>

          {healthError && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
              Backend unreachable ({healthError}). Click Backend URL above to point to your server.
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {(effectiveMode === "setup" || effectiveMode === "register") && (
              <div>
                <label className="block text-xs font-medium text-zinc-300 mb-1.5">Name</label>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Saksham"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-emerald-500 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@domain.com"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1.5">Password</label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={submitting || Boolean(healthError)}
              className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-zinc-950 transition-colors"
            >
              <Lock className="h-4 w-4" />
              {submitting
                ? "Please wait..."
                : effectiveMode === "setup"
                  ? "Initialize Vault"
                  : effectiveMode === "register"
                    ? "Create Account"
                    : "Unlock Vault"}
            </button>
          </form>

          {!health?.needs_setup && health?.signup_enabled && (
            <div className="pt-2 border-t border-zinc-800 text-center">
              <button
                type="button"
                onClick={() => setMode(mode === "login" ? "register" : "login")}
                className="text-xs text-zinc-400 hover:text-emerald-400"
              >
                {mode === "login" ? "Need an account? Register" : "Already have an account? Sign in"}
              </button>
            </div>
          )}
        </div>

        {health && (
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500 px-1">
            <span>TLS: {health.pqc_tls}</span>
            <span>Runtime: {health.go_version}</span>
          </div>
        )}
      </div>
    </div>
  );
}
