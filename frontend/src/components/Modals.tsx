import { useState } from "react";
import { Check, Copy, Download, RotateCcw, Shield, Upload, X } from "lucide-react";
import { api, getApiBaseUrl } from "../lib/api";
import type {
  Connection,
  ConnectionConfig,
  ConnectionProvider,
  Environment,
  HybridKeypair,
  SecretItem,
  SecretVersion,
  ServiceToken,
} from "../lib/types";

function ModalShell({
  title,
  subtitle,
  onClose,
  children,
}: {
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
}) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 sm:p-6">
      <div className="w-full max-w-xl max-h-[90vh] flex flex-col rounded-2xl border border-zinc-800 bg-zinc-900 shadow-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 border-b border-zinc-800 px-6 py-4 shrink-0">
          <div className="min-w-0">
            <h3 className="text-base font-semibold text-zinc-100">{title}</h3>
            {subtitle && <p className="text-xs text-zinc-400 mt-1">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 shrink-0"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="p-6 overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}

export function NewProjectModal({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: () => Promise<void>;
}) {
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [description, setDescription] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      await api.createProject(name, slug, description);
      await onCreated();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create project");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title="Create Project"
      subtitle="Generates an isolated AES-256 DEK wrapped by the server master key."
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
            {error}
          </div>
        )}
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">Project Name</label>
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="ZodiacSutra Backend"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">Slug (optional)</label>
          <input
            type="text"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            placeholder="zodiacsutra-backend"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">Description</label>
          <input
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Go API + PostgreSQL production credentials"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div className="flex justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
          >
            {loading ? "Creating..." : "Create Project"}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

export function SecretModal({
  projectId,
  envSlug,
  initial,
  onClose,
  onSaved,
}: {
  projectId: string;
  envSlug: string;
  initial?: SecretItem | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const [key, setKey] = useState(initial?.key_name ?? "");
  const [value, setValue] = useState(initial?.value ?? "");
  const [comment, setComment] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      await api.upsertSecret(projectId, envSlug, key, value, comment);
      await onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save secret");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title={initial ? `Update ${initial.key_name}` : "Add Secret"}
      subtitle={`Environment: ${envSlug}`}
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
            {error}
          </div>
        )}
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">Key</label>
          <input
            type="text"
            required
            disabled={Boolean(initial)}
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder="DATABASE_URL"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono disabled:opacity-60 focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">Value</label>
          <textarea
            rows={4}
            required
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="postgres://..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">Note (optional)</label>
          <input
            type="text"
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            placeholder="Rotated key for December release"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div className="flex justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
          >
            {loading ? "Saving..." : initial ? "Save New Version" : "Create Secret"}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

export function BulkImportModal({
  projectId,
  envSlug,
  onClose,
  onImported,
}: {
  projectId: string;
  envSlug: string;
  onClose: () => void;
  onImported: () => Promise<void>;
}) {
  const [rawText, setRawText] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  function parseEnv(text: string): Array<{ key: string; value: string }> {
    const entries: Array<{ key: string; value: string }> = [];
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const idx = line.indexOf("=");
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim();
      let value = line.slice(idx + 1).trim();
      if (
        (value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))
      ) {
        value = value.slice(1, -1);
      }
      if (key) entries.push({ key, value });
    }
    return entries;
  }

  const parsedCount = parseEnv(rawText).length;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const entries = parseEnv(rawText);
    if (entries.length === 0) {
      setError("No valid KEY=VALUE lines found.");
      return;
    }
    setLoading(true);
    setError("");
    try {
      await api.bulkImport(projectId, envSlug, entries);
      await onImported();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bulk import failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title="Import .env Variables"
      subtitle={`Target environment: ${envSlug}`}
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
            {error}
          </div>
        )}
        <textarea
          rows={10}
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
          placeholder={"PORT=8080\nDATABASE_URL=postgres://...\nSESSION_SECRET=..."}
          className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-3 text-sm font-mono focus:border-emerald-500 focus:outline-none"
        />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <span className="text-sm text-zinc-400">{parsedCount} key(s) detected</span>
          <div className="flex gap-2.5">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || parsedCount === 0}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
            >
              <Upload className="h-4 w-4" />
              {loading ? "Importing..." : `Import ${parsedCount}`}
            </button>
          </div>
        </div>
      </form>
    </ModalShell>
  );
}

export function VersionHistoryModal({
  projectId,
  envSlug,
  secretKey,
  versions,
  onClose,
  onRolledBack,
}: {
  projectId: string;
  envSlug: string;
  secretKey: string;
  versions: SecretVersion[];
  onClose: () => void;
  onRolledBack: () => Promise<void>;
}) {
  const [busyVersion, setBusyVersion] = useState<number | null>(null);

  async function rollback(ver: number) {
    setBusyVersion(ver);
    try {
      await api.rollbackSecret(projectId, envSlug, secretKey, ver);
      await onRolledBack();
      onClose();
    } finally {
      setBusyVersion(null);
    }
  }

  return (
    <ModalShell
      title={`History: ${secretKey}`}
      subtitle={`Environment: ${envSlug}`}
      onClose={onClose}
    >
      <div className="max-h-[60vh] overflow-y-auto space-y-3">
        {versions.map((v, idx) => (
          <div
            key={v.id}
            className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-4 flex items-start justify-between gap-3"
          >
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded bg-zinc-800 px-2 py-0.5 text-xs font-mono text-emerald-400">
                  v{v.version}
                </span>
                <span className="text-xs text-zinc-500">
                  {new Date(v.created_at).toLocaleString()} · {v.created_by}
                </span>
              </div>
              <p className="text-sm font-mono text-zinc-200 break-all">{v.value}</p>
              {v.comment && <p className="text-xs text-zinc-400">{v.comment}</p>}
            </div>
            {idx > 0 && (
              <button
                type="button"
                disabled={busyVersion !== null}
                onClick={() => rollback(v.version)}
                className="shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 hover:border-emerald-500/50 px-3 py-1.5 text-xs text-zinc-200"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {busyVersion === v.version ? "..." : "Restore"}
              </button>
            )}
          </div>
        ))}
      </div>
    </ModalShell>
  );
}

export function CloudflareSyncModal({
  projectId,
  envSlug,
  onClose,
  onSynced,
}: {
  projectId: string;
  envSlug: string;
  onClose: () => void;
  onSynced: () => Promise<void>;
}) {
  const [accountId, setAccountId] = useState("");
  const [scriptName, setScriptName] = useState("");
  const [apiToken, setApiToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    setResult("");
    try {
      const res = await api.syncCloudflare(projectId, envSlug, accountId, scriptName, apiToken);
      setResult(`Pushed ${res.synced} secret(s) to Worker "${res.script_name}".`);
      await onSynced();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Cloudflare sync failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title="Sync to Cloudflare Workers"
      subtitle={`Push ${envSlug} secrets directly to a Worker script (API token is never stored).`}
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
            {error}
          </div>
        )}
        {result && (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-200">
            {result}
          </div>
        )}
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">
            Cloudflare Account ID
          </label>
          <input
            type="text"
            required
            value={accountId}
            onChange={(e) => setAccountId(e.target.value)}
            placeholder="32-hex Cloudflare Account ID"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">
            Worker Script Name
          </label>
          <input
            type="text"
            required
            value={scriptName}
            onChange={(e) => setScriptName(e.target.value)}
            placeholder="zodiacsutra-admin-dashboard"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">
            Cloudflare API Token
          </label>
          <input
            type="password"
            required
            value={apiToken}
            onChange={(e) => setApiToken(e.target.value)}
            placeholder="Workers Scripts:Edit token"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div className="flex justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
          >
            Close
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
          >
            {loading ? "Syncing..." : "Push Secrets"}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

export function PQBackupModal({
  projectId,
  envSlug,
  onClose,
}: {
  projectId: string;
  envSlug: string;
  onClose: () => void;
}) {
  const [keypair, setKeypair] = useState<HybridKeypair | null>(null);
  const [pubKey, setPubKey] = useState("");
  const [loading, setLoading] = useState(false);
  const [copiedSec, setCopiedSec] = useState(false);
  const [error, setError] = useState("");

  async function generateKeypair() {
    setError("");
    try {
      const kp = await api.pqKeygen();
      setKeypair(kp);
      setPubKey(kp.public_key);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate keypair");
    }
  }

  async function exportBackup(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const envelope = await api.pqSealBackup(projectId, envSlug, pubKey.trim());
      const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${projectId}-${envSlug}.pqvault.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Backup failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title="Post-Quantum Encrypted Backup"
      subtitle="Hybrid X25519 + NIST FIPS 203 ML-KEM-768 + AES-256-GCM"
      onClose={onClose}
    >
      <form onSubmit={exportBackup} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
            {error}
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <span className="text-sm text-zinc-400">Need a PQ keypair? Generate one offline or here:</span>
          <button
            type="button"
            onClick={generateKeypair}
            className="inline-flex items-center gap-2 rounded-lg border border-zinc-700 hover:bg-zinc-800 px-3.5 py-2 text-sm text-zinc-200 shrink-0"
          >
            <Shield className="h-4 w-4 text-emerald-400" />
            Generate PQ Keypair
          </button>
        </div>

        {keypair && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-amber-200">
                Save your Secret Key (required to restore):
              </span>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(keypair.secret_key);
                  setCopiedSec(true);
                  setTimeout(() => setCopiedSec(false), 1500);
                }}
                className="inline-flex items-center gap-1.5 text-xs text-amber-200 hover:text-white shrink-0"
              >
                {copiedSec ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedSec ? "Copied" : "Copy secret"}
              </button>
            </div>
            <p className="text-xs font-mono text-amber-100 break-all">{keypair.secret_key}</p>
          </div>
        )}

        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">
            Recipient PQ Public Key (`pqv-pqpub1:...`)
          </label>
          <textarea
            rows={4}
            required
            value={pubKey}
            onChange={(e) => setPubKey(e.target.value)}
            placeholder="pqv-pqpub1:..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <p className="text-xs text-zinc-400 font-mono bg-zinc-950 rounded-lg p-3 border border-zinc-800 break-all">
          pqvault restore --key &quot;pqv-pqsec1:...&quot; --in {projectId}-{envSlug}.pqvault.json --format dotenv
        </p>

        <div className="flex justify-end gap-2.5 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
          >
            Close
          </button>
          <button
            type="submit"
            disabled={loading || !pubKey.trim()}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
          >
            <Download className="h-4 w-4" />
            {loading ? "Sealing..." : "Download Sealed Backup"}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

export function ConnectionModal({
  projectId,
  environments,
  initial,
  onClose,
  onSaved,
}: {
  projectId: string;
  environments: Environment[];
  initial?: Connection | null;
  onClose: () => void;
  onSaved: () => Promise<void>;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [envSlug, setEnvSlug] = useState(initial?.env_slug ?? "production");
  const [provider, setProvider] = useState<ConnectionProvider>(
    initial?.provider ?? "cloudflare_worker",
  );
  const [accountId, setAccountId] = useState(initial?.config.account_id ?? "");
  const [scriptName, setScriptName] = useState(initial?.config.script_name ?? "");
  const [projectName, setProjectName] = useState(initial?.config.project_name ?? "");
  const [pagesEnv, setPagesEnv] = useState(initial?.config.pages_env ?? "production");
  const [repo, setRepo] = useState(initial?.config.repo ?? "");
  const [apiToken, setApiToken] = useState("");
  const [autoSync, setAutoSync] = useState(initial?.auto_sync ?? true);
  const [deleteRemoved, setDeleteRemoved] = useState(initial?.config.delete_removed ?? false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    const config: ConnectionConfig = { delete_removed: deleteRemoved };
    if (provider === "cloudflare_worker") {
      config.account_id = accountId;
      config.script_name = scriptName;
    } else if (provider === "cloudflare_pages") {
      config.account_id = accountId;
      config.project_name = projectName;
      config.pages_env = pagesEnv;
    } else {
      config.repo = repo;
    }

    try {
      if (initial) {
        await api.updateConnection(projectId, initial.id, {
          name,
          env: envSlug,
          config,
          api_token: apiToken,
          auto_sync: autoSync,
        });
      } else {
        await api.createConnection(projectId, {
          name,
          env: envSlug,
          provider,
          config,
          api_token: apiToken,
          auto_sync: autoSync,
        });
      }
      await onSaved();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save connection");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title={initial ? `Edit Connection: ${initial.name}` : "New Push Connection"}
      subtitle="Credentials are encrypted with this project's AES-256 DEK and never shown again."
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
            {error}
          </div>
        )}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <div>
            <label className="block text-sm font-medium text-zinc-300 mb-1.5">Name</label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="prod-worker"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-zinc-300 mb-1.5">Source Environment</label>
            <select
              value={envSlug}
              onChange={(e) => setEnvSlug(e.target.value)}
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
            >
              {environments.map((env) => (
                <option key={env.id} value={env.slug}>
                  {env.name}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">Provider</label>
          <select
            disabled={Boolean(initial)}
            value={provider}
            onChange={(e) => setProvider(e.target.value as ConnectionProvider)}
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm disabled:opacity-60 focus:border-emerald-500 focus:outline-none"
          >
            <option value="cloudflare_worker">Cloudflare Worker</option>
            <option value="cloudflare_pages">Cloudflare Pages</option>
            <option value="github_actions">GitHub Actions Secrets</option>
          </select>
        </div>

        {(provider === "cloudflare_worker" || provider === "cloudflare_pages") && (
          <div>
            <label className="block text-sm font-medium text-zinc-300 mb-1.5">
              Cloudflare Account ID
            </label>
            <input
              type="text"
              required
              value={accountId}
              onChange={(e) => setAccountId(e.target.value)}
              placeholder="32-hex Cloudflare Account ID"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
            />
          </div>
        )}

        {provider === "cloudflare_worker" && (
          <div>
            <label className="block text-sm font-medium text-zinc-300 mb-1.5">
              Worker Script Name
            </label>
            <input
              type="text"
              required
              value={scriptName}
              onChange={(e) => setScriptName(e.target.value)}
              placeholder="my-worker"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
            />
          </div>
        )}

        {provider === "cloudflare_pages" && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div>
              <label className="block text-sm font-medium text-zinc-300 mb-1.5">
                Pages Project Name
              </label>
              <input
                type="text"
                required
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder="my-pages-site"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-zinc-300 mb-1.5">
                Pages Environment
              </label>
              <select
                value={pagesEnv}
                onChange={(e) => setPagesEnv(e.target.value)}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
              >
                <option value="production">Production</option>
                <option value="preview">Preview</option>
              </select>
            </div>
          </div>
        )}

        {provider === "github_actions" && (
          <div>
            <label className="block text-sm font-medium text-zinc-300 mb-1.5">
              Repository (owner/repo)
            </label>
            <input
              type="text"
              required
              value={repo}
              onChange={(e) => setRepo(e.target.value)}
              placeholder="criticalstrike18/my-repo"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
            />
          </div>
        )}

        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">
            {provider === "github_actions" ? "GitHub Fine-Grained Token" : "Cloudflare API Token"}
            {initial ? " (leave blank to keep current)" : ""}
          </label>
          <input
            type="password"
            required={!initial}
            value={apiToken}
            onChange={(e) => setApiToken(e.target.value)}
            placeholder={
              provider === "github_actions"
                ? "Actions Secrets: Read and write"
                : provider === "cloudflare_pages"
                  ? "Cloudflare Pages: Edit token"
                  : "Workers Scripts: Edit token"
            }
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <div className="space-y-2.5 pt-1">
          <label className="flex items-start gap-2.5 text-sm text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={autoSync}
              onChange={(e) => setAutoSync(e.target.checked)}
              className="mt-1 accent-emerald-500"
            />
            <span>Auto-sync whenever a secret in this environment is saved, imported, rolled back, or deleted</span>
          </label>
          <label className="flex items-start gap-2.5 text-sm text-zinc-300 cursor-pointer">
            <input
              type="checkbox"
              checked={deleteRemoved}
              onChange={(e) => setDeleteRemoved(e.target.checked)}
              className="mt-1 accent-emerald-500"
            />
            <span>Delete remote keys removed from Vault (only keys previously pushed by this connection)</span>
          </label>
        </div>

        <div className="flex justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
          >
            {loading ? "Saving..." : initial ? "Save Changes" : "Save Connection"}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

export function RotateTokenModal({
  projectId,
  token,
  onClose,
  onRotated,
}: {
  projectId: string;
  token: ServiceToken;
  onClose: () => void;
  onRotated: (plaintextToken: string, envSlug: string) => Promise<void>;
}) {
  const [graceHours, setGraceHours] = useState("24");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const hours = Math.max(0, Math.min(168, parseInt(graceHours, 10) || 0));
      const res = await api.rotateToken(projectId, token.id, hours);
      await onRotated(res.plaintext_token, res.token.env_slug);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to rotate token");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title={`Rotate Token: ${token.name}`}
      subtitle={`Issues a replacement token for ${token.env_slug} with identical scopes and IP rules.`}
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
            {error}
          </div>
        )}
        <div>
          <label className="block text-sm font-medium text-zinc-300 mb-1.5">
            Grace period for previous token
          </label>
          <select
            value={graceHours}
            onChange={(e) => setGraceHours(e.target.value)}
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
          >
            <option value="0">0 hours (revoke old token immediately)</option>
            <option value="1">1 hour</option>
            <option value="24">24 hours</option>
            <option value="72">72 hours</option>
            <option value="168">7 days</option>
          </select>
        </div>
        <div className="flex justify-end gap-2.5 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
          >
            {loading ? "Rotating..." : "Rotate Token"}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

export function ConnectSnippetsModal({
  token,
  envSlug,
  onClose,
}: {
  token: string;
  envSlug: string;
  onClose: () => void;
}) {
  const [copiedId, setCopiedId] = useState("");
  const baseUrl =
    getApiBaseUrl() || (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8090");
  const targetEnv = envSlug === "*" ? "production" : envSlug;

  const snippets = [
    {
      id: "cli",
      label: "VPS / Local (pqvault CLI — zero .env on disk)",
      code: `pqvault run --url "${baseUrl}" --token "${token}" --env ${targetEnv} -- ./your-app`,
    },
    {
      id: "curl",
      label: "cURL (fetch .env format)",
      code: `curl -fsSL -H "Authorization: Bearer ${token}" "${baseUrl}/v1/sdk/secrets?env=${targetEnv}&format=dotenv" > .env`,
    },
    {
      id: "gh",
      label: "GitHub Actions (store only VAULT_TOKEN as repo secret)",
      code: `- name: Load secrets from Vault\n  env:\n    VAULT_TOKEN: \${{ secrets.VAULT_TOKEN }}\n  run: |\n    curl -fsSL -H "Authorization: Bearer $VAULT_TOKEN" \\\n      "${baseUrl}/v1/sdk/secrets?env=${targetEnv}&format=dotenv" >> "$GITHUB_ENV"`,
    },
    {
      id: "node",
      label: "Node.js / Fetch loader",
      code: `const res = await fetch("${baseUrl}/v1/sdk/secrets?env=${targetEnv}", {\n  headers: { Authorization: \`Bearer \${process.env.VAULT_TOKEN}\` },\n});\nconst { secrets } = await res.json();`,
    },
  ];

  return (
    <ModalShell
      title="Connect with Service Token"
      subtitle={`Environment: ${targetEnv} — store the token in an Authorization header, never in a URL.`}
      onClose={onClose}
    >
      <div className="space-y-4">
        {snippets.map((s) => (
          <div key={s.id} className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-zinc-300">{s.label}</span>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(s.code);
                  setCopiedId(s.id);
                  setTimeout(() => setCopiedId(""), 1200);
                }}
                className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300 shrink-0"
              >
                {copiedId === s.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedId === s.id ? "Copied" : "Copy"}
              </button>
            </div>
            <pre className="rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-xs font-mono text-zinc-200 overflow-x-auto whitespace-pre-wrap break-all">
              {s.code}
            </pre>
          </div>
        ))}
        <div className="flex justify-end pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-300 hover:bg-zinc-800"
          >
            Close
          </button>
        </div>
      </div>
    </ModalShell>
  );
}

export function DownloadLinkModal({
  projectId,
  environments,
  defaultEnv,
  onClose,
}: {
  projectId: string;
  environments: Environment[];
  defaultEnv: string;
  onClose: () => void;
}) {
  const [envSlug, setEnvSlug] = useState(defaultEnv);
  const [format, setFormat] = useState<"dotenv" | "json">("dotenv");
  const [ttlMinutes, setTtlMinutes] = useState("5");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [generatedUrl, setGeneratedUrl] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [copied, setCopied] = useState(false);

  const baseUrl =
    getApiBaseUrl() || (typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8090");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const res = await api.createDownloadLink(
        projectId,
        envSlug,
        format,
        parseInt(ttlMinutes, 10) || 5,
      );
      setGeneratedUrl(`${baseUrl}${res.download_path}`);
      setExpiresAt(res.link.expires_at);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create download link");
    } finally {
      setLoading(false);
    }
  }

  return (
    <ModalShell
      title="One-Time Download Link"
      subtitle="Single-use, SHA-256 hashed, auto-expires, and self-destructs immediately on first fetch."
      onClose={onClose}
    >
      <div className="space-y-4">
        {!generatedUrl ? (
          <form onSubmit={submit} className="space-y-4">
            {error && (
              <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-sm text-red-200">
                {error}
              </div>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
              <div>
                <label className="block text-sm font-medium text-zinc-300 mb-1.5">Environment</label>
                <select
                  value={envSlug}
                  onChange={(e) => setEnvSlug(e.target.value)}
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
                >
                  {environments.map((env) => (
                    <option key={env.id} value={env.slug}>
                      {env.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-sm font-medium text-zinc-300 mb-1.5">Format</label>
                <select
                  value={format}
                  onChange={(e) => setFormat(e.target.value as "dotenv" | "json")}
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
                >
                  <option value="dotenv">.env</option>
                  <option value="json">JSON</option>
                </select>
              </div>
              <div>
                <label className="block text-sm font-medium text-zinc-300 mb-1.5">Expires In</label>
                <select
                  value={ttlMinutes}
                  onChange={(e) => setTtlMinutes(e.target.value)}
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
                >
                  <option value="5">5 minutes</option>
                  <option value="15">15 minutes</option>
                  <option value="60">60 minutes</option>
                </select>
              </div>
            </div>
            <div className="flex justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-zinc-700 px-4 py-2.5 text-sm text-zinc-300 hover:bg-zinc-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={loading}
                className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 disabled:opacity-50"
              >
                {loading ? "Generating..." : "Create One-Time Link"}
              </button>
            </div>
          </form>
        ) : (
          <div className="space-y-4">
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-amber-200">
                  Shown once · valid until {new Date(expiresAt).toLocaleTimeString()}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(generatedUrl);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1200);
                  }}
                  className="inline-flex items-center gap-1 text-xs text-amber-200 hover:text-white"
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? "Copied" : "Copy URL"}
                </button>
              </div>
              <p className="text-xs font-mono text-amber-100 break-all">{generatedUrl}</p>
            </div>
            <pre className="rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-xs font-mono text-zinc-300 overflow-x-auto whitespace-pre-wrap break-all">
              {`curl -fsSL "${generatedUrl}" > ${format === "dotenv" ? ".env" : "secrets.json"}`}
            </pre>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-300 hover:bg-zinc-800"
              >
                Done
              </button>
            </div>
          </div>
        )}
      </div>
    </ModalShell>
  );
}
