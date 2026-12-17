import { useState } from "react";
import { Check, Copy, Download, RotateCcw, Shield, Upload, X } from "lucide-react";
import { api } from "../lib/api";
import type { HybridKeypair, SecretItem, SecretVersion } from "../lib/types";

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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div className="w-full max-w-lg rounded-2xl border border-zinc-800 bg-zinc-900 shadow-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 border-b border-zinc-800 px-5 py-4">
          <div>
            <h3 className="text-sm font-semibold text-zinc-100">{title}</h3>
            {subtitle && <p className="text-xs text-zinc-400 mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="p-5">{children}</div>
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
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </div>
        )}
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Project Name</label>
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="ZodiacSutra Backend"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Slug (optional)</label>
          <input
            type="text"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
            placeholder="zodiacsutra-backend"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Description</label>
          <input
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Go API + PostgreSQL production credentials"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-3.5 py-2 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2 text-xs font-medium text-zinc-950 disabled:opacity-50"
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
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </div>
        )}
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Key</label>
          <input
            type="text"
            required
            disabled={Boolean(initial)}
            value={key}
            onChange={(e) => setKey(e.target.value)}
            placeholder="DATABASE_URL"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm font-mono disabled:opacity-60 focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Value</label>
          <textarea
            rows={3}
            required
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder="postgres://..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Note (optional)</label>
          <input
            type="text"
            value={comment}
            onChange={(e) => setComment(e.target.value)}
            placeholder="Rotated key for December release"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-3.5 py-2 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2 text-xs font-medium text-zinc-950 disabled:opacity-50"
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
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </div>
        )}
        <textarea
          rows={8}
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
          placeholder={"PORT=8080\nDATABASE_URL=postgres://...\nSESSION_SECRET=..."}
          className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs font-mono focus:border-emerald-500 focus:outline-none"
        />
        <div className="flex items-center justify-between">
          <span className="text-xs text-zinc-400">{parsedCount} key(s) detected</span>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-zinc-700 px-3.5 py-2 text-xs text-zinc-300 hover:bg-zinc-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || parsedCount === 0}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2 text-xs font-medium text-zinc-950 disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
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
      <div className="max-h-80 overflow-y-auto space-y-2.5">
        {versions.map((v, idx) => (
          <div
            key={v.id}
            className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-3 flex items-start justify-between gap-3"
          >
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex items-center gap-2">
                <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[11px] font-mono text-emerald-400">
                  v{v.version}
                </span>
                <span className="text-[11px] text-zinc-500">
                  {new Date(v.created_at).toLocaleString()} · {v.created_by}
                </span>
              </div>
              <p className="text-xs font-mono text-zinc-200 break-all">{v.value}</p>
              {v.comment && <p className="text-[11px] text-zinc-400">{v.comment}</p>}
            </div>
            {idx > 0 && (
              <button
                type="button"
                disabled={busyVersion !== null}
                onClick={() => rollback(v.version)}
                className="shrink-0 inline-flex items-center gap-1 rounded-lg border border-zinc-700 hover:border-emerald-500/50 px-2.5 py-1.5 text-[11px] text-zinc-200"
              >
                <RotateCcw className="h-3 w-3" />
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
      <form onSubmit={submit} className="space-y-3.5">
        {error && (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </div>
        )}
        {result && (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
            {result}
          </div>
        )}
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Cloudflare Account ID</label>
          <input
            type="text"
            required
            value={accountId}
            onChange={(e) => setAccountId(e.target.value)}
            placeholder="32-hex Cloudflare Account ID"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Worker Script Name</label>
          <input
            type="text"
            required
            value={scriptName}
            onChange={(e) => setScriptName(e.target.value)}
            placeholder="zodiacsutra-admin-dashboard"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Cloudflare API Token</label>
          <input
            type="password"
            required
            value={apiToken}
            onChange={(e) => setApiToken(e.target.value)}
            placeholder="Workers Scripts:Edit token"
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-3.5 py-2 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            Close
          </button>
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2 text-xs font-medium text-zinc-950 disabled:opacity-50"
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
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-200">
            {error}
          </div>
        )}
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-zinc-400">Need a PQ keypair? Generate one offline or here:</span>
          <button
            type="button"
            onClick={generateKeypair}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 hover:bg-zinc-800 px-3 py-1.5 text-xs text-zinc-200"
          >
            <Shield className="h-3.5 w-3.5 text-emerald-400" />
            Generate PQ Keypair
          </button>
        </div>

        {keypair && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-amber-200">
                Save your Secret Key (required to restore):
              </span>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(keypair.secret_key);
                  setCopiedSec(true);
                  setTimeout(() => setCopiedSec(false), 1500);
                }}
                className="inline-flex items-center gap-1 text-[11px] text-amber-200 hover:text-white"
              >
                {copiedSec ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copiedSec ? "Copied" : "Copy secret"}
              </button>
            </div>
            <p className="text-[11px] font-mono text-amber-100 break-all">{keypair.secret_key}</p>
          </div>
        )}

        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">
            Recipient PQ Public Key (`pqv-pqpub1:...`)
          </label>
          <textarea
            rows={3}
            required
            value={pubKey}
            onChange={(e) => setPubKey(e.target.value)}
            placeholder="pqv-pqpub1:..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs font-mono focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <p className="text-[11px] text-zinc-400 font-mono bg-zinc-950 rounded-lg p-2.5 border border-zinc-800">
          pqvault restore --key &quot;pqv-pqsec1:...&quot; --in {projectId}-{envSlug}.pqvault.json --format dotenv
        </p>

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-zinc-700 px-3.5 py-2 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            Close
          </button>
          <button
            type="submit"
            disabled={loading || !pubKey.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2 text-xs font-medium text-zinc-950 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            {loading ? "Sealing..." : "Download Sealed Backup"}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}
