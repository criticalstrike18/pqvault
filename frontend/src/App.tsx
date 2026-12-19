import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  CloudUpload,
  Code2,
  Copy,
  Eye,
  EyeOff,
  FolderPlus,
  History,
  KeyRound,
  Link2,
  LogOut,
  Menu,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  ShieldCheck,
  ShieldEllipsis,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { AuthScreen } from "./components/AuthScreen";
import {
  BulkImportModal,
  CloudflareSyncModal,
  ConnectionModal,
  ConnectSnippetsModal,
  DownloadLinkModal,
  NewProjectModal,
  PQBackupModal,
  RotateTokenModal,
  SecretModal,
  VersionHistoryModal,
} from "./components/Modals";
import { api, getApiBaseUrl, getSessionToken, setSessionToken } from "./lib/api";
import type {
  AuditLog,
  Connection,
  HealthInfo,
  Project,
  SecretItem,
  SecretVersion,
  ServiceToken,
  User,
} from "./lib/types";

type ActiveTab = "secrets" | "connections" | "tokens" | "audit";

const PROVIDER_LABELS: Record<Connection["provider"], string> = {
  cloudflare_worker: "Cloudflare Worker",
  cloudflare_pages: "Cloudflare Pages",
  github_actions: "GitHub Actions",
};

function connectionTarget(conn: Connection): string {
  if (conn.provider === "cloudflare_worker") return conn.config.script_name || "";
  if (conn.provider === "cloudflare_pages") {
    return `${conn.config.project_name || ""} (${conn.config.pages_env || "production"})`;
  }
  return conn.config.repo || "";
}

export default function App() {
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [healthError, setHealthError] = useState("");
  const [user, setUser] = useState<User | null>(null);
  const [booting, setBooting] = useState(true);

  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [selectedEnv, setSelectedEnv] = useState<string>("production");
  const [activeTab, setActiveTab] = useState<ActiveTab>("secrets");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [secrets, setSecrets] = useState<SecretItem[]>([]);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [tokens, setTokens] = useState<ServiceToken[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [syncingConnId, setSyncingConnId] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState("");
  const [bannerError, setBannerError] = useState("");

  // Modals
  const [showNewProject, setShowNewProject] = useState(false);
  const [editingSecret, setEditingSecret] = useState<SecretItem | null | undefined>(undefined);
  const [editingConn, setEditingConn] = useState<Connection | null | undefined>(undefined);
  const [showBulkImport, setShowBulkImport] = useState(false);
  const [showCloudflareSync, setShowCloudflareSync] = useState(false);
  const [showPQBackup, setShowPQBackup] = useState(false);
  const [showDownloadLink, setShowDownloadLink] = useState(false);
  const [rotatingToken, setRotatingToken] = useState<ServiceToken | null>(null);
  const [connectTarget, setConnectTarget] = useState<{ token: string; env: string } | null>(null);
  const [historyTarget, setHistoryTarget] = useState<{
    key: string;
    versions: SecretVersion[];
  } | null>(null);

  // New Service Token state
  const [newTokName, setNewTokName] = useState("");
  const [newTokEnv, setNewTokEnv] = useState("production");
  const [newTokTTL, setNewTokTTL] = useState("90");
  const [newTokAllowedIPs, setNewTokAllowedIPs] = useState("");
  const [createdPlainToken, setCreatedPlainToken] = useState("");
  const [createdTokenEnv, setCreatedTokenEnv] = useState("production");

  const refreshHealth = useCallback(async () => {
    try {
      const h = await api.health();
      setHealth(h);
      setHealthError("");
    } catch (err) {
      setHealthError(err instanceof Error ? err.message : "Failed to reach backend");
    }
  }, []);

  const loadProjects = useCallback(async () => {
    const res = await api.listProjects();
    setProjects(res.projects);
    setSelectedProjectId((prev) => {
      if (prev && res.projects.some((p) => p.id === prev)) return prev;
      return res.projects[0]?.id ?? "";
    });
  }, []);

  const loadWorkspaceData = useCallback(async () => {
    if (!selectedProjectId) {
      setSecrets([]);
      setConnections([]);
      setTokens([]);
      setAuditLogs([]);
      return;
    }
    setBannerError("");
    try {
      if (activeTab === "secrets") {
        const res = await api.listSecrets(selectedProjectId, selectedEnv);
        setSecrets(res.secrets);
      } else if (activeTab === "connections") {
        const res = await api.listConnections(selectedProjectId);
        setConnections(res.connections);
      } else if (activeTab === "tokens") {
        const res = await api.listTokens(selectedProjectId);
        setTokens(res.tokens);
      } else {
        const res = await api.listProjectAudit(selectedProjectId, auditFilter);
        setAuditLogs(res.audit_logs);
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to load project data");
    }
  }, [activeTab, auditFilter, selectedEnv, selectedProjectId]);

  useEffect(() => {
    let active = true;
    (async () => {
      await refreshHealth();
      if (getSessionToken()) {
        try {
          const me = await api.me();
          if (active) setUser(me.user);
        } catch {
          setSessionToken(null);
        }
      }
      if (active) setBooting(false);
    })();
    return () => {
      active = false;
    };
  }, [refreshHealth]);

  useEffect(() => {
    if (user) {
      void loadProjects();
    }
  }, [user, loadProjects]);

  useEffect(() => {
    if (user && selectedProjectId) {
      void loadWorkspaceData();
    }
  }, [user, selectedProjectId, selectedEnv, activeTab, auditFilter, loadWorkspaceData]);

  const activeProject = useMemo(
    () => projects.find((p) => p.id === selectedProjectId) ?? null,
    [projects, selectedProjectId],
  );

  const filteredSecrets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return secrets;
    return secrets.filter(
      (s) => s.key_name.toLowerCase().includes(q) || s.comment.toLowerCase().includes(q),
    );
  }, [secrets, searchQuery]);

  function handleLogout() {
    setSessionToken(null);
    setUser(null);
    setProjects([]);
    setSelectedProjectId("");
  }

  async function openHistory(keyName: string) {
    if (!selectedProjectId) return;
    try {
      const res = await api.listSecretVersions(selectedProjectId, selectedEnv, keyName);
      setHistoryTarget({ key: keyName, versions: res.versions });
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to load version history");
    }
  }

  async function handleDeleteSecret(keyName: string) {
    if (!selectedProjectId) return;
    try {
      await api.deleteSecret(selectedProjectId, selectedEnv, keyName);
      await loadWorkspaceData();
      await loadProjects();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to delete secret");
    }
  }

  async function handleDeleteProject(projectId: string) {
    try {
      await api.deleteProject(projectId);
      await loadProjects();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to delete project");
    }
  }

  async function handleCreateToken(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedProjectId) return;
    setBannerError("");
    try {
      const ttl = parseInt(newTokTTL, 10) || 0;
      const res = await api.createToken(
        selectedProjectId,
        newTokName,
        newTokEnv,
        "read",
        ttl,
        newTokAllowedIPs.trim(),
      );
      setCreatedPlainToken(res.plaintext_token);
      setCreatedTokenEnv(res.token.env_slug);
      setNewTokName("");
      setNewTokAllowedIPs("");
      await loadWorkspaceData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to create token");
    }
  }

  async function handleRevokeToken(tokenId: string) {
    if (!selectedProjectId) return;
    try {
      await api.revokeToken(selectedProjectId, tokenId);
      await loadWorkspaceData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to revoke token");
    }
  }

  async function handleSyncConnection(connId: string) {
    if (!selectedProjectId) return;
    setBannerError("");
    setSyncingConnId(connId);
    try {
      await api.syncConnection(selectedProjectId, connId);
      await loadWorkspaceData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Connection sync failed");
      await loadWorkspaceData();
    } finally {
      setSyncingConnId("");
    }
  }

  async function handleDeleteConnection(connId: string) {
    if (!selectedProjectId) return;
    setBannerError("");
    try {
      await api.deleteConnection(selectedProjectId, connId);
      await loadWorkspaceData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to delete connection");
    }
  }

  if (booting) {
    return (
      <div className="min-h-screen bg-zinc-950 text-zinc-400 flex items-center justify-center text-base">
        Initializing Vault...
      </div>
    );
  }

  if (!user) {
    return (
      <AuthScreen
        health={health}
        healthError={healthError}
        onRefreshHealth={refreshHealth}
        onAuthenticated={(u) => setUser(u)}
      />
    );
  }

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="flex items-center justify-between px-5 py-5 border-b border-zinc-800/80">
        <div className="flex items-center gap-3">
          <div className="h-9 w-9 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shrink-0">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-base font-semibold tracking-tight leading-tight">Vault</div>
            <div className="text-xs text-zinc-500 mt-0.5">AES-256 + ML-KEM-768</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden rounded-lg p-1.5 text-zinc-400 hover:text-zinc-100"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <div className="p-4 flex-1 overflow-y-auto space-y-2.5">
        <div className="flex items-center justify-between px-2 py-1">
          <span className="text-xs font-medium uppercase tracking-wider text-zinc-500">
            Projects
          </span>
          <button
            type="button"
            onClick={() => setShowNewProject(true)}
            className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium text-emerald-400 hover:bg-emerald-500/10"
          >
            <FolderPlus className="h-4 w-4" />
            New
          </button>
        </div>

        {projects.length === 0 ? (
          <p className="px-2 py-4 text-sm text-zinc-500 leading-relaxed">
            No projects yet. Click New to create your first secret workspace.
          </p>
        ) : (
          <div className="space-y-1">
            {projects.map((p) => {
              const active = p.id === selectedProjectId;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    setSelectedProjectId(p.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full text-left rounded-lg px-3.5 py-2.5 text-sm transition-colors flex items-center justify-between gap-2 ${
                    active
                      ? "bg-zinc-800 text-zinc-100 font-medium"
                      : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
                  }`}
                >
                  <span className="truncate">{p.name}</span>
                  <span className="text-xs text-zinc-500 tabular-nums shrink-0">{p.secret_count}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      <div className="border-t border-zinc-800/80 p-4 flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-medium text-zinc-200 truncate">{user.name}</div>
          <div className="text-xs text-zinc-500 truncate">{user.email}</div>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          title="Sign out"
          className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 shrink-0"
        >
          <LogOut className="h-4 w-4" />
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block sticky top-0 h-screen w-64 shrink-0 border-r border-zinc-800/80 bg-zinc-900/40">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-72 max-w-[85vw] bg-zinc-900 border-r border-zinc-800 h-full">
            {sidebarContent}
          </div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Content */}
      <main className="flex-1 min-w-0 flex flex-col">
        <header className="border-b border-zinc-800/80 bg-zinc-950/80">
          <div className="w-full max-w-[96rem] mx-auto px-4 sm:px-6 lg:px-8 py-4 lg:py-5 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="lg:hidden rounded-lg border border-zinc-800 p-2 text-zinc-300"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div className="min-w-0">
                <h1 className="text-xl font-semibold tracking-tight truncate">
                  {activeProject ? activeProject.name : "Select or Create a Project"}
                </h1>
                {activeProject && (
                  <p className="text-xs text-zinc-500 font-mono truncate mt-0.5">
                    {activeProject.slug}
                    {activeProject.description ? ` — ${activeProject.description}` : ""}
                  </p>
                )}
              </div>
            </div>

            {activeProject && (
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setShowPQBackup(true)}
                  className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-3.5 py-2 text-sm text-zinc-200"
                >
                  <ShieldEllipsis className="h-4 w-4 text-emerald-400" />
                  PQ Backup
                </button>
                <button
                  type="button"
                  onClick={() => setShowCloudflareSync(true)}
                  className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-3.5 py-2 text-sm text-zinc-200"
                >
                  <CloudUpload className="h-4 w-4 text-amber-400" />
                  Sync Cloudflare
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteProject(activeProject.id)}
                  className="inline-flex items-center justify-center rounded-lg border border-zinc-800 hover:border-red-500/40 hover:text-red-300 p-2 text-zinc-400"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            )}
          </div>
        </header>

        {bannerError && (
          <div className="w-full max-w-[96rem] mx-auto px-4 sm:px-6 lg:px-8 pt-5">
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">
              {bannerError}
            </div>
          </div>
        )}

        {!activeProject ? (
          <div className="flex-1 flex items-center justify-center p-6 lg:p-10">
            <div className="max-w-md text-center space-y-4">
              <p className="text-lg font-medium text-zinc-200">Create your first secret vault project</p>
              <p className="text-sm text-zinc-500 leading-relaxed">
                Every project gets its own AES-256-GCM encryption key and isolated Development,
                Staging, and Production environments.
              </p>
              <button
                type="button"
                onClick={() => setShowNewProject(true)}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950"
              >
                <FolderPlus className="h-4 w-4" />
                Create Project
              </button>
            </div>
          </div>
        ) : (
          <div className="w-full max-w-[96rem] mx-auto px-4 sm:px-6 lg:px-8 py-5 lg:py-7 space-y-6">
            {/* Navigation & Environment bar */}
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="inline-flex flex-wrap rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                {(["secrets", "connections", "tokens", "audit"] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setActiveTab(tab)}
                    className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors capitalize ${
                      activeTab === tab
                        ? "bg-zinc-800 text-zinc-100"
                        : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {tab === "secrets" && <KeyRound className="h-4 w-4" />}
                    {tab === "connections" && <Link2 className="h-4 w-4" />}
                    {tab === "tokens" && <ShieldCheck className="h-4 w-4" />}
                    {tab === "audit" && <Activity className="h-4 w-4" />}
                    {tab === "tokens" ? "Service Tokens" : tab}
                  </button>
                ))}
              </div>

              {activeTab === "secrets" && (
                <div className="inline-flex flex-wrap rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                  {activeProject.environments.map((env) => (
                    <button
                      key={env.id}
                      type="button"
                      onClick={() => setSelectedEnv(env.slug)}
                      className={`rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
                        selectedEnv === env.slug
                          ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30"
                          : "text-zinc-400 hover:text-zinc-200 border border-transparent"
                      }`}
                    >
                      {env.name}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* SECRETS TAB */}
            {activeTab === "secrets" && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="relative flex-1 min-w-[14rem] max-w-md">
                    <Search className="h-4 w-4 text-zinc-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Filter keys..."
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-900 pl-10 pr-3.5 py-2.5 text-sm text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => setShowBulkImport(true)}
                      className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-4 py-2.5 text-sm text-zinc-200"
                    >
                      <Upload className="h-4 w-4" />
                      Import .env
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditingSecret(null)}
                      className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2.5 text-sm font-medium text-zinc-950"
                    >
                      <Plus className="h-4 w-4" />
                      Add Secret
                    </button>
                  </div>
                </div>

                <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 overflow-hidden">
                  {filteredSecrets.length === 0 ? (
                    <div className="p-10 lg:p-14 text-center text-sm text-zinc-500">
                      No secrets in <span className="font-mono text-zinc-300">{selectedEnv}</span>.
                      Add one or paste a <span className="font-mono">.env</span> file.
                    </div>
                  ) : (
                    <div className="divide-y divide-zinc-800/80">
                      {filteredSecrets.map((s) => {
                        const revealed = Boolean(revealedKeys[s.id]);
                        return (
                          <div
                            key={s.id}
                            className="p-4 sm:px-5 lg:grid lg:grid-cols-[minmax(14rem,22rem)_minmax(0,1fr)_auto] lg:items-center lg:gap-6 flex flex-col gap-3 hover:bg-zinc-900/70"
                          >
                            <div className="flex items-center gap-2.5 min-w-0">
                              <span className="text-sm font-mono font-medium text-zinc-100 truncate">
                                {s.key_name}
                              </span>
                              <span className="rounded bg-zinc-800 px-2 py-0.5 text-xs font-mono text-zinc-400 shrink-0">
                                v{s.current_version}
                              </span>
                            </div>
                            <div className="min-w-0 text-sm font-mono text-zinc-400 break-all">
                              {revealed ? s.value : "••••••••••••••••••••"}
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                onClick={() =>
                                  setRevealedKeys((prev) => ({ ...prev, [s.id]: !prev[s.id] }))
                                }
                                title={revealed ? "Hide" : "Reveal"}
                                className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                              >
                                {revealed ? (
                                  <EyeOff className="h-4 w-4" />
                                ) : (
                                  <Eye className="h-4 w-4" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  void navigator.clipboard.writeText(s.value);
                                  setCopiedKey(s.id);
                                  setTimeout(() => setCopiedKey(""), 1200);
                                }}
                                title="Copy value"
                                className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 text-xs"
                              >
                                {copiedKey === s.id ? "Copied" : <Copy className="h-4 w-4" />}
                              </button>
                              <button
                                type="button"
                                onClick={() => void openHistory(s.key_name)}
                                title="Version history"
                                className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                              >
                                <History className="h-4 w-4" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setEditingSecret(s)}
                                title="Edit"
                                className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                              >
                                <Pencil className="h-4 w-4" />
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleDeleteSecret(s.key_name)}
                                title="Delete"
                                className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-red-300"
                              >
                                <Trash2 className="h-4 w-4" />
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* CONNECTIONS TAB */}
            {activeTab === "connections" && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-sm text-zinc-400">
                    Saved push targets automatically receive updates whenever you edit secrets.
                  </p>
                  <button
                    type="button"
                    onClick={() => setEditingConn(null)}
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2.5 text-sm font-medium text-zinc-950"
                  >
                    <Plus className="h-4 w-4" />
                    New Connection
                  </button>
                </div>

                <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 divide-y divide-zinc-800/80">
                  {connections.length === 0 ? (
                    <div className="p-10 lg:p-14 text-center text-sm text-zinc-500">
                      No push connections configured yet. Add a Cloudflare Worker, Cloudflare Pages,
                      or GitHub Actions target to auto-sync secrets.
                    </div>
                  ) : (
                    connections.map((c) => (
                      <div
                        key={c.id}
                        className="p-4 sm:px-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-zinc-100">{c.name}</span>
                            <span className="rounded bg-zinc-800 px-2 py-0.5 text-xs font-mono text-zinc-300">
                              {PROVIDER_LABELS[c.provider]}
                            </span>
                            <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-xs font-mono text-emerald-300">
                              {c.env_slug}
                            </span>
                            {!c.auto_sync && (
                              <span className="rounded bg-zinc-800 px-2 py-0.5 text-xs text-zinc-400">
                                manual
                              </span>
                            )}
                          </div>
                          <div className="text-xs font-mono text-zinc-400 break-all">
                            {connectionTarget(c)} · last synced:{" "}
                            {c.last_synced_at
                              ? `${new Date(c.last_synced_at).toLocaleString()} (${c.last_sync_count} keys)`
                              : "never"}
                          </div>
                          {c.last_error && (
                            <div className="text-xs text-red-300 break-words">
                              Last error: {c.last_error}
                            </div>
                          )}
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            disabled={syncingConnId === c.id}
                            onClick={() => void handleSyncConnection(c.id)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 hover:border-emerald-500/50 px-3.5 py-1.5 text-sm text-zinc-200 disabled:opacity-50"
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                            {syncingConnId === c.id ? "Syncing..." : "Sync Now"}
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditingConn(c)}
                            title="Edit connection"
                            className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                          >
                            <Pencil className="h-4 w-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleDeleteConnection(c.id)}
                            title="Delete connection"
                            className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-red-300"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {/* TOKENS TAB */}
            {activeTab === "tokens" && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-sm text-zinc-400">
                    Scoped read-only tokens for VPS apps, local dev, Docker, and GitHub Actions.
                  </p>
                  <button
                    type="button"
                    onClick={() => setShowDownloadLink(true)}
                    className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-3.5 py-2 text-sm text-zinc-200"
                  >
                    <Link2 className="h-4 w-4 text-emerald-400" />
                    One-Time Link
                  </button>
                </div>

                <form
                  onSubmit={handleCreateToken}
                  className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-5 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,0.9fr)_minmax(0,0.7fr)_minmax(0,1.1fr)_auto] gap-4 items-end"
                >
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1.5">
                      Token Name
                    </label>
                    <input
                      type="text"
                      required
                      value={newTokName}
                      onChange={(e) => setNewTokName(e.target.value)}
                      placeholder="oci-backend-prod"
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1.5">
                      Environment
                    </label>
                    <select
                      value={newTokEnv}
                      onChange={(e) => setNewTokEnv(e.target.value)}
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
                    >
                      {activeProject.environments.map((env) => (
                        <option key={env.id} value={env.slug}>
                          {env.name}
                        </option>
                      ))}
                      <option value="*">All Environments (*)</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1.5">
                      Expiry (days, 0=never)
                    </label>
                    <input
                      type="number"
                      min="0"
                      value={newTokTTL}
                      onChange={(e) => setNewTokTTL(e.target.value)}
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1.5">
                      Allowed IPs / CIDRs (optional)
                    </label>
                    <input
                      type="text"
                      value={newTokAllowedIPs}
                      onChange={(e) => setNewTokAllowedIPs(e.target.value)}
                      placeholder="203.0.113.10, 10.0.0.0/24"
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3.5 py-2.5 text-sm font-mono focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-5 py-2.5 text-sm font-medium text-zinc-950 whitespace-nowrap"
                  >
                    Generate Token
                  </button>
                </form>

                {createdPlainToken && (
                  <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <span className="text-sm font-medium text-emerald-200">
                        Copy your service token now (shown once):
                      </span>
                      <div className="flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() =>
                            setConnectTarget({ token: createdPlainToken, env: createdTokenEnv })
                          }
                          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 px-3 py-1 text-xs text-emerald-200 hover:bg-emerald-500/20"
                        >
                          <Code2 className="h-3.5 w-3.5" />
                          Connect Snippets
                        </button>
                        <button
                          type="button"
                          onClick={() => setCreatedPlainToken("")}
                          className="text-sm text-zinc-400 hover:text-zinc-200"
                        >
                          Dismiss
                        </button>
                      </div>
                    </div>
                    <p className="text-sm font-mono text-emerald-100 break-all">
                      {createdPlainToken}
                    </p>
                    <p className="text-xs font-mono text-zinc-300 bg-zinc-950/70 rounded-lg p-3 break-all">
                      pqvault run --url &quot;
                      {getApiBaseUrl() ||
                        (typeof window !== "undefined"
                          ? window.location.origin
                          : "http://127.0.0.1:8090")}
                      &quot; --token &quot;{createdPlainToken}&quot; --env{" "}
                      {createdTokenEnv === "*" ? "production" : createdTokenEnv} -- ./your-app
                    </p>
                  </div>
                )}

                <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 divide-y divide-zinc-800/80">
                  {tokens.length === 0 ? (
                    <div className="p-10 lg:p-14 text-center text-sm text-zinc-500">
                      No service tokens issued yet.
                    </div>
                  ) : (
                    tokens.map((t) => (
                      <div
                        key={t.id}
                        className="p-4 sm:px-5 flex flex-wrap items-center justify-between gap-3"
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-zinc-100">{t.name}</span>
                            <span className="rounded bg-zinc-800 px-2 py-0.5 text-xs font-mono text-zinc-300">
                              {t.env_slug}
                            </span>
                            {t.allowed_ips && (
                              <span className="rounded bg-zinc-800 px-2 py-0.5 text-xs font-mono text-zinc-400">
                                IP: {t.allowed_ips}
                              </span>
                            )}
                            {t.revoked_at && (
                              <span className="rounded bg-red-500/20 px-2 py-0.5 text-xs text-red-300">
                                revoked
                              </span>
                            )}
                          </div>
                          <div className="text-xs text-zinc-500 font-mono">
                            {t.token_prefix}... · last used:{" "}
                            {t.last_used_at ? new Date(t.last_used_at).toLocaleString() : "never"}
                            {t.expires_at
                              ? ` · expires: ${new Date(t.expires_at).toLocaleString()}`
                              : ""}
                          </div>
                        </div>
                        {!t.revoked_at && (
                          <div className="flex items-center gap-2 shrink-0">
                            <button
                              type="button"
                              onClick={() => setRotatingToken(t)}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 hover:border-emerald-500/40 hover:text-emerald-300 px-3 py-1.5 text-sm text-zinc-300"
                            >
                              <RotateCw className="h-3.5 w-3.5" />
                              Rotate
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleRevokeToken(t.id)}
                              className="rounded-lg border border-zinc-700 hover:border-red-500/40 hover:text-red-300 px-3.5 py-1.5 text-sm text-zinc-300"
                            >
                              Revoke
                            </button>
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {/* AUDIT TAB */}
            {activeTab === "audit" && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-sm text-zinc-400">
                    Immutable activity trail for reads, edits, tokens, downloads, and syncs.
                  </p>
                  <select
                    value={auditFilter}
                    onChange={(e) => setAuditFilter(e.target.value)}
                    className="rounded-lg border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-sm text-zinc-200 focus:border-emerald-500 focus:outline-none"
                  >
                    <option value="">All events</option>
                    <option value="secret.">Secrets</option>
                    <option value="sdk.">SDK Pulls</option>
                    <option value="token.">Service Tokens</option>
                    <option value="download_link.">One-Time Links</option>
                    <option value="conn.">Connections &amp; Sync</option>
                    <option value="backup.">Backups</option>
                    <option value="project.">Projects</option>
                  </select>
                </div>

                <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 divide-y divide-zinc-800/80">
                  {auditLogs.length === 0 ? (
                    <div className="p-10 lg:p-14 text-center text-sm text-zinc-500">
                      No audit entries match this filter.
                    </div>
                  ) : (
                    auditLogs.map((log) => (
                      <div
                        key={log.id}
                        className="p-4 sm:px-5 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-sm"
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-emerald-400">{log.action}</span>
                            <span className="text-zinc-300 break-all">{log.target}</span>
                          </div>
                          <div className="text-xs text-zinc-500 break-words">
                            {log.actor_label} ({log.actor_type}) · {log.ip_address || "local"}
                            {log.details ? ` · ${log.details}` : ""}
                          </div>
                        </div>
                        <div className="text-xs text-zinc-500 font-mono shrink-0">
                          {new Date(log.created_at).toLocaleString()}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </main>

      {showNewProject && (
        <NewProjectModal onClose={() => setShowNewProject(false)} onCreated={loadProjects} />
      )}
      {editingSecret !== undefined && activeProject && (
        <SecretModal
          projectId={activeProject.id}
          envSlug={selectedEnv}
          initial={editingSecret}
          onClose={() => setEditingSecret(undefined)}
          onSaved={async () => {
            await loadWorkspaceData();
            await loadProjects();
          }}
        />
      )}
      {showBulkImport && activeProject && (
        <BulkImportModal
          projectId={activeProject.id}
          envSlug={selectedEnv}
          onClose={() => setShowBulkImport(false)}
          onImported={async () => {
            await loadWorkspaceData();
            await loadProjects();
          }}
        />
      )}
      {historyTarget && activeProject && (
        <VersionHistoryModal
          projectId={activeProject.id}
          envSlug={selectedEnv}
          secretKey={historyTarget.key}
          versions={historyTarget.versions}
          onClose={() => setHistoryTarget(null)}
          onRolledBack={loadWorkspaceData}
        />
      )}
      {showCloudflareSync && activeProject && (
        <CloudflareSyncModal
          projectId={activeProject.id}
          envSlug={selectedEnv}
          onClose={() => setShowCloudflareSync(false)}
          onSynced={loadWorkspaceData}
        />
      )}
      {showPQBackup && activeProject && (
        <PQBackupModal
          projectId={activeProject.id}
          envSlug={selectedEnv}
          onClose={() => setShowPQBackup(false)}
        />
      )}
      {editingConn !== undefined && activeProject && (
        <ConnectionModal
          projectId={activeProject.id}
          environments={activeProject.environments}
          initial={editingConn}
          onClose={() => setEditingConn(undefined)}
          onSaved={loadWorkspaceData}
        />
      )}
      {rotatingToken && activeProject && (
        <RotateTokenModal
          projectId={activeProject.id}
          token={rotatingToken}
          onClose={() => setRotatingToken(null)}
          onRotated={async (plaintext, envSlug) => {
            setCreatedPlainToken(plaintext);
            setCreatedTokenEnv(envSlug);
            await loadWorkspaceData();
          }}
        />
      )}
      {connectTarget && (
        <ConnectSnippetsModal
          token={connectTarget.token}
          envSlug={connectTarget.env}
          onClose={() => setConnectTarget(null)}
        />
      )}
      {showDownloadLink && activeProject && (
        <DownloadLinkModal
          projectId={activeProject.id}
          environments={activeProject.environments}
          defaultEnv={selectedEnv}
          onClose={() => setShowDownloadLink(false)}
        />
      )}
    </div>
  );
}
