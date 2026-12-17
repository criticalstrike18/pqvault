import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  CloudUpload,
  Copy,
  Eye,
  EyeOff,
  FolderPlus,
  History,
  KeyRound,
  LogOut,
  Menu,
  Pencil,
  Plus,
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
  NewProjectModal,
  PQBackupModal,
  SecretModal,
  VersionHistoryModal,
} from "./components/Modals";
import { api, getApiBaseUrl, getSessionToken, setSessionToken } from "./lib/api";
import type {
  AuditLog,
  HealthInfo,
  Project,
  SecretItem,
  SecretVersion,
  ServiceToken,
  User,
} from "./lib/types";

type ActiveTab = "secrets" | "tokens" | "audit";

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
  const [tokens, setTokens] = useState<ServiceToken[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState("");
  const [bannerError, setBannerError] = useState("");

  // Modals
  const [showNewProject, setShowNewProject] = useState(false);
  const [editingSecret, setEditingSecret] = useState<SecretItem | null | undefined>(undefined);
  const [showBulkImport, setShowBulkImport] = useState(false);
  const [showCloudflareSync, setShowCloudflareSync] = useState(false);
  const [showPQBackup, setShowPQBackup] = useState(false);
  const [historyTarget, setHistoryTarget] = useState<{
    key: string;
    versions: SecretVersion[];
  } | null>(null);

  // New Service Token state
  const [newTokName, setNewTokName] = useState("");
  const [newTokEnv, setNewTokEnv] = useState("production");
  const [newTokTTL, setNewTokTTL] = useState("90");
  const [createdPlainToken, setCreatedPlainToken] = useState("");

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
      setTokens([]);
      setAuditLogs([]);
      return;
    }
    setBannerError("");
    try {
      if (activeTab === "secrets") {
        const res = await api.listSecrets(selectedProjectId, selectedEnv);
        setSecrets(res.secrets);
      } else if (activeTab === "tokens") {
        const res = await api.listTokens(selectedProjectId);
        setTokens(res.tokens);
      } else {
        const res = await api.listProjectAudit(selectedProjectId);
        setAuditLogs(res.audit_logs);
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to load project data");
    }
  }, [activeTab, selectedEnv, selectedProjectId]);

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
  }, [user, selectedProjectId, selectedEnv, activeTab, loadWorkspaceData]);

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
      const res = await api.createToken(selectedProjectId, newTokName, newTokEnv, "read", ttl);
      setCreatedPlainToken(res.plaintext_token);
      setNewTokName("");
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

  if (booting) {
    return (
      <div className="min-h-screen bg-zinc-950 text-zinc-400 flex items-center justify-center text-sm">
        Initializing PQVault...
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
      <div className="flex items-center justify-between px-4 py-4 border-b border-zinc-800/80">
        <div className="flex items-center gap-2.5">
          <div className="h-8 w-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold">PQVault</div>
            <div className="text-[11px] text-zinc-500">AES-256 + ML-KEM-768</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden rounded-lg p-1 text-zinc-400 hover:text-zinc-100"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="p-3 flex-1 overflow-y-auto space-y-2">
        <div className="flex items-center justify-between px-2 py-1">
          <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
            Projects
          </span>
          <button
            type="button"
            onClick={() => setShowNewProject(true)}
            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-[11px] text-emerald-400 hover:bg-emerald-500/10"
          >
            <FolderPlus className="h-3.5 w-3.5" />
            New
          </button>
        </div>

        {projects.length === 0 ? (
          <p className="px-2 py-4 text-xs text-zinc-500">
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
                  className={`w-full text-left rounded-lg px-3 py-2 text-xs transition-colors flex items-center justify-between gap-2 ${
                    active
                      ? "bg-zinc-800 text-zinc-100 font-medium"
                      : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200"
                  }`}
                >
                  <span className="truncate">{p.name}</span>
                  <span className="text-[11px] text-zinc-500 tabular-nums">{p.secret_count}</span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      <div className="border-t border-zinc-800/80 p-3 flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-xs font-medium text-zinc-200 truncate">{user.name}</div>
          <div className="text-[11px] text-zinc-500 truncate">{user.email}</div>
        </div>
        <button
          type="button"
          onClick={handleLogout}
          title="Sign out"
          className="rounded-lg p-2 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
        >
          <LogOut className="h-4 w-4" />
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 border-r border-zinc-800/80 bg-zinc-900/40">
        {sidebarContent}
      </aside>

      {/* Mobile drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="w-64 bg-zinc-900 border-r border-zinc-800 h-full">{sidebarContent}</div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Content */}
      <main className="flex-1 min-w-0 flex flex-col">
        <header className="border-b border-zinc-800/80 bg-zinc-950/80 px-4 lg:px-6 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden rounded-lg border border-zinc-800 p-2 text-zinc-300"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <h1 className="text-base font-semibold truncate">
                {activeProject ? activeProject.name : "Select or Create a Project"}
              </h1>
              {activeProject && (
                <p className="text-xs text-zinc-500 font-mono truncate">
                  {activeProject.slug}
                  {activeProject.description ? ` — ${activeProject.description}` : ""}
                </p>
              )}
            </div>
          </div>

          {activeProject && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setShowPQBackup(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-3 py-1.5 text-xs text-zinc-200"
              >
                <ShieldEllipsis className="h-3.5 w-3.5 text-emerald-400" />
                PQ Backup
              </button>
              <button
                type="button"
                onClick={() => setShowCloudflareSync(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-3 py-1.5 text-xs text-zinc-200"
              >
                <CloudUpload className="h-3.5 w-3.5 text-amber-400" />
                Sync Cloudflare
              </button>
              <button
                type="button"
                onClick={() => void handleDeleteProject(activeProject.id)}
                className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 hover:border-red-500/40 hover:text-red-300 px-2.5 py-1.5 text-xs text-zinc-400"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </header>

        {bannerError && (
          <div className="mx-4 lg:mx-6 mt-4 rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-2.5 text-xs text-red-200">
            {bannerError}
          </div>
        )}

        {!activeProject ? (
          <div className="flex-1 flex items-center justify-center p-6">
            <div className="max-w-sm text-center space-y-3">
              <p className="text-sm text-zinc-300">Create your first secret vault project</p>
              <p className="text-xs text-zinc-500">
                Every project gets its own AES-256-GCM encryption key and isolated Development,
                Staging, and Production environments.
              </p>
              <button
                type="button"
                onClick={() => setShowNewProject(true)}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2 text-xs font-medium text-zinc-950"
              >
                <FolderPlus className="h-4 w-4" />
                Create Project
              </button>
            </div>
          </div>
        ) : (
          <div className="p-4 lg:p-6 space-y-5 max-w-6xl w-full">
            {/* Navigation & Environment bar */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="inline-flex rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                {(["secrets", "tokens", "audit"] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setActiveTab(tab)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors capitalize ${
                      activeTab === tab
                        ? "bg-zinc-800 text-zinc-100"
                        : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {tab === "secrets" && <KeyRound className="h-3.5 w-3.5" />}
                    {tab === "tokens" && <ShieldCheck className="h-3.5 w-3.5" />}
                    {tab === "audit" && <Activity className="h-3.5 w-3.5" />}
                    {tab === "tokens" ? "Service Tokens" : tab}
                  </button>
                ))}
              </div>

              {activeTab === "secrets" && (
                <div className="inline-flex rounded-xl border border-zinc-800 bg-zinc-900/70 p-1">
                  {activeProject.environments.map((env) => (
                    <button
                      key={env.id}
                      type="button"
                      onClick={() => setSelectedEnv(env.slug)}
                      className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                        selectedEnv === env.slug
                          ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/30"
                          : "text-zinc-400 hover:text-zinc-200"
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
                  <div className="relative flex-1 min-w-[200px] max-w-sm">
                    <Search className="h-3.5 w-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Filter keys..."
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-900 pl-8 pr-3 py-2 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setShowBulkImport(true)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 px-3 py-2 text-xs text-zinc-200"
                    >
                      <Upload className="h-3.5 w-3.5" />
                      Import .env
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditingSecret(null)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 px-3.5 py-2 text-xs font-medium text-zinc-950"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Add Secret
                    </button>
                  </div>
                </div>

                <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 overflow-hidden">
                  {filteredSecrets.length === 0 ? (
                    <div className="p-8 text-center text-xs text-zinc-500">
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
                            className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-zinc-900/70"
                          >
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="flex items-center gap-2">
                                <span className="text-xs font-mono font-medium text-zinc-100">
                                  {s.key_name}
                                </span>
                                <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] font-mono text-zinc-400">
                                  v{s.current_version}
                                </span>
                              </div>
                              <div className="text-xs font-mono text-zinc-400 break-all">
                                {revealed ? s.value : "••••••••••••••••••••"}
                              </div>
                            </div>
                            <div className="flex items-center gap-1 shrink-0">
                              <button
                                type="button"
                                onClick={() =>
                                  setRevealedKeys((prev) => ({ ...prev, [s.id]: !prev[s.id] }))
                                }
                                title={revealed ? "Hide" : "Reveal"}
                                className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                              >
                                {revealed ? (
                                  <EyeOff className="h-3.5 w-3.5" />
                                ) : (
                                  <Eye className="h-3.5 w-3.5" />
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
                                className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200 text-[11px]"
                              >
                                {copiedKey === s.id ? "Copied" : <Copy className="h-3.5 w-3.5" />}
                              </button>
                              <button
                                type="button"
                                onClick={() => void openHistory(s.key_name)}
                                title="Version history"
                                className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                              >
                                <History className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setEditingSecret(s)}
                                title="Edit"
                                className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleDeleteSecret(s.key_name)}
                                title="Delete"
                                className="rounded-lg p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-red-300"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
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

            {/* TOKENS TAB */}
            {activeTab === "tokens" && (
              <div className="space-y-4">
                <form
                  onSubmit={handleCreateToken}
                  className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4 grid grid-cols-1 sm:grid-cols-4 gap-3 items-end"
                >
                  <div>
                    <label className="block text-[11px] text-zinc-400 mb-1">Token Name</label>
                    <input
                      type="text"
                      required
                      value={newTokName}
                      onChange={(e) => setNewTokName(e.target.value)}
                      placeholder="oci-backend-prod"
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-zinc-400 mb-1">Environment</label>
                    <select
                      value={newTokEnv}
                      onChange={(e) => setNewTokEnv(e.target.value)}
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs focus:border-emerald-500 focus:outline-none"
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
                    <label className="block text-[11px] text-zinc-400 mb-1">Expiry (days, 0=never)</label>
                    <input
                      type="number"
                      min="0"
                      value={newTokTTL}
                      onChange={(e) => setNewTokTTL(e.target.value)}
                      className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    className="rounded-lg bg-emerald-500 hover:bg-emerald-400 px-4 py-2 text-xs font-medium text-zinc-950"
                  >
                    Generate Token
                  </button>
                </form>

                {createdPlainToken && (
                  <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-emerald-200">
                        Copy your service token now (shown once):
                      </span>
                      <button
                        type="button"
                        onClick={() => setCreatedPlainToken("")}
                        className="text-xs text-zinc-400 hover:text-zinc-200"
                      >
                        Dismiss
                      </button>
                    </div>
                    <p className="text-xs font-mono text-emerald-100 break-all">{createdPlainToken}</p>
                    <p className="text-[11px] font-mono text-zinc-300 bg-zinc-950/70 rounded p-2">
                      pqvault run --url &quot;{getApiBaseUrl() || "http://127.0.0.1:8090"}&quot;
                      {" --token "}
                      &quot;{createdPlainToken}&quot; --env {newTokEnv === "*" ? "production" : newTokEnv} -- ./your-app
                    </p>
                  </div>
                )}

                <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 divide-y divide-zinc-800/80">
                  {tokens.length === 0 ? (
                    <div className="p-8 text-center text-xs text-zinc-500">
                      No service tokens issued yet.
                    </div>
                  ) : (
                    tokens.map((t) => (
                      <div
                        key={t.id}
                        className="p-3.5 flex flex-wrap items-center justify-between gap-3"
                      >
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-medium text-zinc-100">{t.name}</span>
                            <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-[10px] font-mono text-zinc-300">
                              {t.env_slug}
                            </span>
                            {t.revoked_at && (
                              <span className="rounded bg-red-500/20 px-1.5 py-0.5 text-[10px] text-red-300">
                                revoked
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-zinc-500 font-mono">
                            {t.token_prefix}... · last used:{" "}
                            {t.last_used_at ? new Date(t.last_used_at).toLocaleString() : "never"}
                          </div>
                        </div>
                        {!t.revoked_at && (
                          <button
                            type="button"
                            onClick={() => void handleRevokeToken(t.id)}
                            className="rounded-lg border border-zinc-700 hover:border-red-500/40 hover:text-red-300 px-2.5 py-1 text-xs text-zinc-300"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {/* AUDIT TAB */}
            {activeTab === "audit" && (
              <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 divide-y divide-zinc-800/80">
                {auditLogs.length === 0 ? (
                  <div className="p-8 text-center text-xs text-zinc-500">No audit entries yet.</div>
                ) : (
                  auditLogs.map((log) => (
                    <div
                      key={log.id}
                      className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                    >
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-emerald-400">{log.action}</span>
                          <span className="text-zinc-300">{log.target}</span>
                        </div>
                        <div className="text-[11px] text-zinc-500">
                          {log.actor_label} ({log.actor_type}) · {log.ip_address || "local"}
                          {log.details ? ` · ${log.details}` : ""}
                        </div>
                      </div>
                      <div className="text-[11px] text-zinc-500 font-mono shrink-0">
                        {new Date(log.created_at).toLocaleString()}
                      </div>
                    </div>
                  ))
                )}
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
    </div>
  );
}
