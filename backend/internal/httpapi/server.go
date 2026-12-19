package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/criticalstrike18/pqvault-backend/internal/auth"
	"github.com/criticalstrike18/pqvault-backend/internal/config"
	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
	"github.com/criticalstrike18/pqvault-backend/internal/store"
	"github.com/criticalstrike18/pqvault-backend/internal/syncer"
)

type ctxKey string

const (
	userCtxKey    ctxKey = "pqvault_user"
	reqMetaCtxKey ctxKey = "pqvault_req_meta"
)

type requestMeta struct {
	actor  string
	detail string
}

func setRequestActor(r *http.Request, actor string) {
	if meta, ok := r.Context().Value(reqMetaCtxKey).(*requestMeta); ok {
		meta.actor = actor
	}
}

func setRequestDetail(r *http.Request, detail string) {
	if meta, ok := r.Context().Value(reqMetaCtxKey).(*requestMeta); ok {
		meta.detail = detail
	}
}

// Server exposes the PQVault HTTP REST API.
type Server struct {
	cfg        *config.Config
	store      *store.Store
	mux        *http.ServeMux
	limiter    *rateLimiter
	sdkLimiter *rateLimiter
	cfAPIBase  string
	ghAPIBase  string
	connLocks  sync.Map
	syncWG     sync.WaitGroup
}

// NewServer wires routes and security middleware.
func NewServer(cfg *config.Config, st *store.Store) *Server {
	s := &Server{
		cfg:        cfg,
		store:      st,
		mux:        http.NewServeMux(),
		limiter:    newRateLimiter(20, time.Minute),
		sdkLimiter: newRateLimiter(60, time.Minute),
	}
	s.registerRoutes()
	return s
}

// WaitSync blocks until all currently queued background auto-syncs finish.
func (s *Server) WaitSync() {
	s.syncWG.Wait()
}

// Handler returns the root HTTP handler wrapped with request logging, security headers, CORS, edge-secret verification, and body limits.
func (s *Server) Handler() http.Handler {
	return s.requestLogging(s.securityHeaders(s.corsMiddleware(s.edgeSecretMiddleware(s.maxBytesMiddleware(s.mux)))))
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /health", s.handleHealth)

	s.mux.HandleFunc("POST /v1/auth/register", s.withRateLimit(s.handleRegister))
	s.mux.HandleFunc("POST /v1/auth/login", s.withRateLimit(s.handleLogin))
	s.mux.HandleFunc("GET /v1/auth/me", s.requireUser(s.handleMe))

	s.mux.HandleFunc("GET /v1/projects", s.requireUser(s.handleListProjects))
	s.mux.HandleFunc("POST /v1/projects", s.requireUser(s.handleCreateProject))
	s.mux.HandleFunc("DELETE /v1/projects/{projectID}", s.requireUser(s.handleDeleteProject))

	s.mux.HandleFunc("GET /v1/projects/{projectID}/secrets", s.requireUser(s.handleListSecrets))
	s.mux.HandleFunc("PUT /v1/projects/{projectID}/secrets", s.requireUser(s.handleUpsertSecret))
	s.mux.HandleFunc("POST /v1/projects/{projectID}/secrets/bulk", s.requireUser(s.handleBulkSecrets))
	s.mux.HandleFunc("GET /v1/projects/{projectID}/secrets/{key}/versions", s.requireUser(s.handleSecretVersions))
	s.mux.HandleFunc("POST /v1/projects/{projectID}/secrets/{key}/rollback", s.requireUser(s.handleRollbackSecret))
	s.mux.HandleFunc("DELETE /v1/projects/{projectID}/secrets/{key}", s.requireUser(s.handleDeleteSecret))

	s.mux.HandleFunc("GET /v1/projects/{projectID}/tokens", s.requireUser(s.handleListTokens))
	s.mux.HandleFunc("POST /v1/projects/{projectID}/tokens", s.requireUser(s.handleCreateToken))
	s.mux.HandleFunc("POST /v1/projects/{projectID}/tokens/{tokenID}/rotate", s.requireUser(s.handleRotateToken))
	s.mux.HandleFunc("DELETE /v1/projects/{projectID}/tokens/{tokenID}", s.requireUser(s.handleRevokeToken))

	s.mux.HandleFunc("POST /v1/projects/{projectID}/download-links", s.requireUser(s.handleCreateDownloadLink))

	s.mux.HandleFunc("GET /v1/projects/{projectID}/connections", s.requireUser(s.handleListConnections))
	s.mux.HandleFunc("POST /v1/projects/{projectID}/connections", s.requireUser(s.handleCreateConnection))
	s.mux.HandleFunc("PUT /v1/projects/{projectID}/connections/{connID}", s.requireUser(s.handleUpdateConnection))
	s.mux.HandleFunc("DELETE /v1/projects/{projectID}/connections/{connID}", s.requireUser(s.handleDeleteConnection))
	s.mux.HandleFunc("POST /v1/projects/{projectID}/connections/{connID}/sync", s.requireUser(s.handleSyncConnection))

	s.mux.HandleFunc("GET /v1/projects/{projectID}/audit", s.requireUser(s.handleProjectAudit))
	s.mux.HandleFunc("GET /v1/audit", s.requireUser(s.handleGlobalAudit))

	s.mux.HandleFunc("POST /v1/projects/{projectID}/sync/cloudflare", s.requireUser(s.handleCloudflareSync))
	s.mux.HandleFunc("POST /v1/projects/{projectID}/backup/pq-seal", s.requireUser(s.handlePQSealBackup))
	s.mux.HandleFunc("POST /v1/crypto/pq-keygen", s.requireUser(s.handlePQKeygen))

	// Machine / CLI SDK endpoints (rate-limited, header-authenticated or atomic one-time link)
	s.mux.HandleFunc("GET /v1/sdk/secrets", s.withSDKRateLimit(s.handleSDKSecrets))
	s.mux.HandleFunc("GET /v1/sdk/download/{token}", s.withSDKRateLimit(s.handleSDKDownload))
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"service":        "pqvault",
		"go_version":     runtime.Version(),
		"pqc_tls":        "X25519MLKEM768",
		"pqc_backup":     "X25519-ML-KEM-768-HKDF-SHA256-AES-256-GCM",
		"signup_enabled": s.cfg.AllowSelfSignup,
		"edge_protected": s.cfg.EdgeSharedSecret != "",
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AllowSelfSignup {
		writeErr(w, http.StatusForbidden, "public signup is disabled on this server")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	user, err := s.store.CreateUser(r.Context(), req.Email, req.Name, req.Password, "user")
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	setRequestActor(r, user.Email)
	token, err := auth.SignSession(s.cfg.JWTSecret, user.ID, user.Email, user.Name, user.Role, 24*time.Hour)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to sign session")
		return
	}
	s.store.RecordAudit(r.Context(), "", "user", user.Email, "auth.register", user.Email, s.clientIP(r), "Self-registration")
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "user": user})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	user, err := s.store.AuthenticateUser(r.Context(), req.Email, req.Password)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	setRequestActor(r, user.Email)
	token, err := auth.SignSession(s.cfg.JWTSecret, user.ID, user.Email, user.Name, user.Role, 24*time.Hour)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to sign session")
		return
	}
	s.store.RecordAudit(r.Context(), "", "user", user.Email, "auth.login", user.Email, s.clientIP(r), "Session issued")
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "user": user})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projects, err := s.store.ListProjects(r.Context(), u.ID)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": projects})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var req struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	proj, err := s.store.CreateProject(r.Context(), u.ID, req.Name, req.Slug, req.Description)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), proj.ID, "user", u.Email, "project.create", proj.Slug, s.clientIP(r), "DEK wrapped with AES-256-GCM")
	writeJSON(w, http.StatusCreated, map[string]any{"project": proj})
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	if err := s.store.DeleteProject(r.Context(), projectID, u.ID); err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), "", "user", u.Email, "project.delete", projectID, s.clientIP(r), "Project and secrets deleted")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	envSlug := r.URL.Query().Get("env")
	if envSlug == "" {
		envSlug = "development"
	}
	items, err := s.store.ListSecrets(r.Context(), projectID, u.ID, envSlug)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"env": envSlug, "secrets": items})
}

func (s *Server) handleUpsertSecret(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	var req struct {
		Env     string `json:"env"`
		Key     string `json:"key"`
		Value   string `json:"value"`
		Comment string `json:"comment"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "development"
	}
	item, err := s.store.UpsertSecret(r.Context(), projectID, u.ID, req.Env, req.Key, req.Value, req.Comment, u.Email)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "secret.upsert", fmt.Sprintf("%s/%s", item.EnvSlug, item.KeyName), s.clientIP(r), fmt.Sprintf("version %d", item.CurrentVersion))
	s.triggerAutoSync(projectID, item.EnvSlug, u.Email)
	writeJSON(w, http.StatusOK, map[string]any{"secret": item})
}

func (s *Server) handleBulkSecrets(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	var req struct {
		Env     string `json:"env"`
		Entries []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"entries"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "development"
	}
	if len(req.Entries) == 0 || len(req.Entries) > 250 {
		writeErr(w, http.StatusBadRequest, "provide between 1 and 250 entries")
		return
	}

	count := 0
	for _, entry := range req.Entries {
		if _, err := s.store.UpsertSecret(r.Context(), projectID, u.ID, req.Env, entry.Key, entry.Value, "Bulk .env import", u.Email); err != nil {
			s.writeStoreErr(w, r, err)
			return
		}
		count++
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "secret.bulk_import", req.Env, s.clientIP(r), fmt.Sprintf("%d keys imported", count))
	s.triggerAutoSync(projectID, req.Env, u.Email)
	writeJSON(w, http.StatusOK, map[string]any{"imported": count})
}

func (s *Server) handleSecretVersions(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	key := r.PathValue("key")
	envSlug := r.URL.Query().Get("env")
	if envSlug == "" {
		envSlug = "development"
	}
	versions, err := s.store.ListSecretVersions(r.Context(), projectID, u.ID, envSlug, key)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (s *Server) handleRollbackSecret(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	key := r.PathValue("key")
	var req struct {
		Env     string `json:"env"`
		Version int    `json:"version"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "development"
	}
	item, err := s.store.RollbackSecret(r.Context(), projectID, u.ID, req.Env, key, req.Version, u.Email)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "secret.rollback", fmt.Sprintf("%s/%s", item.EnvSlug, item.KeyName), s.clientIP(r), fmt.Sprintf("rolled back to v%d -> v%d", req.Version, item.CurrentVersion))
	s.triggerAutoSync(projectID, item.EnvSlug, u.Email)
	writeJSON(w, http.StatusOK, map[string]any{"secret": item})
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	key := r.PathValue("key")
	envSlug := r.URL.Query().Get("env")
	if envSlug == "" {
		envSlug = "development"
	}
	if err := s.store.DeleteSecret(r.Context(), projectID, u.ID, envSlug, key); err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "secret.delete", fmt.Sprintf("%s/%s", envSlug, key), s.clientIP(r), "")
	s.triggerAutoSync(projectID, envSlug, u.Email)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	tokens, err := s.store.ListServiceTokens(r.Context(), projectID, u.ID)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	var req struct {
		Name       string `json:"name"`
		Env        string `json:"env"`
		Scopes     string `json:"scopes"`
		AllowedIPs string `json:"allowed_ips"`
		TTLDays    int    `json:"ttl_days"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "production"
	}
	rawToken, tokMeta, err := s.store.CreateServiceToken(r.Context(), projectID, u.ID, req.Env, req.Name, req.Scopes, req.AllowedIPs, req.TTLDays, u.Email)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	details := fmt.Sprintf("env=%s prefix=%s", tokMeta.EnvSlug, tokMeta.TokenPrefix)
	if tokMeta.AllowedIPs != "" {
		details += " allowed_ips=" + tokMeta.AllowedIPs
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "token.create", tokMeta.Name, s.clientIP(r), details)
	writeJSON(w, http.StatusCreated, map[string]any{"plaintext_token": rawToken, "token": tokMeta})
}

func (s *Server) handleRotateToken(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	tokenID := r.PathValue("tokenID")
	var req struct {
		GraceHours int `json:"grace_hours"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			setRequestDetail(r, "read body: "+err.Error())
			writeErr(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			r.Body = io.NopCloser(strings.NewReader(string(raw)))
			if !decodeJSON(w, r, &req) {
				return
			}
		}
	}
	rawToken, newTok, oldTok, err := s.store.RotateServiceToken(r.Context(), projectID, u.ID, tokenID, req.GraceHours, u.Email)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "token.rotate", newTok.Name, s.clientIP(r), fmt.Sprintf("old=%s new=%s grace_hours=%d", oldTok.TokenPrefix, newTok.TokenPrefix, req.GraceHours))
	writeJSON(w, http.StatusOK, map[string]any{
		"plaintext_token": rawToken,
		"token":           newTok,
		"previous_token":  oldTok,
	})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	tokenID := r.PathValue("tokenID")
	if err := s.store.RevokeServiceToken(r.Context(), projectID, u.ID, tokenID); err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "token.revoke", tokenID, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *Server) handleCreateDownloadLink(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	var req struct {
		Env        string `json:"env"`
		Format     string `json:"format"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "development"
	}
	rawToken, dl, err := s.store.CreateDownloadLink(r.Context(), projectID, u.ID, req.Env, req.Format, req.TTLMinutes, u.Email)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "download_link.create", dl.EnvSlug, s.clientIP(r), fmt.Sprintf("format=%s expires=%s", dl.Format, dl.ExpiresAt))
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":         rawToken,
		"download_path": "/v1/sdk/download/" + rawToken,
		"link":          dl,
	})
}

func (s *Server) handleListConnections(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	conns, err := s.store.ListConnections(r.Context(), projectID, u.ID)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connections": conns})
}

func validateConnectionConfig(provider string, cfg store.ConnectionConfig) (store.ConnectionConfig, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "cloudflare_worker":
		cfg.AccountID = strings.TrimSpace(cfg.AccountID)
		cfg.ScriptName = strings.TrimSpace(cfg.ScriptName)
		cfg.ProjectName = ""
		cfg.PagesEnv = ""
		cfg.Repo = ""
		if err := syncer.ValidateCloudflareAccountID(cfg.AccountID); err != nil {
			return cfg, fmt.Errorf("%w: %s", store.ErrInvalidInput, err.Error())
		}
		if err := syncer.ValidateCloudflareScriptName(cfg.ScriptName); err != nil {
			return cfg, fmt.Errorf("%w: %s", store.ErrInvalidInput, err.Error())
		}
		return cfg, nil
	case "cloudflare_pages":
		cfg.AccountID = strings.TrimSpace(cfg.AccountID)
		cfg.ProjectName = strings.TrimSpace(cfg.ProjectName)
		cfg.PagesEnv = strings.ToLower(strings.TrimSpace(cfg.PagesEnv))
		if cfg.PagesEnv == "" {
			cfg.PagesEnv = "production"
		}
		cfg.ScriptName = ""
		cfg.Repo = ""
		if err := syncer.ValidateCloudflareAccountID(cfg.AccountID); err != nil {
			return cfg, fmt.Errorf("%w: %s", store.ErrInvalidInput, err.Error())
		}
		if err := syncer.ValidateCloudflarePagesProject(cfg.ProjectName); err != nil {
			return cfg, fmt.Errorf("%w: %s", store.ErrInvalidInput, err.Error())
		}
		if cfg.PagesEnv != "production" && cfg.PagesEnv != "preview" {
			return cfg, fmt.Errorf("%w: pages_env must be 'production' or 'preview'", store.ErrInvalidInput)
		}
		return cfg, nil
	case "github_actions":
		cfg.Repo = strings.TrimSpace(cfg.Repo)
		cfg.AccountID = ""
		cfg.ScriptName = ""
		cfg.ProjectName = ""
		cfg.PagesEnv = ""
		if err := syncer.ValidateGitHubRepo(cfg.Repo); err != nil {
			return cfg, fmt.Errorf("%w: %s", store.ErrInvalidInput, err.Error())
		}
		return cfg, nil
	default:
		return cfg, fmt.Errorf("%w: unsupported provider %q", store.ErrInvalidInput, provider)
	}
}

func (s *Server) handleCreateConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	var req struct {
		Name     string                 `json:"name"`
		Env      string                 `json:"env"`
		Provider string                 `json:"provider"`
		Config   store.ConnectionConfig `json:"config"`
		APIToken string                 `json:"api_token"`
		AutoSync *bool                  `json:"auto_sync"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "production"
	}
	cleanCfg, err := validateConnectionConfig(req.Provider, req.Config)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	autoSync := true
	if req.AutoSync != nil {
		autoSync = *req.AutoSync
	}
	conn, err := s.store.CreateConnection(
		r.Context(), projectID, u.ID, req.Env, req.Name, req.Provider,
		cleanCfg, store.ConnectionCredentials{APIToken: req.APIToken}, autoSync, u.Email,
	)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "conn.create", conn.Name, s.clientIP(r), fmt.Sprintf("provider=%s env=%s auto_sync=%v", conn.Provider, conn.EnvSlug, conn.AutoSync))
	writeJSON(w, http.StatusCreated, map[string]any{"connection": conn})
}

func (s *Server) handleUpdateConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	connID := r.PathValue("connID")
	existing, _, err := s.store.GetConnectionWithCreds(r.Context(), projectID, u.ID, connID)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	var req struct {
		Name     string                 `json:"name"`
		Env      string                 `json:"env"`
		Config   store.ConnectionConfig `json:"config"`
		APIToken string                 `json:"api_token"`
		AutoSync *bool                  `json:"auto_sync"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = existing.EnvSlug
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = existing.Name
	}
	cleanCfg, err := validateConnectionConfig(existing.Provider, req.Config)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	autoSync := existing.AutoSync
	if req.AutoSync != nil {
		autoSync = *req.AutoSync
	}
	updated, err := s.store.UpdateConnection(r.Context(), projectID, u.ID, connID, req.Name, req.Env, cleanCfg, req.APIToken, autoSync)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "conn.update", updated.Name, s.clientIP(r), fmt.Sprintf("provider=%s env=%s auto_sync=%v token_rotated=%v", updated.Provider, updated.EnvSlug, updated.AutoSync, strings.TrimSpace(req.APIToken) != ""))
	writeJSON(w, http.StatusOK, map[string]any{"connection": updated})
}

func (s *Server) handleDeleteConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	connID := r.PathValue("connID")
	if err := s.store.DeleteConnection(r.Context(), projectID, u.ID, connID); err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "conn.delete", connID, s.clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleSyncConnection(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	connID := r.PathValue("connID")
	conn, ownerID, err := s.store.GetConnectionWithCreds(r.Context(), projectID, u.ID, connID)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	res, err := s.execConnectionSync(r.Context(), conn, ownerID, "user", u.Email, s.clientIP(r))
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	refreshed, _, rerr := s.store.GetConnectionWithCreds(r.Context(), projectID, u.ID, connID)
	if rerr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"synced": res.Synced, "deleted": res.Deleted})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"synced":     res.Synced,
		"deleted":    res.Deleted,
		"connection": refreshed.Connection,
	})
}

func (s *Server) connectionMutex(connID string) *sync.Mutex {
	mu, _ := s.connLocks.LoadOrStore(connID, &sync.Mutex{})
	return mu.(*sync.Mutex)
}

func (s *Server) triggerAutoSync(projectID, envSlug, actorLabel string) {
	s.syncWG.Add(1)
	go func() {
		defer s.syncWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		conns, ownerID, err := s.store.ListAutoSyncConnections(ctx, projectID, envSlug)
		if err != nil || len(conns) == 0 {
			return
		}
		for i := range conns {
			_, _ = s.execConnectionSync(ctx, &conns[i], ownerID, "auto-sync", actorLabel, "internal")
		}
	}()
}

func (s *Server) execConnectionSync(ctx context.Context, conn *store.ConnectionWithCreds, ownerID, actorType, actorLabel, clientIP string) (syncer.Result, error) {
	mu := s.connectionMutex(conn.ID)
	mu.Lock()
	defer mu.Unlock()

	items, err := s.store.ListSecrets(ctx, conn.ProjectID, ownerID, conn.EnvSlug)
	if err != nil {
		msg := syncer.RedactToken(err.Error(), conn.Credentials.APIToken)
		s.store.RecordConnectionSyncResult(ctx, conn.ID, 0, nil, msg)
		s.store.RecordAudit(ctx, conn.ProjectID, actorType, actorLabel, "conn.sync_failed", conn.Name, clientIP, msg)
		return syncer.Result{}, errors.New(msg)
	}

	secretMap := make(map[string]string, len(items))
	currentKeys := make([]string, 0, len(items))
	for _, item := range items {
		secretMap[item.KeyName] = item.Value
		currentKeys = append(currentKeys, item.KeyName)
	}
	sort.Strings(currentKeys)

	var deleteKeys []string
	if conn.Config.DeleteRemoved {
		for _, prev := range conn.LastSyncedKeys {
			if _, ok := secretMap[prev]; !ok {
				deleteKeys = append(deleteKeys, prev)
			}
		}
	}

	var res syncer.Result
	switch conn.Provider {
	case "cloudflare_worker":
		res, err = syncer.SyncCloudflareWorkerSecrets(
			ctx, s.cfAPIBase, conn.Config.AccountID, conn.Config.ScriptName, conn.Credentials.APIToken, secretMap, deleteKeys,
		)
	case "cloudflare_pages":
		res, err = syncer.SyncCloudflarePagesSecrets(
			ctx, s.cfAPIBase, conn.Config.AccountID, conn.Config.ProjectName, conn.Config.PagesEnv, conn.Credentials.APIToken, secretMap, deleteKeys,
		)
	case "github_actions":
		res, err = syncer.SyncGitHubActionsSecrets(
			ctx, s.ghAPIBase, conn.Config.Repo, conn.Credentials.APIToken, secretMap, deleteKeys,
		)
	default:
		err = fmt.Errorf("unsupported provider %q", conn.Provider)
	}
	if err != nil {
		msg := syncer.RedactToken(err.Error(), conn.Credentials.APIToken)
		s.store.RecordConnectionSyncResult(ctx, conn.ID, 0, nil, msg)
		s.store.RecordAudit(ctx, conn.ProjectID, actorType, actorLabel, "conn.sync_failed", conn.Name, clientIP, msg)
		return res, errors.New(msg)
	}

	s.store.RecordConnectionSyncResult(ctx, conn.ID, res.Synced, currentKeys, "")
	s.store.RecordAudit(
		ctx, conn.ProjectID, actorType, actorLabel, "conn.sync", conn.Name, clientIP,
		fmt.Sprintf("provider=%s env=%s synced=%d deleted=%d", conn.Provider, conn.EnvSlug, res.Synced, res.Deleted),
	)
	return res, nil
}

func (s *Server) handleProjectAudit(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	actionPrefix := r.URL.Query().Get("action")
	logs, err := s.store.ListAuditLogs(r.Context(), u.ID, projectID, actionPrefix, limit)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": logs})
}

func (s *Server) handleGlobalAudit(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	actionPrefix := r.URL.Query().Get("action")
	logs, err := s.store.ListAuditLogs(r.Context(), u.ID, "", actionPrefix, limit)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": logs})
}

func (s *Server) handleCloudflareSync(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	var req struct {
		Env        string `json:"env"`
		AccountID  string `json:"account_id"`
		ScriptName string `json:"script_name"`
		APIToken   string `json:"api_token"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "production"
	}

	items, err := s.store.ListSecrets(r.Context(), projectID, u.ID, req.Env)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	secretMap := make(map[string]string, len(items))
	for _, item := range items {
		secretMap[item.KeyName] = item.Value
	}

	pushed, err := syncer.PushCloudflareWorkerSecrets(r.Context(), req.AccountID, req.ScriptName, req.APIToken, secretMap)
	if err != nil {
		s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "sync.cloudflare_failed", req.ScriptName, s.clientIP(r), err.Error())
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}

	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "sync.cloudflare", req.ScriptName, s.clientIP(r), fmt.Sprintf("pushed %d secrets from %s", pushed, req.Env))
	writeJSON(w, http.StatusOK, map[string]any{"synced": pushed, "script_name": req.ScriptName, "env": req.Env})
}

func (s *Server) handlePQKeygen(w http.ResponseWriter, _ *http.Request) {
	kp, err := crypto.GenerateHybridKeypair()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to generate PQ keypair")
		return
	}
	writeJSON(w, http.StatusOK, kp)
}

func (s *Server) handlePQSealBackup(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	projectID := r.PathValue("projectID")
	var req struct {
		Env       string `json:"env"`
		PublicKey string `json:"public_key"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Env == "" {
		req.Env = "production"
	}
	items, err := s.store.ListSecrets(r.Context(), projectID, u.ID, req.Env)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	secretMap := make(map[string]string, len(items))
	for _, item := range items {
		secretMap[item.KeyName] = item.Value
	}

	payload, err := json.Marshal(map[string]any{
		"project_id":  projectID,
		"env":         req.Env,
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"secrets":     secretMap,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "marshal backup payload")
		return
	}

	aad := []byte(fmt.Sprintf("pqvault-backup:%s:%s", projectID, req.Env))
	env, err := crypto.HybridSeal(req.PublicKey, payload, aad)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	s.store.RecordAudit(r.Context(), projectID, "user", u.Email, "backup.pq_seal", req.Env, s.clientIP(r), fmt.Sprintf("sealed %d secrets with X25519+ML-KEM-768", len(secretMap)))
	writeJSON(w, http.StatusOK, map[string]any{
		"project_id": projectID,
		"env":        req.Env,
		"aad":        string(aad),
		"envelope":   env,
	})
}

func (s *Server) handleSDKSecrets(w http.ResponseWriter, r *http.Request) {
	rawToken := bearerToken(r)
	if rawToken == "" {
		rawToken = strings.TrimSpace(r.Header.Get("X-PQVault-Token"))
	}
	if rawToken == "" {
		writeErr(w, http.StatusUnauthorized, "missing service token")
		return
	}

	envSlug := r.URL.Query().Get("env")
	if envSlug == "" {
		envSlug = "production"
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format != "" && format != "json" && format != "dotenv" {
		writeErr(w, http.StatusBadRequest, "format must be 'json' or 'dotenv'")
		return
	}

	ip := s.clientIP(r)
	tok, proj, err := s.store.ResolveServiceToken(r.Context(), rawToken, envSlug, "read", ip)
	if err != nil {
		if tok != nil {
			setRequestActor(r, "token:"+tok.Name)
			s.store.RecordAudit(r.Context(), tok.ProjectID, "token", tok.Name, "sdk.pull_denied", envSlug, ip, err.Error())
		}
		s.writeStoreErr(w, r, err)
		return
	}
	setRequestActor(r, "token:"+tok.Name)

	items, err := s.store.ListSecrets(r.Context(), proj.ID, proj.CreatedBy, envSlug)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}

	secretMap := make(map[string]string, len(items))
	for _, item := range items {
		secretMap[item.KeyName] = item.Value
	}

	s.store.RecordAudit(r.Context(), proj.ID, "token", tok.Name, "sdk.pull", envSlug, ip, fmt.Sprintf("fetched %d secrets format=%s", len(secretMap), defaultString(format, "json")))
	if format == "dotenv" {
		writeDotenv(w, secretMap, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project": proj.Slug,
		"env":     envSlug,
		"secrets": secretMap,
	})
}

func (s *Server) handleSDKDownload(w http.ResponseWriter, r *http.Request) {
	rawToken := r.PathValue("token")
	ip := s.clientIP(r)
	dl, proj, err := s.store.ClaimDownloadLink(r.Context(), rawToken)
	if err != nil {
		writeErr(w, http.StatusNotFound, "download link is invalid, expired, or already used")
		return
	}
	setRequestActor(r, "download-link:"+dl.ID[:8])

	items, err := s.store.ListSecrets(r.Context(), proj.ID, proj.CreatedBy, dl.EnvSlug)
	if err != nil {
		s.writeStoreErr(w, r, err)
		return
	}
	secretMap := make(map[string]string, len(items))
	for _, item := range items {
		secretMap[item.KeyName] = item.Value
	}

	s.store.RecordAudit(r.Context(), proj.ID, "download-link", dl.ID[:8], "download_link.redeem", dl.EnvSlug, ip, fmt.Sprintf("downloaded %d secrets format=%s", len(secretMap), dl.Format))
	if dl.Format == "json" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.json"`, proj.Slug, dl.EnvSlug))
		writeJSON(w, http.StatusOK, map[string]any{
			"project": proj.Slug,
			"env":     dl.EnvSlug,
			"secrets": secretMap,
		})
		return
	}
	writeDotenv(w, secretMap, fmt.Sprintf("%s-%s.env", proj.Slug, dl.EnvSlug))
}

func formatDotenv(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(fmt.Sprintf("%s=%q\n", k, m[k]))
	}
	return b.String()
}

func writeDotenv(w http.ResponseWriter, m map[string]string, filename string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if filename != "" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, formatDotenv(m))
}

func defaultString(val, fallback string) string {
	if val == "" {
		return fallback
	}
	return val
}

func (s *Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := bearerToken(r)
		if raw == "" {
			writeErr(w, http.StatusUnauthorized, "missing authorization bearer token")
			return
		}
		claims, err := auth.VerifySession(s.cfg.JWTSecret, raw)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		user, err := s.store.GetUserByID(r.Context(), claims.Sub)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "session user not found")
			return
		}
		setRequestActor(r, user.Email)
		ctx := context.WithValue(r.Context(), userCtxKey, user)
		next(w, r.WithContext(ctx))
	}
}

func currentUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(userCtxKey).(*store.User)
	return u
}

func bearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *Server) writeStoreErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "resource not found")
	case errors.Is(err, store.ErrForbidden):
		writeErr(w, http.StatusForbidden, "access denied")
	case errors.Is(err, store.ErrTokenInvalid):
		writeErr(w, http.StatusUnauthorized, "invalid, expired, or revoked token")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "resource already exists")
	case errors.Is(err, store.ErrInvalidInput):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		setRequestDetail(r, "internal error: "+err.Error())
		writeErr(w, http.StatusInternalServerError, "internal server error")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		setRequestDetail(r, "invalid JSON payload: "+err.Error())
		writeErr(w, http.StatusBadRequest, "invalid JSON payload")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		setRequestDetail(r, "unexpected trailing JSON data")
		writeErr(w, http.StatusBadRequest, "unexpected trailing JSON data")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type responseRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
	body   []byte
}

func (rr *responseRecorder) WriteHeader(status int) {
	if rr.status == 0 {
		rr.status = status
	}
	rr.ResponseWriter.WriteHeader(status)
}

func (rr *responseRecorder) Write(p []byte) (int, error) {
	if rr.status == 0 {
		rr.status = http.StatusOK
	}
	if rr.status >= 400 && len(rr.body) < 512 {
		remaining := 512 - len(rr.body)
		if len(p) <= remaining {
			rr.body = append(rr.body, p...)
		} else {
			rr.body = append(rr.body, p[:remaining]...)
		}
	}
	n, err := rr.ResponseWriter.Write(p)
	rr.bytes += n
	return n, err
}

func (rr *responseRecorder) Unwrap() http.ResponseWriter {
	return rr.ResponseWriter
}

// requestLogging emits one structured line per HTTP request with method, path, status, duration, actor, and failure reason.
func (s *Server) requestLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		meta := &requestMeta{}
		rec := &responseRecorder{ResponseWriter: w}

		ctx := context.WithValue(r.Context(), reqMetaCtxKey, meta)
		next.ServeHTTP(rec, r.WithContext(ctx))

		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		reason := meta.detail
		if reason == "" && status >= 400 {
			var payload struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(rec.body, &payload) == nil {
				reason = payload.Error
			}
		}
		reason = strings.Join(strings.Fields(reason), " ")

		logPath := r.URL.Path
		if strings.HasPrefix(logPath, "/v1/sdk/download/") {
			logPath = "/v1/sdk/download/[redacted]"
		}
		log.Printf(
			"http_request method=%s path=%s status=%d duration_ms=%d bytes=%d ip=%s actor=%q error=%q",
			r.Method, logPath, status, time.Since(start).Milliseconds(), rec.bytes, s.clientIP(r), meta.actor, reason,
		)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) maxBytesMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MiB cap
		next.ServeHTTP(w, r)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(s.cfg.CORSAllowedOrigins))
	for _, o := range s.cfg.CORSAllowedOrigins {
		allowed[o] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimRight(r.Header.Get("Origin"), "/")
		if origin != "" {
			if _, ok := allowed[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-PQVault-Token, X-PQVault-Edge-Secret")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) edgeSecretMiddleware(next http.Handler) http.Handler {
	expected := []byte(s.cfg.EdgeSharedSecret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(expected) > 0 && strings.HasPrefix(r.URL.Path, "/v1/") {
			got := []byte(r.Header.Get("X-PQVault-Edge-Secret"))
			if len(got) != len(expected) || subtle.ConstantTimeCompare(got, expected) != 1 {
				writeErr(w, http.StatusForbidden, "edge authorization required")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if s.cfg.EdgeSharedSecret != "" {
			if workerIP := strings.TrimSpace(r.Header.Get("X-PQVault-Client-IP")); workerIP != "" {
				return workerIP
			}
		}
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			return cfIP
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) withRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.allow(s.clientIP(r)) {
			writeErr(w, http.StatusTooManyRequests, "too many authentication attempts; try again shortly")
			return
		}
		next(w, r)
	}
}

func (s *Server) withSDKRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.sdkLimiter.allow(s.clientIP(r)) {
			writeErr(w, http.StatusTooManyRequests, "rate limit exceeded; try again shortly")
			return
		}
		next(w, r)
	}
}

type bucket struct {
	count   int
	resetAt time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	maxReq  int
	window  time.Duration
	entries map[string]bucket
}

func newRateLimiter(maxReq int, window time.Duration) *rateLimiter {
	return &rateLimiter{
		maxReq:  maxReq,
		window:  window,
		entries: make(map[string]bucket),
	}
}

func (rl *rateLimiter) allow(ip string) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.entries) > 2048 {
		for k, b := range rl.entries {
			if now.After(b.resetAt) {
				delete(rl.entries, k)
			}
		}
	}

	b, ok := rl.entries[ip]
	if !ok || now.After(b.resetAt) {
		rl.entries[ip] = bucket{count: 1, resetAt: now.Add(rl.window)}
		return true
	}
	if b.count >= rl.maxReq {
		return false
	}
	b.count++
	rl.entries[ip] = b
	return true
}
