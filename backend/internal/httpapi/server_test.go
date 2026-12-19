package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/criticalstrike18/pqvault-backend/internal/config"
	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
	"github.com/criticalstrike18/pqvault-backend/internal/store"
	"golang.org/x/crypto/nacl/box"
	_ "modernc.org/sqlite"
)

func newTestServer(t *testing.T, edgeSecret string) (*Server, *store.Store, func()) {
	t.Helper()
	masterKey, err := crypto.GenerateRandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	jwtSecret, err := crypto.GenerateRandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		AppEnv:             "development",
		MasterKey:          masterKey,
		JWTSecret:          jwtSecret,
		EdgeSharedSecret:   edgeSecret,
		CORSAllowedOrigins: []string{"http://localhost:5173"},
		AllowSelfSignup:    false,
	}
	st, err := store.Open(":memory:", masterKey)
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(cfg, st), st, func() { _ = st.Close() }
}

func doReq(t *testing.T, h http.Handler, method, path, bearer string, body any, extraHeaders map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEndToEndVaultFlow(t *testing.T) {
	srv, st, cleanup := newTestServer(t, "")
	defer cleanup()
	h := srv.Handler()

	// 1. Public HTTP setup endpoint must NOT exist; owner is created server-side only
	setupProbe := doReq(t, h, http.MethodPost, "/v1/auth/setup", "", map[string]string{
		"email":    "attacker@example.com",
		"name":     "Attacker",
		"password": "password123",
	}, nil)
	if setupProbe.Code != http.StatusNotFound && setupProbe.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected /v1/auth/setup to be absent, got %d", setupProbe.Code)
	}

	if _, err := st.CreateUser(context.Background(), "owner@example.com", "Owner", "correct-horse-battery", "admin"); err != nil {
		t.Fatal(err)
	}

	loginRec := doReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]string{
		"email":    "owner@example.com",
		"password": "correct-horse-battery",
	}, nil)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}

	// 2. Create project
	projRec := doReq(t, h, http.MethodPost, "/v1/projects", loginResp.Token, map[string]string{
		"name": "ZodiacSutra Backend",
		"slug": "zodiacsutra-backend",
	}, nil)
	if projRec.Code != http.StatusCreated {
		t.Fatalf("create project status=%d body=%s", projRec.Code, projRec.Body.String())
	}
	var projResp struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	_ = json.Unmarshal(projRec.Body.Bytes(), &projResp)
	projID := projResp.Project.ID

	// 2b. Listing projects after creation must not deadlock and must include environments.
	listCtx, listCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer listCancel()
	listReq := httptest.NewRequest(http.MethodGet, "/v1/projects", nil).WithContext(listCtx)
	listReq.Header.Set("Authorization", "Bearer "+loginResp.Token)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list projects status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Projects []struct {
			ID           string `json:"id"`
			Environments []struct {
				Slug string `json:"slug"`
			} `json:"environments"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Projects) != 1 || listResp.Projects[0].ID != projID {
		t.Fatalf("expected created project in list, got %+v", listResp.Projects)
	}
	if len(listResp.Projects[0].Environments) != 3 {
		t.Fatalf("expected 3 default environments, got %d", len(listResp.Projects[0].Environments))
	}

	// 3. Upsert secret v1 & v2, then rollback to v1
	_ = doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", loginResp.Token, map[string]string{
		"env":   "production",
		"key":   "DATABASE_URL",
		"value": "postgres://v1",
	}, nil)
	_ = doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", loginResp.Token, map[string]string{
		"env":   "production",
		"key":   "DATABASE_URL",
		"value": "postgres://v2",
	}, nil)
	rbRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/secrets/DATABASE_URL/rollback", loginResp.Token, map[string]any{
		"env":     "production",
		"version": 1,
	}, nil)
	if rbRec.Code != http.StatusOK {
		t.Fatalf("rollback status=%d body=%s", rbRec.Code, rbRec.Body.String())
	}

	// 4. Create scoped service token and pull via SDK endpoint
	tokRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/tokens", loginResp.Token, map[string]any{
		"name":   "oci-ampere-prod",
		"env":    "production",
		"scopes": "read",
	}, nil)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("token create status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		PlaintextToken string `json:"plaintext_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	sdkOK := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production", tokResp.PlaintextToken, nil, nil)
	if sdkOK.Code != http.StatusOK {
		t.Fatalf("sdk pull status=%d body=%s", sdkOK.Code, sdkOK.Body.String())
	}
	var sdkData struct {
		Secrets map[string]string `json:"secrets"`
	}
	_ = json.Unmarshal(sdkOK.Body.Bytes(), &sdkData)
	if sdkData.Secrets["DATABASE_URL"] != "postgres://v1" {
		t.Fatalf("expected rolled-back value postgres://v1, got %q", sdkData.Secrets["DATABASE_URL"])
	}

	sdkDeny := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=staging", tokResp.PlaintextToken, nil, nil)
	if sdkDeny.Code != http.StatusForbidden {
		t.Fatalf("expected staging pull 403, got %d", sdkDeny.Code)
	}

	// 5. Post-Quantum hybrid backup seal & offline open
	kpRec := doReq(t, h, http.MethodPost, "/v1/crypto/pq-keygen", loginResp.Token, nil, nil)
	var kp crypto.HybridKeypair
	_ = json.Unmarshal(kpRec.Body.Bytes(), &kp)

	sealRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/backup/pq-seal", loginResp.Token, map[string]string{
		"env":        "production",
		"public_key": kp.PublicKey,
	}, nil)
	if sealRec.Code != http.StatusOK {
		t.Fatalf("pq-seal status=%d body=%s", sealRec.Code, sealRec.Body.String())
	}
	var sealResp struct {
		AAD      string                `json:"aad"`
		Envelope crypto.HybridEnvelope `json:"envelope"`
	}
	_ = json.Unmarshal(sealRec.Body.Bytes(), &sealResp)

	plainBackup, err := crypto.HybridOpen(kp.SecretKey, &sealResp.Envelope, []byte(sealResp.AAD))
	if err != nil {
		t.Fatalf("failed to open PQ backup: %v", err)
	}
	if !bytes.Contains(plainBackup, []byte("postgres://v1")) {
		t.Fatalf("backup missing secret: %s", string(plainBackup))
	}
}

func TestEdgeSecretProtection(t *testing.T) {
	srv, st, cleanup := newTestServer(t, "edge-shared-secret-value")
	defer cleanup()
	h := srv.Handler()

	if _, err := st.CreateUser(context.Background(), "owner@example.com", "Owner", "correct-horse-battery", "admin"); err != nil {
		t.Fatal(err)
	}

	// Missing X-PQVault-Edge-Secret -> 403 Forbidden before hitting login
	blocked := doReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]string{
		"email":    "owner@example.com",
		"password": "correct-horse-battery",
	}, nil)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without edge secret, got %d", blocked.Code)
	}

	// Valid X-PQVault-Edge-Secret -> 200 OK
	allowed := doReq(t, h, http.MethodPost, "/v1/auth/login", "", map[string]string{
		"email":    "owner@example.com",
		"password": "correct-horse-battery",
	}, map[string]string{"X-PQVault-Edge-Secret": "edge-shared-secret-value"})
	if allowed.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid edge secret, got %d", allowed.Code)
	}
}

func setupOwnerAndProject(t *testing.T, srv *Server, st *store.Store, edgeSecret string) (jwt, projID string) {
	t.Helper()
	if _, err := st.CreateUser(context.Background(), "owner@example.com", "Owner", "correct-horse-battery", "admin"); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{}
	if edgeSecret != "" {
		headers["X-PQVault-Edge-Secret"] = edgeSecret
	}
	loginRec := doReq(t, srv.Handler(), http.MethodPost, "/v1/auth/login", "", map[string]string{
		"email":    "owner@example.com",
		"password": "correct-horse-battery",
	}, headers)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var lr struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lr)

	projRec := doReq(t, srv.Handler(), http.MethodPost, "/v1/projects", lr.Token, map[string]string{
		"name": "Demo",
		"slug": "demo-app",
	}, headers)
	if projRec.Code != http.StatusCreated {
		t.Fatalf("create project failed: %d %s", projRec.Code, projRec.Body.String())
	}
	var pr struct {
		Project struct {
			ID string `json:"id"`
		} `json:"project"`
	}
	_ = json.Unmarshal(projRec.Body.Bytes(), &pr)
	return lr.Token, pr.Project.ID
}

func TestLegacySchemaMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
CREATE TABLE service_tokens (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL,
	env_slug TEXT NOT NULL,
	name TEXT NOT NULL,
	token_prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	scopes TEXT NOT NULL DEFAULT 'read',
	expires_at TEXT,
	last_used_at TEXT,
	revoked_at TEXT,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL
);`)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()

	masterKey, _ := crypto.GenerateRandomBytes(32)
	st, err := store.Open(dbPath, masterKey)
	if err != nil {
		t.Fatalf("open legacy db failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	u, err := st.CreateUser(context.Background(), "a@b.com", "A", "password123", "admin")
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreateProject(context.Background(), u.ID, "Legacy", "legacy-proj", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateServiceToken(context.Background(), p.ID, u.ID, "production", "t1", "read", "10.0.0.1", 0, u.Email); err != nil {
		t.Fatalf("create token after migration failed: %v", err)
	}
}

func TestSDKHardeningAllowlistRotationAndDotenv(t *testing.T) {
	srv, st, cleanup := newTestServer(t, "edge-key")
	srv.cfg.TrustProxy = true
	defer cleanup()
	h := srv.Handler()
	eh := map[string]string{"X-PQVault-Edge-Secret": "edge-key"}

	jwt, projID := setupOwnerAndProject(t, srv, st, "edge-key")

	up := doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", jwt, map[string]string{
		"env":   "production",
		"key":   "GREETING",
		"value": "hello \"world\"\nline2",
	}, eh)
	if up.Code != http.StatusOK {
		t.Fatalf("upsert failed: %d %s", up.Code, up.Body.String())
	}

	// Token restricted to 10.20.0.0/16
	tokRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/tokens", jwt, map[string]any{
		"name":        "vps-prod",
		"env":         "production",
		"allowed_ips": "10.20.0.0/16, 203.0.113.5",
	}, eh)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("token create failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tr struct {
		PlaintextToken string `json:"plaintext_token"`
		Token          struct {
			ID string `json:"id"`
		} `json:"token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tr)

	// Disallowed IP -> 403 + sdk.pull_denied audit entry
	denied := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production", tr.PlaintextToken, nil, map[string]string{
		"X-PQVault-Edge-Secret": "edge-key",
		"X-PQVault-Client-IP":   "198.51.100.7",
	})
	if denied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed IP, got %d %s", denied.Code, denied.Body.String())
	}

	// Allowed CIDR IP with ?format=dotenv -> 200 properly escaped
	okDotenv := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production&format=dotenv", tr.PlaintextToken, nil, map[string]string{
		"X-PQVault-Edge-Secret": "edge-key",
		"X-PQVault-Client-IP":   "10.20.30.40",
	})
	if okDotenv.Code != http.StatusOK {
		t.Fatalf("expected 200 dotenv, got %d %s", okDotenv.Code, okDotenv.Body.String())
	}
	if !strings.Contains(okDotenv.Body.String(), `GREETING="hello \"world\"\nline2"`) {
		t.Fatalf("unexpected dotenv body: %q", okDotenv.Body.String())
	}

	// Invalid format -> 400
	badFmt := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production&format=yaml", tr.PlaintextToken, nil, map[string]string{
		"X-PQVault-Edge-Secret": "edge-key",
		"X-PQVault-Client-IP":   "203.0.113.5",
	})
	if badFmt.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid format, got %d", badFmt.Code)
	}

	// Rotate with grace_hours=24: both old and new work
	rotGrace := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/tokens/"+tr.Token.ID+"/rotate", jwt, map[string]int{
		"grace_hours": 24,
	}, eh)
	if rotGrace.Code != http.StatusOK {
		t.Fatalf("rotate grace failed: %d %s", rotGrace.Code, rotGrace.Body.String())
	}
	var rr1 struct {
		PlaintextToken string `json:"plaintext_token"`
		Token          struct {
			ID string `json:"id"`
		} `json:"token"`
	}
	_ = json.Unmarshal(rotGrace.Body.Bytes(), &rr1)

	allowedIP := map[string]string{
		"X-PQVault-Edge-Secret": "edge-key",
		"X-PQVault-Client-IP":   "203.0.113.5",
	}
	if r := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production", tr.PlaintextToken, nil, allowedIP); r.Code != http.StatusOK {
		t.Fatalf("old token should still work during grace window, got %d", r.Code)
	}
	if r := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production", rr1.PlaintextToken, nil, allowedIP); r.Code != http.StatusOK {
		t.Fatalf("new token should work, got %d", r.Code)
	}

	// Rotate with empty body (grace_hours=0): old token revoked immediately
	emptyReq := httptest.NewRequest(http.MethodPost, "/v1/projects/"+projID+"/tokens/"+rr1.Token.ID+"/rotate", nil)
	emptyReq.Header.Set("Authorization", "Bearer "+jwt)
	emptyReq.Header.Set("X-PQVault-Edge-Secret", "edge-key")
	emptyRec := httptest.NewRecorder()
	h.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusOK {
		t.Fatalf("rotate empty body failed: %d %s", emptyRec.Code, emptyRec.Body.String())
	}
	if r := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production", rr1.PlaintextToken, nil, allowedIP); r.Code != http.StatusUnauthorized {
		t.Fatalf("rotated token with grace=0 should return 401, got %d", r.Code)
	}

	// Audit prefix filter
	auditRec := doReq(t, h, http.MethodGet, "/v1/projects/"+projID+"/audit?action=sdk.", jwt, nil, eh)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("audit filter failed: %d", auditRec.Code)
	}
	var ar struct {
		AuditLogs []store.AuditLog `json:"audit_logs"`
	}
	_ = json.Unmarshal(auditRec.Body.Bytes(), &ar)
	if len(ar.AuditLogs) == 0 {
		t.Fatal("expected sdk.* audit entries")
	}
	for _, entry := range ar.AuditLogs {
		if !strings.HasPrefix(entry.Action, "sdk.") {
			t.Fatalf("audit filter leaked unrelated action %q", entry.Action)
		}
	}
}

func TestOneTimeDownloadLinkAtomicAndRedacted(t *testing.T) {
	srv, st, cleanup := newTestServer(t, "")
	defer cleanup()
	h := srv.Handler()
	jwt, projID := setupOwnerAndProject(t, srv, st, "")

	_ = doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", jwt, map[string]string{
		"env":   "development",
		"key":   "DEV_KEY",
		"value": "secret-dev",
	}, nil)

	linkRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/download-links", jwt, map[string]any{
		"env":         "development",
		"format":      "dotenv",
		"ttl_minutes": 5,
	}, nil)
	if linkRec.Code != http.StatusCreated {
		t.Fatalf("create link failed: %d %s", linkRec.Code, linkRec.Body.String())
	}
	var lr struct {
		Token        string `json:"token"`
		DownloadPath string `json:"download_path"`
	}
	_ = json.Unmarshal(linkRec.Body.Bytes(), &lr)

	// Capture logs to verify raw download token is redacted.
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := doReq(t, h, http.MethodGet, lr.DownloadPath, "", nil, nil)
			if rec.Code == http.StatusOK {
				okCount.Add(1)
				if !strings.Contains(rec.Body.String(), `DEV_KEY="secret-dev"`) {
					t.Errorf("unexpected download payload: %q", rec.Body.String())
				}
			} else if rec.Code != http.StatusNotFound {
				t.Errorf("expected 404 on reused link, got %d", rec.Code)
			}
		}()
	}
	wg.Wait()

	if okCount.Load() != 1 {
		t.Fatalf("expected exactly 1 successful redemption, got %d", okCount.Load())
	}
	if strings.Contains(logBuf.String(), lr.Token) {
		t.Fatalf("request log leaked one-time download token: %s", logBuf.String())
	}
	if !strings.Contains(logBuf.String(), "/v1/sdk/download/[redacted]") {
		t.Fatalf("expected redacted path in logs, got: %s", logBuf.String())
	}
}

func TestConnectionsEncryptionAutoSyncAndDeleteRemoved(t *testing.T) {
	var cfMu sync.Mutex
	cfWorkerSecrets := map[string]string{"EXTERNAL_KEEP": "stay"}
	cfToken := "cf-token-do-not-store-plain"

	cfMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfMu.Lock()
		defer cfMu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+cfToken {
			http.Error(w, `{"success":false,"errors":[{"message":"unauthorized"}]}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPut {
			var p struct {
				Name string `json:"name"`
				Text string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&p)
			cfWorkerSecrets[p.Name] = p.Text
			_, _ = w.Write([]byte(`{"success":true}`))
			return
		}
		if r.Method == http.MethodDelete {
			parts := strings.Split(r.URL.Path, "/")
			delete(cfWorkerSecrets, parts[len(parts)-1])
			_, _ = w.Write([]byte(`{"success":true}`))
			return
		}
	}))
	defer cfMock.Close()

	pub, priv, _ := box.GenerateKey(rand.Reader)
	ghToken := "ghp_secret_do_not_leak"
	var ghMu sync.Mutex
	ghSecrets := map[string]string{}
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ghToken {
			http.Error(w, `{"message":"bad auth"}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/public-key") {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"key_id": "k1",
				"key":    base64.StdEncoding.EncodeToString(pub[:]),
			})
			return
		}
		ghMu.Lock()
		defer ghMu.Unlock()
		parts := strings.Split(r.URL.Path, "/")
		key := parts[len(parts)-1]
		if r.Method == http.MethodPut {
			var p struct {
				EncryptedValue string `json:"encrypted_value"`
			}
			_ = json.NewDecoder(r.Body).Decode(&p)
			ct, _ := base64.StdEncoding.DecodeString(p.EncryptedValue)
			plain, ok := box.OpenAnonymous(nil, ct, pub, priv)
			if !ok {
				t.Errorf("github secret decrypt failed for %s", key)
			}
			ghSecrets[key] = string(plain)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}))
	defer ghMock.Close()

	dbFile := filepath.Join(t.TempDir(), "vault.db")
	masterKey, _ := crypto.GenerateRandomBytes(32)
	jwtSecret, _ := crypto.GenerateRandomBytes(32)
	cfg := &config.Config{
		AppEnv:             "development",
		MasterKey:          masterKey,
		JWTSecret:          jwtSecret,
		CORSAllowedOrigins: []string{"http://localhost:5173"},
	}
	st, err := store.Open(dbFile, masterKey)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	srv := NewServer(cfg, st)
	srv.cfAPIBase = cfMock.URL
	srv.ghAPIBase = ghMock.URL
	h := srv.Handler()

	jwt, projID := setupOwnerAndProject(t, srv, st, "")

	// Create Cloudflare Worker connection (auto_sync=true, delete_removed=true)
	c1 := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/connections", jwt, map[string]any{
		"name":     "prod-worker",
		"env":      "production",
		"provider": "cloudflare_worker",
		"config": map[string]any{
			"account_id":     "0123456789abcdef0123456789abcdef",
			"script_name":    "demo-worker",
			"delete_removed": true,
		},
		"api_token": cfToken,
		"auto_sync": true,
	}, nil)
	if c1.Code != http.StatusCreated {
		t.Fatalf("create cf conn failed: %d %s", c1.Code, c1.Body.String())
	}
	if strings.Contains(c1.Body.String(), cfToken) {
		t.Fatal("API response leaked connection api_token")
	}
	var c1Resp struct {
		Connection struct {
			ID string `json:"id"`
		} `json:"connection"`
	}
	_ = json.Unmarshal(c1.Body.Bytes(), &c1Resp)

	// Create GitHub Actions connection (auto_sync=true)
	c2 := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/connections", jwt, map[string]any{
		"name":      "repo-ci",
		"env":       "production",
		"provider":  "github_actions",
		"config":    map[string]any{"repo": "criticalstrike18/demo"},
		"api_token": ghToken,
		"auto_sync": true,
	}, nil)
	if c2.Code != http.StatusCreated {
		t.Fatalf("create gh conn failed: %d %s", c2.Code, c2.Body.String())
	}

	// Verify DB file on disk does NOT contain plaintext API tokens.
	rawDB, err := os.ReadFile(dbFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDB, []byte(cfToken)) || bytes.Contains(rawDB, []byte(ghToken)) {
		t.Fatal("plaintext provider token found inside SQLite database file")
	}

	// Update connection with empty api_token -> preserves existing secret.
	upd := doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/connections/"+c1Resp.Connection.ID, jwt, map[string]any{
		"name": "prod-worker-renamed",
		"env":  "production",
		"config": map[string]any{
			"account_id":     "0123456789abcdef0123456789abcdef",
			"script_name":    "demo-worker",
			"delete_removed": true,
		},
		"api_token": "",
		"auto_sync": true,
	}, nil)
	if upd.Code != http.StatusOK {
		t.Fatalf("update conn failed: %d %s", upd.Code, upd.Body.String())
	}

	// Upsert A & B -> triggers auto-sync to both Worker and GitHub.
	_ = doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", jwt, map[string]string{
		"env": "production", "key": "KEY_A", "value": "alpha",
	}, nil)
	_ = doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", jwt, map[string]string{
		"env": "production", "key": "KEY_B", "value": "beta",
	}, nil)
	srv.WaitSync()

	cfMu.Lock()
	if cfWorkerSecrets["KEY_A"] != "alpha" || cfWorkerSecrets["KEY_B"] != "beta" || cfWorkerSecrets["EXTERNAL_KEEP"] != "stay" {
		t.Fatalf("unexpected worker secrets after upsert: %+v", cfWorkerSecrets)
	}
	cfMu.Unlock()

	ghMu.Lock()
	if ghSecrets["KEY_A"] != "alpha" || ghSecrets["KEY_B"] != "beta" {
		t.Fatalf("unexpected github secrets after upsert: %+v", ghSecrets)
	}
	ghMu.Unlock()

	// Delete KEY_A -> auto-sync removes KEY_A from Worker but leaves EXTERNAL_KEEP untouched!
	delRec := doReq(t, h, http.MethodDelete, "/v1/projects/"+projID+"/secrets/KEY_A?env=production", jwt, nil, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete secret failed: %d", delRec.Code)
	}
	srv.WaitSync()

	cfMu.Lock()
	if _, stillThere := cfWorkerSecrets["KEY_A"]; stillThere {
		t.Fatalf("expected KEY_A to be deleted from worker, got %+v", cfWorkerSecrets)
	}
	if cfWorkerSecrets["KEY_B"] != "beta" || cfWorkerSecrets["EXTERNAL_KEEP"] != "stay" {
		t.Fatalf("worker delete removed wrong key: %+v", cfWorkerSecrets)
	}
	cfMu.Unlock()
}
