package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/criticalstrike18/pqvault-backend/internal/config"
	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
	"github.com/criticalstrike18/pqvault-backend/internal/store"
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
