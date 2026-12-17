package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/criticalstrike18/pqvault-backend/internal/config"
	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
	"github.com/criticalstrike18/pqvault-backend/internal/store"
)

func newTestServer(t *testing.T) (*Server, func()) {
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
		CORSAllowedOrigins: []string{"http://localhost:5173"},
		AllowSelfSignup:    false,
	}
	st, err := store.Open(":memory:", masterKey)
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(cfg, st), func() { _ = st.Close() }
}

func doReq(t *testing.T, h http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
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
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEndToEndVaultFlow(t *testing.T) {
	srv, cleanup := newTestServer(t)
	defer cleanup()
	h := srv.Handler()

	// 1. Setup initial admin
	rec := doReq(t, h, http.MethodPost, "/v1/auth/setup", "", map[string]string{
		"email":    "owner@example.com",
		"name":     "Owner",
		"password": "correct-horse-battery",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup status=%d body=%s", rec.Code, rec.Body.String())
	}
	var setupResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &setupResp); err != nil {
		t.Fatal(err)
	}

	// Second setup must be rejected
	rec2 := doReq(t, h, http.MethodPost, "/v1/auth/setup", "", map[string]string{
		"email":    "attacker@example.com",
		"name":     "Attacker",
		"password": "password123",
	})
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected second setup 403, got %d", rec2.Code)
	}

	// 2. Create project
	projRec := doReq(t, h, http.MethodPost, "/v1/projects", setupResp.Token, map[string]string{
		"name": "ZodiacSutra Backend",
		"slug": "zodiacsutra-backend",
	})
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

	// 3. Upsert secret v1 & v2, then rollback to v1
	_ = doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", setupResp.Token, map[string]string{
		"env":   "production",
		"key":   "DATABASE_URL",
		"value": "postgres://v1",
	})
	_ = doReq(t, h, http.MethodPut, "/v1/projects/"+projID+"/secrets", setupResp.Token, map[string]string{
		"env":   "production",
		"key":   "DATABASE_URL",
		"value": "postgres://v2",
	})
	rbRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/secrets/DATABASE_URL/rollback", setupResp.Token, map[string]any{
		"env":     "production",
		"version": 1,
	})
	if rbRec.Code != http.StatusOK {
		t.Fatalf("rollback status=%d body=%s", rbRec.Code, rbRec.Body.String())
	}

	// 4. Create scoped service token and pull via SDK endpoint
	tokRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/tokens", setupResp.Token, map[string]any{
		"name":   "oci-ampere-prod",
		"env":    "production",
		"scopes": "read",
	})
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("token create status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		PlaintextToken string `json:"plaintext_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	// Allowed env: production
	sdkOK := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=production", tokResp.PlaintextToken, nil)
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

	// Disallowed env: staging
	sdkDeny := doReq(t, h, http.MethodGet, "/v1/sdk/secrets?env=staging", tokResp.PlaintextToken, nil)
	if sdkDeny.Code != http.StatusForbidden {
		t.Fatalf("expected staging pull 403, got %d", sdkDeny.Code)
	}

	// 5. Post-Quantum hybrid backup seal & offline open
	kpRec := doReq(t, h, http.MethodPost, "/v1/crypto/pq-keygen", setupResp.Token, nil)
	var kp crypto.HybridKeypair
	_ = json.Unmarshal(kpRec.Body.Bytes(), &kp)

	sealRec := doReq(t, h, http.MethodPost, "/v1/projects/"+projID+"/backup/pq-seal", setupResp.Token, map[string]string{
		"env":        "production",
		"public_key": kp.PublicKey,
	})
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
