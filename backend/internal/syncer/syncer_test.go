package syncer

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestCloudflareWorkerSyncAndDelete(t *testing.T) {
	var mu sync.Mutex
	puts := map[string]string{}
	deletes := []string{}
	secretTok := "cf-super-secret-token-xyz"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secretTok {
			http.Error(w, `{"success":false,"errors":[{"message":"bad auth `+secretTok+`"}]}`, http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			var p cfSecretPayload
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Errorf("decode put: %v", err)
			}
			if p.Type != "secret_text" {
				t.Errorf("expected secret_text, got %q", p.Type)
			}
			puts[p.Name] = p.Text
			_, _ = w.Write([]byte(`{"success":true}`))
		case http.MethodDelete:
			parts := strings.Split(r.URL.Path, "/")
			key := parts[len(parts)-1]
			deletes = append(deletes, key)
			if key == "ALREADY_GONE" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer ts.Close()

	res, err := SyncCloudflareWorkerSecrets(
		context.Background(),
		ts.URL,
		"0123456789abcdef0123456789abcdef",
		"my-worker",
		secretTok,
		map[string]string{"API_KEY": "v1", "DB_URL": "postgres://ok"},
		[]string{"OLD_KEY", "ALREADY_GONE"},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Synced != 2 || res.Deleted != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if puts["API_KEY"] != "v1" || puts["DB_URL"] != "postgres://ok" {
		t.Fatalf("unexpected puts: %+v", puts)
	}

	// Verify token redaction when API echoes token in error.
	badTok := "cf-bad-token-echoed"
	tsEcho := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"success":false,"errors":[{"message":"bad auth `+badTok+`"}]}`, http.StatusUnauthorized)
	}))
	defer tsEcho.Close()

	_, err = SyncCloudflareWorkerSecrets(
		context.Background(),
		tsEcho.URL,
		"0123456789abcdef0123456789abcdef",
		"my-worker",
		badTok,
		map[string]string{"API_KEY": "v1"},
		nil,
	)
	if err == nil {
		t.Fatal("expected auth error")
	}
	if strings.Contains(err.Error(), badTok) {
		t.Fatalf("error leaked API token: %s", err.Error())
	}
}

func TestCloudflarePagesSyncAndDelete(t *testing.T) {
	var gotBody map[string]any
	var gotMethod, gotPath string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode patch: %v", err)
		}
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer ts.Close()

	res, err := SyncCloudflarePagesSecrets(
		context.Background(),
		ts.URL,
		"0123456789abcdef0123456789abcdef",
		"my-pages-app",
		"preview",
		"cf-pages-token",
		map[string]string{"FOO": "bar"},
		[]string{"REMOVED", "FOO"},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Synced != 1 || res.Deleted != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotMethod != http.MethodPatch || !strings.HasSuffix(gotPath, "/pages/projects/my-pages-app") {
		t.Fatalf("unexpected request: %s %s", gotMethod, gotPath)
	}
	dc := gotBody["deployment_configs"].(map[string]any)
	prev := dc["preview"].(map[string]any)
	envVars := prev["env_vars"].(map[string]any)
	foo := envVars["FOO"].(map[string]any)
	if foo["type"] != "secret_text" || foo["value"] != "bar" {
		t.Fatalf("unexpected FOO binding: %+v", foo)
	}
	if v, exists := envVars["REMOVED"]; !exists || v != nil {
		t.Fatalf("expected REMOVED to be explicit null, got exists=%v val=%v", exists, v)
	}
}

func TestGitHubActionsSyncSealedBox(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ghTok := "ghp_secret_token_999"
	decrypted := map[string]string{}
	deleted := []string{}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ghTok {
			http.Error(w, `{"message":"bad token `+ghTok+`"}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/public-key") {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"key_id": "key-123",
				"key":    base64.StdEncoding.EncodeToString(pub[:]),
			})
			return
		}
		parts := strings.Split(r.URL.Path, "/")
		name := parts[len(parts)-1]
		switch r.Method {
		case http.MethodPut:
			var p ghSecretPayload
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Errorf("decode put: %v", err)
			}
			if p.KeyID != "key-123" {
				t.Errorf("unexpected key_id %q", p.KeyID)
			}
			rawCT, err := base64.StdEncoding.DecodeString(p.EncryptedValue)
			if err != nil {
				t.Errorf("decode ciphertext: %v", err)
			}
			plain, ok := box.OpenAnonymous(nil, rawCT, pub, priv)
			if !ok {
				t.Errorf("failed to decrypt sealed box for %s", name)
			}
			decrypted[name] = string(plain)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			deleted = append(deleted, name)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer ts.Close()

	res, err := SyncGitHubActionsSecrets(
		context.Background(),
		ts.URL,
		"criticalstrike18/demo",
		ghTok,
		map[string]string{"DEPLOY_KEY": "secret-val-1"},
		[]string{"OLD_SECRET"},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Synced != 1 || res.Deleted != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if decrypted["DEPLOY_KEY"] != "secret-val-1" {
		t.Fatalf("decrypted mismatch: %+v", decrypted)
	}
	if len(deleted) != 1 || deleted[0] != "OLD_SECRET" {
		t.Fatalf("unexpected deletes: %+v", deleted)
	}

	badGH := "ghp_bad_echoed_token"
	ghEcho := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"bad token `+badGH+`"}`, http.StatusUnauthorized)
	}))
	defer ghEcho.Close()

	_, err = SyncGitHubActionsSecrets(
		context.Background(),
		ghEcho.URL,
		"criticalstrike18/demo",
		badGH,
		map[string]string{"DEPLOY_KEY": "x"},
		nil,
	)
	if err == nil || strings.Contains(err.Error(), badGH) {
		t.Fatalf("expected redacted auth error, got %v", err)
	}
}
