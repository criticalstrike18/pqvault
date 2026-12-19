package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestParseDotenvEntries(t *testing.T) {
	raw := `
# comment line
SIMPLE=value1
QUOTED="hello \"world\"\nline2"
SINGLE='raw $VAR'
EMPTY_LINE_ABOVE=ok
`
	entries := parseDotenvEntries(raw)
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d: %+v", len(entries), entries)
	}
	if entries[0]["key"] != "SIMPLE" || entries[0]["value"] != "value1" {
		t.Fatalf("unexpected entry 0: %+v", entries[0])
	}
	if entries[1]["value"] != "hello \"world\"\nline2" {
		t.Fatalf("unexpected quoted value: %q", entries[1]["value"])
	}
	if entries[2]["value"] != "raw $VAR" {
		t.Fatalf("unexpected single-quoted value: %q", entries[2]["value"])
	}
}

func TestConfigRoundtripAndAPIClient(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	t.Setenv("PQVAULT_CONFIG", cfgPath)

	want := &cliConfig{
		URL:          "https://vault.example.com",
		SSHHost:      "ap1",
		RemotePort:   8090,
		SessionToken: "jwt-123",
		Email:        "owner@example.com",
	}
	if err := saveConfig(want); err != nil {
		t.Fatal(err)
	}
	got, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != want.URL || got.SSHHost != want.SSHHost || got.SessionToken != want.SessionToken {
		t.Fatalf("config mismatch: got %+v want %+v", got, want)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jwt-123" || r.Header.Get("X-PQVault-Edge-Secret") != "edge-abc" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"projects": []projectSummary{{ID: "uuid-1", Slug: "zodiac-sutra", Name: "Zodiac Sutra"}},
		})
	}))
	defer ts.Close()

	c := &apiClient{
		baseURL:    ts.URL,
		token:      "jwt-123",
		edgeSecret: "edge-abc",
		httpClient: ts.Client(),
	}
	id, err := c.resolveProjectID("Zodiac-Sutra")
	if err != nil {
		t.Fatal(err)
	}
	if id != "uuid-1" {
		t.Fatalf("expected uuid-1, got %q", id)
	}
}
