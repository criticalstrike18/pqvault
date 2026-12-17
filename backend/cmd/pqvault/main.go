package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
)

type sdkResponse struct {
	Project string            `json:"project"`
	Env     string            `json:"env"`
	Secrets map[string]string `json:"secrets"`
	Error   string            `json:"error"`
}

type pqBackupFile struct {
	ProjectID string                `json:"project_id"`
	Env       string                `json:"env"`
	AAD       string                `json:"aad"`
	Envelope  crypto.HybridEnvelope `json:"envelope"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "run":
		cmdRun(os.Args[2:])
	case "export":
		cmdExport(os.Args[2:])
	case "keygen":
		cmdKeygen()
	case "restore":
		cmdRestore(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `PQVault CLI — Zero-.env Secret Injector & Post-Quantum Backup Tool

Usage:
  pqvault run --url <server> --token <pqv_...> [--env production] -- <command> [args...]
  pqvault export --url <server> --token <pqv_...> [--env production] [--format dotenv|json]
  pqvault keygen
  pqvault restore --key <pqv-pqsec1:...> --in <backup.json> [--format dotenv|json]`)
}

func fetchSecrets(baseURL, token, envSlug string) (*sdkResponse, error) {
	if baseURL == "" {
		baseURL = os.Getenv("PQVAULT_URL")
	}
	if token == "" {
		token = os.Getenv("PQVAULT_TOKEN")
	}
	if baseURL == "" || token == "" {
		return nil, fmt.Errorf("both --url (or PQVAULT_URL) and --token (or PQVAULT_TOKEN) are required")
	}

	endpoint := strings.TrimRight(baseURL, "/") + "/v1/sdk/secrets?env=" + url.QueryEscape(envSlug)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if edgeSecret := strings.TrimSpace(os.Getenv("PQVAULT_EDGE_SECRET")); edgeSecret != "" {
		req.Header.Set("X-PQVault-Edge-Secret", edgeSecret)
	}
	if cfID := strings.TrimSpace(os.Getenv("CF_ACCESS_CLIENT_ID")); cfID != "" {
		req.Header.Set("CF-Access-Client-Id", cfID)
		req.Header.Set("CF-Access-Client-Secret", strings.TrimSpace(os.Getenv("CF_ACCESS_CLIENT_SECRET")))
	}

	// Go 1.24+ crypto/tls automatically negotiates X25519MLKEM768 hybrid PQC on TLS 1.3
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var out sdkResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode response (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("server error (%d): %s", resp.StatusCode, out.Error)
	}
	return &out, nil
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	baseURL := fs.String("url", "", "PQVault server URL")
	token := fs.String("token", "", "Scoped service token (pqv_...)")
	envSlug := fs.String("env", "production", "Environment slug")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "error: missing command after --")
		os.Exit(1)
	}

	res, err := fetchSecrets(*baseURL, *token, *envSlug)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pqvault run: %v\n", err)
		os.Exit(1)
	}

	childEnv := os.Environ()
	for k, v := range res.Secrets {
		childEnv = append(childEnv, k+"="+v)
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "pqvault run exec error: %v\n", err)
		os.Exit(1)
	}
}

func cmdExport(args []string) {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	baseURL := fs.String("url", "", "PQVault server URL")
	token := fs.String("token", "", "Scoped service token (pqv_...)")
	envSlug := fs.String("env", "production", "Environment slug")
	format := fs.String("format", "dotenv", "Output format: dotenv or json")
	_ = fs.Parse(args)

	res, err := fetchSecrets(*baseURL, *token, *envSlug)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pqvault export: %v\n", err)
		os.Exit(1)
	}
	printMap(res.Secrets, *format)
}

func cmdKeygen() {
	kp, err := crypto.GenerateHybridKeypair()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pqvault keygen: %v\n", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(kp)
}

func cmdRestore(args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	secKey := fs.String("key", "", "Hybrid secret key (pqv-pqsec1:...)")
	inFile := fs.String("in", "", "Sealed backup JSON file")
	format := fs.String("format", "json", "Output format: json or dotenv")
	_ = fs.Parse(args)

	if *secKey == "" || *inFile == "" {
		fmt.Fprintln(os.Stderr, "error: --key and --in are required")
		os.Exit(1)
	}
	raw, err := os.ReadFile(*inFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read file: %v\n", err)
		os.Exit(1)
	}
	var bf pqBackupFile
	if err := json.Unmarshal(raw, &bf); err != nil {
		fmt.Fprintf(os.Stderr, "parse backup file: %v\n", err)
		os.Exit(1)
	}
	plain, err := crypto.HybridOpen(*secKey, &bf.Envelope, []byte(bf.AAD))
	if err != nil {
		fmt.Fprintf(os.Stderr, "decrypt backup: %v\n", err)
		os.Exit(1)
	}
	if *format == "dotenv" {
		var decoded struct {
			Secrets map[string]string `json:"secrets"`
		}
		if err := json.Unmarshal(plain, &decoded); err != nil {
			fmt.Fprintf(os.Stderr, "decode secrets: %v\n", err)
			os.Exit(1)
		}
		printMap(decoded.Secrets, "dotenv")
		return
	}
	fmt.Println(string(plain))
}

func printMap(m map[string]string, format string) {
	if format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(m)
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		val := strings.ReplaceAll(m[k], "\n", `\n`)
		fmt.Printf("%s=%q\n", k, val)
	}
}
