package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
)

const (
	defaultRemotePort    = 8090
	defaultRemoteEnvFile = "/opt/pqvault/.env"
)

type cliConfig struct {
	URL           string `json:"url,omitempty"`
	SSHHost       string `json:"ssh_host,omitempty"`
	RemotePort    int    `json:"remote_port,omitempty"`
	RemoteEnvFile string `json:"remote_env_file,omitempty"`
	SessionToken  string `json:"session_token,omitempty"`
	Email         string `json:"email,omitempty"`
}

type apiClient struct {
	baseURL    string
	token      string
	edgeSecret string
	httpClient *http.Client
	cleanup    func()
}

func (c *apiClient) Close() {
	if c != nil && c.cleanup != nil {
		c.cleanup()
	}
}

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

type projectSummary struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	SecretCount int    `json:"secret_count"`
}

type secretItem struct {
	KeyName        string `json:"key_name"`
	Value          string `json:"value"`
	CurrentVersion int    `json:"current_version"`
	UpdatedAt      string `json:"updated_at"`
}

type serviceTokenInfo struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	EnvSlug     string  `json:"env_slug"`
	TokenPrefix string  `json:"token_prefix"`
	AllowedIPs  string  `json:"allowed_ips"`
	ExpiresAt   *string `json:"expires_at"`
	LastUsedAt  *string `json:"last_used_at"`
	RevokedAt   *string `json:"revoked_at"`
}

type connectionInfo struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	EnvSlug       string  `json:"env_slug"`
	Provider      string  `json:"provider"`
	AutoSync      bool    `json:"auto_sync"`
	LastSyncedAt  *string `json:"last_synced_at"`
	LastSyncCount int     `json:"last_sync_count"`
	LastError     string  `json:"last_error"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "login":
		err = cmdLogin(os.Args[2:])
	case "logout":
		err = cmdLogout()
	case "whoami":
		err = cmdWhoami(os.Args[2:])
	case "projects":
		err = cmdProjects(os.Args[2:])
	case "list":
		err = cmdList(os.Args[2:])
	case "get":
		err = cmdGet(os.Args[2:])
	case "set":
		err = cmdSet(os.Args[2:])
	case "delete":
		err = cmdDelete(os.Args[2:])
	case "import":
		err = cmdImport(os.Args[2:])
	case "tokens":
		err = cmdTokens(os.Args[2:])
	case "connections":
		err = cmdConnections(os.Args[2:])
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
	if err != nil {
		fmt.Fprintf(os.Stderr, "pqvault %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Vault CLI — Secret Manager, Zero-.env Injector & Post-Quantum Backup Tool

Auth & Context:
  pqvault login [--url <server> | --ssh <host>] [--email <email>] [--password-stdin]
  pqvault logout
  pqvault whoami [--url <server> | --ssh <host>]

Manage Secrets (requires login):
  pqvault projects [list|create|delete]
  pqvault list   --project <slug|id> [--env production] [--show-values]
  pqvault get    --project <slug|id> [--env production] --key <KEY>
  pqvault set    --project <slug|id> [--env production] --key <KEY> [--value <VAL> | --value-stdin] [--comment <note>]
  pqvault delete --project <slug|id> [--env production] --key <KEY>
  pqvault import --project <slug|id> [--env production] --file <.env>

Tokens & Connections (requires login):
  pqvault tokens list   --project <slug|id>
  pqvault tokens create --project <slug|id> --name <name> [--env production] [--ttl-days 90] [--allowed-ips <ip,cidr>]
  pqvault tokens rotate --project <slug|id> --id <token-id> [--grace-hours 24]
  pqvault tokens revoke --project <slug|id> --id <token-id>
  pqvault connections list --project <slug|id>
  pqvault connections sync --project <slug|id> --id <conn-id>

Runtime / CI / Backups:
  pqvault run     [--url <server> | --ssh <host>] [--token <pqv_...>] [--env production] -- <command> [args...]
  pqvault export  [--url <server> | --ssh <host>] [--token <pqv_...>] [--env production] [--format dotenv|json]
  pqvault keygen
  pqvault restore --key <pqv-pqsec1:...> --in <backup.json> [--format dotenv|json]`)
}

func configPath() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("PQVAULT_CONFIG")); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".pqvault", "config.json"), nil
}

func loadConfig() (*cliConfig, error) {
	p, err := configPath()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return &cliConfig{}, nil
	}
	if err != nil {
		return nil, err
	}
	var cfg cliConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	return &cfg, nil
}

func saveConfig(cfg *cliConfig) error {
	p, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(data, '\n'), 0o600)
}

func openSSHTunnel(host string, remotePort int, envFile string) (baseURL string, edgeSecret string, cleanup func(), err error) {
	if remotePort <= 0 {
		remotePort = defaultRemotePort
	}
	if strings.TrimSpace(envFile) == "" {
		envFile = defaultRemoteEnvFile
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, fmt.Errorf("allocate local loopback port: %w", err)
	}
	localAddr := ln.Addr().String()
	_ = ln.Close()

	sshArgs := []string{
		"-N",
		"-o", "BatchMode=yes",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ConnectTimeout=12",
		"-L", fmt.Sprintf("%s:127.0.0.1:%d", localAddr, remotePort),
		host,
	}
	cmd := exec.Command("ssh", sshArgs...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", "", nil, fmt.Errorf("start ssh tunnel: %w", err)
	}

	stop := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}

	deadline := time.Now().Add(12 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		conn, derr := net.DialTimeout("tcp", localAddr, 250*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ready {
		stop()
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = "timed out waiting for tunnel"
		}
		return "", "", nil, fmt.Errorf("ssh tunnel to %s failed: %s", host, msg)
	}

	// Read EDGE_SHARED_SECRET over SSH only into memory (never saved to disk).
	edgeSecret = strings.TrimSpace(os.Getenv("PQVAULT_EDGE_SECRET"))
	if edgeSecret == "" {
		fetchCmd := exec.Command("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host,
			fmt.Sprintf(`sudo -n awk -F= '/^EDGE_SHARED_SECRET=/{sub(/^EDGE_SHARED_SECRET=/,""); print; exit}' %q`, envFile))
		if out, ferr := fetchCmd.Output(); ferr == nil {
			edgeSecret = strings.TrimSpace(string(out))
		}
	}

	return "http://" + localAddr, edgeSecret, stop, nil
}

func newAPIClient(baseURL, sshHost, token string, requireSession bool) (*apiClient, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	baseURL = strings.TrimSpace(baseURL)
	sshHost = strings.TrimSpace(sshHost)
	if baseURL == "" && sshHost == "" {
		if envURL := strings.TrimSpace(os.Getenv("PQVAULT_URL")); envURL != "" {
			baseURL = envURL
		} else if envSSH := strings.TrimSpace(os.Getenv("PQVAULT_SSH_HOST")); envSSH != "" {
			sshHost = envSSH
		} else if cfg.SSHHost != "" {
			sshHost = cfg.SSHHost
		} else if cfg.URL != "" {
			baseURL = cfg.URL
		}
	}
	if token == "" {
		if envTok := strings.TrimSpace(os.Getenv("PQVAULT_TOKEN")); envTok != "" {
			token = envTok
		} else if requireSession {
			token = cfg.SessionToken
		}
	}
	if requireSession && token == "" {
		return nil, errors.New("not logged in; run 'pqvault login' first")
	}

	client := &apiClient{
		token:      token,
		edgeSecret: strings.TrimSpace(os.Getenv("PQVAULT_EDGE_SECRET")),
		// Go 1.24+ crypto/tls automatically negotiates X25519MLKEM768 hybrid PQC on TLS 1.3.
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}

	if sshHost != "" && baseURL == "" {
		tunURL, tunEdge, stop, err := openSSHTunnel(sshHost, cfg.RemotePort, cfg.RemoteEnvFile)
		if err != nil {
			return nil, err
		}
		client.baseURL = tunURL
		if tunEdge != "" {
			client.edgeSecret = tunEdge
		}
		client.cleanup = stop
		return client, nil
	}

	if baseURL == "" {
		return nil, errors.New("missing backend target; pass --url, --ssh, or run 'pqvault login'")
	}
	client.baseURL = strings.TrimRight(baseURL, "/")
	return client, nil
}

func (c *apiClient) doJSON(method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.edgeSecret != "" {
		req.Header.Set("X-PQVault-Edge-Secret", c.edgeSecret)
	}
	if cfID := strings.TrimSpace(os.Getenv("CF_ACCESS_CLIENT_ID")); cfID != "" {
		req.Header.Set("CF-Access-Client-Id", cfID)
		req.Header.Set("CF-Access-Client-Secret", strings.TrimSpace(os.Getenv("CF_ACCESS_CLIENT_SECRET")))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var errPayload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(respBytes, &errPayload)
		if errPayload.Error != "" {
			return fmt.Errorf("server error (%d): %s", resp.StatusCode, errPayload.Error)
		}
		return fmt.Errorf("server error (%d)", resp.StatusCode)
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *apiClient) resolveProjectID(slugOrID string) (string, error) {
	slugOrID = strings.TrimSpace(slugOrID)
	if slugOrID == "" {
		return "", errors.New("--project is required")
	}
	var res struct {
		Projects []projectSummary `json:"projects"`
	}
	if err := c.doJSON(http.MethodGet, "/v1/projects", nil, &res); err != nil {
		return "", err
	}
	for _, p := range res.Projects {
		if p.ID == slugOrID || strings.EqualFold(p.Slug, slugOrID) {
			return p.ID, nil
		}
	}
	return "", fmt.Errorf("project %q not found", slugOrID)
}

func readLinePrompt(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault HTTPS URL")
	sshHost := fs.String("ssh", "", "Direct SSH host alias (e.g. ap1)")
	remotePort := fs.Int("remote-port", defaultRemotePort, "Backend port on SSH host")
	remoteEnv := fs.String("remote-env-file", defaultRemoteEnvFile, "Remote .env path for EDGE_SHARED_SECRET lookup")
	email := fs.String("email", "", "Owner email")
	pwStdin := fs.Bool("password-stdin", false, "Read password from stdin")
	_ = fs.Parse(args)

	if *baseURL == "" && *sshHost == "" {
		return errors.New("specify either --url <server> or --ssh <host>")
	}
	userEmail := strings.TrimSpace(*email)
	if userEmail == "" {
		var err error
		userEmail, err = readLinePrompt("Email: ")
		if err != nil {
			return err
		}
	}
	var password string
	if *pwStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return err
		}
		password = strings.TrimRight(string(raw), "\r\n")
	} else if envPW := os.Getenv("PQVAULT_PASSWORD"); envPW != "" {
		password = envPW
	} else {
		var err error
		password, err = readLinePrompt("Password (use --password-stdin to avoid echo): ")
		if err != nil {
			return err
		}
	}
	if userEmail == "" || password == "" {
		return errors.New("email and password are required")
	}

	var targetURL, edgeSecret string
	var cleanup func()
	if *sshHost != "" {
		var err error
		targetURL, edgeSecret, cleanup, err = openSSHTunnel(*sshHost, *remotePort, *remoteEnv)
		if err != nil {
			return err
		}
		defer cleanup()
	} else {
		targetURL = strings.TrimRight(*baseURL, "/")
		edgeSecret = strings.TrimSpace(os.Getenv("PQVAULT_EDGE_SECRET"))
	}

	client := &apiClient{
		baseURL:    targetURL,
		edgeSecret: edgeSecret,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
	var resp struct {
		Token string `json:"token"`
		User  struct {
			Email string `json:"email"`
			Name  string `json:"name"`
		} `json:"user"`
	}
	if err := client.doJSON(http.MethodPost, "/v1/auth/login", map[string]string{
		"email":    userEmail,
		"password": password,
	}, &resp); err != nil {
		return err
	}

	cfg := &cliConfig{
		SessionToken: resp.Token,
		Email:        resp.User.Email,
	}
	if *sshHost != "" {
		cfg.SSHHost = *sshHost
		cfg.RemotePort = *remotePort
		cfg.RemoteEnvFile = *remoteEnv
	} else {
		cfg.URL = targetURL
	}
	if err := saveConfig(cfg); err != nil {
		return err
	}
	mode := targetURL
	if *sshHost != "" {
		mode = "ssh://" + *sshHost
	}
	fmt.Printf("Logged in as %s (%s)\n", resp.User.Email, mode)
	return nil
}

func cmdLogout() error {
	p, err := configPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("Logged out (local CLI session removed).")
	return nil
}

func cmdWhoami(args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	_ = fs.Parse(args)

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	var res struct {
		User struct {
			Email string `json:"email"`
			Name  string `json:"name"`
			Role  string `json:"role"`
		} `json:"user"`
	}
	if err := client.doJSON(http.MethodGet, "/v1/auth/me", nil, &res); err != nil {
		return err
	}
	fmt.Printf("%s (%s, role=%s)\n", res.User.Email, res.User.Name, res.User.Role)
	return nil
}

func cmdProjects(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	fs := flag.NewFlagSet("projects "+sub, flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	name := fs.String("name", "", "Project name (create)")
	slug := fs.String("slug", "", "Project slug (create)")
	desc := fs.String("desc", "", "Project description (create)")
	projRef := fs.String("project", "", "Project slug or ID (delete)")
	_ = fs.Parse(rest)

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	switch sub {
	case "list":
		var res struct {
			Projects []projectSummary `json:"projects"`
		}
		if err := client.doJSON(http.MethodGet, "/v1/projects", nil, &res); err != nil {
			return err
		}
		for _, p := range res.Projects {
			fmt.Printf("%s\t%s\t%s\t(%d secrets)\n", p.Slug, p.ID, p.Name, p.SecretCount)
		}
		return nil
	case "create":
		var res struct {
			Project projectSummary `json:"project"`
		}
		if err := client.doJSON(http.MethodPost, "/v1/projects", map[string]string{
			"name":        *name,
			"slug":        *slug,
			"description": *desc,
		}, &res); err != nil {
			return err
		}
		fmt.Printf("Created project %s (%s)\n", res.Project.Slug, res.Project.ID)
		return nil
	case "delete":
		id, err := client.resolveProjectID(*projRef)
		if err != nil {
			return err
		}
		if err := client.doJSON(http.MethodDelete, "/v1/projects/"+id, nil, nil); err != nil {
			return err
		}
		fmt.Printf("Deleted project %s\n", *projRef)
		return nil
	default:
		return fmt.Errorf("unknown projects subcommand %q (list|create|delete)", sub)
	}
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	projRef := fs.String("project", "", "Project slug or ID")
	envSlug := fs.String("env", "production", "Environment slug")
	showValues := fs.Bool("show-values", false, "Print secret values")
	_ = fs.Parse(args)

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	projID, err := client.resolveProjectID(*projRef)
	if err != nil {
		return err
	}
	var res struct {
		Secrets []secretItem `json:"secrets"`
	}
	if err := client.doJSON(http.MethodGet, "/v1/projects/"+projID+"/secrets?env="+url.QueryEscape(*envSlug), nil, &res); err != nil {
		return err
	}
	for _, s := range res.Secrets {
		if *showValues {
			fmt.Printf("%s=%q (v%d)\n", s.KeyName, s.Value, s.CurrentVersion)
		} else {
			fmt.Printf("%s\tv%d\t%s\n", s.KeyName, s.CurrentVersion, s.UpdatedAt)
		}
	}
	return nil
}

func cmdGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	projRef := fs.String("project", "", "Project slug or ID")
	envSlug := fs.String("env", "production", "Environment slug")
	key := fs.String("key", "", "Secret key name")
	_ = fs.Parse(args)
	if *key == "" {
		return errors.New("--key is required")
	}

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	projID, err := client.resolveProjectID(*projRef)
	if err != nil {
		return err
	}
	var res struct {
		Secrets []secretItem `json:"secrets"`
	}
	if err := client.doJSON(http.MethodGet, "/v1/projects/"+projID+"/secrets?env="+url.QueryEscape(*envSlug), nil, &res); err != nil {
		return err
	}
	for _, s := range res.Secrets {
		if s.KeyName == *key {
			fmt.Println(s.Value)
			return nil
		}
	}
	return fmt.Errorf("key %q not found in %s", *key, *envSlug)
}

func cmdSet(args []string) error {
	fs := flag.NewFlagSet("set", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	projRef := fs.String("project", "", "Project slug or ID")
	envSlug := fs.String("env", "production", "Environment slug")
	key := fs.String("key", "", "Secret key name")
	value := fs.String("value", "", "Secret value")
	valStdin := fs.Bool("value-stdin", false, "Read secret value from stdin (avoids shell history)")
	comment := fs.String("comment", "", "Optional note")
	_ = fs.Parse(args)
	if *key == "" {
		return errors.New("--key is required")
	}
	val := *value
	if *valStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 256*1024))
		if err != nil {
			return err
		}
		val = strings.TrimRight(string(raw), "\r\n")
	}

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	projID, err := client.resolveProjectID(*projRef)
	if err != nil {
		return err
	}
	var res struct {
		Secret secretItem `json:"secret"`
	}
	if err := client.doJSON(http.MethodPut, "/v1/projects/"+projID+"/secrets", map[string]string{
		"env":     *envSlug,
		"key":     *key,
		"value":   val,
		"comment": *comment,
	}, &res); err != nil {
		return err
	}
	fmt.Printf("Saved %s (v%d) in %s\n", res.Secret.KeyName, res.Secret.CurrentVersion, *envSlug)
	return nil
}

func cmdDelete(args []string) error {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	projRef := fs.String("project", "", "Project slug or ID")
	envSlug := fs.String("env", "production", "Environment slug")
	key := fs.String("key", "", "Secret key name")
	_ = fs.Parse(args)
	if *key == "" {
		return errors.New("--key is required")
	}

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	projID, err := client.resolveProjectID(*projRef)
	if err != nil {
		return err
	}
	path := "/v1/projects/" + projID + "/secrets/" + url.PathEscape(*key) + "?env=" + url.QueryEscape(*envSlug)
	if err := client.doJSON(http.MethodDelete, path, nil, nil); err != nil {
		return err
	}
	fmt.Printf("Deleted %s from %s\n", *key, *envSlug)
	return nil
}

func parseDotenvEntries(raw string) []map[string]string {
	entries := []map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			if unq, err := strconv.Unquote(v); err == nil && v[0] == '"' {
				v = unq
			} else {
				v = v[1 : len(v)-1]
			}
		}
		if k != "" {
			entries = append(entries, map[string]string{"key": k, "value": v})
		}
	}
	return entries
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	projRef := fs.String("project", "", "Project slug or ID")
	envSlug := fs.String("env", "production", "Environment slug")
	file := fs.String("file", "", ".env file path")
	_ = fs.Parse(args)
	if *file == "" {
		return errors.New("--file is required")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	entries := parseDotenvEntries(string(raw))
	if len(entries) == 0 {
		return errors.New("no KEY=VALUE entries found")
	}

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	projID, err := client.resolveProjectID(*projRef)
	if err != nil {
		return err
	}
	total := 0
	for i := 0; i < len(entries); i += 250 {
		end := i + 250
		if end > len(entries) {
			end = len(entries)
		}
		var res struct {
			Imported int `json:"imported"`
		}
		if err := client.doJSON(http.MethodPost, "/v1/projects/"+projID+"/secrets/bulk", map[string]any{
			"env":     *envSlug,
			"entries": entries[i:end],
		}, &res); err != nil {
			return err
		}
		total += res.Imported
	}
	fmt.Printf("Imported %d secret(s) into %s\n", total, *envSlug)
	return nil
}

func cmdTokens(args []string) error {
	if len(args) == 0 {
		return errors.New("expected subcommand: list | create | rotate | revoke")
	}
	sub := args[0]
	fs := flag.NewFlagSet("tokens "+sub, flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	projRef := fs.String("project", "", "Project slug or ID")
	name := fs.String("name", "", "Token name (create)")
	envSlug := fs.String("env", "production", "Environment slug or * (create)")
	ttlDays := fs.Int("ttl-days", 90, "Expiry in days, 0=never (create)")
	allowedIPs := fs.String("allowed-ips", "", "Optional comma-separated IP/CIDR allowlist (create)")
	tokID := fs.String("id", "", "Token ID (rotate/revoke)")
	graceHours := fs.Int("grace-hours", 24, "Grace window for previous token in hours (rotate)")
	_ = fs.Parse(args[1:])

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	projID, err := client.resolveProjectID(*projRef)
	if err != nil {
		return err
	}

	switch sub {
	case "list":
		var res struct {
			Tokens []serviceTokenInfo `json:"tokens"`
		}
		if err := client.doJSON(http.MethodGet, "/v1/projects/"+projID+"/tokens", nil, &res); err != nil {
			return err
		}
		for _, t := range res.Tokens {
			status := "active"
			if t.RevokedAt != nil {
				status = "revoked"
			}
			ips := t.AllowedIPs
			if ips == "" {
				ips = "any-ip"
			}
			fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Name, t.EnvSlug, t.TokenPrefix+"...", ips, status)
		}
		return nil
	case "create":
		var res struct {
			PlaintextToken string           `json:"plaintext_token"`
			Token          serviceTokenInfo `json:"token"`
		}
		if err := client.doJSON(http.MethodPost, "/v1/projects/"+projID+"/tokens", map[string]any{
			"name":        *name,
			"env":         *envSlug,
			"scopes":      "read",
			"allowed_ips": *allowedIPs,
			"ttl_days":    *ttlDays,
		}, &res); err != nil {
			return err
		}
		fmt.Printf("%s\n", res.PlaintextToken)
		return nil
	case "rotate":
		if *tokID == "" {
			return errors.New("--id is required")
		}
		var res struct {
			PlaintextToken string `json:"plaintext_token"`
		}
		if err := client.doJSON(http.MethodPost, "/v1/projects/"+projID+"/tokens/"+*tokID+"/rotate", map[string]int{
			"grace_hours": *graceHours,
		}, &res); err != nil {
			return err
		}
		fmt.Printf("%s\n", res.PlaintextToken)
		return nil
	case "revoke":
		if *tokID == "" {
			return errors.New("--id is required")
		}
		if err := client.doJSON(http.MethodDelete, "/v1/projects/"+projID+"/tokens/"+*tokID, nil, nil); err != nil {
			return err
		}
		fmt.Printf("Revoked token %s\n", *tokID)
		return nil
	default:
		return fmt.Errorf("unknown tokens subcommand %q (list|create|rotate|revoke)", sub)
	}
}

func cmdConnections(args []string) error {
	if len(args) == 0 {
		return errors.New("expected subcommand: list | sync")
	}
	sub := args[0]
	fs := flag.NewFlagSet("connections "+sub, flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault URL override")
	sshHost := fs.String("ssh", "", "SSH host override")
	projRef := fs.String("project", "", "Project slug or ID")
	connID := fs.String("id", "", "Connection ID (sync)")
	_ = fs.Parse(args[1:])

	client, err := newAPIClient(*baseURL, *sshHost, "", true)
	if err != nil {
		return err
	}
	defer client.Close()

	projID, err := client.resolveProjectID(*projRef)
	if err != nil {
		return err
	}

	switch sub {
	case "list":
		var res struct {
			Connections []connectionInfo `json:"connections"`
		}
		if err := client.doJSON(http.MethodGet, "/v1/projects/"+projID+"/connections", nil, &res); err != nil {
			return err
		}
		for _, c := range res.Connections {
			state := "ok"
			if c.LastError != "" {
				state = "error: " + c.LastError
			} else if c.LastSyncedAt == nil {
				state = "never-synced"
			}
			fmt.Printf("%s\t%s\t%s\t%s\tauto=%v\t%s\n", c.ID, c.Name, c.Provider, c.EnvSlug, c.AutoSync, state)
		}
		return nil
	case "sync":
		if *connID == "" {
			return errors.New("--id is required")
		}
		var res struct {
			Synced  int `json:"synced"`
			Deleted int `json:"deleted"`
		}
		if err := client.doJSON(http.MethodPost, "/v1/projects/"+projID+"/connections/"+*connID+"/sync", nil, &res); err != nil {
			return err
		}
		fmt.Printf("Synced %d secret(s), deleted %d\n", res.Synced, res.Deleted)
		return nil
	default:
		return fmt.Errorf("unknown connections subcommand %q (list|sync)", sub)
	}
}

func fetchSecrets(baseURL, sshHost, token, envSlug string) (*sdkResponse, error) {
	if token == "" {
		token = strings.TrimSpace(os.Getenv("PQVAULT_TOKEN"))
	}
	if token == "" {
		return nil, errors.New("service token is required via --token or PQVAULT_TOKEN")
	}

	client, err := newAPIClient(baseURL, sshHost, token, false)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	var out sdkResponse
	if err := client.doJSON(http.MethodGet, "/v1/sdk/secrets?env="+url.QueryEscape(envSlug), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	baseURL := fs.String("url", "", "Vault server URL")
	sshHost := fs.String("ssh", "", "Direct SSH host alias (e.g. ap1)")
	token := fs.String("token", "", "Scoped service token (pqv_...)")
	envSlug := fs.String("env", "production", "Environment slug")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "error: missing command after --")
		os.Exit(1)
	}

	res, err := fetchSecrets(*baseURL, *sshHost, *token, *envSlug)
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
	baseURL := fs.String("url", "", "Vault server URL")
	sshHost := fs.String("ssh", "", "Direct SSH host alias (e.g. ap1)")
	token := fs.String("token", "", "Scoped service token (pqv_...)")
	envSlug := fs.String("env", "production", "Environment slug")
	format := fs.String("format", "dotenv", "Output format: dotenv or json")
	_ = fs.Parse(args)

	res, err := fetchSecrets(*baseURL, *sshHost, *token, *envSlug)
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
		fmt.Printf("%s=%q\n", k, m[k])
	}
}
