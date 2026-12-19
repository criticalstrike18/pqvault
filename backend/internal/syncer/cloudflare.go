package syncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const defaultCloudflareAPIBase = "https://api.cloudflare.com/client/v4"

var (
	cfAccountIDRegex   = regexp.MustCompile(`^[a-fA-F0-9]{16,64}$`)
	cfScriptNameRegex  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	cfProjectNameRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// Result reports how many secrets were upserted and deleted during a sync.
type Result struct {
	Synced  int `json:"synced"`
	Deleted int `json:"deleted"`
}

type cfSecretPayload struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Type string `json:"type"`
}

type cfAPIResponse struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

// ValidateCloudflareAccountID checks Cloudflare Account ID syntax.
func ValidateCloudflareAccountID(accountID string) error {
	if !cfAccountIDRegex.MatchString(strings.TrimSpace(accountID)) {
		return errors.New("invalid Cloudflare Account ID")
	}
	return nil
}

// ValidateCloudflareScriptName checks Cloudflare Worker script name syntax.
func ValidateCloudflareScriptName(scriptName string) error {
	if !cfScriptNameRegex.MatchString(strings.TrimSpace(scriptName)) {
		return errors.New("invalid Cloudflare Worker script name")
	}
	return nil
}

// ValidateCloudflarePagesProject checks Cloudflare Pages project name syntax.
func ValidateCloudflarePagesProject(projectName string) error {
	if !cfProjectNameRegex.MatchString(strings.TrimSpace(projectName)) {
		return errors.New("invalid Cloudflare Pages project name (lowercase letters, digits, hyphens)")
	}
	return nil
}

// RedactToken replaces any accidental occurrence of secret tokens inside error messages.
func RedactToken(msg, token string) string {
	token = strings.TrimSpace(token)
	if token == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, token, "[redacted]")
}

// PushCloudflareWorkerSecrets uploads key/value pairs as encrypted secret_text bindings to a Cloudflare Worker script.
func PushCloudflareWorkerSecrets(ctx context.Context, accountID, scriptName, apiToken string, secrets map[string]string) (int, error) {
	res, err := SyncCloudflareWorkerSecrets(ctx, defaultCloudflareAPIBase, accountID, scriptName, apiToken, secrets, nil)
	return res.Synced, err
}

// SyncCloudflareWorkerSecrets uploads secrets and optionally deletes removed Vault-managed keys from a Worker script.
func SyncCloudflareWorkerSecrets(
	ctx context.Context,
	apiBase, accountID, scriptName, apiToken string,
	secrets map[string]string,
	deleteKeys []string,
) (Result, error) {
	apiBase = strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if apiBase == "" {
		apiBase = defaultCloudflareAPIBase
	}
	accountID = strings.TrimSpace(accountID)
	scriptName = strings.TrimSpace(scriptName)
	apiToken = strings.TrimSpace(apiToken)

	if err := ValidateCloudflareAccountID(accountID); err != nil {
		return Result{}, err
	}
	if err := ValidateCloudflareScriptName(scriptName); err != nil {
		return Result{}, err
	}
	if apiToken == "" {
		return Result{}, errors.New("Cloudflare API token is required")
	}
	if len(secrets) == 0 && len(deleteKeys) == 0 {
		return Result{}, nil
	}

	keys := sortedKeys(secrets)
	client := &http.Client{Timeout: 15 * time.Second}
	endpoint := fmt.Sprintf(
		"%s/accounts/%s/workers/scripts/%s/secrets",
		apiBase,
		url.PathEscape(accountID),
		url.PathEscape(scriptName),
	)

	var res Result
	for _, k := range keys {
		body, err := json.Marshal(cfSecretPayload{
			Name: k,
			Text: secrets[k],
			Type: "secret_text",
		})
		if err != nil {
			return res, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
		if err != nil {
			return res, err
		}
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("Content-Type", "application/json")

		if err := doCloudflareReq(client, req, apiToken, "sync "+k); err != nil {
			return res, err
		}
		res.Synced++
	}

	sort.Strings(deleteKeys)
	for _, k := range deleteKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		delURL := endpoint + "/" + url.PathEscape(k)
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
		if err != nil {
			return res, err
		}
		req.Header.Set("Authorization", "Bearer "+apiToken)

		resp, err := client.Do(req)
		if err != nil {
			return res, fmt.Errorf("delete %s: %s", k, RedactToken(err.Error(), apiToken))
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()

		// Treat 404 as already deleted.
		if resp.StatusCode == http.StatusNotFound {
			continue
		}
		var cfResp cfAPIResponse
		_ = json.Unmarshal(respBytes, &cfResp)
		if resp.StatusCode >= 300 || !cfResp.Success {
			return res, fmt.Errorf("cloudflare rejected delete %s: %s", k, RedactToken(cfErrMsg(resp.StatusCode, cfResp), apiToken))
		}
		res.Deleted++
	}

	return res, nil
}

// SyncCloudflarePagesSecrets updates encrypted secret_text env_vars on a Cloudflare Pages project
// (production or preview) and removes any deleteKeys by setting them to null.
func SyncCloudflarePagesSecrets(
	ctx context.Context,
	apiBase, accountID, projectName, pagesEnv, apiToken string,
	secrets map[string]string,
	deleteKeys []string,
) (Result, error) {
	apiBase = strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if apiBase == "" {
		apiBase = defaultCloudflareAPIBase
	}
	accountID = strings.TrimSpace(accountID)
	projectName = strings.TrimSpace(projectName)
	pagesEnv = strings.ToLower(strings.TrimSpace(pagesEnv))
	apiToken = strings.TrimSpace(apiToken)

	if err := ValidateCloudflareAccountID(accountID); err != nil {
		return Result{}, err
	}
	if err := ValidateCloudflarePagesProject(projectName); err != nil {
		return Result{}, err
	}
	if pagesEnv == "" {
		pagesEnv = "production"
	}
	if pagesEnv != "production" && pagesEnv != "preview" {
		return Result{}, errors.New("pages_env must be 'production' or 'preview'")
	}
	if apiToken == "" {
		return Result{}, errors.New("Cloudflare API token is required")
	}
	if len(secrets) == 0 && len(deleteKeys) == 0 {
		return Result{}, nil
	}

	envVars := make(map[string]any, len(secrets)+len(deleteKeys))
	for _, k := range sortedKeys(secrets) {
		envVars[k] = map[string]string{
			"type":  "secret_text",
			"value": secrets[k],
		}
	}
	deleted := 0
	for _, k := range deleteKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if _, exists := secrets[k]; exists {
			continue
		}
		envVars[k] = nil
		deleted++
	}

	payload := map[string]any{
		"deployment_configs": map[string]any{
			pagesEnv: map[string]any{
				"env_vars": envVars,
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}

	endpoint := fmt.Sprintf(
		"%s/accounts/%s/pages/projects/%s",
		apiBase,
		url.PathEscape(accountID),
		url.PathEscape(projectName),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(body))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 20 * time.Second}
	if err := doCloudflareReq(client, req, apiToken, "sync pages "+projectName); err != nil {
		return Result{}, err
	}
	return Result{Synced: len(secrets), Deleted: deleted}, nil
}

func doCloudflareReq(client *http.Client, req *http.Request, apiToken, label string) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %s", label, RedactToken(err.Error(), apiToken))
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	var cfResp cfAPIResponse
	_ = json.Unmarshal(respBytes, &cfResp)
	if resp.StatusCode >= 300 || !cfResp.Success {
		return fmt.Errorf("cloudflare rejected %s: %s", label, RedactToken(cfErrMsg(resp.StatusCode, cfResp), apiToken))
	}
	return nil
}

func cfErrMsg(status int, cfResp cfAPIResponse) string {
	if len(cfResp.Errors) > 0 && cfResp.Errors[0].Message != "" {
		return cfResp.Errors[0].Message
	}
	return fmt.Sprintf("HTTP %d", status)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
