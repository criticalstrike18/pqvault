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

var (
	cfAccountIDRegex  = regexp.MustCompile(`^[a-fA-F0-9]{16,64}$`)
	cfScriptNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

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

// PushCloudflareWorkerSecrets uploads key/value pairs as encrypted secret_text bindings to a Cloudflare Worker script.
func PushCloudflareWorkerSecrets(ctx context.Context, accountID, scriptName, apiToken string, secrets map[string]string) (int, error) {
	accountID = strings.TrimSpace(accountID)
	scriptName = strings.TrimSpace(scriptName)
	apiToken = strings.TrimSpace(apiToken)

	if !cfAccountIDRegex.MatchString(accountID) {
		return 0, errors.New("invalid Cloudflare Account ID")
	}
	if !cfScriptNameRegex.MatchString(scriptName) {
		return 0, errors.New("invalid Cloudflare Worker script name")
	}
	if apiToken == "" {
		return 0, errors.New("Cloudflare API token is required")
	}
	if len(secrets) == 0 {
		return 0, errors.New("no secrets to sync in this environment")
	}

	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	client := &http.Client{Timeout: 15 * time.Second}
	endpoint := fmt.Sprintf(
		"https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s/secrets",
		url.PathEscape(accountID),
		url.PathEscape(scriptName),
	)

	pushed := 0
	for _, k := range keys {
		body, err := json.Marshal(cfSecretPayload{
			Name: k,
			Text: secrets[k],
			Type: "secret_text",
		})
		if err != nil {
			return pushed, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
		if err != nil {
			return pushed, err
		}
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return pushed, fmt.Errorf("sync %s: %w", k, err)
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()

		var cfResp cfAPIResponse
		_ = json.Unmarshal(respBytes, &cfResp)
		if resp.StatusCode >= 300 || !cfResp.Success {
			msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
			if len(cfResp.Errors) > 0 {
				msg = cfResp.Errors[0].Message
			}
			return pushed, fmt.Errorf("cloudflare rejected %s: %s", k, msg)
		}
		pushed++
	}
	return pushed, nil
}
