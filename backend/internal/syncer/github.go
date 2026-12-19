package syncer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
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

	"golang.org/x/crypto/nacl/box"
)

const defaultGitHubAPIBase = "https://api.github.com"

var ghRepoRegex = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

type ghPublicKeyResp struct {
	KeyID   string `json:"key_id"`
	Key     string `json:"key"`
	Message string `json:"message"`
}

type ghSecretPayload struct {
	EncryptedValue string `json:"encrypted_value"`
	KeyID          string `json:"key_id"`
}

// ValidateGitHubRepo checks "owner/repo" syntax.
func ValidateGitHubRepo(repo string) error {
	repo = strings.TrimSpace(repo)
	if !ghRepoRegex.MatchString(repo) || strings.Contains(repo, "..") {
		return errors.New("invalid GitHub repository (expected owner/repo)")
	}
	return nil
}

// SyncGitHubActionsSecrets encrypts values with the repository's libsodium public key
// and pushes them to GitHub Actions Secrets, optionally deleting removed Vault-managed keys.
func SyncGitHubActionsSecrets(
	ctx context.Context,
	apiBase, repo, apiToken string,
	secrets map[string]string,
	deleteKeys []string,
) (Result, error) {
	apiBase = strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if apiBase == "" {
		apiBase = defaultGitHubAPIBase
	}
	repo = strings.TrimSpace(repo)
	apiToken = strings.TrimSpace(apiToken)

	if err := ValidateGitHubRepo(repo); err != nil {
		return Result{}, err
	}
	if apiToken == "" {
		return Result{}, errors.New("GitHub API token is required")
	}
	if len(secrets) == 0 && len(deleteKeys) == 0 {
		return Result{}, nil
	}

	parts := strings.SplitN(repo, "/", 2)
	owner, name := url.PathEscape(parts[0]), url.PathEscape(parts[1])
	client := &http.Client{Timeout: 20 * time.Second}

	var res Result
	if len(secrets) > 0 {
		keyID, pubKey, err := fetchGitHubPublicKey(ctx, client, apiBase, owner, name, apiToken)
		if err != nil {
			return res, err
		}

		for _, k := range sortedKeys(secrets) {
			sealed, err := box.SealAnonymous(nil, []byte(secrets[k]), &pubKey, rand.Reader)
			if err != nil {
				return res, fmt.Errorf("encrypt %s: %w", k, err)
			}
			body, err := json.Marshal(ghSecretPayload{
				EncryptedValue: base64.StdEncoding.EncodeToString(sealed),
				KeyID:          keyID,
			})
			if err != nil {
				return res, err
			}

			endpoint := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s", apiBase, owner, name, url.PathEscape(k))
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(body))
			if err != nil {
				return res, err
			}
			setGitHubHeaders(req, apiToken)
			req.Header.Set("Content-Type", "application/json")

			resp, err := client.Do(req)
			if err != nil {
				return res, fmt.Errorf("github sync %s: %s", k, RedactToken(err.Error(), apiToken))
			}
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
			_ = resp.Body.Close()

			if resp.StatusCode >= 300 {
				return res, fmt.Errorf("github rejected %s: %s", k, RedactToken(ghErrMsg(resp.StatusCode, respBytes), apiToken))
			}
			res.Synced++
		}
	}

	sort.Strings(deleteKeys)
	for _, k := range deleteKeys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		endpoint := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/%s", apiBase, owner, name, url.PathEscape(k))
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
		if err != nil {
			return res, err
		}
		setGitHubHeaders(req, apiToken)

		resp, err := client.Do(req)
		if err != nil {
			return res, fmt.Errorf("github delete %s: %s", k, RedactToken(err.Error(), apiToken))
		}
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusNotFound {
			continue
		}
		if resp.StatusCode >= 300 {
			return res, fmt.Errorf("github rejected delete %s: %s", k, RedactToken(ghErrMsg(resp.StatusCode, respBytes), apiToken))
		}
		res.Deleted++
	}

	return res, nil
}

func fetchGitHubPublicKey(ctx context.Context, client *http.Client, apiBase, owner, name, apiToken string) (string, [32]byte, error) {
	var pub [32]byte
	endpoint := fmt.Sprintf("%s/repos/%s/%s/actions/secrets/public-key", apiBase, owner, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", pub, err
	}
	setGitHubHeaders(req, apiToken)

	resp, err := client.Do(req)
	if err != nil {
		return "", pub, fmt.Errorf("github public-key: %s", RedactToken(err.Error(), apiToken))
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	_ = resp.Body.Close()

	if resp.StatusCode >= 300 {
		return "", pub, fmt.Errorf("github public-key rejected: %s", RedactToken(ghErrMsg(resp.StatusCode, respBytes), apiToken))
	}
	var out ghPublicKeyResp
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return "", pub, fmt.Errorf("parse github public-key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.Key))
	if err != nil || len(raw) != 32 || strings.TrimSpace(out.KeyID) == "" {
		return "", pub, errors.New("invalid GitHub repository public key response")
	}
	copy(pub[:], raw)
	return out.KeyID, pub, nil
}

func setGitHubHeaders(req *http.Request, apiToken string) {
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "pqvault-syncer")
}

func ghErrMsg(status int, body []byte) string {
	var payload struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &payload) == nil && payload.Message != "" {
		return payload.Message
	}
	return fmt.Sprintf("HTTP %d", status)
}
