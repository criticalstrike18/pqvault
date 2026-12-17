package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Config holds runtime settings for the PQVault backend server.
type Config struct {
	ListenHost             string
	Port                   string
	AppEnv                 string
	DBPath                 string
	MasterKey              []byte
	JWTSecret              []byte
	CORSAllowedOrigins     []string
	AllowSelfSignup        bool
	TrustProxy             bool
	BootstrapAdminEmail    string
	BootstrapAdminPassword string
	BootstrapAdminName     string
}

// Load reads environment variables (plus optional .env in current working dir) and validates security settings.
func Load() (*Config, error) {
	loadDotEnv(".env")

	appEnv := strings.ToLower(strings.TrimSpace(getEnv("APP_ENV", "development")))
	cfg := &Config{
		ListenHost:             getEnv("LISTEN_HOST", "127.0.0.1"),
		Port:                   getEnv("PORT", "8090"),
		AppEnv:                 appEnv,
		DBPath:                 getEnv("DB_PATH", "./data/pqvault.db"),
		AllowSelfSignup:        parseBool(getEnv("ALLOW_SELF_SIGNUP", "false")),
		TrustProxy:             parseBool(getEnv("TRUST_PROXY", "false")),
		BootstrapAdminEmail:    strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_EMAIL")),
		BootstrapAdminPassword: os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"),
		BootstrapAdminName:     getEnv("BOOTSTRAP_ADMIN_NAME", "Admin"),
	}

	originsRaw := getEnv("CORS_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
	for _, o := range strings.Split(originsRaw, ",") {
		trimmed := strings.TrimRight(strings.TrimSpace(o), "/")
		if trimmed != "" {
			cfg.CORSAllowedOrigins = append(cfg.CORSAllowedOrigins, trimmed)
		}
	}

	masterHex := strings.TrimSpace(os.Getenv("MASTER_KEY"))
	if masterHex == "" {
		if appEnv == "production" {
			return nil, errors.New("MASTER_KEY must be set (64 hex chars) in production")
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate dev master key: %w", err)
		}
		cfg.MasterKey = key
	} else {
		decoded, err := hex.DecodeString(masterHex)
		if err != nil || len(decoded) != 32 {
			return nil, errors.New("MASTER_KEY must be exactly 64 hex characters (32 bytes)")
		}
		cfg.MasterKey = decoded
	}

	jwtRaw := strings.TrimSpace(os.Getenv("JWT_SECRET"))
	if jwtRaw == "" {
		if appEnv == "production" {
			return nil, errors.New("JWT_SECRET must be set (min 32 chars) in production")
		}
		sec := make([]byte, 32)
		if _, err := rand.Read(sec); err != nil {
			return nil, fmt.Errorf("generate dev jwt secret: %w", err)
		}
		cfg.JWTSecret = sec
	} else {
		if len(jwtRaw) < 32 {
			return nil, errors.New("JWT_SECRET must be at least 32 characters")
		}
		cfg.JWTSecret = []byte(jwtRaw)
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func loadDotEnv(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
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
		v = strings.Trim(v, `"'`)
		if _, exists := os.LookupEnv(k); !exists {
			_ = os.Setenv(k, v)
		}
	}
}
