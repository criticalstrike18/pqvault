package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/criticalstrike18/pqvault-backend/internal/crypto"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrForbidden    = errors.New("forbidden")
	ErrConflict     = errors.New("already exists")
	ErrInvalidInput = errors.New("invalid input")
	ErrTokenInvalid = errors.New("invalid or expired token")

	slugRegex      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,48}$`)
	envRegex       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	secretKeyRegex = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Store wraps SQLite persistence + envelope encryption with the server master key (KEK).
type Store struct {
	db        *sql.DB
	masterKey []byte
}

type User struct {
	ID           string `json:"id"`
	Email        string `json:"email"`
	Name         string `json:"name"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	CreatedAt    string `json:"created_at"`
}

type Project struct {
	ID           string        `json:"id"`
	Slug         string        `json:"slug"`
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	CreatedBy    string        `json:"created_by"`
	CreatedAt    string        `json:"created_at"`
	Environments []Environment `json:"environments"`
	SecretCount  int           `json:"secret_count"`
}

type Environment struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	SortOrder int    `json:"sort_order"`
}

type SecretItem struct {
	ID             string `json:"id"`
	ProjectID      string `json:"project_id"`
	EnvSlug        string `json:"env_slug"`
	KeyName        string `json:"key_name"`
	Value          string `json:"value"`
	CurrentVersion int    `json:"current_version"`
	Comment        string `json:"comment"`
	UpdatedAt      string `json:"updated_at"`
}

type SecretVersion struct {
	ID        string `json:"id"`
	Version   int    `json:"version"`
	Value     string `json:"value"`
	Comment   string `json:"comment"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

type ServiceToken struct {
	ID          string  `json:"id"`
	ProjectID   string  `json:"project_id"`
	EnvSlug     string  `json:"env_slug"`
	Name        string  `json:"name"`
	TokenPrefix string  `json:"token_prefix"`
	Scopes      string  `json:"scopes"`
	AllowedIPs  string  `json:"allowed_ips"`
	ExpiresAt   *string `json:"expires_at"`
	LastUsedAt  *string `json:"last_used_at"`
	RevokedAt   *string `json:"revoked_at"`
	CreatedAt   string  `json:"created_at"`
}

type DownloadLink struct {
	ID        string  `json:"id"`
	ProjectID string  `json:"project_id"`
	EnvSlug   string  `json:"env_slug"`
	Format    string  `json:"format"`
	ExpiresAt string  `json:"expires_at"`
	UsedAt    *string `json:"used_at"`
	CreatedAt string  `json:"created_at"`
}

// ConnectionConfig stores non-secret target metadata for a push sync connection.
type ConnectionConfig struct {
	AccountID     string `json:"account_id,omitempty"`
	ScriptName    string `json:"script_name,omitempty"`
	ProjectName   string `json:"project_name,omitempty"`
	PagesEnv      string `json:"pages_env,omitempty"`
	Repo          string `json:"repo,omitempty"`
	DeleteRemoved bool   `json:"delete_removed,omitempty"`
}

// ConnectionCredentials stores secret provider credentials encrypted with the project DEK.
type ConnectionCredentials struct {
	APIToken string `json:"api_token"`
}

// Connection represents a saved push sync target without exposing secret credentials.
type Connection struct {
	ID             string           `json:"id"`
	ProjectID      string           `json:"project_id"`
	EnvSlug        string           `json:"env_slug"`
	Name           string           `json:"name"`
	Provider       string           `json:"provider"`
	Config         ConnectionConfig `json:"config"`
	AutoSync       bool             `json:"auto_sync"`
	LastSyncedAt   *string          `json:"last_synced_at"`
	LastSyncCount  int              `json:"last_sync_count"`
	LastError      string           `json:"last_error"`
	LastSyncedKeys []string         `json:"-"`
	CreatedAt      string           `json:"created_at"`
	UpdatedAt      string           `json:"updated_at"`
}

// ConnectionWithCreds is for internal backend sync execution only; never serialize directly to HTTP clients.
type ConnectionWithCreds struct {
	Connection
	Credentials ConnectionCredentials
}

type AuditLog struct {
	ID         string `json:"id"`
	ProjectID  string `json:"project_id"`
	ActorType  string `json:"actor_type"`
	ActorLabel string `json:"actor_label"`
	Action     string `json:"action"`
	Target     string `json:"target"`
	IPAddress  string `json:"ip_address"`
	Details    string `json:"details"`
	CreatedAt  string `json:"created_at"`
}

// Open opens (or initializes) the SQLite WAL database and runs schema migrations.
func Open(dbPath string, masterKey []byte) (*Store, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	dsn := dbPath
	if !strings.Contains(dsn, "?") {
		dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, masterKey: append([]byte(nil), masterKey...)}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	email TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'user',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
	id TEXT PRIMARY KEY,
	slug TEXT NOT NULL,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	wrapped_dek_nonce BLOB NOT NULL,
	wrapped_dek_ct BLOB NOT NULL,
	created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	created_at TEXT NOT NULL,
	UNIQUE(created_by, slug)
);

CREATE TABLE IF NOT EXISTS environments (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	slug TEXT NOT NULL,
	name TEXT NOT NULL,
	sort_order INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	UNIQUE(project_id, slug)
);

CREATE TABLE IF NOT EXISTS secrets (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	env_slug TEXT NOT NULL,
	key_name TEXT NOT NULL,
	current_version INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(project_id, env_slug, key_name)
);

CREATE TABLE IF NOT EXISTS secret_versions (
	id TEXT PRIMARY KEY,
	secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
	version INTEGER NOT NULL,
	nonce BLOB NOT NULL,
	ciphertext BLOB NOT NULL,
	comment TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE(secret_id, version)
);

CREATE TABLE IF NOT EXISTS service_tokens (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	env_slug TEXT NOT NULL,
	name TEXT NOT NULL,
	token_prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	scopes TEXT NOT NULL DEFAULT 'read',
	allowed_ips TEXT NOT NULL DEFAULT '',
	expires_at TEXT,
	last_used_at TEXT,
	revoked_at TEXT,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS download_links (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	env_slug TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	format TEXT NOT NULL DEFAULT 'dotenv',
	expires_at TEXT NOT NULL,
	used_at TEXT,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connections (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	env_slug TEXT NOT NULL,
	name TEXT NOT NULL,
	provider TEXT NOT NULL,
	config_json TEXT NOT NULL,
	cred_nonce BLOB NOT NULL,
	cred_ct BLOB NOT NULL,
	auto_sync INTEGER NOT NULL DEFAULT 1,
	last_synced_at TEXT,
	last_sync_count INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	last_synced_keys_json TEXT NOT NULL DEFAULT '[]',
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL DEFAULT '',
	actor_type TEXT NOT NULL,
	actor_label TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	ip_address TEXT NOT NULL DEFAULT '',
	details TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_project_created ON audit_logs(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_secrets_proj_env ON secrets(project_id, env_slug);
CREATE INDEX IF NOT EXISTS idx_connections_proj_env ON connections(project_id, env_slug);
`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return err
	}
	return s.ensureColumn(ctx, "service_tokens", "allowed_ips", "TEXT NOT NULL DEFAULT ''")
}

func (s *Store) ensureColumn(ctx context.Context, table, column, definition string) error {
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !found {
		_, err := s.db.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition))
		return err
	}
	return nil
}

func nowISO() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func (s *Store) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, email, name, password, role string) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	name = strings.TrimSpace(name)
	if email == "" || !strings.Contains(email, "@") || name == "" {
		return nil, fmt.Errorf("%w: valid email and name required", ErrInvalidInput)
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}
	id, err := crypto.NewUUID()
	if err != nil {
		return nil, err
	}
	now := nowISO()
	_, err = s.db.ExecContext(
		ctx,
		`INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, email, name, hash, role, now,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrConflict
		}
		return nil, err
	}
	return &User{ID: id, Email: email, Name: name, Role: role, CreatedAt: now}, nil
}

func (s *Store) AuthenticateUser(ctx context.Context, email, password string) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var u User
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, email, name, password_hash, role, created_at FROM users WHERE email = ?`,
		email,
	).Scan(&u.ID, &u.Email, &u.Name, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ok, err := crypto.VerifyPassword(password, u.PasswordHash)
	if err != nil || !ok {
		return nil, ErrNotFound
	}
	return &u, nil
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*User, error) {
	var u User
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, email, name, role, created_at FROM users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// UpdateUserPassword rotates a user's Argon2id password hash directly in SQLite.
func (s *Store) UpdateUserPassword(ctx context.Context, email, newPassword string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE email = ?`, hash, email)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

func normalizeSlug(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, " ", "-")
	return s
}

func (s *Store) CreateProject(ctx context.Context, userID, name, slug, description string) (*Project, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: project name required", ErrInvalidInput)
	}
	if slug == "" {
		slug = normalizeSlug(name)
	} else {
		slug = normalizeSlug(slug)
	}
	if !slugRegex.MatchString(slug) {
		return nil, fmt.Errorf("%w: slug must be 2-49 lowercase alphanumeric/hyphen chars", ErrInvalidInput)
	}

	projID, err := crypto.NewUUID()
	if err != nil {
		return nil, err
	}
	dek, err := crypto.GenerateRandomBytes(32)
	if err != nil {
		return nil, err
	}
	wrappedNonce, wrappedCT, err := crypto.EncryptAESGCM(s.masterKey, dek, []byte("project-dek:"+projID))
	if err != nil {
		return nil, err
	}

	now := nowISO()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(
		ctx,
		`INSERT INTO projects (id, slug, name, description, wrapped_dek_nonce, wrapped_dek_ct, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		projID, slug, name, strings.TrimSpace(description), wrappedNonce, wrappedCT, userID, now,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrConflict
		}
		return nil, err
	}

	defaultEnvs := []struct {
		slug string
		name string
	}{
		{"development", "Development"},
		{"staging", "Staging"},
		{"production", "Production"},
	}
	var envs []Environment
	for idx, e := range defaultEnvs {
		envID, err := crypto.NewUUID()
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO environments (id, project_id, slug, name, sort_order, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			envID, projID, e.slug, e.name, idx+1, now,
		); err != nil {
			return nil, err
		}
		envs = append(envs, Environment{
			ID:        envID,
			ProjectID: projID,
			Slug:      e.slug,
			Name:      e.name,
			SortOrder: idx + 1,
		})
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &Project{
		ID:           projID,
		Slug:         slug,
		Name:         name,
		Description:  strings.TrimSpace(description),
		CreatedBy:    userID,
		CreatedAt:    now,
		Environments: envs,
	}, nil
}

func (s *Store) ListProjects(ctx context.Context, userID string) ([]Project, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT p.id, p.slug, p.name, p.description, p.created_by, p.created_at,
		        (SELECT COUNT(*) FROM secrets sec WHERE sec.project_id = p.id) AS secret_count
		 FROM projects p
		 WHERE p.created_by = ?
		 ORDER BY p.created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	projects := []Project{}
	for rows.Next() {
		var p Project
		if err := rows.Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.CreatedBy, &p.CreatedAt, &p.SecretCount); err != nil {
			return nil, err
		}
		projects = append(projects, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Close the outer cursor before issuing per-project environment queries:
	// the pool is capped at 1 connection, so nesting queries would deadlock.
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range projects {
		envs, err := s.listEnvironments(ctx, projects[i].ID)
		if err != nil {
			return nil, err
		}
		projects[i].Environments = envs
	}
	return projects, nil
}

func (s *Store) listEnvironments(ctx context.Context, projectID string) ([]Environment, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, project_id, slug, name, sort_order FROM environments WHERE project_id = ? ORDER BY sort_order ASC`,
		projectID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var envs []Environment
	for rows.Next() {
		var e Environment
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.Slug, &e.Name, &e.SortOrder); err != nil {
			return nil, err
		}
		envs = append(envs, e)
	}
	return envs, rows.Err()
}

func (s *Store) getOwnedProjectDEK(ctx context.Context, projectID, userID string) (*Project, []byte, error) {
	var p Project
	var nonce, ct []byte
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, slug, name, description, wrapped_dek_nonce, wrapped_dek_ct, created_by, created_at
		 FROM projects WHERE id = ?`,
		projectID,
	).Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &nonce, &ct, &p.CreatedBy, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if userID != "" && p.CreatedBy != userID {
		return nil, nil, ErrForbidden
	}
	dek, err := crypto.DecryptAESGCM(s.masterKey, nonce, ct, []byte("project-dek:"+p.ID))
	if err != nil {
		return nil, nil, fmt.Errorf("unwrap project DEK: %w", err)
	}
	return &p, dek, nil
}

func (s *Store) DeleteProject(ctx context.Context, projectID, userID string) error {
	p, _, err := s.getOwnedProjectDEK(ctx, projectID, userID)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM projects WHERE id = ?`, p.ID)
	return err
}

func (s *Store) ensureEnvironmentExists(ctx context.Context, projectID, envSlug string) error {
	envSlug = normalizeSlug(envSlug)
	if !envRegex.MatchString(envSlug) {
		return fmt.Errorf("%w: invalid environment slug", ErrInvalidInput)
	}
	var count int
	if err := s.db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM environments WHERE project_id = ? AND slug = ?`,
		projectID, envSlug,
	).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("%w: unknown environment %q", ErrInvalidInput, envSlug)
	}
	return nil
}

func secretAAD(projectID, envSlug, keyName string, version int) []byte {
	return []byte(fmt.Sprintf("secret:%s:%s:%s:v%d", projectID, envSlug, keyName, version))
}

func (s *Store) UpsertSecret(ctx context.Context, projectID, userID, envSlug, keyName, value, comment, actorLabel string) (*SecretItem, error) {
	envSlug = normalizeSlug(envSlug)
	keyName = strings.TrimSpace(keyName)
	if !secretKeyRegex.MatchString(keyName) {
		return nil, fmt.Errorf("%w: key must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$", ErrInvalidInput)
	}
	_, dek, err := s.getOwnedProjectDEK(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	if err := s.ensureEnvironmentExists(ctx, projectID, envSlug); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := nowISO()
	var secretID string
	var currentVer int
	err = tx.QueryRowContext(
		ctx,
		`SELECT id, current_version FROM secrets WHERE project_id = ? AND env_slug = ? AND key_name = ?`,
		projectID, envSlug, keyName,
	).Scan(&secretID, &currentVer)

	nextVer := 1
	if errors.Is(err, sql.ErrNoRows) {
		secretID, err = crypto.NewUUID()
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO secrets (id, project_id, env_slug, key_name, current_version, created_at, updated_at)
			 VALUES (?, ?, ?, ?, 1, ?, ?)`,
			secretID, projectID, envSlug, keyName, now, now,
		); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		nextVer = currentVer + 1
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE secrets SET current_version = ?, updated_at = ? WHERE id = ?`,
			nextVer, now, secretID,
		); err != nil {
			return nil, err
		}
	}

	nonce, ct, err := crypto.EncryptAESGCM(dek, []byte(value), secretAAD(projectID, envSlug, keyName, nextVer))
	if err != nil {
		return nil, err
	}
	verID, err := crypto.NewUUID()
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO secret_versions (id, secret_id, version, nonce, ciphertext, comment, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		verID, secretID, nextVer, nonce, ct, strings.TrimSpace(comment), actorLabel, now,
	); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return &SecretItem{
		ID:             secretID,
		ProjectID:      projectID,
		EnvSlug:        envSlug,
		KeyName:        keyName,
		Value:          value,
		CurrentVersion: nextVer,
		Comment:        strings.TrimSpace(comment),
		UpdatedAt:      now,
	}, nil
}

func (s *Store) ListSecrets(ctx context.Context, projectID, userID, envSlug string) ([]SecretItem, error) {
	envSlug = normalizeSlug(envSlug)
	_, dek, err := s.getOwnedProjectDEK(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	if err := s.ensureEnvironmentExists(ctx, projectID, envSlug); err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(
		ctx,
		`SELECT sec.id, sec.project_id, sec.env_slug, sec.key_name, sec.current_version, sec.updated_at,
		        sv.nonce, sv.ciphertext, sv.comment
		 FROM secrets sec
		 JOIN secret_versions sv ON sv.secret_id = sec.id AND sv.version = sec.current_version
		 WHERE sec.project_id = ? AND sec.env_slug = ?
		 ORDER BY sec.key_name ASC`,
		projectID, envSlug,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []SecretItem{}
	for rows.Next() {
		var item SecretItem
		var nonce, ct []byte
		if err := rows.Scan(
			&item.ID, &item.ProjectID, &item.EnvSlug, &item.KeyName, &item.CurrentVersion, &item.UpdatedAt,
			&nonce, &ct, &item.Comment,
		); err != nil {
			return nil, err
		}
		plain, err := crypto.DecryptAESGCM(dek, nonce, ct, secretAAD(item.ProjectID, item.EnvSlug, item.KeyName, item.CurrentVersion))
		if err != nil {
			return nil, fmt.Errorf("decrypt secret %s: %w", item.KeyName, err)
		}
		item.Value = string(plain)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListSecretVersions(ctx context.Context, projectID, userID, envSlug, keyName string) ([]SecretVersion, error) {
	envSlug = normalizeSlug(envSlug)
	_, dek, err := s.getOwnedProjectDEK(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(
		ctx,
		`SELECT sv.id, sv.version, sv.nonce, sv.ciphertext, sv.comment, sv.created_by, sv.created_at
		 FROM secret_versions sv
		 JOIN secrets sec ON sec.id = sv.secret_id
		 WHERE sec.project_id = ? AND sec.env_slug = ? AND sec.key_name = ?
		 ORDER BY sv.version DESC`,
		projectID, envSlug, keyName,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	versions := []SecretVersion{}
	for rows.Next() {
		var v SecretVersion
		var nonce, ct []byte
		if err := rows.Scan(&v.ID, &v.Version, &nonce, &ct, &v.Comment, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		plain, err := crypto.DecryptAESGCM(dek, nonce, ct, secretAAD(projectID, envSlug, keyName, v.Version))
		if err != nil {
			return nil, err
		}
		v.Value = string(plain)
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, ErrNotFound
	}
	return versions, nil
}

func (s *Store) RollbackSecret(ctx context.Context, projectID, userID, envSlug, keyName string, targetVersion int, actorLabel string) (*SecretItem, error) {
	versions, err := s.ListSecretVersions(ctx, projectID, userID, envSlug, keyName)
	if err != nil {
		return nil, err
	}
	for _, v := range versions {
		if v.Version == targetVersion {
			comment := fmt.Sprintf("Rollback to v%d", targetVersion)
			return s.UpsertSecret(ctx, projectID, userID, envSlug, keyName, v.Value, comment, actorLabel)
		}
	}
	return nil, ErrNotFound
}

func (s *Store) DeleteSecret(ctx context.Context, projectID, userID, envSlug, keyName string) error {
	envSlug = normalizeSlug(envSlug)
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return err
	}
	res, err := s.db.ExecContext(
		ctx,
		`DELETE FROM secrets WHERE project_id = ? AND env_slug = ? AND key_name = ?`,
		projectID, envSlug, keyName,
	)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

// ValidateAllowedIPs validates and normalizes a comma-separated list of IPv4/IPv6 addresses or CIDR prefixes.
func ValidateAllowedIPs(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			pfx, err := netip.ParsePrefix(item)
			if err != nil {
				return "", fmt.Errorf("%w: invalid CIDR %q", ErrInvalidInput, item)
			}
			out = append(out, pfx.Masked().String())
		} else {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return "", fmt.Errorf("%w: invalid IP address %q", ErrInvalidInput, item)
			}
			out = append(out, addr.Unmap().String())
		}
	}
	return strings.Join(out, ","), nil
}

// IPAllowed checks whether clientIP matches an optional comma-separated IP/CIDR allowlist.
func IPAllowed(allowedCSV, clientIP string) bool {
	allowedCSV = strings.TrimSpace(allowedCSV)
	if allowedCSV == "" {
		return true
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, part := range strings.Split(allowedCSV, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if pfx, err := netip.ParsePrefix(item); err == nil && pfx.Contains(addr) {
				return true
			}
		} else if allowedAddr, err := netip.ParseAddr(item); err == nil && allowedAddr.Unmap() == addr {
			return true
		}
	}
	return false
}

func (s *Store) CreateServiceToken(ctx context.Context, projectID, userID, envSlug, name, scopes, allowedIPs string, ttlDays int, actorLabel string) (string, *ServiceToken, error) {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return "", nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, fmt.Errorf("%w: token name required", ErrInvalidInput)
	}
	if envSlug != "*" {
		envSlug = normalizeSlug(envSlug)
		if err := s.ensureEnvironmentExists(ctx, projectID, envSlug); err != nil {
			return "", nil, err
		}
	}
	if scopes == "" {
		scopes = "read"
	}
	normIPs, err := ValidateAllowedIPs(allowedIPs)
	if err != nil {
		return "", nil, err
	}

	rawToken, tokenHash, prefix, err := crypto.GenerateToken("pqv_")
	if err != nil {
		return "", nil, err
	}
	id, err := crypto.NewUUID()
	if err != nil {
		return "", nil, err
	}
	now := nowISO()
	var expiresAt *string
	if ttlDays > 0 {
		exp := time.Now().UTC().Add(time.Duration(ttlDays) * 24 * time.Hour).Format(time.RFC3339)
		expiresAt = &exp
	}

	_, err = s.db.ExecContext(
		ctx,
		`INSERT INTO service_tokens (id, project_id, env_slug, name, token_prefix, token_hash, scopes, allowed_ips, expires_at, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, projectID, envSlug, name, prefix, tokenHash, scopes, normIPs, expiresAt, actorLabel, now,
	)
	if err != nil {
		return "", nil, err
	}

	return rawToken, &ServiceToken{
		ID:          id,
		ProjectID:   projectID,
		EnvSlug:     envSlug,
		Name:        name,
		TokenPrefix: prefix,
		Scopes:      scopes,
		AllowedIPs:  normIPs,
		ExpiresAt:   expiresAt,
		CreatedAt:   now,
	}, nil
}

// RotateServiceToken issues a replacement token copying scope/env/allowed_ips and either revokes
// the previous token immediately (graceHours <= 0) or sets it to expire after graceHours (max 168h).
func (s *Store) RotateServiceToken(ctx context.Context, projectID, userID, tokenID string, graceHours int, actorLabel string) (string, *ServiceToken, *ServiceToken, error) {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return "", nil, nil, err
	}
	if graceHours < 0 || graceHours > 168 {
		return "", nil, nil, fmt.Errorf("%w: grace_hours must be between 0 and 168", ErrInvalidInput)
	}

	var old ServiceToken
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, project_id, env_slug, name, token_prefix, scopes, allowed_ips, expires_at, last_used_at, revoked_at, created_at
		 FROM service_tokens WHERE id = ? AND project_id = ?`,
		tokenID, projectID,
	).Scan(
		&old.ID, &old.ProjectID, &old.EnvSlug, &old.Name, &old.TokenPrefix, &old.Scopes,
		&old.AllowedIPs, &old.ExpiresAt, &old.LastUsedAt, &old.RevokedAt, &old.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil, ErrNotFound
	}
	if err != nil {
		return "", nil, nil, err
	}
	if old.RevokedAt != nil {
		return "", nil, nil, fmt.Errorf("%w: cannot rotate a revoked token", ErrInvalidInput)
	}

	rawToken, tokenHash, prefix, err := crypto.GenerateToken("pqv_")
	if err != nil {
		return "", nil, nil, err
	}
	newID, err := crypto.NewUUID()
	if err != nil {
		return "", nil, nil, err
	}
	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339)

	var newExpiresAt *string
	if old.ExpiresAt != nil {
		if oldExp, perr := time.Parse(time.RFC3339, *old.ExpiresAt); perr == nil {
			if oldCreated, cerr := time.Parse(time.RFC3339, old.CreatedAt); cerr == nil && oldExp.After(oldCreated) {
				dur := oldExp.Sub(oldCreated)
				exp := nowTime.Add(dur).Format(time.RFC3339)
				newExpiresAt = &exp
			}
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO service_tokens (id, project_id, env_slug, name, token_prefix, token_hash, scopes, allowed_ips, expires_at, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		newID, projectID, old.EnvSlug, old.Name, prefix, tokenHash, old.Scopes, old.AllowedIPs, newExpiresAt, actorLabel, now,
	); err != nil {
		return "", nil, nil, err
	}

	if graceHours == 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE service_tokens SET revoked_at = ? WHERE id = ?`, now, old.ID); err != nil {
			return "", nil, nil, err
		}
		old.RevokedAt = &now
	} else {
		graceExp := nowTime.Add(time.Duration(graceHours) * time.Hour)
		if old.ExpiresAt != nil {
			if existing, perr := time.Parse(time.RFC3339, *old.ExpiresAt); perr == nil && existing.Before(graceExp) {
				graceExp = existing
			}
		}
		expStr := graceExp.Format(time.RFC3339)
		if _, err := tx.ExecContext(ctx, `UPDATE service_tokens SET expires_at = ? WHERE id = ?`, expStr, old.ID); err != nil {
			return "", nil, nil, err
		}
		old.ExpiresAt = &expStr
	}

	if err := tx.Commit(); err != nil {
		return "", nil, nil, err
	}

	newTok := &ServiceToken{
		ID:          newID,
		ProjectID:   projectID,
		EnvSlug:     old.EnvSlug,
		Name:        old.Name,
		TokenPrefix: prefix,
		Scopes:      old.Scopes,
		AllowedIPs:  old.AllowedIPs,
		ExpiresAt:   newExpiresAt,
		CreatedAt:   now,
	}
	return rawToken, newTok, &old, nil
}

func (s *Store) ListServiceTokens(ctx context.Context, projectID, userID string) ([]ServiceToken, error) {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, project_id, env_slug, name, token_prefix, scopes, allowed_ips, expires_at, last_used_at, revoked_at, created_at
		 FROM service_tokens
		 WHERE project_id = ?
		 ORDER BY created_at DESC`,
		projectID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tokens := []ServiceToken{}
	for rows.Next() {
		var t ServiceToken
		if err := rows.Scan(
			&t.ID, &t.ProjectID, &t.EnvSlug, &t.Name, &t.TokenPrefix, &t.Scopes,
			&t.AllowedIPs, &t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt,
		); err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

func (s *Store) RevokeServiceToken(ctx context.Context, projectID, userID, tokenID string) error {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return err
	}
	res, err := s.db.ExecContext(
		ctx,
		`UPDATE service_tokens SET revoked_at = ? WHERE id = ? AND project_id = ? AND revoked_at IS NULL`,
		nowISO(), tokenID, projectID,
	)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

// ResolveServiceToken validates a bearer service token and returns its metadata if allowed for envSlug, scope, and clientIP.
func (s *Store) ResolveServiceToken(ctx context.Context, rawToken, envSlug, requiredScope, clientIP string) (*ServiceToken, *Project, error) {
	hashHex := crypto.HashToken(rawToken)
	var tok ServiceToken
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, project_id, env_slug, name, token_prefix, scopes, allowed_ips, expires_at, last_used_at, revoked_at, created_at
		 FROM service_tokens WHERE token_hash = ?`,
		hashHex,
	).Scan(
		&tok.ID, &tok.ProjectID, &tok.EnvSlug, &tok.Name, &tok.TokenPrefix, &tok.Scopes,
		&tok.AllowedIPs, &tok.ExpiresAt, &tok.LastUsedAt, &tok.RevokedAt, &tok.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrTokenInvalid
	}
	if err != nil {
		return nil, nil, err
	}
	if tok.RevokedAt != nil {
		return nil, nil, ErrTokenInvalid
	}
	if tok.ExpiresAt != nil {
		exp, err := time.Parse(time.RFC3339, *tok.ExpiresAt)
		if err != nil || time.Now().UTC().After(exp) {
			return nil, nil, ErrTokenInvalid
		}
	}
	if !IPAllowed(tok.AllowedIPs, clientIP) {
		return &tok, nil, fmt.Errorf("%w: source IP %s not allowed for this token", ErrForbidden, clientIP)
	}
	if tok.EnvSlug != "*" && tok.EnvSlug != normalizeSlug(envSlug) {
		return &tok, nil, ErrForbidden
	}
	if requiredScope != "" && !strings.Contains(tok.Scopes, requiredScope) {
		return &tok, nil, ErrForbidden
	}

	proj, _, err := s.getOwnedProjectDEK(ctx, tok.ProjectID, "")
	if err != nil {
		return nil, nil, err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE service_tokens SET last_used_at = ? WHERE id = ?`, nowISO(), tok.ID)
	return &tok, proj, nil
}

// CreateDownloadLink creates a single-use, short-lived download token (SHA-256 hashed at rest).
func (s *Store) CreateDownloadLink(ctx context.Context, projectID, userID, envSlug, format string, ttlMinutes int, actorLabel string) (string, *DownloadLink, error) {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return "", nil, err
	}
	envSlug = normalizeSlug(envSlug)
	if err := s.ensureEnvironmentExists(ctx, projectID, envSlug); err != nil {
		return "", nil, err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "dotenv"
	}
	if format != "dotenv" && format != "json" {
		return "", nil, fmt.Errorf("%w: format must be 'dotenv' or 'json'", ErrInvalidInput)
	}
	if ttlMinutes <= 0 {
		ttlMinutes = 5
	}
	if ttlMinutes > 60 {
		ttlMinutes = 60
	}

	rawToken, tokenHash, _, err := crypto.GenerateToken("pqdl_")
	if err != nil {
		return "", nil, err
	}
	id, err := crypto.NewUUID()
	if err != nil {
		return "", nil, err
	}
	nowTime := time.Now().UTC()
	now := nowTime.Format(time.RFC3339)
	exp := nowTime.Add(time.Duration(ttlMinutes) * time.Minute).Format(time.RFC3339)

	if _, err := s.db.ExecContext(
		ctx,
		`INSERT INTO download_links (id, project_id, env_slug, token_hash, format, expires_at, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, projectID, envSlug, tokenHash, format, exp, actorLabel, now,
	); err != nil {
		return "", nil, err
	}
	return rawToken, &DownloadLink{
		ID:        id,
		ProjectID: projectID,
		EnvSlug:   envSlug,
		Format:    format,
		ExpiresAt: exp,
		CreatedAt: now,
	}, nil
}

// ClaimDownloadLink atomically marks a valid, unexpired, unused download link as used.
func (s *Store) ClaimDownloadLink(ctx context.Context, rawToken string) (*DownloadLink, *Project, error) {
	if !strings.HasPrefix(rawToken, "pqdl_") {
		return nil, nil, ErrTokenInvalid
	}
	hashHex := crypto.HashToken(rawToken)
	now := nowISO()

	var dl DownloadLink
	err := s.db.QueryRowContext(
		ctx,
		`UPDATE download_links
		 SET used_at = ?
		 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
		 RETURNING id, project_id, env_slug, format, expires_at, used_at, created_at`,
		now, hashHex, now,
	).Scan(&dl.ID, &dl.ProjectID, &dl.EnvSlug, &dl.Format, &dl.ExpiresAt, &dl.UsedAt, &dl.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrTokenInvalid
	}
	if err != nil {
		return nil, nil, err
	}
	proj, _, err := s.getOwnedProjectDEK(ctx, dl.ProjectID, "")
	if err != nil {
		return nil, nil, err
	}
	return &dl, proj, nil
}

func credAAD(projectID, connID, provider string) []byte {
	return []byte(fmt.Sprintf("connection:%s:%s:%s", projectID, connID, provider))
}

func (s *Store) CreateConnection(ctx context.Context, projectID, userID, envSlug, name, provider string, cfg ConnectionConfig, creds ConnectionCredentials, autoSync bool, actorLabel string) (*Connection, error) {
	_, dek, err := s.getOwnedProjectDEK(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	envSlug = normalizeSlug(envSlug)
	if err := s.ensureEnvironmentExists(ctx, projectID, envSlug); err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: connection name required", ErrInvalidInput)
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider != "cloudflare_worker" && provider != "cloudflare_pages" && provider != "github_actions" {
		return nil, fmt.Errorf("%w: unsupported provider %q", ErrInvalidInput, provider)
	}
	if strings.TrimSpace(creds.APIToken) == "" {
		return nil, fmt.Errorf("%w: provider api_token is required", ErrInvalidInput)
	}

	connID, err := crypto.NewUUID()
	if err != nil {
		return nil, err
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	credBytes, err := json.Marshal(ConnectionCredentials{APIToken: strings.TrimSpace(creds.APIToken)})
	if err != nil {
		return nil, err
	}
	nonce, ct, err := crypto.EncryptAESGCM(dek, credBytes, credAAD(projectID, connID, provider))
	if err != nil {
		return nil, err
	}

	now := nowISO()
	autoInt := 0
	if autoSync {
		autoInt = 1
	}
	if _, err := s.db.ExecContext(
		ctx,
		`INSERT INTO connections (id, project_id, env_slug, name, provider, config_json, cred_nonce, cred_ct, auto_sync, created_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		connID, projectID, envSlug, name, provider, string(cfgBytes), nonce, ct, autoInt, actorLabel, now, now,
	); err != nil {
		return nil, err
	}
	return &Connection{
		ID:        connID,
		ProjectID: projectID,
		EnvSlug:   envSlug,
		Name:      name,
		Provider:  provider,
		Config:    cfg,
		AutoSync:  autoSync,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func (s *Store) ListConnections(ctx context.Context, projectID, userID string) ([]Connection, error) {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, project_id, env_slug, name, provider, config_json, auto_sync, last_synced_at, last_sync_count, last_error, created_at, updated_at
		 FROM connections WHERE project_id = ? ORDER BY created_at DESC`,
		projectID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	conns := []Connection{}
	for rows.Next() {
		var c Connection
		var cfgJSON string
		var autoInt int
		if err := rows.Scan(
			&c.ID, &c.ProjectID, &c.EnvSlug, &c.Name, &c.Provider, &cfgJSON,
			&autoInt, &c.LastSyncedAt, &c.LastSyncCount, &c.LastError, &c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cfgJSON), &c.Config)
		c.AutoSync = autoInt != 0
		conns = append(conns, c)
	}
	return conns, rows.Err()
}

func (s *Store) GetConnectionWithCreds(ctx context.Context, projectID, userID, connID string) (*ConnectionWithCreds, string, error) {
	proj, dek, err := s.getOwnedProjectDEK(ctx, projectID, userID)
	if err != nil {
		return nil, "", err
	}
	var c ConnectionWithCreds
	var cfgJSON, keysJSON string
	var nonce, ct []byte
	var autoInt int
	err = s.db.QueryRowContext(
		ctx,
		`SELECT id, project_id, env_slug, name, provider, config_json, cred_nonce, cred_ct, auto_sync, last_synced_at, last_sync_count, last_error, last_synced_keys_json, created_at, updated_at
		 FROM connections WHERE id = ? AND project_id = ?`,
		connID, projectID,
	).Scan(
		&c.ID, &c.ProjectID, &c.EnvSlug, &c.Name, &c.Provider, &cfgJSON,
		&nonce, &ct, &autoInt, &c.LastSyncedAt, &c.LastSyncCount, &c.LastError, &keysJSON, &c.CreatedAt, &c.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	_ = json.Unmarshal([]byte(cfgJSON), &c.Config)
	_ = json.Unmarshal([]byte(keysJSON), &c.LastSyncedKeys)
	c.AutoSync = autoInt != 0

	plain, err := crypto.DecryptAESGCM(dek, nonce, ct, credAAD(projectID, c.ID, c.Provider))
	if err != nil {
		return nil, "", fmt.Errorf("decrypt connection credentials: %w", err)
	}
	if err := json.Unmarshal(plain, &c.Credentials); err != nil {
		return nil, "", err
	}
	return &c, proj.CreatedBy, nil
}

// ListAutoSyncConnections returns all enabled connections for projectID+envSlug with decrypted credentials.
func (s *Store) ListAutoSyncConnections(ctx context.Context, projectID, envSlug string) ([]ConnectionWithCreds, string, error) {
	envSlug = normalizeSlug(envSlug)
	proj, dek, err := s.getOwnedProjectDEK(ctx, projectID, "")
	if err != nil {
		return nil, "", err
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, project_id, env_slug, name, provider, config_json, cred_nonce, cred_ct, auto_sync, last_synced_at, last_sync_count, last_error, last_synced_keys_json, created_at, updated_at
		 FROM connections WHERE project_id = ? AND env_slug = ? AND auto_sync = 1 ORDER BY created_at ASC`,
		projectID, envSlug,
	)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()

	var out []ConnectionWithCreds
	for rows.Next() {
		var c ConnectionWithCreds
		var cfgJSON, keysJSON string
		var nonce, ct []byte
		var autoInt int
		if err := rows.Scan(
			&c.ID, &c.ProjectID, &c.EnvSlug, &c.Name, &c.Provider, &cfgJSON,
			&nonce, &ct, &autoInt, &c.LastSyncedAt, &c.LastSyncCount, &c.LastError, &keysJSON, &c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return nil, "", err
		}
		_ = json.Unmarshal([]byte(cfgJSON), &c.Config)
		_ = json.Unmarshal([]byte(keysJSON), &c.LastSyncedKeys)
		c.AutoSync = autoInt != 0
		plain, err := crypto.DecryptAESGCM(dek, nonce, ct, credAAD(projectID, c.ID, c.Provider))
		if err != nil {
			return nil, "", fmt.Errorf("decrypt connection %s: %w", c.ID, err)
		}
		if err := json.Unmarshal(plain, &c.Credentials); err != nil {
			return nil, "", err
		}
		out = append(out, c)
	}
	return out, proj.CreatedBy, rows.Err()
}

func (s *Store) UpdateConnection(ctx context.Context, projectID, userID, connID, name, envSlug string, cfg ConnectionConfig, newAPIToken string, autoSync bool) (*Connection, error) {
	_, dek, err := s.getOwnedProjectDEK(ctx, projectID, userID)
	if err != nil {
		return nil, err
	}
	existing, _, err := s.GetConnectionWithCreds(ctx, projectID, userID, connID)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: connection name required", ErrInvalidInput)
	}
	envSlug = normalizeSlug(envSlug)
	if err := s.ensureEnvironmentExists(ctx, projectID, envSlug); err != nil {
		return nil, err
	}

	apiToken := strings.TrimSpace(newAPIToken)
	if apiToken == "" {
		apiToken = existing.Credentials.APIToken
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	credBytes, err := json.Marshal(ConnectionCredentials{APIToken: apiToken})
	if err != nil {
		return nil, err
	}
	nonce, ct, err := crypto.EncryptAESGCM(dek, credBytes, credAAD(projectID, connID, existing.Provider))
	if err != nil {
		return nil, err
	}

	now := nowISO()
	autoInt := 0
	if autoSync {
		autoInt = 1
	}
	if _, err := s.db.ExecContext(
		ctx,
		`UPDATE connections SET name = ?, env_slug = ?, config_json = ?, cred_nonce = ?, cred_ct = ?, auto_sync = ?, updated_at = ?
		 WHERE id = ? AND project_id = ?`,
		name, envSlug, string(cfgBytes), nonce, ct, autoInt, now, connID, projectID,
	); err != nil {
		return nil, err
	}

	existing.Name = name
	existing.EnvSlug = envSlug
	existing.Config = cfg
	existing.AutoSync = autoSync
	existing.UpdatedAt = now
	return &existing.Connection, nil
}

func (s *Store) DeleteConnection(ctx context.Context, projectID, userID, connID string) error {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM connections WHERE id = ? AND project_id = ?`, connID, projectID)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordConnectionSyncResult(ctx context.Context, connID string, syncedCount int, syncedKeys []string, syncErr string) {
	now := nowISO()
	if syncErr != "" {
		if len(syncErr) > 500 {
			syncErr = syncErr[:500]
		}
		_, _ = s.db.ExecContext(
			ctx,
			`UPDATE connections SET last_error = ?, updated_at = ? WHERE id = ?`,
			syncErr, now, connID,
		)
		return
	}
	if syncedKeys == nil {
		syncedKeys = []string{}
	}
	keysJSON, _ := json.Marshal(syncedKeys)
	_, _ = s.db.ExecContext(
		ctx,
		`UPDATE connections SET last_synced_at = ?, last_sync_count = ?, last_error = '', last_synced_keys_json = ?, updated_at = ? WHERE id = ?`,
		now, syncedCount, string(keysJSON), now, connID,
	)
}

func (s *Store) RecordAudit(ctx context.Context, projectID, actorType, actorLabel, action, target, ipAddr, details string) {
	id, err := crypto.NewUUID()
	if err != nil {
		return
	}
	_, _ = s.db.ExecContext(
		ctx,
		`INSERT INTO audit_logs (id, project_id, actor_type, actor_label, action, target, ip_address, details, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, projectID, actorType, actorLabel, action, target, ipAddr, details, nowISO(),
	)
}

func (s *Store) ListAuditLogs(ctx context.Context, userID, projectID, actionPrefix string, limit int) ([]AuditLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	actionPrefix = strings.TrimSpace(actionPrefix)
	escapedPrefix := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(actionPrefix)
	var rows *sql.Rows
	var err error
	if projectID != "" {
		if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
			return nil, err
		}
		if actionPrefix != "" {
			rows, err = s.db.QueryContext(
				ctx,
				`SELECT id, project_id, actor_type, actor_label, action, target, ip_address, details, created_at
				 FROM audit_logs WHERE project_id = ? AND action LIKE ? ESCAPE '\' ORDER BY created_at DESC LIMIT ?`,
				projectID, escapedPrefix+"%", limit,
			)
		} else {
			rows, err = s.db.QueryContext(
				ctx,
				`SELECT id, project_id, actor_type, actor_label, action, target, ip_address, details, created_at
				 FROM audit_logs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?`,
				projectID, limit,
			)
		}
	} else {
		if actionPrefix != "" {
			rows, err = s.db.QueryContext(
				ctx,
				`SELECT a.id, a.project_id, a.actor_type, a.actor_label, a.action, a.target, a.ip_address, a.details, a.created_at
				 FROM audit_logs a
				 LEFT JOIN projects p ON p.id = a.project_id
				 WHERE (p.created_by = ? OR (a.project_id = '' AND a.actor_label = (SELECT email FROM users WHERE id = ?)))
				   AND a.action LIKE ? ESCAPE '\'
				 ORDER BY a.created_at DESC LIMIT ?`,
				userID, userID, escapedPrefix+"%", limit,
			)
		} else {
			rows, err = s.db.QueryContext(
				ctx,
				`SELECT a.id, a.project_id, a.actor_type, a.actor_label, a.action, a.target, a.ip_address, a.details, a.created_at
				 FROM audit_logs a
				 LEFT JOIN projects p ON p.id = a.project_id
				 WHERE p.created_by = ? OR (a.project_id = '' AND a.actor_label = (SELECT email FROM users WHERE id = ?))
				 ORDER BY a.created_at DESC LIMIT ?`,
				userID, userID, limit,
			)
		}
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	logs := []AuditLog{}
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(&l.ID, &l.ProjectID, &l.ActorType, &l.ActorLabel, &l.Action, &l.Target, &l.IPAddress, &l.Details, &l.CreatedAt); err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	return logs, rows.Err()
}
