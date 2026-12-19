package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	ExpiresAt   *string `json:"expires_at"`
	LastUsedAt  *string `json:"last_used_at"`
	RevokedAt   *string `json:"revoked_at"`
	CreatedAt   string  `json:"created_at"`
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
	expires_at TEXT,
	last_used_at TEXT,
	revoked_at TEXT,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL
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
`
	_, err := s.db.ExecContext(ctx, schema)
	return err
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

func (s *Store) CreateServiceToken(ctx context.Context, projectID, userID, envSlug, name, scopes string, ttlDays int, actorLabel string) (string, *ServiceToken, error) {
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
		`INSERT INTO service_tokens (id, project_id, env_slug, name, token_prefix, token_hash, scopes, expires_at, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, projectID, envSlug, name, prefix, tokenHash, scopes, expiresAt, actorLabel, now,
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
		ExpiresAt:   expiresAt,
		CreatedAt:   now,
	}, nil
}

func (s *Store) ListServiceTokens(ctx context.Context, projectID, userID string) ([]ServiceToken, error) {
	if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, project_id, env_slug, name, token_prefix, scopes, expires_at, last_used_at, revoked_at, created_at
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
			&t.ExpiresAt, &t.LastUsedAt, &t.RevokedAt, &t.CreatedAt,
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

// ResolveServiceToken validates a bearer service token and returns its metadata if allowed for envSlug & scope.
func (s *Store) ResolveServiceToken(ctx context.Context, rawToken, envSlug, requiredScope string) (*ServiceToken, *Project, error) {
	hashHex := crypto.HashToken(rawToken)
	var tok ServiceToken
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, project_id, env_slug, name, token_prefix, scopes, expires_at, last_used_at, revoked_at, created_at
		 FROM service_tokens WHERE token_hash = ?`,
		hashHex,
	).Scan(
		&tok.ID, &tok.ProjectID, &tok.EnvSlug, &tok.Name, &tok.TokenPrefix, &tok.Scopes,
		&tok.ExpiresAt, &tok.LastUsedAt, &tok.RevokedAt, &tok.CreatedAt,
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
	if tok.EnvSlug != "*" && tok.EnvSlug != normalizeSlug(envSlug) {
		return nil, nil, ErrForbidden
	}
	if requiredScope != "" && !strings.Contains(tok.Scopes, requiredScope) {
		return nil, nil, ErrForbidden
	}

	proj, _, err := s.getOwnedProjectDEK(ctx, tok.ProjectID, "")
	if err != nil {
		return nil, nil, err
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE service_tokens SET last_used_at = ? WHERE id = ?`, nowISO(), tok.ID)
	return &tok, proj, nil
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

func (s *Store) ListAuditLogs(ctx context.Context, userID, projectID string, limit int) ([]AuditLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if projectID != "" {
		if _, _, err := s.getOwnedProjectDEK(ctx, projectID, userID); err != nil {
			return nil, err
		}
		rows, err = s.db.QueryContext(
			ctx,
			`SELECT id, project_id, actor_type, actor_label, action, target, ip_address, details, created_at
			 FROM audit_logs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?`,
			projectID, limit,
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
