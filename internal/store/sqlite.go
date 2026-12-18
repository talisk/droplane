package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/talisk/droplane/internal/model"
)

// ErrNotFound is returned when a release token does not exist.
var ErrNotFound = errors.New("release not found")

// Stats summarizes storage and release counts.
type Stats struct {
	TotalReleases   int64 `json:"total_releases"`
	ActiveReleases  int64 `json:"active_releases"`
	TotalApps       int64 `json:"total_apps"`
	TotalBytes      int64 `json:"total_bytes"`
	TotalDownloads  int64 `json:"total_downloads"`
}

// ListFilter narrows release queries.
type ListFilter struct {
	AppSlug       string
	Kind          model.Kind
	IncludeClosed bool
	Limit         int
}

// Store wraps SQLite persistence for Droplane.
type Store struct {
	db *sql.DB
}

// Open initializes the SQLite database at dbPath with WAL mode and schema migrations.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, fmt.Errorf("create db parent dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database handle.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS releases (
	token TEXT PRIMARY KEY,
	app_slug TEXT NOT NULL,
	app_name TEXT NOT NULL,
	kind TEXT NOT NULL,
	version TEXT NOT NULL DEFAULT '',
	build_number TEXT NOT NULL DEFAULT '',
	bundle_id TEXT NOT NULL DEFAULT '',
	channel TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	commit_sha TEXT NOT NULL DEFAULT '',
	branch TEXT NOT NULL DEFAULT '',
	file_name TEXT NOT NULL DEFAULT '',
	file_size INTEGER NOT NULL DEFAULT 0,
	sha256 TEXT NOT NULL DEFAULT '',
	has_icon INTEGER NOT NULL DEFAULT 0,
	external_url TEXT NOT NULL DEFAULT '',
	meta_json TEXT NOT NULL DEFAULT '{}',
	download_count INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	expires_at INTEGER,
	revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_releases_app_created ON releases(app_slug, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_releases_created ON releases(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_releases_expires ON releases(expires_at);
CREATE TABLE IF NOT EXISTS release_groups (
	token TEXT PRIMARY KEY,
	app_slug TEXT NOT NULL,
	app_name TEXT NOT NULL,
	version TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	release_tokens_json TEXT NOT NULL DEFAULT '[]',
	created_at INTEGER NOT NULL,
	expires_at INTEGER,
	revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_groups_app_created ON release_groups(app_slug, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_groups_created ON release_groups(created_at DESC);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

// Create inserts a new release record.
func (s *Store) Create(ctx context.Context, r *model.Release) error {
	metaBytes, err := json.Marshal(r.Meta)
	if err != nil {
		return fmt.Errorf("marshal meta: %w", err)
	}
	var expiresAt sql.NullInt64
	if r.ExpiresAt != nil {
		expiresAt = sql.NullInt64{Int64: r.ExpiresAt.UTC().Unix(), Valid: true}
	}
	var revokedAt sql.NullInt64
	if r.RevokedAt != nil {
		revokedAt = sql.NullInt64{Int64: r.RevokedAt.UTC().Unix(), Valid: true}
	}
	hasIcon := 0
	if r.HasIcon {
		hasIcon = 1
	}

	const q = `
INSERT INTO releases (
	token, app_slug, app_name, kind, version, build_number, bundle_id, channel,
	notes, commit_sha, branch, file_name, file_size, sha256, has_icon,
	external_url, meta_json, download_count, created_at, expires_at, revoked_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	_, err = s.db.ExecContext(ctx, q,
		r.Token, r.AppSlug, r.AppName, string(r.Kind), r.Version, r.BuildNumber,
		r.BundleID, r.Channel, r.Notes, r.CommitSHA, r.Branch, r.FileName,
		r.FileSize, r.SHA256, hasIcon, r.ExternalURL, string(metaBytes),
		r.DownloadCount, r.CreatedAt.UTC().Unix(), expiresAt, revokedAt,
	)
	if err != nil {
		return fmt.Errorf("insert release: %w", err)
	}
	return nil
}

// Get fetches a release by token.
func (s *Store) Get(ctx context.Context, token string) (*model.Release, error) {
	const q = `
SELECT token, app_slug, app_name, kind, version, build_number, bundle_id, channel,
       notes, commit_sha, branch, file_name, file_size, sha256, has_icon,
       external_url, meta_json, download_count, created_at, expires_at, revoked_at
FROM releases
WHERE token = ?
`
	row := s.db.QueryRowContext(ctx, q, token)
	r, err := scanRelease(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// List returns releases ordered newest first.
func (s *Store) List(ctx context.Context, f ListFilter) ([]*model.Release, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `
SELECT token, app_slug, app_name, kind, version, build_number, bundle_id, channel,
       notes, commit_sha, branch, file_name, file_size, sha256, has_icon,
       external_url, meta_json, download_count, created_at, expires_at, revoked_at
FROM releases
WHERE 1=1
`
	var args []any
	if f.AppSlug != "" {
		query += " AND app_slug = ?"
		args = append(args, f.AppSlug)
	}
	if f.Kind != "" {
		query += " AND kind = ?"
		args = append(args, string(f.Kind))
	}
	if !f.IncludeClosed {
		nowUnix := time.Now().UTC().Unix()
		query += " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
		args = append(args, nowUnix)
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	defer rows.Close()

	var out []*model.Release
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// IncrementDownload atomically increments the download counter.
func (s *Store) IncrementDownload(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE releases SET download_count = download_count + 1 WHERE token = ?`, token)
	return err
}

// Revoke marks a release as revoked and zeroes its file_size after artifact removal.
func (s *Store) Revoke(ctx context.Context, token string, at time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE releases SET revoked_at = ?, file_size = 0 WHERE token = ? AND revoked_at IS NULL`,
		at.UTC().Unix(), token,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Verify whether token exists at all.
		if _, err := s.Get(ctx, token); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes a release row permanently.
func (s *Store) Delete(ctx context.Context, token string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM releases WHERE token = ?`, token)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListExpiredTokens returns tokens whose expires_at <= now or revoked_at is set and still have stored files.
func (s *Store) ListPurgeCandidates(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT token FROM releases WHERE (expires_at IS NOT NULL AND expires_at <= ?) OR revoked_at IS NOT NULL`,
		now.UTC().Unix(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tokens []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// ListOverflowByApp returns tokens exceeding maxPerApp active releases for a given app+kind.
func (s *Store) ListOverflowByApp(ctx context.Context, appSlug string, kind model.Kind, maxPerApp int, now time.Time) ([]string, error) {
	if maxPerApp <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT token FROM releases
WHERE app_slug = ? AND kind = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
ORDER BY created_at DESC
LIMIT -1 OFFSET ?
`, appSlug, string(kind), now.UTC().Unix(), maxPerApp)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tokens []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// Stats returns aggregate metrics across releases.
func (s *Store) Stats(ctx context.Context, now time.Time) (Stats, error) {
	var st Stats
	nowUnix := now.UTC().Unix()
	err := s.db.QueryRowContext(ctx, `
SELECT
	COUNT(*),
	COALESCE(SUM(CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN 1 ELSE 0 END), 0),
	COUNT(DISTINCT app_slug),
	COALESCE(SUM(CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN file_size ELSE 0 END), 0),
	COALESCE(SUM(download_count), 0)
FROM releases
`, nowUnix, nowUnix).Scan(&st.TotalReleases, &st.ActiveReleases, &st.TotalApps, &st.TotalBytes, &st.TotalDownloads)
	return st, err
}

type scanner interface {
	Scan(dest ...any) error
}

func scanRelease(s scanner) (*model.Release, error) {
	var (
		r         model.Release
		kindStr   string
		hasIcon   int
		metaJSON  string
		createdAt int64
		expiresAt sql.NullInt64
		revokedAt sql.NullInt64
	)
	err := s.Scan(
		&r.Token, &r.AppSlug, &r.AppName, &kindStr, &r.Version, &r.BuildNumber,
		&r.BundleID, &r.Channel, &r.Notes, &r.CommitSHA, &r.Branch, &r.FileName,
		&r.FileSize, &r.SHA256, &hasIcon, &r.ExternalURL, &metaJSON,
		&r.DownloadCount, &createdAt, &expiresAt, &revokedAt,
	)
	if err != nil {
		return nil, err
	}
	r.Kind = model.Kind(kindStr)
	r.HasIcon = hasIcon != 0
	r.CreatedAt = time.Unix(createdAt, 0).UTC()
	if expiresAt.Valid {
		t := time.Unix(expiresAt.Int64, 0).UTC()
		r.ExpiresAt = &t
	}
	if revokedAt.Valid {
		t := time.Unix(revokedAt.Int64, 0).UTC()
		r.RevokedAt = &t
	}
	if metaJSON != "" {
		_ = json.Unmarshal([]byte(metaJSON), &r.Meta)
	}
	return &r, nil
}

// CreateGroup inserts a new multi-platform release group record.
func (s *Store) CreateGroup(ctx context.Context, g *model.ReleaseGroup) error {
	tokensJSON, err := json.Marshal(g.ReleaseTokens)
	if err != nil {
		return fmt.Errorf("marshal release_tokens: %w", err)
	}
	var expiresAt sql.NullInt64
	if g.ExpiresAt != nil {
		expiresAt = sql.NullInt64{Int64: g.ExpiresAt.UTC().Unix(), Valid: true}
	}
	var revokedAt sql.NullInt64
	if g.RevokedAt != nil {
		revokedAt = sql.NullInt64{Int64: g.RevokedAt.UTC().Unix(), Valid: true}
	}
	const q = `
INSERT INTO release_groups (
	token, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	if _, err := s.db.ExecContext(ctx, q,
		g.Token, g.AppSlug, g.AppName, g.Version, g.Notes, string(tokensJSON),
		g.CreatedAt.UTC().Unix(), expiresAt, revokedAt,
	); err != nil {
		return fmt.Errorf("insert release group: %w", err)
	}
	return nil
}

// GetGroup fetches a release group by token.
func (s *Store) GetGroup(ctx context.Context, token string) (*model.ReleaseGroup, error) {
	const q = `
SELECT token, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
FROM release_groups
WHERE token = ?
`
	g, err := scanGroup(s.db.QueryRowContext(ctx, q, token))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

// ListGroups returns release groups ordered newest first.
func (s *Store) ListGroups(ctx context.Context, appSlug string, includeClosed bool, limit int) ([]*model.ReleaseGroup, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `
SELECT token, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
FROM release_groups
WHERE 1=1
`
	var args []any
	if appSlug != "" {
		query += " AND app_slug = ?"
		args = append(args, appSlug)
	}
	if !includeClosed {
		nowUnix := time.Now().UTC().Unix()
		query += " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
		args = append(args, nowUnix)
	}
	query += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list release groups: %w", err)
	}
	defer rows.Close()
	var out []*model.ReleaseGroup
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// FindGroupByReleaseToken locates the newest active group containing releaseToken.
func (s *Store) FindGroupByReleaseToken(ctx context.Context, releaseToken string, now time.Time) (*model.ReleaseGroup, error) {
	const q = `
SELECT token, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
FROM release_groups
WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND release_tokens_json LIKE ?
ORDER BY created_at DESC
LIMIT 10
`
	rows, err := s.db.QueryContext(ctx, q, now.UTC().Unix(), `%"`+releaseToken+`"%`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		for _, tok := range g.ReleaseTokens {
			if tok == releaseToken {
				return g, nil
			}
		}
	}
	return nil, ErrNotFound
}

// RevokeGroup marks a release group as revoked.
func (s *Store) RevokeGroup(ctx context.Context, token string, at time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE release_groups SET revoked_at = ? WHERE token = ? AND revoked_at IS NULL`,
		at.UTC().Unix(), token,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		if _, err := s.GetGroup(ctx, token); err != nil {
			return err
		}
	}
	return nil
}

func scanGroup(s scanner) (*model.ReleaseGroup, error) {
	var (
		g          model.ReleaseGroup
		tokensJSON string
		createdAt  int64
		expiresAt  sql.NullInt64
		revokedAt  sql.NullInt64
	)
	err := s.Scan(
		&g.Token, &g.AppSlug, &g.AppName, &g.Version, &g.Notes, &tokensJSON,
		&createdAt, &expiresAt, &revokedAt,
	)
	if err != nil {
		return nil, err
	}
	g.CreatedAt = time.Unix(createdAt, 0).UTC()
	if expiresAt.Valid {
		t := time.Unix(expiresAt.Int64, 0).UTC()
		g.ExpiresAt = &t
	}
	if revokedAt.Valid {
		t := time.Unix(revokedAt.Int64, 0).UTC()
		g.RevokedAt = &t
	}
	if tokensJSON != "" {
		_ = json.Unmarshal([]byte(tokensJSON), &g.ReleaseTokens)
	}
	return &g, nil
}
