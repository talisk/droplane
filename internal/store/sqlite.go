package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/talisk/droplane/internal/model"
)

// ErrNotFound is returned when a release token does not exist.
var ErrNotFound = errors.New("release not found")

// Stats summarizes storage, app, group, and release counts.
type Stats struct {
	TotalReleases  int64 `json:"total_releases"`
	ActiveReleases int64 `json:"active_releases"`
	ClosedReleases int64 `json:"closed_releases"`
	TotalApps      int64 `json:"total_apps"`
	ActiveApps     int64 `json:"active_apps"`
	ActiveGroups   int64 `json:"active_groups"`
	ClosedGroups   int64 `json:"closed_groups"`
	TotalBytes     int64 `json:"total_bytes"`
	TotalDownloads int64 `json:"total_downloads"`
}

// AppSummary aggregates active/closed release counts, disk usage, and platforms per app_slug.
type AppSummary struct {
	AppSlug        string    `json:"app_slug"`
	AppName        string    `json:"app_name"`
	ActiveCount    int64     `json:"active_count"`
	ClosedCount    int64     `json:"closed_count"`
	ActiveBytes    int64     `json:"active_bytes"`
	TotalDownloads int64     `json:"total_downloads"`
	LatestCreated  time.Time `json:"latest_created"`
	ActiveKinds    []string  `json:"active_kinds"`
}

// ListFilter narrows release queries.
type ListFilter struct {
	AppSlug       string
	Kind          model.Kind
	Query         string
	IncludeClosed bool
	Limit         int
	Now           time.Time
}

// Store wraps SQLite persistence for Droplane.
type Store struct {
	db *sql.DB
}

// Open initializes the SQLite database at dbPath with WAL mode and schema migrations.
func Open(dbPath string) (*Store, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db parent dir: %w", err)
	}
	// Pre-create the DB file with owner-only 0600 permissions before SQLite opens it
	// so it is never briefly readable with looser umask permissions during initialization.
	if f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		_ = f.Close()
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
	// Restrict SQLite database and sidecar files to owner-only permissions.
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !os.IsNotExist(err) {
			_ = db.Close()
			return nil, fmt.Errorf("chmod %s: %w", filepath.Base(p), err)
		}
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
	owner_id TEXT NOT NULL DEFAULT '',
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
	owner_id TEXT NOT NULL DEFAULT '',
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
CREATE TABLE IF NOT EXISTS admin_accounts (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	username TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	totp_secret TEXT NOT NULL DEFAULT '',
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	last_totp_step INTEGER NOT NULL DEFAULT 0,
	recovery_hashes_json TEXT NOT NULL DEFAULT '[]',
	credential_version INTEGER NOT NULL DEFAULT 1,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_sessions (
	token_hash TEXT PRIMARY KEY,
	csrf_token TEXT NOT NULL,
	subject TEXT NOT NULL,
	display_name TEXT NOT NULL,
	auth_method TEXT NOT NULL,
	credential_version INTEGER NOT NULL DEFAULT 0,
	policy_hash TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	remote_ip TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);
CREATE TABLE IF NOT EXISTS admin_2fa_challenges (
	challenge_id TEXT PRIMARY KEY,
	username TEXT NOT NULL,
	credential_version INTEGER NOT NULL,
	failed_attempts INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL,
	consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_admin_2fa_challenges_expires ON admin_2fa_challenges(expires_at);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	// Backfill new columns on existing databases safely.
	migrations := []struct {
		table string
		col   string
		ddl   string
	}{
		{"releases", "owner_id", "ALTER TABLE releases ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''"},
		{"release_groups", "owner_id", "ALTER TABLE release_groups ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''"},
		{"admin_accounts", "credential_version", "ALTER TABLE admin_accounts ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 1"},
		{"admin_sessions", "credential_version", "ALTER TABLE admin_sessions ADD COLUMN credential_version INTEGER NOT NULL DEFAULT 0"},
		{"admin_sessions", "policy_hash", "ALTER TABLE admin_sessions ADD COLUMN policy_hash TEXT NOT NULL DEFAULT ''"},
		{"admin_2fa_challenges", "failed_attempts", "ALTER TABLE admin_2fa_challenges ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0"},
	}
	for _, m := range migrations {
		has, err := s.hasColumn(m.table, m.col)
		if err != nil {
			return fmt.Errorf("check column %s.%s: %w", m.table, m.col, err)
		}
		if !has {
			if _, err := s.db.Exec(m.ddl); err != nil {
				return fmt.Errorf("migrate %s.%s: %w", m.table, m.col, err)
			}
			// When migrating legacy databases that predate credential_version on admin_sessions,
			// backfill existing password-family sessions to the current account credential_version
			// so read validation and transactional write validation stay strictly consistent.
			if m.table == "admin_sessions" && m.col == "credential_version" {
				if _, err := s.db.Exec(`
UPDATE admin_sessions
SET credential_version = COALESCE((SELECT credential_version FROM admin_accounts WHERE id = 1), 1)
WHERE auth_method LIKE 'password%' AND credential_version = 0
`); err != nil {
					return fmt.Errorf("backfill admin_sessions.credential_version: %w", err)
				}
			}
		}
	}
	return nil
}

func (s *Store) hasColumn(table, column string) (bool, error) {
	rows, err := s.db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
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
	token, owner_id, app_slug, app_name, kind, version, build_number, bundle_id, channel,
	notes, commit_sha, branch, file_name, file_size, sha256, has_icon,
	external_url, meta_json, download_count, created_at, expires_at, revoked_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	_, err = s.db.ExecContext(ctx, q,
		r.Token, r.OwnerID, r.AppSlug, r.AppName, string(r.Kind), r.Version, r.BuildNumber,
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
SELECT token, owner_id, app_slug, app_name, kind, version, build_number, bundle_id, channel,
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
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	now := f.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	query := `
SELECT token, owner_id, app_slug, app_name, kind, version, build_number, bundle_id, channel,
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
	if q := strings.TrimSpace(f.Query); q != "" {
		pat := "%" + escapeLike(strings.ToLower(q)) + "%"
		query += ` AND (
			LOWER(app_slug) LIKE ? ESCAPE '\' OR
			LOWER(app_name) LIKE ? ESCAPE '\' OR
			LOWER(token) LIKE ? ESCAPE '\' OR
			LOWER(version) LIKE ? ESCAPE '\' OR
			LOWER(build_number) LIKE ? ESCAPE '\' OR
			LOWER(bundle_id) LIKE ? ESCAPE '\' OR
			LOWER(notes) LIKE ? ESCAPE '\' OR
			LOWER(branch) LIKE ? ESCAPE '\' OR
			LOWER(file_name) LIKE ? ESCAPE '\'
		)`
		for i := 0; i < 9; i++ {
			args = append(args, pat)
		}
	}
	if !f.IncludeClosed {
		query += " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
		args = append(args, now.UTC().Unix())
	}
	query += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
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

// Revoke marks a release as revoked. File size is cleared separately only after disk cleanup succeeds.
func (s *Store) Revoke(ctx context.Context, token string, at time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE releases SET revoked_at = ? WHERE token = ? AND revoked_at IS NULL`,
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

// ClearReleaseFileSize zeroes file_size after underlying artifact files have been removed from disk.
func (s *Store) ClearReleaseFileSize(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE releases SET file_size = 0 WHERE token = ?`, token)
	return err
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
	return s.ListOverflowByAppOwner(ctx, appSlug, kind, "", maxPerApp, now)
}

// ListOverflowByAppOwner returns tokens exceeding maxPerApp active releases for a given app+kind,
// optionally restricted to a specific ownerID so non-admin uploaders cannot evict other principals' releases.
func (s *Store) ListOverflowByAppOwner(ctx context.Context, appSlug string, kind model.Kind, ownerID string, maxPerApp int, now time.Time) ([]string, error) {
	if maxPerApp <= 0 {
		return nil, nil
	}
	query := `
SELECT token FROM releases
WHERE app_slug = ? AND kind = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
`
	args := []any{appSlug, string(kind), now.UTC().Unix()}
	if ownerID != "" {
		query += " AND owner_id = ?"
		args = append(args, ownerID)
	}
	query += `
ORDER BY created_at DESC, rowid DESC
LIMIT -1 OFFSET ?
`
	args = append(args, maxPerApp)

	rows, err := s.db.QueryContext(ctx, query, args...)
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

// Stats returns aggregate metrics across releases and release groups.
func (s *Store) Stats(ctx context.Context, now time.Time) (Stats, error) {
	var st Stats
	nowUnix := now.UTC().Unix()
	err := s.db.QueryRowContext(ctx, `
SELECT
	COUNT(*),
	COALESCE(SUM(CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN 1 ELSE 0 END), 0),
	COUNT(DISTINCT app_slug),
	COUNT(DISTINCT CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN app_slug END),
	COALESCE(SUM(CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN file_size ELSE 0 END), 0),
	COALESCE(SUM(download_count), 0)
FROM releases
`, nowUnix, nowUnix, nowUnix).Scan(
		&st.TotalReleases, &st.ActiveReleases, &st.TotalApps, &st.ActiveApps, &st.TotalBytes, &st.TotalDownloads,
	)
	if err != nil {
		return st, err
	}
	st.ClosedReleases = st.TotalReleases - st.ActiveReleases

	var totalGroups int64
	if err := s.db.QueryRowContext(ctx, `
SELECT
	COUNT(*),
	COALESCE(SUM(CASE WHEN revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) THEN 1 ELSE 0 END), 0)
FROM release_groups
`, nowUnix).Scan(&totalGroups, &st.ActiveGroups); err != nil {
		return st, err
	}
	st.ClosedGroups = totalGroups - st.ActiveGroups
	return st, nil
}

// ListAppSummaries returns per-app active/closed counts, disk usage, and platforms.
func (s *Store) ListAppSummaries(ctx context.Context, now time.Time) ([]AppSummary, error) {
	nowUnix := now.UTC().Unix()
	const q = `
SELECT
	r.app_slug,
	COALESCE((
		SELECT r2.app_name FROM releases r2
		WHERE r2.app_slug = r.app_slug
		ORDER BY r2.created_at DESC, r2.rowid DESC LIMIT 1
	), r.app_slug) AS app_name,
	COALESCE(SUM(CASE WHEN r.revoked_at IS NULL AND (r.expires_at IS NULL OR r.expires_at > ?) THEN 1 ELSE 0 END), 0) AS active_count,
	COALESCE(SUM(CASE WHEN r.revoked_at IS NOT NULL OR (r.expires_at IS NOT NULL AND r.expires_at <= ?) THEN 1 ELSE 0 END), 0) AS closed_count,
	COALESCE(SUM(CASE WHEN r.revoked_at IS NULL AND (r.expires_at IS NULL OR r.expires_at > ?) THEN r.file_size ELSE 0 END), 0) AS active_bytes,
	COALESCE(SUM(r.download_count), 0) AS total_downloads,
	MAX(r.created_at) AS latest_created,
	COALESCE(GROUP_CONCAT(DISTINCT CASE WHEN r.revoked_at IS NULL AND (r.expires_at IS NULL OR r.expires_at > ?) THEN r.kind END), '') AS active_kinds
FROM releases r
GROUP BY r.app_slug
ORDER BY active_count DESC, active_bytes DESC, latest_created DESC
`
	rows, err := s.db.QueryContext(ctx, q, nowUnix, nowUnix, nowUnix, nowUnix)
	if err != nil {
		return nil, fmt.Errorf("list app summaries: %w", err)
	}
	defer rows.Close()

	var out []AppSummary
	for rows.Next() {
		var (
			item          AppSummary
			latestUnix    int64
			activeKindCSV string
		)
		if err := rows.Scan(
			&item.AppSlug, &item.AppName, &item.ActiveCount, &item.ClosedCount,
			&item.ActiveBytes, &item.TotalDownloads, &latestUnix, &activeKindCSV,
		); err != nil {
			return nil, err
		}
		item.LatestCreated = time.Unix(latestUnix, 0).UTC()
		if activeKindCSV != "" {
			for _, part := range strings.Split(activeKindCSV, ",") {
				if k := strings.TrimSpace(part); k != "" {
					item.ActiveKinds = append(item.ActiveKinds, k)
				}
			}
			sortKinds(item.ActiveKinds)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListOldActiveByRetention returns active release tokens older than the newest keepLatest
// per (app_slug, kind). If appSlug is non-empty, restricts to that app.
func (s *Store) ListOldActiveByRetention(ctx context.Context, appSlug string, keepLatest int, now time.Time) ([]string, error) {
	if keepLatest < 0 {
		return nil, nil
	}
	query := `
WITH ranked AS (
	SELECT token,
	       ROW_NUMBER() OVER (PARTITION BY app_slug, kind ORDER BY created_at DESC, rowid DESC) AS rn
	FROM releases
	WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
`
	args := []any{now.UTC().Unix()}
	if appSlug != "" {
		query += " AND app_slug = ?"
		args = append(args, appSlug)
	}
	query += `
)
SELECT token FROM ranked
WHERE rn > ?
ORDER BY rn ASC
`
	args = append(args, keepLatest)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list retention prune targets: %w", err)
	}
	defer rows.Close()
	var tokens []string
	for rows.Next() {
		var tok string
		if err := rows.Scan(&tok); err != nil {
			return nil, err
		}
		tokens = append(tokens, tok)
	}
	return tokens, rows.Err()
}

// ListActiveTokenSet returns a map of all currently active release tokens for fast disk auditing.
func (s *Store) ListActiveTokenSet(ctx context.Context, now time.Time) (map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT token FROM releases WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
		now.UTC().Unix(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	set := make(map[string]struct{})
	for rows.Next() {
		var tok string
		if err := rows.Scan(&tok); err != nil {
			return nil, err
		}
		set[tok] = struct{}{}
	}
	return set, rows.Err()
}

// PurgeClosed permanently removes expired or revoked records from releases and release_groups.
func (s *Store) PurgeClosed(ctx context.Context, now time.Time) (deletedReleases int64, deletedGroups int64, err error) {
	return s.purgeClosed(ctx, now, false)
}

// PurgeClosedCleaned permanently removes expired or revoked records whose artifact files
// have already been deleted (file_size = 0), keeping pending-cleanup rows visible for GC retries.
func (s *Store) PurgeClosedCleaned(ctx context.Context, now time.Time) (deletedReleases int64, deletedGroups int64, err error) {
	return s.purgeClosed(ctx, now, true)
}

func (s *Store) purgeClosed(ctx context.Context, now time.Time, onlyCleaned bool) (deletedReleases int64, deletedGroups int64, err error) {
	nowUnix := now.UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	relQuery := `DELETE FROM releases WHERE revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?)`
	if onlyCleaned {
		relQuery = `DELETE FROM releases WHERE (revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?)) AND file_size = 0`
	}
	resRel, err := tx.ExecContext(ctx, relQuery, nowUnix)
	if err != nil {
		return 0, 0, fmt.Errorf("purge closed releases: %w", err)
	}
	deletedReleases, _ = resRel.RowsAffected()

	resGrp, err := tx.ExecContext(ctx,
		`DELETE FROM release_groups WHERE revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?)`,
		nowUnix,
	)
	if err != nil {
		return 0, 0, fmt.Errorf("purge closed groups: %w", err)
	}
	deletedGroups, _ = resGrp.RowsAffected()

	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return deletedReleases, deletedGroups, nil
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func sortKinds(kinds []string) {
	order := map[string]int{
		string(model.KindWeb):           1,
		string(model.KindAndroid):       2,
		string(model.KindIOSAdHoc):      3,
		string(model.KindIOSTestFlight): 4,
		string(model.KindIOSTrollStore): 5,
	}
	sort.Slice(kinds, func(i, j int) bool {
		oi, okI := order[kinds[i]]
		oj, okJ := order[kinds[j]]
		if okI && okJ && oi != oj {
			return oi < oj
		}
		return kinds[i] < kinds[j]
	})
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
		&r.Token, &r.OwnerID, &r.AppSlug, &r.AppName, &kindStr, &r.Version, &r.BuildNumber,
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
	token, owner_id, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	if _, err := s.db.ExecContext(ctx, q,
		g.Token, g.OwnerID, g.AppSlug, g.AppName, g.Version, g.Notes, string(tokensJSON),
		g.CreatedAt.UTC().Unix(), expiresAt, revokedAt,
	); err != nil {
		return fmt.Errorf("insert release group: %w", err)
	}
	return nil
}

// GetGroup fetches a release group by token.
func (s *Store) GetGroup(ctx context.Context, token string) (*model.ReleaseGroup, error) {
	const q = `
SELECT token, owner_id, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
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
	return s.ListGroupsAt(ctx, appSlug, "", includeClosed, limit, time.Now().UTC())
}

// ListGroupsAt returns release groups filtered by app, optional keyword, and explicit reference time.
func (s *Store) ListGroupsAt(ctx context.Context, appSlug, keyword string, includeClosed bool, limit int, now time.Time) ([]*model.ReleaseGroup, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	query := `
SELECT token, owner_id, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
FROM release_groups
WHERE 1=1
`
	var args []any
	if appSlug != "" {
		query += " AND app_slug = ?"
		args = append(args, appSlug)
	}
	if q := strings.TrimSpace(keyword); q != "" {
		pat := "%" + escapeLike(strings.ToLower(q)) + "%"
		query += ` AND (
			LOWER(app_slug) LIKE ? ESCAPE '\' OR
			LOWER(app_name) LIKE ? ESCAPE '\' OR
			LOWER(token) LIKE ? ESCAPE '\' OR
			LOWER(version) LIKE ? ESCAPE '\' OR
			LOWER(notes) LIKE ? ESCAPE '\'
		)`
		for i := 0; i < 5; i++ {
			args = append(args, pat)
		}
	}
	if !includeClosed {
		query += " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
		args = append(args, now.UTC().Unix())
	}
	query += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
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
SELECT token, owner_id, app_slug, app_name, version, notes, release_tokens_json, created_at, expires_at, revoked_at
FROM release_groups
WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND release_tokens_json LIKE ?
ORDER BY created_at DESC, rowid DESC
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
		&g.Token, &g.OwnerID, &g.AppSlug, &g.AppName, &g.Version, &g.Notes, &tokensJSON,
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
