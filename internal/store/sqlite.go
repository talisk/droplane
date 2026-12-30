package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/talisk/droplane/internal/model"
)

// ErrNotFound is returned when a requested record does not exist.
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
	db      *sql.DB // single writer, auth and maintenance operations
	readers *sql.DB // short release and group lookups on independent WAL snapshots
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
	path, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	file := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	dsn := file.String() + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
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
	// WAL mode persists in the file. Do not change an unsupported database's
	// journal mode before its schema version has been checked.
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable SQLite WAL: %w", err)
	}
	// Restrict SQLite database and sidecar files to owner-only permissions.
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !os.IsNotExist(err) {
			_ = db.Close()
			return nil, fmt.Errorf("chmod %s: %w", filepath.Base(p), err)
		}
	}
	// Serve preview assets and landing pages without waiting for the writer.
	// Keep the pool small on low-memory hosts. Never route credential checks
	// or read-modify-write transactions through these connections.
	readers, err := sql.Open("sqlite", dsn+"&mode=ro&_pragma=query_only(ON)")
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open SQLite readers: %w", err)
	}
	readers.SetMaxOpenConns(2)
	readers.SetMaxIdleConns(2)
	if err := readers.Ping(); err != nil {
		_ = readers.Close()
		_ = db.Close()
		return nil, fmt.Errorf("initialize SQLite readers: %w", err)
	}
	s.readers = readers
	return s, nil
}

// Close releases the read pool before closing the WAL writer.
func (s *Store) Close() error {
	return errors.Join(s.readers.Close(), s.db.Close())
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
	row := s.readers.QueryRowContext(ctx, q, token)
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

// ExistingReleaseTokens returns the subset of tokens that have a database row,
// including revoked and expired releases still awaiting cleanup. A failed lookup
// never returns a partial set that GC could mistake for a list of orphans.
func (s *Store) ExistingReleaseTokens(ctx context.Context, tokens []string) (map[string]struct{}, error) {
	const batchSize = 500
	found := make(map[string]struct{}, len(tokens))
	for len(tokens) != 0 {
		n := min(batchSize, len(tokens))
		args := make([]any, n)
		for i, token := range tokens[:n] {
			args[i] = token
		}
		query := "SELECT token FROM releases WHERE token IN (?" + strings.Repeat(",?", n-1) + ")"
		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var token string
			if err := rows.Scan(&token); err != nil {
				rows.Close()
				return nil, err
			}
			found[token] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		tokens = tokens[n:]
	}
	return found, nil
}

// ListPurgeCandidates returns expired or revoked release tokens.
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
	g, err := scanGroup(s.readers.QueryRowContext(ctx, q, token))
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
SELECT g.token, g.owner_id, g.app_slug, g.app_name, g.version, g.notes, g.release_tokens_json, g.created_at, g.expires_at, g.revoked_at
FROM release_group_members AS m
JOIN release_groups AS g ON g.token = m.group_token
WHERE m.release_token = ? AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?)
ORDER BY g.created_at DESC, g.rowid DESC
LIMIT 1
`
	g, err := scanGroup(s.readers.QueryRowContext(ctx, q, releaseToken, now.UTC().Unix()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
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
		if err := json.Unmarshal([]byte(tokensJSON), &g.ReleaseTokens); err != nil {
			return nil, fmt.Errorf("decode release group members: %w", err)
		}
	}
	return &g, nil
}
