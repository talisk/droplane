package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// AdminAccount represents the standalone local administrator credential and 2FA state.
type AdminAccount struct {
	Username       string
	PasswordHash   string
	TOTPSecret     string
	TOTPEnabled    bool
	LastTOTPStep   int64
	RecoveryHashes []string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// AdminSession represents a server-side authenticated admin session stored by SHA-256 hash.
type AdminSession struct {
	TokenHash   string
	CSRFToken   string
	Subject     string
	DisplayName string
	AuthMethod  string // "password", "password+2fa", "password+recovery", "oidc", "token"
	UserAgent   string
	RemoteIP    string
	CreatedAt   time.Time
	LastSeenAt  time.Time
	ExpiresAt   time.Time
}

// GetAdminAccount returns the standalone local admin account, or ErrNotFound if not configured.
func (s *Store) GetAdminAccount(ctx context.Context) (*AdminAccount, error) {
	const q = `
SELECT username, password_hash, totp_secret, totp_enabled, last_totp_step, recovery_hashes_json, created_at, updated_at
FROM admin_accounts
WHERE id = 1
`
	var (
		acc        AdminAccount
		totpInt    int
		recJSON    string
		createdAt  int64
		updatedAt  int64
	)
	err := s.db.QueryRowContext(ctx, q).Scan(
		&acc.Username, &acc.PasswordHash, &acc.TOTPSecret, &totpInt, &acc.LastTOTPStep,
		&recJSON, &createdAt, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	acc.TOTPEnabled = totpInt != 0
	acc.CreatedAt = time.Unix(createdAt, 0).UTC()
	acc.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	if recJSON != "" {
		_ = json.Unmarshal([]byte(recJSON), &acc.RecoveryHashes)
	}
	return &acc, nil
}

// UpsertAdminAccount creates or updates the local admin username and password hash,
// preserving existing TOTP 2FA configuration when updating an existing account.
func (s *Store) UpsertAdminAccount(ctx context.Context, username, passwordHash string, now time.Time) error {
	ts := now.UTC().Unix()
	const q = `
INSERT INTO admin_accounts (id, username, password_hash, created_at, updated_at)
VALUES (1, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	username = excluded.username,
	password_hash = excluded.password_hash,
	updated_at = excluded.updated_at
`
	_, err := s.db.ExecContext(ctx, q, username, passwordHash, ts, ts)
	if err != nil {
		return fmt.Errorf("upsert admin account: %w", err)
	}
	return nil
}

// EnableAdminTOTP saves a verified TOTP secret and hashed recovery codes on the local admin account.
func (s *Store) EnableAdminTOTP(ctx context.Context, secret string, lastStep int64, recoveryHashes []string, now time.Time) error {
	recJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE admin_accounts
SET totp_secret = ?, totp_enabled = 1, last_totp_step = ?, recovery_hashes_json = ?, updated_at = ?
WHERE id = 1
`, secret, lastStep, string(recJSON), now.UTC().Unix())
	if err != nil {
		return fmt.Errorf("enable admin totp: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DisableAdminTOTP disables TOTP 2FA and clears secret and recovery codes.
func (s *Store) DisableAdminTOTP(ctx context.Context, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
UPDATE admin_accounts
SET totp_secret = '', totp_enabled = 0, last_totp_step = 0, recovery_hashes_json = '[]', updated_at = ?
WHERE id = 1
`, now.UTC().Unix())
	if err != nil {
		return fmt.Errorf("disable admin totp: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateAdminTOTPStep records the latest accepted TOTP time-step for replay protection.
func (s *Store) UpdateAdminTOTPStep(ctx context.Context, step int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE admin_accounts
SET last_totp_step = CASE WHEN ? > last_totp_step THEN ? ELSE last_totp_step END, updated_at = ?
WHERE id = 1
`, step, step, now.UTC().Unix())
	return err
}

// UpdateAdminRecoveryHashes replaces the remaining hashed recovery codes.
func (s *Store) UpdateAdminRecoveryHashes(ctx context.Context, hashes []string, now time.Time) error {
	recJSON, err := json.Marshal(hashes)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
UPDATE admin_accounts
SET recovery_hashes_json = ?, updated_at = ?
WHERE id = 1
`, string(recJSON), now.UTC().Unix())
	return err
}

// GetAdminSetting reads a key from admin_settings.
func (s *Store) GetAdminSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM admin_settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

// SetAdminSetting writes a key/value pair into admin_settings.
func (s *Store) SetAdminSetting(ctx context.Context, key, value string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO admin_settings (key, value, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
`, key, value, now.UTC().Unix())
	return err
}

// CreateAdminSession persists a new server-side admin session.
func (s *Store) CreateAdminSession(ctx context.Context, sess *AdminSession) error {
	const q = `
INSERT INTO admin_sessions (
	token_hash, csrf_token, subject, display_name, auth_method, user_agent, remote_ip,
	created_at, last_seen_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	_, err := s.db.ExecContext(ctx, q,
		sess.TokenHash, sess.CSRFToken, sess.Subject, sess.DisplayName, sess.AuthMethod,
		sess.UserAgent, sess.RemoteIP,
		sess.CreatedAt.UTC().Unix(), sess.LastSeenAt.UTC().Unix(), sess.ExpiresAt.UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("create admin session: %w", err)
	}
	return nil
}

// GetAdminSession loads an active, non-expired admin session by its token hash.
func (s *Store) GetAdminSession(ctx context.Context, tokenHash string, now time.Time) (*AdminSession, error) {
	const q = `
SELECT token_hash, csrf_token, subject, display_name, auth_method, user_agent, remote_ip,
       created_at, last_seen_at, expires_at
FROM admin_sessions
WHERE token_hash = ? AND expires_at > ?
`
	sess, err := scanAdminSession(s.db.QueryRowContext(ctx, q, tokenHash, now.UTC().Unix()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return sess, err
}

// TouchAdminSession refreshes last_seen_at for an active session.
func (s *Store) TouchAdminSession(ctx context.Context, tokenHash string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE admin_sessions SET last_seen_at = ? WHERE token_hash = ?`,
		now.UTC().Unix(), tokenHash,
	)
	return err
}

// ListAdminSessions returns all currently active sessions ordered newest first.
func (s *Store) ListAdminSessions(ctx context.Context, now time.Time) ([]*AdminSession, error) {
	const q = `
SELECT token_hash, csrf_token, subject, display_name, auth_method, user_agent, remote_ip,
       created_at, last_seen_at, expires_at
FROM admin_sessions
WHERE expires_at > ?
ORDER BY last_seen_at DESC, created_at DESC
LIMIT 100
`
	rows, err := s.db.QueryContext(ctx, q, now.UTC().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AdminSession
	for rows.Next() {
		sess, err := scanAdminSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// DeleteAdminSession revokes a single session by token hash.
func (s *Store) DeleteAdminSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// DeleteOtherAdminSessions revokes every session except keepTokenHash.
func (s *Store) DeleteOtherAdminSessions(ctx context.Context, keepTokenHash string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash != ?`, keepTokenHash)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// DeleteAllAdminSessions revokes all active admin sessions.
func (s *Store) DeleteAllAdminSessions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// PurgeExpiredAdminSessions cleans expired session rows from SQLite.
func (s *Store) PurgeExpiredAdminSessions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func scanAdminSession(s scanner) (*AdminSession, error) {
	var (
		sess       AdminSession
		createdAt  int64
		lastSeenAt int64
		expiresAt  int64
	)
	err := s.Scan(
		&sess.TokenHash, &sess.CSRFToken, &sess.Subject, &sess.DisplayName, &sess.AuthMethod,
		&sess.UserAgent, &sess.RemoteIP, &createdAt, &lastSeenAt, &expiresAt,
	)
	if err != nil {
		return nil, err
	}
	sess.CreatedAt = time.Unix(createdAt, 0).UTC()
	sess.LastSeenAt = time.Unix(lastSeenAt, 0).UTC()
	sess.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	return &sess, nil
}
