package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrChallengeInvalid indicates a missing, expired, consumed, or stale 2FA challenge/account state.
	ErrChallengeInvalid = errors.New("2fa challenge invalid or expired")
	// ErrChallengeLocked indicates a 2FA challenge exceeded its maximum failed verification attempts.
	ErrChallengeLocked = errors.New("2fa challenge locked after too many failed attempts")
	// ErrInvalidCode indicates an invalid or already-consumed TOTP/recovery code.
	ErrInvalidCode = errors.New("invalid or already-used 2fa code")
	// ErrConflict indicates a concurrent state modification or revoked caller session invalidated the mutation.
	ErrConflict = errors.New("concurrent account state conflict")
)

// AdminAccount represents the standalone local administrator credential and 2FA state.
type AdminAccount struct {
	Username          string
	PasswordHash      string
	TOTPSecret        string
	TOTPEnabled       bool
	LastTOTPStep      int64
	RecoveryHashes    []string
	CredentialVersion int64
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// AdminSession represents a server-side authenticated admin session stored by SHA-256 hash.
type AdminSession struct {
	TokenHash         string
	CSRFToken         string
	Subject           string
	DisplayName       string
	AuthMethod        string // "password", "password+2fa", "password+recovery", "oidc", "token"
	CredentialVersion int64
	PolicyHash        string // binds OIDC or token sessions to the active login policy
	UserAgent         string
	RemoteIP          string
	CreatedAt         time.Time
	LastSeenAt        time.Time
	ExpiresAt         time.Time
}

// Admin2FAChallenge represents a single-use server-tracked second-factor login challenge.
type Admin2FAChallenge struct {
	ChallengeID       string
	Username          string
	CredentialVersion int64
	FailedAttempts    int
	ExpiresAt         time.Time
	ConsumedAt        *time.Time
}

// GetAdminAccount returns the standalone local admin account, or ErrNotFound if not configured.
func (s *Store) GetAdminAccount(ctx context.Context) (*AdminAccount, error) {
	return getAdminAccountQuery(ctx, s.db)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func getAdminAccountQuery(ctx context.Context, q queryRower) (*AdminAccount, error) {
	const sqlQuery = `
SELECT username, password_hash, totp_secret, totp_enabled, last_totp_step,
       recovery_hashes_json, credential_version, created_at, updated_at
FROM admin_accounts
WHERE id = 1
`
	var (
		acc       AdminAccount
		totpInt   int
		recJSON   string
		createdAt int64
		updatedAt int64
	)
	err := q.QueryRowContext(ctx, sqlQuery).Scan(
		&acc.Username, &acc.PasswordHash, &acc.TOTPSecret, &totpInt, &acc.LastTOTPStep,
		&recJSON, &acc.CredentialVersion, &createdAt, &updatedAt,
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
// preserving existing TOTP 2FA configuration and incrementing credential_version.
func (s *Store) UpsertAdminAccount(ctx context.Context, username, passwordHash string, now time.Time) error {
	ts := now.UTC().Unix()
	const q = `
INSERT INTO admin_accounts (id, username, password_hash, credential_version, created_at, updated_at)
VALUES (1, ?, ?, 1, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	username = excluded.username,
	password_hash = excluded.password_hash,
	credential_version = admin_accounts.credential_version + 1,
	updated_at = excluded.updated_at
`
	_, err := s.db.ExecContext(ctx, q, username, passwordHash, ts, ts)
	if err != nil {
		return fmt.Errorf("upsert admin account: %w", err)
	}
	return nil
}

// verifyActiveCallerSessionTx verifies inside the active SQLite transaction that callerTokenHash
// still exists, has not expired, and (for password-family sessions) matches expectedCredVer.
func verifyActiveCallerSessionTx(ctx context.Context, tx *sql.Tx, callerTokenHash string, expectedCredVer int64, nowUnix int64) error {
	if callerTokenHash == "" {
		return ErrConflict
	}
	var (
		authMethod string
		sessCV     int64
		expiresAt  int64
	)
	err := tx.QueryRowContext(ctx, `
SELECT auth_method, credential_version, expires_at
FROM admin_sessions
WHERE token_hash = ?
`, callerTokenHash).Scan(&authMethod, &sessCV, &expiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		return err
	}
	if expiresAt <= nowUnix {
		return ErrConflict
	}
	if strings.HasPrefix(authMethod, "password") && expectedCredVer > 0 && sessCV != expectedCredVer {
		return ErrConflict
	}
	return nil
}

// UpsertAdminAccountAndRevokeSessions atomically updates the local admin account, invalidates
// pending 2FA challenges, and revokes all sessions. Intended for offline CLI recovery flows.
func (s *Store) UpsertAdminAccountAndRevokeSessions(ctx context.Context, username, passwordHash, keepTokenHash string, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now.UTC().Unix()
	const upsertQ = `
INSERT INTO admin_accounts (id, username, password_hash, credential_version, created_at, updated_at)
VALUES (1, ?, ?, 1, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	username = excluded.username,
	password_hash = excluded.password_hash,
	credential_version = admin_accounts.credential_version + 1,
	updated_at = excluded.updated_at
`
	if _, err := tx.ExecContext(ctx, upsertQ, username, passwordHash, ts, ts); err != nil {
		return 0, fmt.Errorf("upsert admin account: %w", err)
	}
	var newCredVer int64
	if err := tx.QueryRowContext(ctx, `SELECT credential_version FROM admin_accounts WHERE id = 1`).Scan(&newCredVer); err != nil {
		return 0, fmt.Errorf("read credential version: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `UPDATE admin_2fa_challenges SET consumed_at = ? WHERE consumed_at IS NULL`, ts); err != nil {
		return 0, fmt.Errorf("invalidate pending 2fa challenges: %w", err)
	}

	var res sql.Result
	if keepTokenHash != "" {
		res, err = tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash != ?`, keepTokenHash)
		if err != nil {
			return 0, fmt.Errorf("revoke other sessions: %w", err)
		}
		updRes, err := tx.ExecContext(ctx, `UPDATE admin_sessions SET credential_version = ? WHERE token_hash = ? AND expires_at > ?`, newCredVer, keepTokenHash, ts)
		if err != nil {
			return 0, fmt.Errorf("update current session credential version: %w", err)
		}
		if n, _ := updRes.RowsAffected(); n != 1 {
			return 0, ErrConflict
		}
	} else {
		res, err = tx.ExecContext(ctx, `DELETE FROM admin_sessions`)
		if err != nil {
			return 0, fmt.Errorf("revoke all sessions: %w", err)
		}
	}
	revoked, _ := res.RowsAffected()

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit account update: %w", err)
	}
	return revoked, nil
}

// UpdateAdminAccountBySessionAtomic atomically verifies inside one transaction that the initiating
// online session is still active (not revoked concurrently) and matches expectedCredVer, updates
// the local admin account with optimistic concurrency control, keeps ONLY the initiating session
// alive (requiring RowsAffected == 1), and revokes all other sessions and pending 2FA challenges.
func (s *Store) UpdateAdminAccountBySessionAtomic(
	ctx context.Context,
	callerTokenHash string,
	expectExisting bool,
	expectedCredVer int64,
	username, passwordHash string,
	now time.Time,
) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now.UTC().Unix()
	if err := verifyActiveCallerSessionTx(ctx, tx, callerTokenHash, expectedCredVer, ts); err != nil {
		return 0, err
	}

	var newCredVer int64
	if expectExisting {
		res, err := tx.ExecContext(ctx, `
UPDATE admin_accounts
SET username = ?, password_hash = ?, credential_version = credential_version + 1, updated_at = ?
WHERE id = 1 AND credential_version = ?
`, username, passwordHash, ts, expectedCredVer)
		if err != nil {
			return 0, fmt.Errorf("update admin account: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return 0, ErrConflict
		}
		newCredVer = expectedCredVer + 1
	} else {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO admin_accounts (id, username, password_hash, credential_version, created_at, updated_at)
VALUES (1, ?, ?, 1, ?, ?)
`, username, passwordHash, ts, ts); err != nil {
			return 0, ErrConflict
		}
		newCredVer = 1
	}

	if _, err := tx.ExecContext(ctx, `UPDATE admin_2fa_challenges SET consumed_at = ? WHERE consumed_at IS NULL`, ts); err != nil {
		return 0, fmt.Errorf("invalidate pending 2fa challenges: %w", err)
	}

	delRes, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash != ?`, callerTokenHash)
	if err != nil {
		return 0, fmt.Errorf("revoke other sessions: %w", err)
	}
	updRes, err := tx.ExecContext(ctx, `UPDATE admin_sessions SET credential_version = ? WHERE token_hash = ? AND expires_at > ?`, newCredVer, callerTokenHash, ts)
	if err != nil {
		return 0, fmt.Errorf("update current session credential version: %w", err)
	}
	if n, _ := updRes.RowsAffected(); n != 1 {
		return 0, ErrConflict
	}
	revoked, _ := delRes.RowsAffected()

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit account update: %w", err)
	}
	return revoked, nil
}

// EnableAdminTOTP saves a verified TOTP secret and hashed recovery codes on the local admin account.
func (s *Store) EnableAdminTOTP(ctx context.Context, secret string, lastStep int64, recoveryHashes []string, now time.Time) error {
	recJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE admin_accounts
SET totp_secret = ?, totp_enabled = 1, last_totp_step = ?, recovery_hashes_json = ?,
    credential_version = credential_version + 1, updated_at = ?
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

// EnableAdminTOTPAtomic atomically verifies the account username, credential version, and current
// disabled state before enabling TOTP and revoking all other sessions in one transaction.
func (s *Store) EnableAdminTOTPAtomic(ctx context.Context, expectedUsername string, expectedCredVer int64, secret string, lastStep int64, recoveryHashes []string, keepTokenHash string, now time.Time) (int64, error) {
	recJSON, err := json.Marshal(recoveryHashes)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now.UTC().Unix()
	if err := verifyActiveCallerSessionTx(ctx, tx, keepTokenHash, expectedCredVer, ts); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `
UPDATE admin_accounts
SET totp_secret = ?, totp_enabled = 1, last_totp_step = ?, recovery_hashes_json = ?,
    credential_version = credential_version + 1, updated_at = ?
WHERE id = 1 AND username = ? AND credential_version = ? AND totp_enabled = 0
`, secret, lastStep, string(recJSON), ts, expectedUsername, expectedCredVer)
	if err != nil {
		return 0, fmt.Errorf("enable admin totp: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, ErrConflict
	}

	if _, err := tx.ExecContext(ctx, `UPDATE admin_2fa_challenges SET consumed_at = ? WHERE consumed_at IS NULL`, ts); err != nil {
		return 0, fmt.Errorf("invalidate pending 2fa challenges: %w", err)
	}
	delRes, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash != ?`, keepTokenHash)
	if err != nil {
		return 0, fmt.Errorf("revoke other sessions: %w", err)
	}
	revoked, _ := delRes.RowsAffected()
	updRes, err := tx.ExecContext(ctx, `UPDATE admin_sessions SET credential_version = ? WHERE token_hash = ? AND expires_at > ?`, expectedCredVer+1, keepTokenHash, ts)
	if err != nil {
		return 0, fmt.Errorf("update current session credential version: %w", err)
	}
	if n, _ := updRes.RowsAffected(); n != 1 {
		return 0, ErrConflict
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit enable totp: %w", err)
	}
	return revoked, nil
}

// MigrateAdminTOTPSecret updates a stored TOTP secret (e.g. re-encrypting legacy plaintext at rest).
func (s *Store) MigrateAdminTOTPSecret(ctx context.Context, sealedSecret string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE admin_accounts SET totp_secret = ?, updated_at = ? WHERE id = 1`, sealedSecret, now.UTC().Unix())
	return err
}

// DisableAdminTOTP disables TOTP 2FA and clears secret and recovery codes.
func (s *Store) DisableAdminTOTP(ctx context.Context, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
UPDATE admin_accounts
SET totp_secret = '', totp_enabled = 0, last_totp_step = 0, recovery_hashes_json = '[]',
    credential_version = credential_version + 1, updated_at = ?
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

// DisableAdminTOTPAndRevokeSessions atomically disables TOTP 2FA and revokes all active sessions.
func (s *Store) DisableAdminTOTPAndRevokeSessions(ctx context.Context, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now.UTC().Unix()
	res, err := tx.ExecContext(ctx, `
UPDATE admin_accounts
SET totp_secret = '', totp_enabled = 0, last_totp_step = 0, recovery_hashes_json = '[]',
    credential_version = credential_version + 1, updated_at = ?
WHERE id = 1
`, ts)
	if err != nil {
		return 0, fmt.Errorf("disable admin totp: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admin_2fa_challenges SET consumed_at = ? WHERE consumed_at IS NULL`, ts); err != nil {
		return 0, fmt.Errorf("invalidate pending 2fa challenges: %w", err)
	}
	delRes, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions`)
	if err != nil {
		return 0, fmt.Errorf("revoke all sessions: %w", err)
	}
	revoked, _ := delRes.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit disable totp: %w", err)
	}
	return revoked, nil
}

// DisableAdminTOTPWithVerifyAtomic verifies the initiating online session is still active,
// checks a live TOTP or recovery code, and disables TOTP atomically inside one transaction.
func (s *Store) DisableAdminTOTPWithVerifyAtomic(ctx context.Context, keepTokenHash string, now time.Time, verify func(acc *AdminAccount) bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now.UTC().Unix()
	acc, err := getAdminAccountQuery(ctx, tx)
	if err != nil {
		return err
	}
	if !acc.TOTPEnabled {
		return ErrNotFound
	}
	if err := verifyActiveCallerSessionTx(ctx, tx, keepTokenHash, acc.CredentialVersion, ts); err != nil {
		return err
	}
	if !verify(acc) {
		return ErrInvalidCode
	}
	res, err := tx.ExecContext(ctx, `
UPDATE admin_accounts
SET totp_secret = '', totp_enabled = 0, last_totp_step = 0, recovery_hashes_json = '[]',
    credential_version = credential_version + 1, updated_at = ?
WHERE id = 1 AND totp_enabled = 1 AND credential_version = ?
`, ts, acc.CredentialVersion)
	if err != nil {
		return fmt.Errorf("disable admin totp: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `UPDATE admin_2fa_challenges SET consumed_at = ? WHERE consumed_at IS NULL`, ts); err != nil {
		return fmt.Errorf("invalidate pending 2fa challenges: %w", err)
	}
	updRes, err := tx.ExecContext(ctx, `UPDATE admin_sessions SET credential_version = ? WHERE token_hash = ? AND expires_at > ?`, acc.CredentialVersion+1, keepTokenHash, ts)
	if err != nil {
		return fmt.Errorf("update current session credential version: %w", err)
	}
	if n, _ := updRes.RowsAffected(); n != 1 {
		return ErrConflict
	}
	return tx.Commit()
}

// RegenerateAdminRecoveryAtomic atomically verifies the initiating session, verifies and consumes
// a TOTP step, and replaces recovery codes inside one transaction.
func (s *Store) RegenerateAdminRecoveryAtomic(ctx context.Context, callerTokenHash string, newHashes []string, now time.Time, verifyTOTP func(acc *AdminAccount) (int64, bool)) error {
	recJSON, err := json.Marshal(newHashes)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now.UTC().Unix()
	acc, err := getAdminAccountQuery(ctx, tx)
	if err != nil {
		return err
	}
	if !acc.TOTPEnabled {
		return ErrNotFound
	}
	if err := verifyActiveCallerSessionTx(ctx, tx, callerTokenHash, acc.CredentialVersion, ts); err != nil {
		return err
	}
	step, ok := verifyTOTP(acc)
	if !ok {
		return ErrInvalidCode
	}
	res, err := tx.ExecContext(ctx, `
UPDATE admin_accounts
SET last_totp_step = ?, recovery_hashes_json = ?, updated_at = ?
WHERE id = 1 AND totp_enabled = 1 AND last_totp_step < ? AND credential_version = ?
`, step, string(recJSON), ts, step, acc.CredentialVersion)
	if err != nil {
		return fmt.Errorf("regenerate recovery codes: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrInvalidCode
	}
	return tx.Commit()
}

// CreateAdmin2FAChallenge stores a new single-use server-side 2FA challenge.
func (s *Store) CreateAdmin2FAChallenge(ctx context.Context, ch *Admin2FAChallenge) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO admin_2fa_challenges (challenge_id, username, credential_version, expires_at, consumed_at)
VALUES (?, ?, ?, ?, NULL)
`, ch.ChallengeID, ch.Username, ch.CredentialVersion, ch.ExpiresAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("create 2fa challenge: %w", err)
	}
	return nil
}

// GetActiveAdmin2FAChallenge returns an unconsumed, unexpired 2FA challenge by ID.
func (s *Store) GetActiveAdmin2FAChallenge(ctx context.Context, challengeID string, now time.Time) (*Admin2FAChallenge, error) {
	var (
		ch        Admin2FAChallenge
		expiresAt int64
	)
	err := s.db.QueryRowContext(ctx, `
SELECT challenge_id, username, credential_version, expires_at
FROM admin_2fa_challenges
WHERE challenge_id = ? AND consumed_at IS NULL AND expires_at > ?
`, challengeID, now.UTC().Unix()).Scan(&ch.ChallengeID, &ch.Username, &ch.CredentialVersion, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChallengeInvalid
	}
	if err != nil {
		return nil, err
	}
	ch.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	return &ch, nil
}

// InvalidateAdmin2FAChallenge marks a challenge consumed so it cannot be retried.
func (s *Store) InvalidateAdmin2FAChallenge(ctx context.Context, challengeID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
UPDATE admin_2fa_challenges SET consumed_at = ? WHERE challenge_id = ? AND consumed_at IS NULL
`, now.UTC().Unix(), challengeID)
	return err
}

// ConsumeAdmin2FAAndCreateSession atomically verifies an unconsumed 2FA challenge, tracks
// failed attempt counts inside the database (auto-locking at maxAttempts with no race window),
// consumes either a TOTP time-step or one-time recovery code, marks the challenge consumed,
// and persists the newly issued admin session inside a single SQLite transaction.
func (s *Store) ConsumeAdmin2FAAndCreateSession(
	ctx context.Context,
	challengeID, expectedUser string,
	expectedCredVer int64,
	maxAttempts int,
	now time.Time,
	verify func(acc *AdminAccount) (authMethod string, newTOTPStep int64, newRecoveryHashes []string, ok bool),
	sess *AdminSession,
) (string, error) {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	nowUnix := now.UTC().Unix()
	var (
		chUser     string
		chCredVer  int64
		chFailures int
		chExp      int64
		chCons     sql.NullInt64
	)
	err = tx.QueryRowContext(ctx, `
SELECT username, credential_version, failed_attempts, expires_at, consumed_at
FROM admin_2fa_challenges
WHERE challenge_id = ?
`, challengeID).Scan(&chUser, &chCredVer, &chFailures, &chExp, &chCons)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrChallengeInvalid
		}
		return "", err
	}
	if chCons.Valid || chExp <= nowUnix || chUser != expectedUser || chCredVer != expectedCredVer {
		return "", ErrChallengeInvalid
	}
	if chFailures >= maxAttempts {
		return "", ErrChallengeLocked
	}

	acc, err := getAdminAccountQuery(ctx, tx)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", ErrChallengeInvalid
		}
		return "", err
	}
	if !acc.TOTPEnabled || acc.Username != expectedUser || acc.CredentialVersion != expectedCredVer {
		return "", ErrChallengeInvalid
	}

	oldRecJSON, err := json.Marshal(acc.RecoveryHashes)
	if err != nil {
		return "", err
	}

	recordChallengeFailure := func() (string, error) {
		newFails := chFailures + 1
		if newFails >= maxAttempts {
			if _, updErr := tx.ExecContext(ctx, `
UPDATE admin_2fa_challenges
SET failed_attempts = ?, consumed_at = ?
WHERE challenge_id = ? AND consumed_at IS NULL
`, newFails, nowUnix, challengeID); updErr != nil {
				return "", fmt.Errorf("lock 2fa challenge: %w", updErr)
			}
			if commitErr := tx.Commit(); commitErr != nil {
				return "", fmt.Errorf("commit 2fa lock: %w", commitErr)
			}
			return "", ErrChallengeLocked
		}
		if _, updErr := tx.ExecContext(ctx, `
UPDATE admin_2fa_challenges
SET failed_attempts = ?
WHERE challenge_id = ? AND consumed_at IS NULL
`, newFails, challengeID); updErr != nil {
			return "", fmt.Errorf("record 2fa failure: %w", updErr)
		}
		if commitErr := tx.Commit(); commitErr != nil {
			return "", fmt.Errorf("commit 2fa failure: %w", commitErr)
		}
		return "", ErrInvalidCode
	}

	authMethod, newStep, newRecovery, ok := verify(acc)
	if !ok || authMethod == "" {
		return recordChallengeFailure()
	}

	switch authMethod {
	case "password+2fa":
		res, err := tx.ExecContext(ctx, `
UPDATE admin_accounts
SET last_totp_step = ?, updated_at = ?
WHERE id = 1 AND totp_enabled = 1 AND last_totp_step < ? AND credential_version = ?
`, newStep, nowUnix, newStep, expectedCredVer)
		if err != nil {
			return "", fmt.Errorf("consume totp step: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return recordChallengeFailure()
		}
	case "password+recovery":
		newRecJSON, err := json.Marshal(newRecovery)
		if err != nil {
			return "", err
		}
		res, err := tx.ExecContext(ctx, `
UPDATE admin_accounts
SET recovery_hashes_json = ?, updated_at = ?
WHERE id = 1 AND totp_enabled = 1 AND recovery_hashes_json = ? AND credential_version = ?
`, string(newRecJSON), nowUnix, string(oldRecJSON), expectedCredVer)
		if err != nil {
			return "", fmt.Errorf("consume recovery code: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return recordChallengeFailure()
		}
	default:
		return recordChallengeFailure()
	}

	chRes, err := tx.ExecContext(ctx, `
UPDATE admin_2fa_challenges
SET consumed_at = ?
WHERE challenge_id = ? AND consumed_at IS NULL AND expires_at > ? AND failed_attempts < ?
`, nowUnix, challengeID, nowUnix, maxAttempts)
	if err != nil {
		return "", fmt.Errorf("consume 2fa challenge: %w", err)
	}
	if n, _ := chRes.RowsAffected(); n != 1 {
		return "", ErrChallengeInvalid
	}

	sess.AuthMethod = authMethod
	sess.CredentialVersion = acc.CredentialVersion
	const insertSess = `
INSERT INTO admin_sessions (
	token_hash, csrf_token, subject, display_name, auth_method, credential_version, policy_hash,
	user_agent, remote_ip, created_at, last_seen_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	if _, err := tx.ExecContext(ctx, insertSess,
		sess.TokenHash, sess.CSRFToken, sess.Subject, sess.DisplayName, sess.AuthMethod, sess.CredentialVersion, sess.PolicyHash,
		sess.UserAgent, sess.RemoteIP,
		sess.CreatedAt.UTC().Unix(), sess.LastSeenAt.UTC().Unix(), sess.ExpiresAt.UTC().Unix(),
	); err != nil {
		return "", fmt.Errorf("create admin session: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit 2fa session: %w", err)
	}
	return authMethod, nil
}

// UpdateAdminTOTPStep records the latest accepted TOTP time-step for replay protection.
func (s *Store) UpdateAdminTOTPStep(ctx context.Context, step int64, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
UPDATE admin_accounts
SET last_totp_step = ?, updated_at = ?
WHERE id = 1 AND last_totp_step < ?
`, step, now.UTC().Unix(), step)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrInvalidCode
	}
	return nil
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

const AllowTokenLoginSetting = "allow_token_login"

// SetTokenLogin revokes all token sessions in the same transaction as disabling login.
// Re-enabling login must never make a previously issued cookie valid again.
func (s *Store) SetTokenLogin(ctx context.Context, caller *AdminSession, allow bool, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := verifyActiveCallerSessionTx(ctx, tx, caller.TokenHash, caller.CredentialVersion, now.Unix()); err != nil {
		return err
	}
	value := "1"
	if !allow {
		value = "0"
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE auth_method = 'token'`); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO admin_settings (key, value, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
`, AllowTokenLoginSetting, value, now.UTC().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeStaleTokenSessions applies a changed token or environment override before serving.
func (s *Store) PurgeStaleTokenSessions(ctx context.Context, allowed bool, policyHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions
WHERE auth_method = 'token' AND (NOT ? OR policy_hash <> ?)`, allowed, policyHash)
	return err
}

// CreateAdminSession persists a new server-side admin session.
func (s *Store) CreateAdminSession(ctx context.Context, sess *AdminSession) error {
	const q = `
INSERT INTO admin_sessions (
	token_hash, csrf_token, subject, display_name, auth_method, credential_version, policy_hash,
	user_agent, remote_ip, created_at, last_seen_at, expires_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`
	_, err := s.db.ExecContext(ctx, q,
		sess.TokenHash, sess.CSRFToken, sess.Subject, sess.DisplayName, sess.AuthMethod, sess.CredentialVersion, sess.PolicyHash,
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
SELECT token_hash, csrf_token, subject, display_name, auth_method, credential_version, policy_hash,
       user_agent, remote_ip, created_at, last_seen_at, expires_at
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
SELECT token_hash, csrf_token, subject, display_name, auth_method, credential_version, policy_hash,
       user_agent, remote_ip, created_at, last_seen_at, expires_at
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

// DeleteAdminSession revokes a single session or returns ErrNotFound.
func (s *Store) DeleteAdminSession(ctx context.Context, tokenHash string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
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

// DeleteNonOIDCAdminSessions revokes all sessions not authenticated via OIDC (for OIDC-only policy).
func (s *Store) DeleteNonOIDCAdminSessions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_sessions WHERE auth_method != 'oidc'`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// PurgeExpiredAdminSessions cleans expired session rows and expired/consumed 2FA challenges from SQLite.
func (s *Store) PurgeExpiredAdminSessions(ctx context.Context, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	ts := now.UTC().Unix()
	res, err := tx.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at <= ?`, ts)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_2fa_challenges WHERE expires_at <= ? OR consumed_at IS NOT NULL`, ts); err != nil {
		return 0, fmt.Errorf("purge 2fa challenges: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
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
		&sess.CredentialVersion, &sess.PolicyHash, &sess.UserAgent, &sess.RemoteIP, &createdAt, &lastSeenAt, &expiresAt,
	)
	if err != nil {
		return nil, err
	}
	sess.CreatedAt = time.Unix(createdAt, 0).UTC()
	sess.LastSeenAt = time.Unix(lastSeenAt, 0).UTC()
	sess.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	return &sess, nil
}
