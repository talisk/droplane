package store

import (
	"database/sql"
	_ "embed"
	"fmt"
)

// Append migrations in version order. Keep all pending DDL, data backfills and
// user_version updates in one transaction so an interrupted upgrade can retry.
func (s *Store) migrate() error {
	steps := [...]func(*sql.Tx) error{migrateV1, migrateV2}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer tx.Rollback()

	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read SQLite schema version: %w", err)
	}
	if version < 0 || version > len(steps) {
		return fmt.Errorf("unsupported SQLite schema version %d (supported 0..%d)", version, len(steps))
	}
	for ; version < len(steps); version++ {
		if err := steps[version](tx); err != nil {
			return fmt.Errorf("migrate SQLite schema to version %d: %w", version+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", version+1)); err != nil {
			return fmt.Errorf("set SQLite schema version: %w", err)
		}
	}
	return tx.Commit()
}

//go:embed migrations/001_baseline.sql
var baselineSchema string

// Version 0 includes both new installations and all databases through v0.1.0.
// Only this step needs to inspect columns from the unversioned releases.
func migrateV1(tx *sql.Tx) error {
	if _, err := tx.Exec(baselineSchema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	// Backfill new columns on existing databases safely.
	columns := []struct {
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
	for _, m := range columns {
		var has bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name = ?)`, m.table, m.col).Scan(&has); err != nil {
			return fmt.Errorf("check column %s.%s: %w", m.table, m.col, err)
		}
		if !has {
			if _, err := tx.Exec(m.ddl); err != nil {
				return fmt.Errorf("migrate %s.%s: %w", m.table, m.col, err)
			}
			// When migrating legacy databases that predate credential_version on admin_sessions,
			// backfill existing password-family sessions to the current account credential_version
			// so read validation and transactional write validation stay strictly consistent.
			if m.table == "admin_sessions" && m.col == "credential_version" {
				if _, err := tx.Exec(`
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

//go:embed migrations/002_group_members.sql
var groupMembersSchema string

// Keep ordered membership in release_tokens_json for existing readers. These
// triggers also index groups written by earlier binaries. Only the group has a
// foreign key because cleanup can remove individual releases before the group.
func migrateV2(tx *sql.Tx) error {
	_, err := tx.Exec(groupMembersSchema)
	return err
}
