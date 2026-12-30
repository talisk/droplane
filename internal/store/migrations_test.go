package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/talisk/droplane/internal/model"
)

func openTestStore(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func execSQL(t *testing.T, db *sql.DB, sqlText string) {
	t.Helper()
	if _, err := db.Exec(sqlText); err != nil {
		t.Fatal(err)
	}
}

func checkInt(t *testing.T, db *sql.DB, query string, want int) {
	t.Helper()
	var got int
	if err := db.QueryRow(query).Scan(&got); err != nil || got != want {
		t.Fatalf("%s = %d, want %d (error %v)", query, got, want, err)
	}
}

func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Recreate the pre-owner, pre-credential-version layout and real legacy rows.
// A group can outlive a child, and a member can appear twice in its original list.
func legacyDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db := rawDB(t, path)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := migrateV1(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	execSQL(t, db, `
ALTER TABLE releases DROP COLUMN owner_id;
ALTER TABLE release_groups DROP COLUMN owner_id;
ALTER TABLE admin_accounts DROP COLUMN credential_version;
ALTER TABLE admin_sessions DROP COLUMN credential_version;
ALTER TABLE admin_sessions DROP COLUMN policy_hash;
ALTER TABLE admin_2fa_challenges DROP COLUMN failed_attempts;
INSERT INTO releases(token, app_slug, app_name, kind, created_at, file_size)
  VALUES ('app1','demo','Demo','web',1,42);
INSERT INTO release_groups(token, app_slug, app_name, release_tokens_json, created_at)
  VALUES ('g','demo','Demo','["deleted","app1","app1"]',1);
INSERT INTO admin_accounts(id, username, password_hash, created_at, updated_at)
  VALUES (1,'admin','existing',1,1);
INSERT INTO admin_sessions(token_hash, csrf_token, subject, display_name, auth_method, created_at, last_seen_at, expires_at)
  VALUES ('local','csrf','admin','Admin','password+2fa',1,1,99), ('other','csrf','admin','Admin','oidc',1,1,99);
INSERT INTO admin_2fa_challenges(challenge_id,username,credential_version,expires_at)
  VALUES ('challenge','admin',1,99);
`)
	return db
}

func TestUpgradeLegacyDatabaseAndReopen(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "old.db")
	if err := legacyDB(t, path).Close(); err != nil {
		t.Fatal(err)
	}
	ctx, now := t.Context(), time.Unix(2, 0)
	for range 2 {
		st := openTestStore(t, path)
		checkInt(t, st.db, "PRAGMA user_version", 2)
		checkInt(t, st.db, "SELECT count(*) FROM pragma_journal_mode WHERE journal_mode='wal'", 1)
		checkInt(t, st.db, "SELECT count(*) FROM release_group_members", 2)
		checkInt(t, st.db, "SELECT count(*) FROM pragma_foreign_key_check", 0)
		rel, err := st.Get(ctx, "app1")
		if err != nil || rel.OwnerID != "" || rel.FileSize != 42 {
			t.Fatalf("release after upgrade: %+v (%v)", rel, err)
		}
		g, err := st.FindGroupByReleaseToken(ctx, "app1", now)
		if err != nil || g.OwnerID != "" || !slices.Equal(g.ReleaseTokens, []string{"deleted", "app1", "app1"}) {
			t.Fatalf("group after upgrade: %+v (%v)", g, err)
		}
		acc, err := st.GetAdminAccount(ctx)
		if err != nil || acc.CredentialVersion != 1 || acc.PasswordHash != "existing" {
			t.Fatalf("admin row after upgrade: %+v (%v)", acc, err)
		}
		for key, want := range map[string]int64{"local": 1, "other": 0} {
			sess, err := st.GetAdminSession(ctx, key, now)
			if err != nil || sess.CredentialVersion != want || sess.PolicyHash != "" {
				t.Fatalf("session after upgrade: %+v (%v)", sess, err)
			}
		}
		ch, err := st.GetActiveAdmin2FAChallenge(ctx, "challenge", now)
		if err != nil || ch.FailedAttempts != 0 {
			t.Fatalf("challenge after upgrade: %+v (%v)", ch, err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMigrationFailureRollsBackAllSteps(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "recover.db")
	db := legacyDB(t, path)
	execSQL(t, db, `UPDATE release_groups SET release_tokens_json='['`)
	if st, err := Open(path); err == nil {
		st.Close()
		t.Fatal("malformed JSON must fail migration")
	}
	checkInt(t, db, "PRAGMA user_version", 0)
	checkInt(t, db, "SELECT count(*) FROM pragma_table_info('releases') WHERE name='owner_id'", 0)
	checkInt(t, db, "SELECT count(*) FROM sqlite_master WHERE name='release_group_members'", 0)
	checkInt(t, db, "SELECT count(*) FROM release_groups WHERE release_tokens_json='['", 1)
	execSQL(t, db, `UPDATE release_groups SET release_tokens_json='["app1"]'`)
	st := openTestStore(t, path)
	checkInt(t, st.db, "PRAGMA user_version", 2)
	checkInt(t, st.db, "SELECT count(*) FROM release_group_members WHERE release_token='app1'", 1)
}

func TestRejectNewerDatabase(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "future.db")
	db := rawDB(t, path)
	execSQL(t, db, "PRAGMA journal_mode=DELETE; PRAGMA user_version=999")
	st, err := Open(path)
	if err == nil {
		st.Close()
		t.Fatal("opened a future database")
	}
	if !strings.Contains(err.Error(), "unsupported SQLite schema version 999") {
		t.Fatal(err)
	}
	checkInt(t, db, "PRAGMA user_version", 999)
	checkInt(t, db, "SELECT count(*) FROM sqlite_master", 0)
	checkInt(t, db, "SELECT count(*) FROM pragma_journal_mode WHERE journal_mode='delete'", 1)
}

func TestGroupMembershipIndexLifecycle(t *testing.T) {
	t.Parallel()
	st := openTestStore(t, filepath.Join(t.TempDir(), "groups.db"))
	ctx, now := t.Context(), time.Unix(100, 0)
	insert := func(token, member string, expires *time.Time) {
		t.Helper()
		if err := st.CreateGroup(ctx, &model.ReleaseGroup{
			Token: token, ReleaseTokens: []string{member}, CreatedAt: now, ExpiresAt: expires,
		}); err != nil {
			t.Fatal(err)
		}
	}
	find := func(member, want string) {
		t.Helper()
		g, err := st.FindGroupByReleaseToken(ctx, member, now)
		if want == "" && errors.Is(err, ErrNotFound) {
			return
		}
		if err != nil || g.Token != want {
			t.Fatalf("membership %q: got %+v, want %q (error %v)", member, g, want, err)
		}
	}
	insert("original", "abc", nil)
	// More than ten case-insensitive false positives hid the older exact match
	// in the previous LIKE query with LIMIT 10.
	for i := range 12 {
		insert(fmt.Sprint(i), "ABC", nil)
	}
	find("abc", "original")
	find("ABC", "11")
	find("a_c", "")
	find("%", "")
	insert("newer", "abc", nil)
	insert("expired", "abc", &now)
	find("abc", "newer")
	if err := st.RevokeGroup(ctx, "newer", now); err != nil {
		t.Fatal(err)
	}
	find("abc", "original")
	_, deleted, err := st.PurgeClosedCleaned(ctx, now)
	if err != nil || deleted != 2 {
		t.Fatalf("purge: %d, %v", deleted, err)
	}
	checkInt(t, st.db, "SELECT count(*) FROM release_group_members WHERE release_token='abc'", 1)
	execSQL(t, st.db, `UPDATE release_groups SET release_tokens_json='["x","y"]' WHERE token='original'`)
	find("abc", "")
	find("x", "original")
	find("y", "original")
	if _, err := st.db.Exec(`UPDATE release_groups SET release_tokens_json='[' WHERE token='original'`); err == nil {
		t.Fatal("membership failure did not abort the update")
	}
	find("y", "original")
}
