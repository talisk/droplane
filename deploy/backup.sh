#!/usr/bin/env bash
# Only the SQLite database. Back up artifacts and configuration separately.
set -euo pipefail
umask 077

usage() {
  echo 'usage: backup.sh create DROPLANE_DB OUTPUT.age AGE_RECIPIENT' >&2
  echo '       backup.sh verify BACKUP.age AGE_IDENTITY_FILE' >&2
  exit 2
}

fail() { echo "backup: $*" >&2; exit 1; }
case "${1:-}" in
  create)
    [[ $# == 4 && -n "$3" && -n "$4" ]] || usage
    [[ ! -e "$3" && ! -L "$3" ]] || fail 'refusing to overwrite destination'
    ;;
  verify)
    [[ $# == 3 ]] || usage
    [[ -f "$3" && -r "$3" ]] || fail 'expected a readable age identity file'
    ;;
  *) usage ;;
esac
[[ -f "$2" && -s "$2" && -r "$2" ]] || fail 'expected a readable nonempty input file'

partial=
work="$(mktemp -d "${TMPDIR:-/tmp}/droplane-db.XXXXXXXX")"
cleanup() {
  rm -rf -- "$work"
  if [[ -n "$partial" ]]; then rm -f -- "$partial"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
export SQLITE_TMPDIR="$work"
sqlite=(sqlite3 -batch -list -noheader -init /dev/null -bail)
snapshot="$work/snapshot.db"

if [[ "$1" == create ]]; then
  # Run .backup with a fixed relative filename so paths never become SQL or shell commands.
  source_db="$2"
  [[ "$source_db" == /* ]] || source_db="$PWD/$source_db"
  (cd "$work" && "${sqlite[@]}" -readonly "$source_db" <<'SQL'
.timeout 5000
PRAGMA trusted_schema=OFF;
.backup snapshot.db
SQL
  )
  # A WAL snapshot may still have the WAL header but no sidecars. Convert the
  # private copy before opening it read-only, including on macOS SQLite.
  "${sqlite[@]}" "$snapshot" 'PRAGMA trusted_schema=OFF; PRAGMA journal_mode=DELETE;' >/dev/null
else
  age -d -i "$3" -o "$snapshot" < "$2"
fi

# The baseline from v0.1.0 has user_version=0. Never certify a schema that may
# have added session tables or changed which credentials must be stripped.
version="$("${sqlite[@]}" -readonly "$snapshot" 'PRAGMA trusted_schema=OFF; PRAGMA user_version;')"
case "$version" in
  0|1|2) ;;
  *) fail 'unsupported SQLite schema version' ;;
esac

if [[ "$1" == create ]]; then
  # Work only on the private copy. Commit everything into a single file and remove
  # stale pages so restoring the database cannot revive active browser sessions.
  "${sqlite[@]}" "$snapshot" >/dev/null <<'SQL'
PRAGMA trusted_schema=OFF;
BEGIN;
DELETE FROM admin_sessions;
DELETE FROM admin_2fa_challenges;
COMMIT;
VACUUM;
SQL
fi

# Check core tables and columns even for empty installations. Never print database values.
result="$("${sqlite[@]}" -readonly "$snapshot" <<'SQL'
PRAGMA trusted_schema=OFF;
PRAGMA integrity_check;
SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN
  ('releases','release_groups','admin_accounts','admin_settings','admin_sessions','admin_2fa_challenges');
SELECT token, owner_id, app_slug, kind, meta_json FROM releases LIMIT 0;
SELECT token, owner_id, release_tokens_json FROM release_groups LIMIT 0;
SELECT username, password_hash, totp_secret, credential_version FROM admin_accounts LIMIT 0;
SELECT key, value FROM admin_settings LIMIT 0;
SELECT token_hash FROM admin_sessions LIMIT 0;
SELECT challenge_id FROM admin_2fa_challenges LIMIT 0;
SELECT (SELECT count(*) FROM admin_sessions) + (SELECT count(*) FROM admin_2fa_challenges);
SQL
)"
[[ "$result" == $'ok\n6\n0' ]] || fail 'integrity, schema or session check failed'

if [[ "$version" == 2 ]]; then
  # Integrity and foreign-key checks alone cannot detect missing members.
  result="$("${sqlite[@]}" -readonly "$snapshot" <<'SQL'
PRAGMA trusted_schema=OFF;
SELECT count(*) FROM sqlite_master WHERE
  (type='table' AND name='release_group_members') OR
  (type='index' AND tbl_name='release_group_members' AND name='idx_group_members_release') OR
  (type='trigger' AND tbl_name='release_groups' AND name IN ('group_members_insert','group_members_update'));
SELECT count(*) FROM pragma_foreign_key_list('release_group_members')
  WHERE "table"='release_groups' AND "from"='group_token' AND "to"='token' AND on_delete='CASCADE';
SELECT count(*) FROM pragma_foreign_key_check;
WITH expected AS (
  SELECT g.token, j.value FROM release_groups AS g, json_each(g.release_tokens_json) AS j WHERE j.type='text'
)
SELECT EXISTS(SELECT * FROM expected EXCEPT SELECT group_token, release_token FROM release_group_members)
    OR EXISTS(SELECT group_token, release_token FROM release_group_members EXCEPT SELECT * FROM expected);
SQL
)"
  [[ "$result" == $'4\n1\n0\n0' ]] || fail 'group membership or foreign key check failed'
fi

if [[ "$1" == create ]]; then
  # Only encrypted bytes enter the destination directory. link(2) atomically
  # publishes the completed file and fails if another job claimed the name.
  output="$3"
  [[ "$output" == /* ]] || output="$PWD/$output"
  partial="$(mktemp "${output%/*}/.droplane-age.XXXXXXXX")"
  age -r "$4" -o "$partial" "$snapshot"
  link "$partial" "$output"
  echo "Encrypted SQLite backup created at $output"
else
  echo 'Temporary SQLite restore verified. Schema and integrity checks passed, no active sessions or challenges.'
fi
