#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { echo "backup test: $*" >&2; exit 1; }
expect_failure() {
  if bash "$script" "$@" > /dev/null 2>&1; then fail "unexpected $1 success"; fi
  assert_clean
}
assert_clean() {
  [[ -z "$(find "$TMPDIR" -mindepth 1 -print -quit)" ]] || fail 'leftover temporary data'
  [[ -z "$(find out -name '.droplane-age.*' -print -quit)" ]] || fail 'leftover partial backup'
}

script="$(cd "$(dirname "$0")" && pwd)/backup.sh"
root="$(mktemp -d "${TMPDIR:-/tmp}/droplane-test.XXXXXXXX")"
trap 'rm -rf -- "$root"' EXIT
cd "$root"
mkdir out "temp space"
export TMPDIR="$PWD/temp space"
age-keygen -o identity 2>/dev/null
recipient="$(age-keygen -y identity)"
export script recipient
sqlite=(sqlite3 -batch -list -noheader -init /dev/null -bail)

# Use the same SQL files embedded in the binary, including the v0.1.0 baseline.
db="source file.db"
migrations="${script%/*}/../internal/store/migrations"
"${sqlite[@]}" "$db" < "$migrations/001_baseline.sql"
"${sqlite[@]}" "$db" <<'SQL'
INSERT INTO release_groups(token,app_slug,app_name,release_tokens_json,created_at)
  VALUES ('group','test','test','["committed","removed","committed"]',1);
SQL
bash "$script" create "$db" out/legacy.age "$recipient" >/dev/null
bash "$script" verify out/legacy.age identity >/dev/null
assert_clean

# Hold an open WAL writer while copying so a plain file copy cannot pass.
"${sqlite[@]}" "$db" < "$migrations/002_group_members.sql"
"${sqlite[@]}" "$db" <<'SQL'
PRAGMA user_version=2;
PRAGMA journal_mode=WAL;
INSERT INTO admin_accounts(id,username,password_hash,created_at,updated_at) VALUES (1,'admin','test',1,1);
INSERT INTO admin_sessions(token_hash,csrf_token,subject,display_name,auth_method,created_at,last_seen_at,expires_at)
  VALUES ('session','csrf','test','test','password',1,1,2);
INSERT INTO admin_2fa_challenges(challenge_id,username,credential_version,expires_at) VALUES ('challenge','test',1,2);
INSERT INTO releases(token, app_slug, app_name, kind, created_at) VALUES ('committed','test','test','web',1);
BEGIN IMMEDIATE;
INSERT INTO releases(token, app_slug, app_name, kind, created_at) VALUES ('pending','test','test','web',2);
.shell bash "$script" create "source file.db" "out/test backup.age" "$recipient"
ROLLBACK;
SQL
backup="out/test backup.age"
[[ -s "$backup" ]] || fail 'missing backup'
mode="$(stat -c %a "$backup" 2>/dev/null || stat -f %Lp "$backup")"
[[ "$mode" == 600 ]] || fail 'backup is not owner-only'
assert_clean
bash "$script" verify "$backup" identity
assert_clean
age -d -i identity -o restored.db "$backup"
counts='SELECT (SELECT count(*) FROM admin_accounts), (SELECT count(*) FROM admin_sessions), (SELECT count(*) FROM admin_2fa_challenges);'
[[ "$("${sqlite[@]}" "$db" "$counts")" == '1|1|1' ]] || fail 'modified source'
[[ "$("${sqlite[@]}" restored.db "$counts")" == '1|0|0' ]] || fail 'unexpected restored authentication state'
[[ "$("${sqlite[@]}" restored.db 'SELECT token FROM releases;')" == 'committed' ]] || fail 'invalid WAL snapshot'
[[ "$("${sqlite[@]}" restored.db 'PRAGMA user_version; SELECT count(*) FROM release_group_members;')" == $'2\n2' ]] || fail 'lost schema version or group membership'

cp "$backup" original.age
expect_failure create "$db" "$backup" "$recipient"
cmp original.age "$backup"
# Two overlapping scheduled jobs may choose the same output filename.
bash "$script" create "$db" out/race.age "$recipient" >/dev/null 2>&1 &
first=$!
bash "$script" create "$db" out/race.age "$recipient" >/dev/null 2>&1 &
second=$!
writes=0
if wait "$first"; then writes=$((writes + 1)); fi
if wait "$second"; then writes=$((writes + 1)); fi
[[ $writes == 1 ]] || fail 'expected exactly one writer to publish'
bash "$script" verify out/race.age identity >/dev/null
assert_clean
ln -s missing out/dangling.age
expect_failure create "$db" out/dangling.age "$recipient"
[[ -L out/dangling.age && ! -e out/missing ]] || fail 'followed destination symlink'
expect_failure create "$db" out/invalid.age invalid-recipient
[[ ! -e out/invalid.age ]] || fail 'published incomplete backup'
expect_failure create missing.db out/missing.age "$recipient"
[[ ! -e missing.db ]] || fail 'created missing database'
age-keygen -o wrong-key 2>/dev/null
expect_failure verify "$backup" wrong-key
head -c 100 "$backup" > truncated.age
expect_failure verify truncated.age identity
age -r "$recipient" -o unsanitized.age "$db"
expect_failure verify unsanitized.age identity

check_invalid_snapshot() {
  local name="$1"
  cp restored.db "$name.db"
  "${sqlite[@]}" "$name.db" "$2"
  expect_failure create "$name.db" "out/$name.age" "$recipient"
  [[ ! -e "out/$name.age" ]] || fail "published invalid $name backup"
  age -r "$recipient" -o "$name.age" "$name.db"
  expect_failure verify "$name.age" identity
}
check_invalid_snapshot missing_table 'DROP TABLE release_groups;'
check_invalid_snapshot missing_trigger 'DROP TRIGGER group_members_update;'
check_invalid_snapshot missing_member "DELETE FROM release_group_members WHERE release_token='committed';"
check_invalid_snapshot foreign_key "PRAGMA foreign_keys=OFF; INSERT INTO release_group_members VALUES ('orphan','extra');"
check_invalid_snapshot future 'PRAGMA user_version=999;'
echo 'SQLite backup tests passed.'
