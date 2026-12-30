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

# Use the application's actual schema. Hold an open WAL writer while copying
# so a plain file copy cannot pass as an online SQLite backup.
db="source file.db"
sed -n '/const schema = `$/,/^`$/{ /`/!p; }' "${script%/*}/../internal/store/sqlite.go" | "${sqlite[@]}" "$db"
"${sqlite[@]}" "$db" <<'SQL'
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
"${sqlite[@]}" restored.db 'DROP TABLE release_groups;'
expect_failure create restored.db out/unrelated.age "$recipient"
age -r "$recipient" -o unrelated.age restored.db
expect_failure verify unrelated.age identity
echo 'SQLite backup tests passed.'
