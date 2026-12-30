#!/usr/bin/env bash
# Offline regression tests: use synthetic secrets and stub all network commands.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH"

check() {
  local expected="$1" actual=0
  shift
  result="$(bash preflight.sh "$@" 2>&1)" || actual=$?
  [[ "$actual" == "$expected" ]] || { echo "Expected status $expected, got $actual" >&2; exit 1; }
  [[ "$result" != *test-canary* ]] || { echo "Leaked a config value" >&2; exit 1; }
}
expect() {
  [[ "$result" == *"$1"* ]] || { echo "Missing message: $1" >&2; exit 1; }
}

cat > "$tmp/ssh" <<'EOF'
#!/usr/bin/env bash
[[ "$*" == "-o BatchMode=yes -p 2222 test-host bash -s" ]] || exit 3
exec bash -s
EOF
cat > "$tmp/dig" <<'EOF'
#!/usr/bin/env bash
echo alias.test.
if [[ $2 == A && $3 == drop.test ]]; then echo 192.0.2.1; fi
EOF
cat > "$tmp/ss" <<'EOF'
#!/usr/bin/env bash
echo "Netid State Recv-Q Send-Q Local Peer"
echo "tcp LISTEN 0 128 127.0.0.1:8090 0.0.0.0:*"
echo "tcp LISTEN 0 128 [::1]:8090 [::]:*"
echo "tcp LISTEN 0 128 [::]:8090 [::]:*"
EOF
for program in free systemctl; do
  printf '#!/bin/sh\nexit 0\n' > "$tmp/$program"
done
chmod +x "$tmp"/*

check 2 --check-env "$tmp/missing"
check 1 --check-env env.example
expect 'DROPLANE_ADMIN_TOKEN'
expect 'DROPLANE_BASE_URL'
expect 'stored policy'
expect 'Single-domain'

envfile="$tmp/file with spaces"
cat > "$envfile" <<'EOF'
DROPLANE_BASE_URL=https://drop.test
DROPLANE_ADMIN_TOKEN=test-canary-admin-b2ef7b62d9ac3f079d3e
DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN="false"
DROPLANE_UPLOAD_TOKENS=first+second:test-canary-upload-b2ef7b62d9ac3f079d3e
DROPLANE_SIGN_TOKENS='first:test-canary-sign-b2ef7b62d9ac3f079d3e'
# DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=true
EOF
printf "DROPLANE_ADMIN_USERNAME='\$(touch \"%s\")'\n" "$tmp/executed" >> "$envfile"
check 0 --check-env "$envfile"
[[ ! -e "$tmp/executed" ]]

cat >> "$envfile" <<'EOF'
DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=ON
DROPLANE_ADMIN_PASSWORD=test-canary-plaintext
DROPLANE_LISTEN=0.0.0.0:8090
DROPLANE_TRUSTED_PROXY_CIDRS=127.0.0.1,::/0
DROPLANE_UPLOAD_TOKENS=first:test-canary-upload-b2ef7b62d9ac3f079d3e,test-canary-global
DROPLANE_SIGN_TOKENS=test-canary-global-sign
DROPLANE_PREVIEW_DOMAIN=p.example.com
DROPLANE_ADMIN_OIDC_ONLY=yes
DROPLANE_OIDC_ISSUER=https://idp.test
EOF
chmod 0644 "$envfile"
check 1 --check-env "$envfile"
for msg in 'permissions' 'conflicts' 'ADMIN_PASSWORD' 'LISTEN' 'TRUSTED_PROXY_CIDRS' 'PREVIEW_DOMAIN' \
    'UPLOAD_TOKENS' 'SIGN_TOKENS' 'OIDC_CLIENT_ID' 'No OIDC allowlist'; do
  expect "$msg"
done

chmod 0600 "$envfile"
cat >> "$envfile" <<'EOF'
DROPLANE_PREVIEW_DOMAIN=p.test
DROPLANE_ADMIN_PASSWORD=
DROPLANE_LISTEN=[::1]:8090
DROPLANE_TRUST_PROXY=false
DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=
DROPLANE_OIDC_CLIENT_ID=console
DROPLANE_OIDC_ALLOWED_GROUPS=admins
DROPLANE_UPLOAD_TOKENS=
DROPLANE_SIGN_TOKENS=
EOF
check 0 --check-env "$envfile"
expect 'Block /w/'

cat >> "$envfile" <<'EOF'
DROPLANE_ZSIGN_P12=/test-canary-key
DROPLANE_ALLOW_TROLLSTORE=typo
EOF
check 1 --check-env "$envfile"
for msg in ZSIGN_PROVISION ZSIGN_REQUIRE_SIGN_TOKEN ZSIGN_APP_BUNDLES ALLOW_TROLLSTORE; do expect "$msg"; done
cat >> "$envfile" <<'EOF'
DROPLANE_ZSIGN_PROVISION=/test-canary-profile
DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN=true
DROPLANE_ZSIGN_ALLOWED_TEAM_IDS=example
DROPLANE_ZSIGN_APP_BUNDLES=demo=com.example.demo
DROPLANE_ALLOW_TROLLSTORE=false
EOF
check 1 --check-env "$envfile"
expect 'DROPLANE_SIGN_TOKENS is empty'
echo 'DROPLANE_SIGN_TOKENS=demo:test-canary-sign-b2ef7b62d9ac3f079d3e' >> "$envfile"
check 0 --check-env "$envfile"

base="$tmp/base"
cp "$envfile" "$base"
for value in '<random-48-hex-chars>' 'long-<test-canary>-template-123456789' 'aaaabbbbccccddddaaaabbbbccccdddd' '0123456789abcdef0123456789abcdef'; do
  cp "$base" "$envfile"
  printf 'DROPLANE_ADMIN_TOKEN=%s   # trailing comment\n' "$value" >> "$envfile"
  check 1 --check-env "$envfile"
  expect 'DROPLANE_ADMIN_TOKEN'
done
cp "$base" "$envfile"
cat >> "$envfile" <<'EOF'
DROPLANE_BASE_URL=https://drop.test/private
DROPLANE_UPLOAD_TOKENS=demo:<random-48-hex-chars>
DROPLANE_DATA_ENCRYPTION_KEY=short
DROPLANE_SIGN_TOKENS=demo:aaaabbbbccccdddd
DROPLANE_ADMIN_PASSWORD_HASH=$pbkdf2-sha256$i=600000$test-canary
DROPLANE_OIDC_CLIENT_SECRET="test-canary$more"
EOF
check 1 --check-env "$envfile"
for msg in BASE_URL UPLOAD_TOKENS DATA_ENCRYPTION_KEY SIGN_TOKENS ADMIN_PASSWORD_HASH OIDC_CLIENT_SECRET 'single quotes'; do expect "$msg"; done
cp "$base" "$envfile"
cat >> "$envfile" <<'EOF'
DROPLANE_ADMIN_PASSWORD_HASH='$pbkdf2-sha256$i=600000$test-canary'   # comment
DROPLANE_OIDC_CLIENT_SECRET='test-canary # keep $value'
DROPLANE_WEBHOOK_URL=https://service.test/hook # ignore $comment
EOF
check 0 --check-env "$envfile"

check 2 -bad-target
check 2 test-host 'foo bar'
SSH_OPTS="-p 2222" check 0 test-host drop.test probe.p.test
expect 'A=192.0.2.1'
expect 'no address records for probe.p.test'
[[ "$(grep -c 'listens beyond loopback' <<< "$result")" == 1 ]]
echo 'Preflight tests passed.'
