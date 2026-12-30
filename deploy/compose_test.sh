#!/usr/bin/env bash
# Uses synthetic credentials only. Never read the operator's .env or print the rendered config.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
if docker compose version >/dev/null 2>&1; then
  compose=(docker compose)
else
  compose=(docker-compose)
fi
cat > "$tmp/test.env" <<'ENV'
DROPLANE_BASE_URL=https://drop.test
DROPLANE_ADMIN_TOKEN=fixture-admin-token-0123456789abcdef
DROPLANE_ADMIN_PASSWORD_HASH='$pbkdf2-sha256$i=600000$fixture$salt'
DROPLANE_OIDC_CLIENT_SECRET='oidc$fixture'
DROPLANE_ZSIGN_P12_PASSWORD='p12$fixture'
DROPLANE_WEBHOOK_URL='https://hook.test/$fixture'
DROPLANE_BARK_URL='https://bark.test/$fixture'
ENV
env -i HOME="$HOME" PATH="$PATH" "${compose[@]}" -p droplane-test -f docker-compose.yml \
  --env-file "$tmp/test.env" config --format json > "$tmp/config.json"
python3 - "$tmp" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
for example in ('README.md', 'README.zh-CN.md', 'deploy/env.example'):
    lines = pathlib.Path(example).read_text().splitlines()
    for key in ('DROPLANE_ADMIN_TOKEN', 'DROPLANE_UPLOAD_TOKENS'):
        if [line for line in lines if line.startswith(key + '=')] != [key + '=']:
            sys.exit(f'{example} should leave {key} empty')
for example in ('deploy/env.example', 'deploy/oidc-authentik.md'):
    lines = pathlib.Path(example).read_text().splitlines()
    hashes = [line.removeprefix('# ') for line in lines
              if line.removeprefix('# ').startswith('DROPLANE_ADMIN_PASSWORD_HASH=')]
    if not hashes or any(not (line.startswith("DROPLANE_ADMIN_PASSWORD_HASH='$pbkdf2-sha256$") and
                              line.endswith("'")) for line in hashes):
        sys.exit(f'{example} must single-quote the password hash')
env = json.loads((root / 'config.json').read_text())['services']['droplane']['environment']
for line in (root / 'test.env').read_text().splitlines():
    key, literal = line.split('=', 1)
    value = literal.strip("'")
    # Some versions of Compose escape dollars when serializing config for reuse.
    if env.get(key) not in (value, value.replace('$', '$$')):
        sys.exit(f'Compose failed to preserve {key}')
PY
echo 'Compose config preserved all literal values.'
