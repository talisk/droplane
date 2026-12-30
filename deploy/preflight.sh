#!/usr/bin/env bash
# Read-only checks. The local env check never opens an SSH connection.
# Usage:
#   bash deploy/preflight.sh --check-env /etc/droplane/env
#   bash deploy/preflight.sh <ssh-target> [primary-domain] [wildcard-probe-domain]
#   SSH_OPTS="-p 2222 -i ~/.ssh/id_ed25519" bash deploy/preflight.sh user@vps drop.example.com
set -euo pipefail

usage() {
  echo "usage: preflight.sh --check-env FILE | <ssh-target> [primary-domain] [wildcard-probe-domain]" >&2
  exit 2
}

# Static review of a public deployment using the literal assignments in env.example.
# Never source a secrets file, expand variables, print its contents or pass values via argv.
check_env() {
  local file="$1" permissions
  if [[ ! -f "$file" || ! -r "$file" ]]; then
    echo "ERROR: expected a readable regular env file" >&2
    return 2
  fi
  [[ "$file" != -* ]] || file="./$file"
  permissions="$(stat -Lc '%a %U:%G' "$file" 2>/dev/null || stat -Lf '%Lp %Su:%Sg' "$file")"
  LC_ALL=C awk -v perms="$permissions" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    # Pass keys so gawk 5.3.2 never receives a missing array element as an argument.
    function yes(key) { return tolower(cfg[key]) ~ /^(1|true|yes|on)$/ }
    function no(key) { return tolower(cfg[key]) ~ /^(0|false|no|off)$/ }
    function warn(msg) { print "WARN: " msg; warnings++ }
    function secret(name, value,    i,c,n,chars) {
      if (length(value) < 32)
        warn("DROPLANE_" name " needs at least 32 random characters. Generate each secret separately with openssl rand -hex 24.")
      if (tolower(value) ~ /[<>]|replace[-_]with|change[-_]?me|your[-_](token|secret)|placeholder|insert_|secret_here|todo_replace|random[-_]48[-_]hex[-_]chars|replace[-_]me|put-your-|\$[({]/)
        warn("DROPLANE_" name " contains a placeholder. Replace it with a random secret.")
      if (value ~ /[^!-~]/)
        warn("DROPLANE_" name " contains whitespace or non-printable or non-ASCII characters.")
      if (value == "") return
      n = 0
      for (i = 1; i <= length(value); i++) {
        c = substr(value, i, 1)
        if (!(c in chars)) n++
        chars[c] = 1
      }
      if (n < 8 || index(substr(value value, 2, 2*length(value)-2), value))
        warn("DROPLANE_" name " has low character diversity or a repeated pattern.")
      if (value in used) warn("DROPLANE_" name " reuses a secret. Use independent secrets.")
      used[value] = 1
    }
    function scopes(name,    entries,n,i,v,sep) {
      n = split(cfg[name], entries, ",")
      for (i = 1; i <= n; i++) {
        v = trim(entries[i])
        if (v == "") continue
        sep = index(v, ":")
        if (!sep) warn("DROPLANE_" name " includes unscoped access. Prefer app:secret per project.")
        secret(name, trim(substr(v, sep+1)))
      }
    }
    /^[[:space:]]*(export[[:space:]]+)?DROPLANE_[A-Z0-9_]+[[:space:]]*=/ {
      k = trim(substr($0, 1, index($0, "=")-1))
      sub(/^(export[[:space:]]+)?DROPLANE_/, "", k)
      v = trim(substr($0, index($0, "=")+1))
      # Single-line literal assignments only. Ignore trailing comments, but
      # preserve spaces and # inside quoted values. Never evaluate env syntax.
      quoted = match(v, /^(\047([^\047]|\\\047)*\047|"([^"]|\\")*")[[:space:]]*(#.*)?$/)
      literal = quoted && substr(v,1,1) == "\047"
      if (quoted) {
        match(v, /^(\047([^\047]|\\\047)*\047|"([^"]|\\")*")/)
        v = substr(v, 2, RLENGTH-2)
      } else {
        sub(/[[:space:]]+#.*/, "", v)
      }
      interpolation[k] = !literal && index(v, "$")
      cfg[k] = trim(v)
    }
    END {
      print "Local public-deployment review (literal KEY=value only). Verify runtime overrides, proxy ACLs and 2FA separately."
      if (perms !~ /^(400|600) / && perms !~ /^(440|640) root:droplane$/)
        warn("Restrict env file permissions to 0600 or root:droplane 0640 for systemd.")
      for (k in interpolation)
        if (interpolation[k]) warn("DROPLANE_" k " contains $ outside single quotes. In Compose .env files use single quotes to prevent interpolation.")
      v = cfg["ADMIN_TOKEN"]
      secret("ADMIN_TOKEN", v)
      if (cfg["DATA_ENCRYPTION_KEY"] != "") secret("DATA_ENCRYPTION_KEY", cfg["DATA_ENCRYPTION_KEY"])
      if (cfg["ADMIN_PASSWORD"] != "")
        warn("Remove the plaintext DROPLANE_ADMIN_PASSWORD after bootstrap or use DROPLANE_ADMIN_PASSWORD_HASH.")
      if (cfg["LISTEN"] != "" && cfg["LISTEN"] !~ /^(127\.|localhost:|\[::1\]:)/)
        warn("Check DROPLANE_LISTEN and firewall rules. Prefer loopback behind a local proxy.")
      if (cfg["BASE_URL"] !~ /^https:\/\/[^\/?#@[:space:]]+\/?$/ || tolower(cfg["BASE_URL"]) ~ /[\/.]example\.com([.:\/]|$)/)
        warn("Set DROPLANE_BASE_URL to the real HTTPS origin.")
      if (cfg["PREVIEW_DOMAIN"] == "")
        print "Single-domain previews use an opaque-origin sandbox. Keep /w/ enabled. Check SPA storage and module loading."
      else {
        print "Wildcard previews require DNS and TLS. Block /w/ on the primary origin."
        if (tolower(cfg["PREVIEW_DOMAIN"]) ~ /(^|\.)example\.com\.?$/)
          warn("Replace the DROPLANE_PREVIEW_DOMAIN example or leave it empty.")
      }
      if (!no("TRUST_PROXY") && cfg["TRUSTED_PROXY_CIDRS"] ~ /\/0[[:space:]]*(,|$)/)
        warn("Narrow DROPLANE_TRUSTED_PROXY_CIDRS to the reverse proxy peers.")
      if (yes("ADMIN_OIDC_ONLY") || cfg["OIDC_ISSUER"] != "" || cfg["OIDC_CLIENT_ID"] != "") {
        if (cfg["OIDC_ISSUER"] == "" || cfg["OIDC_CLIENT_ID"] == "")
          warn("OIDC needs both DROPLANE_OIDC_ISSUER and DROPLANE_OIDC_CLIENT_ID.")
        if (cfg["OIDC_ALLOWED_GROUPS"] cfg["OIDC_ALLOWED_EMAILS"] cfg["OIDC_ALLOWED_SUBJECTS"] !~ /[^,[:space:]]/)
          warn("No OIDC allowlist. Verify that the identity provider restricts this application to admins.")
      }
      if (yes("ADMIN_OIDC_ONLY") && yes("ADMIN_ALLOW_TOKEN_LOGIN"))
        warn("DROPLANE_ADMIN_OIDC_ONLY conflicts with DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=true.")
      if (!yes("ADMIN_OIDC_ONLY") && !no("ADMIN_ALLOW_TOKEN_LOGIN")) {
        if (cfg["ADMIN_ALLOW_TOKEN_LOGIN"] == "")
          warn("Token web login follows the stored policy (enabled on a fresh database). Verify /admin/security.")
        else
          warn("Set DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false after confirming 2FA or OIDC access.")
      }
      scopes("UPLOAD_TOKENS")
      scopes("SIGN_TOKENS")
      if (cfg["ZSIGN_P12"] != "" || cfg["ZSIGN_PROVISION"] != "") {
        if (cfg["ZSIGN_P12"] == "" || cfg["ZSIGN_PROVISION"] == "")
          warn("Signing needs both DROPLANE_ZSIGN_P12 and DROPLANE_ZSIGN_PROVISION.")
        if (!yes("ZSIGN_REQUIRE_SIGN_TOKEN"))
          warn("Set DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN=true to exclude the administrator token from signing.")
        else if (cfg["SIGN_TOKENS"] == "")
          warn("Signing requires a dedicated token but DROPLANE_SIGN_TOKENS is empty.")
        if (cfg["ZSIGN_APP_BUNDLES"] == "" || cfg["ZSIGN_ALLOWED_TEAM_IDS"] == "")
          warn("Pin DROPLANE_ZSIGN_APP_BUNDLES and DROPLANE_ZSIGN_ALLOWED_TEAM_IDS.")
      }
      if (cfg["ALLOW_TROLLSTORE"] != "" && !yes("ALLOW_TROLLSTORE") && !no("ALLOW_TROLLSTORE"))
        warn("Invalid DROPLANE_ALLOW_TROLLSTORE boolean.")
      exit (warnings ? 1 : 0)
    }
  ' < "$file"
}

if [[ "${1:-}" == --check-env ]]; then
  [[ $# == 2 ]] || usage
  check_env "$2"
  exit 0
fi

[[ $# -ge 1 && $# -le 3 && -n "${1:-}" && "$1" != -* ]] || usage
SSH_TARGET="$1"
PRIMARY_DOMAIN="${2:-}"
WILDCARD_PROBE="${3:-}"
for host in "$PRIMARY_DOMAIN" "$WILDCARD_PROBE"; do
  [[ -z "$host" || "$host" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || usage
done

SSH_ARGS=(-o BatchMode=yes)
if [ -n "${SSH_OPTS:-}" ]; then
  read -r -a EXTRA_SSH_ARGS <<< "$SSH_OPTS"
  SSH_ARGS+=("${EXTRA_SSH_ARGS[@]}")
fi

echo "==> [1/2] Remote read-only preflight on ${SSH_TARGET}"
ssh "${SSH_ARGS[@]}" "${SSH_TARGET}" 'bash -s' <<'EOF'
set -euo pipefail
echo "host: $(hostname)"
echo "kernel: $(uname -srm)"
echo "--- memory ---"
free -m
echo "--- disk ---"
df -h /
echo "--- listening ports (80/443/8090) ---"
if ! ss -lntup | awk '
  NR == 1 || $5 ~ /:(80|443|8090)$/ { print }
  $1 == "tcp" && $5 ~ /:8090$/ && $5 !~ /^(127\.|\[::1\]:)/ {
    print "WARN: TCP port 8090 listens beyond loopback. Check firewall and proxy access."
  }
'; then
  echo "WARN: could not inspect listening ports"
fi
echo "--- services ---"
for svc in tailscaled caddy nginx droplane docker; do
  active="$(systemctl is-active "$svc" 2>/dev/null || true)"
  enabled="$(systemctl is-enabled "$svc" 2>/dev/null || true)"
  printf "%-18s active=%-10s enabled=%s\n" \
    "$svc" \
    "${active:-inactive}" \
    "${enabled:-not-found}"
done
echo "--- target paths ---"
found_any=0
for p in /opt/droplane /etc/droplane /var/lib/droplane /etc/caddy /etc/nginx; do
  if [ -e "$p" ]; then
    ls -ld "$p"
    found_any=1
  fi
done
if [ "$found_any" -eq 0 ]; then
  echo "(none exist yet)"
fi
EOF

if [ -n "${PRIMARY_DOMAIN}" ] || [ -n "${WILDCARD_PROBE}" ]; then
  echo
  echo "==> [2/2] DNS check via local resolver"
  if ! command -v dig >/dev/null 2>&1; then
    echo "WARN: dig unavailable, DNS check skipped"
    exit 0
  fi
  for host in "$PRIMARY_DOMAIN" "$WILDCARD_PROBE"; do
    [ -n "$host" ] || continue
    if ipv4="$(dig +short A "$host" | awk '/^[0-9.]+$/' | paste -sd, -)" &&
       ipv6="$(dig +short AAAA "$host" | awk '/:/' | paste -sd, -)"; then
      printf "%-28s A=%s AAAA=%s\n" "$host" "$ipv4" "$ipv6"
      [[ -n "$ipv4$ipv6" ]] || echo "WARN: no address records for $host"
    else
      echo "WARN: DNS lookup failed for $host"
    fi
  done
fi
