#!/usr/bin/env bash
# Read-only remote host preflight check before deploying Droplane.
# Usage: bash deploy/preflight.sh <ssh-target> [primary-domain] [wildcard-probe-domain]
set -euo pipefail

SSH_TARGET="${1:?usage: preflight.sh <ssh-target> [primary-domain] [wildcard-probe-domain]}"
PRIMARY_DOMAIN="${2:-}"
WILDCARD_PROBE="${3:-}"

echo "==> [1/2] Remote read-only preflight on ${SSH_TARGET}"
ssh -o BatchMode=yes "${SSH_TARGET}" 'bash -s' <<'EOF'
set -euo pipefail
echo "host: $(hostname)"
echo "kernel: $(uname -srm)"
echo "--- memory ---"
free -m
echo "--- disk ---"
df -h /
echo "--- listening ports (80/443/8090) ---"
ss -lntup | grep -E '(:80 |:443 |:8090 |State)' || true
echo "--- services ---"
for svc in tailscaled caddy droplane docker; do
  active="$(systemctl is-active "$svc" 2>/dev/null || true)"
  enabled="$(systemctl is-enabled "$svc" 2>/dev/null || true)"
  printf "%-18s active=%-10s enabled=%s\n" \
    "$svc" \
    "${active:-inactive}" \
    "${enabled:-not-found}"
done
echo "--- target paths ---"
ls -ld /opt/droplane /etc/droplane /var/lib/droplane /etc/caddy 2>/dev/null || echo "(none exist yet)"
EOF

if [ -n "${PRIMARY_DOMAIN}" ] || [ -n "${WILDCARD_PROBE}" ]; then
  echo
  echo "==> [2/2] Public DNS check"
  for host in ${PRIMARY_DOMAIN} ${WILDCARD_PROBE}; do
    if command -v dig >/dev/null 2>&1; then
      printf "%-28s A=%s AAAA=%s\n" \
        "$host" \
        "$(dig +short A "$host" | tr '\n' ',' | sed 's/,$//')" \
        "$(dig +short AAAA "$host" | tr '\n' ',' | sed 's/,$//')"
    fi
  done
fi
