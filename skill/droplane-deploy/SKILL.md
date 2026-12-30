---
name: droplane-deploy
description: Deploy, configure, upgrade, secure, back up, or recover a self-hosted Droplane artifact acceptance server (single static Go binary + systemd or Docker Compose, Caddy/Nginx/Cloudflare Tunnel/Tailscale Funnel reverse proxy, wildcard preview domain vs single-domain mode, /admin auth with Standalone TOTP 2FA and/or OIDC SSO such as authentik/Authelia/Keycloak, token separation, and offline emergency recovery). Use whenever the user asks to install, deploy, set up, migrate, upgrade, harden, configure OIDC/2FA/reverse proxy, back up, or recover a Droplane server instance.
---

# Droplane Server Deployment & Operations Skill

Use this skill when the user wants to **deploy, upgrade, configure, harden, back up, or recover a self-hosted Droplane server**.

- For publishing Web / Android / iOS build artifacts to an already-deployed server, use the **`droplane`** skill.
- For auditing, revoking, pruning old releases, running disk GC, or purging history on an already-deployed server, use the **`droplane-manage`** skill.

## Security & Secret Rules

- **NEVER** echo raw `DROPLANE_ADMIN_TOKEN`, `DROPLANE_UPLOAD_TOKENS`, `DROPLANE_SIGN_TOKENS`, `DROPLANE_DATA_ENCRYPTION_KEY`, `DROPLANE_OIDC_CLIENT_SECRET`, admin passwords, or `.p12` passwords in chat output or shell logs.
- **NEVER** use placeholder or shared secrets across roles. Every token (`ADMIN`, `UPLOAD`, `SIGN`, `DATA_ENCRYPTION_KEY`) MUST be a unique `>= 32`-character cryptographically random secret (`openssl rand -hex 24`).
- Single-quote Compose `.env` values containing `$`, including PBKDF2 hashes. Run `bash deploy/preflight.sh --check-env .env` before startup. Configure an OIDC allowlist if SSO is enabled.
- Before upgrading, verify an encrypted backup and keep the matching artifacts, configuration and keys. If TOTP relies on the old admin token, configure an independent data key on the old binary and test login before rotating the token. See `deploy/DEPLOYMENT.md#upgrade`.
- Generate and write server secrets directly on the target host (or pass them via private secret-input channels / stdin, never via CLI flags visible in `ps`).
- Enforce strict permissions: `/etc/droplane/env` (`root:droplane`, mode `0640`), Docker `.env` (`0600`), `/var/lib/droplane` (`droplane:droplane`, mode `0750`).
- **Origin isolation for `/admin`**: When `DROPLANE_PREVIEW_DOMAIN` is configured, ensure the reverse proxy also blocks `/w/*` on the primary origin (defense-in-depth alongside Droplane's built-in `404`).
- **Least-privilege tokens**: Prefer project-scoped upload tokens (`DROPLANE_UPLOAD_TOKENS=app1+app2:<secret>`) for developer machines and CI; reserve `DROPLANE_ADMIN_TOKEN` for administration and `DROPLANE_SIGN_TOKENS` for server-side `zsign`. To enforce the split, set `DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN=true` and pin `DROPLANE_ZSIGN_APP_BUNDLES` and `DROPLANE_ZSIGN_ALLOWED_TEAM_IDS`.
- **Private IdP hygiene**: If using a private LAN/Tailnet IdP (such as homelab `authentik`), **do not** expose it to the public internet — use Hybrid Dual-Mode instead.

---

## Deployment Workflow

### 1. Confirm the 4-Axis Deployment Matrix

If the user has not already specified their target setup, call **`ask_question` / `AskUserQuestion`** to confirm the four orthogonal choices:

1. **Runtime**:
   - `(Recommended for 1–2 GiB VPS) Single static Go binary + systemd (~15–30 MiB RAM)`
   - `Docker / Docker Compose`
2. **Domain Topology**:
   - `(Recommended) Wildcard preview domain (drop.example.com + *.p.example.com — full origin isolation & root-path SPAs)`
   - `Single-domain mode (drop.example.com only — fastest HTTP-01 setup; /w/<token>/ runs in an opaque-origin CSP sandbox)`
3. **Reverse Proxy & TLS** *(iOS Ad-Hoc OTA `itms-services://` requires publicly trusted HTTPS)*:
   - `(Recommended) Caddy (automatic HTTPS + DNS-01 wildcard support)`
   - `Nginx (existing VPS / 1Panel / Certbot)`
   - `Cloudflare Tunnel / Tailscale Funnel / Traefik`
4. **`/admin` Authentication Model**:
   - `(Recommended for private IdPs) Hybrid Dual-Mode: Private LAN/Tailnet OIDC SSO + Public Standalone Account & TOTP 2FA`
   - `Standalone Account + TOTP 2FA (zero external dependencies)`
   - `Enforced OIDC SSO-Only (DROPLANE_ADMIN_OIDC_ONLY=true; public IdP)`
   - `Network-restricted /admin behind VPN/Tailnet/LAN CIDR`

---

### 2. Read-Only Host & DNS Preflight

Always inspect the target host and DNS records **before** changing anything.

If working from the Droplane repository:
```bash
bash deploy/preflight.sh <ssh-target> <primary-domain> [probe.<preview-domain>]
```

Or run the equivalent read-only checks over SSH:
```bash
ssh <ssh-target> 'uname -srm && free -m && df -h / && ss -lntup | grep -E "(:80 |:443 |:8090 |State)" || true'
```
Verify:
- CPU architecture (`x86_64` → `linux/amd64`; `aarch64`/`arm64` → `linux/arm64`).
- Free RAM and disk space (ensure `DROPLANE_MAX_STORAGE_GB` leaves comfortable headroom above `DROPLANE_MIN_FREE_DISK_MB`).
- Ports `80`/`443` (reverse proxy) and `127.0.0.1:8090` (Droplane backend) have no unintended conflicts.
- Public DNS `A`/`AAAA` records resolve for `<primary-domain>` (and `*.<preview-domain>` if using wildcard preview mode).

---

### 3. Deploy the Droplane Runtime

#### Path A: Single Static Binary + `systemd` (Recommended for Lightweight VPS)

1. **Cross-compile static binary** (from the Droplane source checkout):
   ```bash
   make build-linux-amd64   # or: make build-linux-arm64
   ```
2. **Prepare atomic release directory and service user on the host**:
   ```bash
   TAG="$(git rev-parse --short HEAD)"
   scp bin/droplane-linux-amd64 "<ssh-target>:/tmp/droplane-${TAG}"
   ssh "<ssh-target>" bash -s -- "${TAG}" <<'EOF'
   set -euo pipefail
   TAG="$1"
   id -u droplane >/dev/null 2>&1 || sudo useradd --system --home /var/lib/droplane --shell /usr/sbin/nologin droplane
   sudo install -d -o droplane -g droplane -m 0750 /var/lib/droplane
   sudo install -d -m 0755 /etc/droplane "/opt/droplane/releases/${TAG}"
   sudo install -m 0755 "/tmp/droplane-${TAG}" "/opt/droplane/releases/${TAG}/droplane"
   rm -f "/tmp/droplane-${TAG}"
   sudo ln -sfn "/opt/droplane/releases/${TAG}" /opt/droplane/current
   sudo ln -sfn /opt/droplane/current/droplane /usr/local/bin/droplane
   EOF
   ```
3. **Initialize `/etc/droplane/env` (`root:droplane 0640`) directly on the host** (generating secrets on-host without printing them):
   ```bash
   ssh "<ssh-target>" 'bash -s' <<'EOF'
   set -euo pipefail
   if [ ! -f /etc/droplane/env ]; then
     umask 027
     ADMIN_TOK="$(openssl rand -hex 24)"
     UPLOAD_TOK="$(openssl rand -hex 24)"
     ENC_KEY="$(openssl rand -hex 24)"
     sudo tee /etc/droplane/env >/dev/null <<ENV
   DROPLANE_LISTEN=127.0.0.1:8090
   DROPLANE_BASE_URL=https://drop.example.com
   DROPLANE_PREVIEW_DOMAIN=p.example.com
   DROPLANE_DATA_DIR=/var/lib/droplane
   DROPLANE_TRUST_PROXY=true
   DROPLANE_TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128
   DROPLANE_ADMIN_TOKEN=${ADMIN_TOK}
   DROPLANE_UPLOAD_TOKENS=${UPLOAD_TOK}
   DROPLANE_DATA_ENCRYPTION_KEY=${ENC_KEY}
   DROPLANE_DEFAULT_TTL=7d
   DROPLANE_MAX_UPLOAD_MB=512
   DROPLANE_MAX_STORAGE_GB=15
   DROPLANE_MIN_FREE_DISK_MB=256
   DROPLANE_MAX_RELEASES_PER_APP=20
   DROPLANE_GC_INTERVAL=10m
   ENV
     unset ADMIN_TOK UPLOAD_TOK ENC_KEY
     sudo chown root:droplane /etc/droplane/env
     sudo chmod 0640 /etc/droplane/env
     echo "Created /etc/droplane/env (0640) with fresh random secrets"
   fi
   EOF
   ```
   *(Replace `drop.example.com` / `p.example.com` with the user's real domains; leave `DROPLANE_PREVIEW_DOMAIN=` empty for single-domain mode. Use `app1+app2:<secret>` in `DROPLANE_UPLOAD_TOKENS` to scope uploaders by project.)*
4. **Install and start the hardened `systemd` unit** (from `deploy/droplane.service.example`):
   ```bash
   scp deploy/droplane.service.example "<ssh-target>:/tmp/droplane.service"
   ssh "<ssh-target>" 'sudo install -m 0644 /tmp/droplane.service /etc/systemd/system/droplane.service && rm -f /tmp/droplane.service && sudo systemctl daemon-reload && sudo systemctl enable --now droplane.service && systemctl is-active droplane.service'
   ```

#### Path B: Docker / Docker Compose

1. Ensure `.env` has mode `0600` and is **never** committed:
   ```bash
   umask 077
   cp deploy/env.example .env
   chmod 600 .env
   ```
2. Populate required values in `.env`:
   - `DROPLANE_BASE_URL=https://<domain>`
   - `DROPLANE_PREVIEW_DOMAIN=<preview-domain>` (or empty for single-domain mode)
   - `DROPLANE_ADMIN_TOKEN` (generated via `openssl rand -hex 24`)
   - Use scoped `DROPLANE_UPLOAD_TOKENS` and an independent `DROPLANE_DATA_ENCRYPTION_KEY`. Set `DROPLANE_ALLOW_TROLLSTORE=false` if the team prohibits new TrollStore distribution. Revoke existing links separately if required.
   - **Important for Docker behind a reverse proxy**: set `DROPLANE_TRUST_PROXY=true` and set `DROPLANE_TRUSTED_PROXY_CIDRS` explicitly to the reverse proxy's peer IP/CIDR (e.g. Docker bridge gateway `172.18.0.1/32` or `127.0.0.1/32`).
   - If connecting to a private LAN/Tailnet IdP, configure `extra_hosts` and optional custom CA mount (`DROPLANE_OIDC_CA_FILE`) in `docker-compose.yml`.
3. Build and start:
   ```bash
   docker compose up -d --build
   docker compose ps
   ```

---

### 4. Configure Reverse Proxy & Public HTTPS

Both proxy templates use single-domain mode by default. For wildcard mode enable both `Wildcard 1/2` and `Wildcard 2/2`. Review the literal env file with `bash deploy/preflight.sh --check-env FILE`. Check actual proxy settings, 2FA and SQLite login policy separately.

- **Caddy** (`deploy/Caddyfile.example`):
  - Primary block `drop.example.com`: `reverse_proxy 127.0.0.1:8090 { flush_interval -1 }`.
  - When `DROPLANE_PREVIEW_DOMAIN` is set, include `@main_web_preview path /w /w/*` → `respond @main_web_preview 404` and add a `*.p.example.com` block with DNS-01 TLS (see `deploy/caddy-dns-tencentcloud.Dockerfile.example`, or build with the matching `caddy-dns/<provider>` plugin).
  - Reload cleanly: `sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy`.
- **Nginx** (`deploy/nginx.conf.example`):
  - Set `client_max_body_size 512m;` (match/exceed `DROPLANE_MAX_UPLOAD_MB`), `proxy_request_buffering off;`, `proxy_buffering off;`, `proxy_read_timeout 300s;`, and overwrite `X-Real-IP` / `X-Forwarded-For` with `$remote_addr`.
  - Block `location ^~ /w/ { return 404; }` on the primary host unless using single-domain mode.
  - Reload cleanly: `sudo nginx -t && sudo systemctl reload nginx`.
- **Cloudflare Tunnel / Tailscale Funnel / Traefik**:
  - Forward origin traffic to `http://127.0.0.1:8090`, set `DROPLANE_TRUST_PROXY=true`, and configure `DROPLANE_TRUSTED_PROXY_CIDRS` to the tunnel/proxy peer IP.

---

### 5. Configure `/admin` Authentication & Hardening

Refer to `deploy/oidc-authentik.md` for detailed IdP fields.

- **Standalone Account + TOTP 2FA**:
  - Recommended: sign in once to `/admin`, open **`/admin/security`**, create the standalone username + password (`>= 10` chars), enroll RFC 6238 TOTP 2FA, save the 8 one-time recovery codes, test the new login in another browser, then disable token web login. All token-based web sessions are revoked immediately.
  - Headless bootstrap alternative: generate hash offline with `droplane admin hash-password` (reads stdin without echo) and set `DROPLANE_ADMIN_USERNAME` + `DROPLANE_ADMIN_PASSWORD_HASH` + `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false`.
- **Self-Hosted OIDC SSO (authentik / Authelia / Keycloak / Pocket ID)**:
  - Register exact Redirect URI in IdP: `<DROPLANE_BASE_URL>/admin/auth/oidc/callback`.
  - Set `DROPLANE_OIDC_ISSUER`, `DROPLANE_OIDC_CLIENT_ID`, `DROPLANE_OIDC_CLIENT_SECRET`, `DROPLANE_OIDC_DISPLAY_NAME`, `DROPLANE_OIDC_SCOPES=openid profile email groups`, and at least one allowlist (`DROPLANE_OIDC_ALLOWED_GROUPS`, `DROPLANE_OIDC_ALLOWED_EMAILS`, or exact `DROPLANE_OIDC_ALLOWED_SUBJECTS`).
  - **authentik `2026.5+` API/Blueprint pitfall**: When creating the OAuth2 Provider via API/Blueprint/Terraform, explicitly set `grant_types: ["authorization_code"]` and `redirect_uri_type: "authorization"`; omitting `grant_types` defaults to `[]` and causes `invalid_request`.
  - **Hybrid Dual-Mode (Private IdP + Public `/admin`)**: Keep IdP private (LAN/Tailnet + `/etc/hosts` or Docker `extra_hosts` + optional `DROPLANE_OIDC_CA_FILE`), set `DROPLANE_OIDC_AUTO_REDIRECT=false` and `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false`, and enroll Standalone Account + TOTP 2FA in `/admin/security`.
  - **Enforced SSO-Only**: Set `DROPLANE_ADMIN_OIDC_ONLY=true` (server disables local password/token web login and revokes non-OIDC sessions).

---

### 6. Post-Deploy Positive & Negative Verification

Always verify BOTH positive health and negative security boundaries after deployment or upgrade:

```bash
DOMAIN="drop.example.com"
PREVIEW_DOMAIN="p.example.com"   # leave empty if single-domain mode

# 1. Health check -> 200 {"status":"ok"}
curl -fsS "https://${DOMAIN}/healthz"

# 2. Root path -> 404 (zero public enumeration)
test "$(curl -s -o /dev/null -w '%{http_code}' "https://${DOMAIN}/")" = "404"

# 3. Admin security headers check (no-store, same-origin referrer, DENY framing, noindex)
curl -sI "https://${DOMAIN}/admin" | grep -iE '^(HTTP/|cache-control:|referrer-policy:|x-frame-options:|content-security-policy:|x-robots-tag:)'

# 4. Wildcard isolation checks (when PREVIEW_DOMAIN is set)
if [ -n "${PREVIEW_DOMAIN}" ]; then
  # A made-up token can only check routing. Confirm isolation with an existing authorized test preview too.
  test "$(curl -s -o /dev/null -w '%{http_code}' "https://${DOMAIN}/w/probe/")" = "404"
  test "$(curl -s -o /dev/null -w '%{http_code}' "https://probe.${PREVIEW_DOMAIN}/admin")" = "404"
  test "$(curl -s -o /dev/null -w '%{http_code}' "https://probe.${PREVIEW_DOMAIN}/healthz")" = "404"
fi
```

Confirm all assertions pass and the service is active (`systemctl is-active droplane.service` or `docker compose ps`) with no errors in recent logs (`journalctl -u droplane.service -n 30 --no-pager`).

---

### 7. Day-2 Operations: Upgrade, Encrypted Backup, Emergency Recovery & Client Binding

- **Encrypted backups** Use `bash deploy/backup.sh create /var/lib/droplane/droplane.db "$backup" "$AGE_RECIPIENT"` with an unused path and a public age recipient. Verify on a recovery machine with `bash deploy/backup.sh verify "$backup" "$identity_file"`. This covers SQLite only. Store protected configuration and TOTP encryption keys separately. For a matched snapshot of the database and artifacts, stop the service for both copies. Keep an encrypted copy off-host.
- **Binary upgrade** Schedule a brief interruption. Verify the backup, previous version and new checksums. Install the binary at `/opt/droplane/releases/<new-tag>/droplane`, switch `/opt/droplane/current`, restart the service and repeat Step 6. If startup migrated SQLite, check schema compatibility before rollback. Restore into an empty directory if needed. Reconcile post-backup access and revocation changes before going live.
- **Offline admin emergency recovery** (lost 2FA device or forgotten standalone password):
  ```bash
  # systemd host:
  sudo -u droplane /opt/droplane/current/droplane admin reset-2fa --data-dir /var/lib/droplane
  sudo -u droplane /opt/droplane/current/droplane admin reset-password --data-dir /var/lib/droplane --username admin

  # Docker host:
  docker exec -it droplane droplane admin reset-2fa --data-dir /data
  docker exec -it droplane droplane admin reset-password --data-dir /data --username admin
  ```
- **Bind local clients & AI Agents to the newly deployed server**:
  - Open `https://<domain>/admin/skills` after signing into the console for ready-to-copy server binding snippets and downloadable `SKILL.md` files; or run `droplane init` + `droplane doctor` on the developer workstation.
