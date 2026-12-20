# Droplane Deployment Guide

Droplane is built to adapt cleanly to different self-hosted environments without forcing a single hosting stack, reverse proxy, DNS setup, or identity provider. Pick one choice from each axis below and combine them freely.

---

## 1. Choose Your Runtime

### Option A: Single Static Binary + `systemd` (Lowest Overhead, ~15–30 MiB RAM)
Ideal for 1–2 GiB Linux VPS instances without swap.

```bash
# Build static Linux amd64 binary (CGO_ENABLED=0)
make build-linux-amd64

# On the server:
sudo useradd --system --home /var/lib/droplane --shell /usr/sbin/nologin droplane
sudo install -d -o droplane -g droplane -m 0750 /var/lib/droplane
sudo install -d -m 0755 /etc/droplane /opt/droplane/releases/v1
sudo install -m 0755 droplane-linux-amd64 /opt/droplane/releases/v1/droplane
sudo ln -sfn /opt/droplane/releases/v1 /opt/droplane/current
sudo ln -sfn /opt/droplane/current/droplane /usr/local/bin/droplane

# Configure /etc/droplane/env (root:droplane 0640) from deploy/env.example
sudo install -o root -g droplane -m 0640 deploy/env.example /etc/droplane/env
# Edit /etc/droplane/env with your domain and tokens, then install unit:
sudo install -m 0644 deploy/droplane.service.example /etc/systemd/system/droplane.service
sudo systemctl daemon-reload
sudo systemctl enable --now droplane.service
```

### Option B: Docker / Docker Compose
Ideal when you already manage services with Docker or Portainer.

```bash
cp deploy/env.example .env
# Edit .env: set DROPLANE_BASE_URL and DROPLANE_ADMIN_TOKEN (plus optional OIDC / preview domain)
docker compose up -d
```

- `docker-compose.yml` passes through **all** Droplane environment variables (core, standalone admin bootstrap, OIDC SSO, quotas, notifications, optional `zsign`) and sets `DROPLANE_TRUST_PROXY=true` by default for reverse-proxied deployments.
- To connect a Dockerized Droplane to a **private LAN/Tailnet IdP** (e.g. homelab `authentik`), uncomment `extra_hosts` (and optional CA mount) in [docker-compose.yml](../docker-compose.yml).

---

## 2. Choose Your Domain & Reverse Proxy Topology

| Topology | DNS Required | Web Preview URL | Best For |
| --- | --- | --- | --- |
| **Wildcard Preview Domain** (Recommended) | `drop.example.com` + `*.p.example.com` (DNS-01 TLS) | `https://<token>.p.example.com/` | Full origin isolation from `/admin` + zero-config root-path SPAs (Vite, Next, Vue, React) |
| **Single-Domain Mode** | `drop.example.com` only (standard HTTP-01 TLS) | `https://drop.example.com/w/<token>/` | Fastest setup when DNS-01 wildcard certs are unavailable (leave `DROPLANE_PREVIEW_DOMAIN=` empty) |

### Reverse Proxy Templates
- **Caddy** (recommended for automatic HTTPS & DNS-01 wildcards): [Caddyfile.example](Caddyfile.example) and optional DNS plugin builder [caddy-dns-tencentcloud.Dockerfile.example](caddy-dns-tencentcloud.Dockerfile.example) (swap the `--with` module for `cloudflare`, `route53`, `alidns`, etc.).
- **Nginx** (standard VPS / 1Panel / existing Nginx): [nginx.conf.example](nginx.conf.example) — includes streaming uploads (`proxy_request_buffering off`), large upload body limit (`512m`), unspoofable `X-Forwarded-For` / `X-Real-IP`, and optional `/admin` CIDR restriction.
- **Cloudflare Tunnel / Tailscale Funnel / Traefik**: Point the tunnel/router target to `http://127.0.0.1:8090`, set `DROPLANE_BASE_URL=https://drop.example.com`, set `DROPLANE_TRUST_PROXY=true`, and leave `DROPLANE_PREVIEW_DOMAIN` empty for single-domain mode (or configure a wildcard route for `*.p.example.com`).

> **iOS OTA requirement**: iOS `itms-services://` Ad-Hoc installs require a publicly trusted HTTPS certificate on `DROPLANE_BASE_URL`.

---

## 3. Choose Your `/admin` Authentication Model

Droplane separates **CLI / CI automation tokens** (`DROPLANE_ADMIN_TOKEN`, `DROPLANE_UPLOAD_TOKENS`) from **Web Console (`/admin`) human authentication**, letting you deploy any of four security models:

| Model | Public `/admin`? | Public IdP? | Configuration Summary |
| --- | --- | --- | --- |
| **1. Hybrid Dual-Mode (Private OIDC + Public 2FA)** | Yes | **No** (LAN/Tailnet only) | Set `DROPLANE_OIDC_*` + `DROPLANE_OIDC_AUTO_REDIRECT=false` + `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false`; enroll **Standalone Account + TOTP 2FA** in `/admin/security`. Use 1-click SSO on LAN/VPN, and Password + 6-digit TOTP on public 4G/5G without exposing your homelab IdP. |
| **2. Standalone Account + TOTP 2FA** | Yes | None needed | Zero external dependencies. Sign in once (or bootstrap via `DROPLANE_ADMIN_USERNAME` + `DROPLANE_ADMIN_PASSWORD_HASH`), enroll TOTP 2FA in `/admin/security`, and set `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false`. |
| **3. Public OIDC SSO-Only** | Yes | Yes | Set `DROPLANE_OIDC_*` + `DROPLANE_OIDC_ALLOWED_GROUPS` + `DROPLANE_OIDC_AUTO_REDIRECT=true` + `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false` (append `/admin?local=1` to bypass auto-redirect). |
| **4. Network-Restricted `/admin`** | **No** (VPN/Tailnet/LAN only) | Optional | Uncomment the `/admin` IP/CIDR allowlist block in [Caddyfile.example](Caddyfile.example) or [nginx.conf.example](nginx.conf.example); pair with Standalone 2FA, OIDC, or Admin Token inside your private network. |

See [oidc-authentik.md](oidc-authentik.md) for complete TOTP 2FA, authentik, Authelia, Keycloak, and Pocket ID setup guides.

---

## 4. Operations: Preflight, Upgrades, Backup & Emergency Recovery

- **Remote host preflight (read-only)**:
  ```bash
  bash deploy/preflight.sh user@your-vps drop.example.com probe.p.example.com
  ```
- **Zero-downtime binary upgrade (systemd)**: place the new binary in `/opt/droplane/releases/<tag>/droplane`, switch symlink `/opt/droplane/current`, and run `systemctl restart droplane.service`. SQLite migrations run automatically on startup.
- **Backup**: back up `/etc/droplane/env` (or `.env`) and `/var/lib/droplane/droplane.db` (e.g. `sqlite3 /var/lib/droplane/droplane.db ".backup /tmp/droplane-backup.db"`). Artifact files under `/var/lib/droplane/artifacts/` are ephemeral by TTL.
- **Offline admin recovery** (lost 2FA device or forgotten standalone password):
  ```bash
  # Disable 2FA and revoke active web sessions
  droplane admin reset-2fa --data-dir /var/lib/droplane

  # Reset standalone password from stdin and revoke active web sessions
  printf '%s\n' 'NewStrongPasswordHere' | droplane admin reset-password --data-dir /var/lib/droplane --username admin
  ```
  *(In Docker: `docker exec -i droplane droplane admin reset-2fa --data-dir /data`)*
