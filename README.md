<img src="assets/icon.svg" width="64" height="64" alt="Droplane">

# Droplane

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[中文文档](README.zh-CN.md)

**Droplane** is a lightweight, self-hosted tool for sharing preview builds with your team or testers.

Build a **Web site**, **Android APK**, or **iOS app**, run one command (or ask your AI coding assistant), and get a private HTTPS link + QR code that cleans itself up after it expires.

It ships as a **single Go binary** (built-in SQLite + Web UI, ~20–40 MiB RAM), so it runs comfortably on the smallest VPS.

---

## What It Publishes

- **Web (`web`)**: Turns a build folder (`dist/`, `build/`, etc.) or `.zip` into a live HTTPS preview URL (supports SPA routing).
- **Android (`android`)**: Uploads an `.apk` and generates a mobile install page + QR code.
- **iOS Ad-Hoc (`ios-adhoc`)**: Signs/exports on macOS (or via optional server `zsign`) and gives testers a one-tap `itms-services://` OTA install QR code.
- **iOS TrollStore (`ios-trollstore`)**: Strips the expiring profile, ad-hoc signs a `.tipa`, and serves a one-tap `apple-magnifier://` install button.
- **iOS TestFlight (`ios-testflight`)**: Uploads via `xcrun altool` (optional) and creates a matching release card + QR code.
- **Multi-OS Bundle (`bundle`)**: Combines Web + Android + iOS builds into **one smart QR code** (`/g/<token>`) that automatically shows each phone the right install button.

Every link uses a random unguessable token, expires automatically (`--ttl 24h`, `7d`, `30d`, `never`), and returns `404` on `/` so nothing can be browsed or listed publicly.

---

## Deploy the Server

> **Deploying with an AI Agent?** Point your agent to [skill/droplane-deploy/SKILL.md](skill/droplane-deploy/SKILL.md) (or let it follow the 4 steps below directly).

### Prerequisites
- A Linux server (1 GiB RAM is plenty) with a domain pointing to it (e.g. `drop.example.com`).
- Public HTTPS in front of Droplane (required for iOS OTA installs and secure cookies).
- **Optional**: a wildcard DNS record `*.p.example.com` if you want isolated subdomain previews (`https://<token>.p.example.com/`). If you skip it, leave `DROPLANE_PREVIEW_DOMAIN` empty and Web previews work on the same domain under `/w/<token>/`.

### Step 1: Start Droplane

Choose **either** Docker Compose or a single static binary (`systemd`).

#### Option A: Docker Compose (Fastest)
```bash
git clone https://github.com/talisk/droplane.git && cd droplane
umask 077 && cp deploy/env.example .env && chmod 600 .env
```
Edit `.env` and set at least these values (generate secrets with `openssl rand -hex 24`):
```ini
DROPLANE_BASE_URL=https://drop.example.com
DROPLANE_PREVIEW_DOMAIN=p.example.com        # leave empty for single-domain mode
DROPLANE_ADMIN_TOKEN=<random-48-hex-chars>   # required: admin API & initial /admin login
DROPLANE_UPLOAD_TOKENS=<random-48-hex-chars> # recommended: upload-only token for devs/CI
DROPLANE_TRUST_PROXY=true
DROPLANE_TRUSTED_PROXY_CIDRS=127.0.0.1/32,172.18.0.1/32 # your reverse proxy peer IP
```
Start the container (listens on `127.0.0.1:8090`):
```bash
docker compose up -d --build
```

#### Option B: Single Static Binary + `systemd` (~15–30 MiB RAM)
Build the binary (on your machine or the server):
```bash
make build-linux-amd64   # or: make build-linux-arm64
```
Install on the Linux server:
```bash
sudo useradd --system --home /var/lib/droplane --shell /usr/sbin/nologin droplane
sudo install -d -o droplane -g droplane -m 0750 /var/lib/droplane
sudo install -d -m 0755 /etc/droplane /opt/droplane/releases/v1
sudo install -m 0755 bin/droplane-linux-amd64 /opt/droplane/releases/v1/droplane
sudo ln -sfn /opt/droplane/releases/v1 /opt/droplane/current
sudo ln -sfn /opt/droplane/current/droplane /usr/local/bin/droplane

# Create /etc/droplane/env (0640) — fill in DROPLANE_BASE_URL and generated tokens
sudo install -o root -g droplane -m 0640 deploy/env.example /etc/droplane/env
sudo nano /etc/droplane/env

# Install & start systemd service (listens on 127.0.0.1:8090)
sudo install -m 0644 deploy/droplane.service.example /etc/systemd/system/droplane.service
sudo systemctl daemon-reload
sudo systemctl enable --now droplane.service
```

### Step 2: Put HTTPS in Front of `127.0.0.1:8090`

Pick whichever reverse proxy you already use:
- **Caddy** (easiest auto-HTTPS): start from [deploy/Caddyfile.example](deploy/Caddyfile.example).
- **Nginx**: start from [deploy/nginx.conf.example](deploy/nginx.conf.example) (keeps streaming uploads enabled and sets `client_max_body_size 512m`).
- **Cloudflare Tunnel / Tailscale Funnel / Traefik**: forward `https://drop.example.com` → `http://127.0.0.1:8090`.

> **Important**: If you use wildcard `DROPLANE_PREVIEW_DOMAIN`, keep `/w/*` blocked on your main domain (already set in both proxy templates) so uploaded Web pages never share an origin with `/admin`. If you use single-domain mode, remove that `/w/*` block.

### Step 3: Verify Deployment
```bash
# 1. Health check -> expects 200 {"status":"ok"}
curl -fsS https://drop.example.com/healthz

# 2. Root path -> expects 404 (no public listing)
curl -s -o /dev/null -w '%{http_code}\n' https://drop.example.com/

# 3. Admin console -> open in your browser
# https://drop.example.com/admin
```

### Step 4: Secure `/admin`
1. Open `https://drop.example.com/admin` and sign in once with `DROPLANE_ADMIN_TOKEN`.
2. Go to **安全与鉴权 (`/admin/security`)** to create a username/password + TOTP 2FA (save the 8 recovery codes), then disable token web login (CLI & API tokens keep working).
3. Want SSO instead (authentik, Authelia, Keycloak, Pocket ID)? See [deploy/oidc-authentik.md](deploy/oidc-authentik.md).
4. Locked out later? Run `droplane admin reset-2fa --data-dir /var/lib/droplane` or `droplane admin reset-password` directly on the server.

### Essential Environment Variables

| Variable | Required | What it does |
| --- | --- | --- |
| `DROPLANE_BASE_URL` | Yes | Public HTTPS URL of your server, e.g. `https://drop.example.com` |
| `DROPLANE_ADMIN_TOKEN` | Yes | Full-access API token (`>= 16` random chars via `openssl rand -hex 24`) |
| `DROPLANE_PREVIEW_DOMAIN` | No | Wildcard domain for Web previews (e.g. `p.example.com`); leave empty for `/w/<token>/` |
| `DROPLANE_UPLOAD_TOKENS` | No | Write-only upload tokens (comma-separated; supports `app1+app2:<secret>` scoping) |
| `DROPLANE_DEFAULT_TTL` | No | Default expiration for uploads (`7d` by default) |
| `DROPLANE_MAX_STORAGE_GB` | No | Disk cap for stored builds (`15` GiB by default) |

See [deploy/env.example](deploy/env.example) for all options (OIDC, Bark/Webhook notifications, `zsign`, quotas).

---

## Connect Your Machine & Publish

### 1. Install CLI & Connect to Your Server
```bash
make install        # installs ~/.local/bin/droplane
make install-skill  # installs all 3 AI Agent Skills to ~/.agents/skills/
droplane init       # creates ~/.config/droplane/config.toml (chmod 600)
```
Put your server URL and token into `~/.config/droplane/config.toml` (or open **`/admin/skills`** on your deployed server to copy a ready-to-run bind command), then check everything works:
```bash
droplane doctor
```

### 2. Publish & Clean Up
```bash
# Publish Web, Android, or iOS
droplane publish web ./dist --app my-web --ttl 7d --notes "Login page"
droplane publish android ./app-release.apk --app my-app
droplane publish ios ./build/App.xcarchive --mode adhoc --app my-app
droplane publish ios ./build/App.xcarchive --mode trollstore --app my-app
droplane publish ios ./build/App.xcarchive --mode testflight --tf-url https://testflight.apple.com/join/XXXX --app my-app

# Publish multiple platforms under ONE smart QR code
droplane publish bundle --app my-app --web ./dist --android ./app-release.apk --ios-adhoc ./build/App.xcarchive

# List, inspect, and delete releases (requires Admin Token)
droplane list --app my-app
droplane revoke <token>
droplane group revoke --revoke-releases <group-token>
droplane stats
```
*(You can also prune old builds, run disk GC, and batch-delete from the web UI at `/admin`.)*

---

## AI Agent Skills

Droplane includes three ready-to-use **Agent Skills** (for Claude Code, Codex, Cursor, Antigravity, etc.). Skill files contain **no server URLs or secrets** — they automatically read `DROPLANE_SERVER`/`DROPLANE_TOKEN` or `~/.config/droplane/config.toml`.

| Skill | File | Use it for | Credential needed |
| --- | --- | --- | --- |
| **`droplane`** | [skill/droplane/SKILL.md](skill/droplane/SKILL.md) | Build, sign, and publish Web / Android / iOS builds (works with CLI or zero-install `curl`) | `DROPLANE_UPLOAD_TOKENS` (recommended) or `DROPLANE_ADMIN_TOKEN` |
| **`droplane-manage`** | [skill/droplane-manage/SKILL.md](skill/droplane-manage/SKILL.md) | List, search, revoke, cascade-delete groups, prune old versions, run disk GC, purge history | `DROPLANE_ADMIN_TOKEN` |
| **`droplane-deploy`** | [skill/droplane-deploy/SKILL.md](skill/droplane-deploy/SKILL.md) | Deploy, configure HTTPS/OIDC/2FA, upgrade, back up, or recover a Droplane server | Server SSH / Docker access |

**Two ways to install them:**
1. From this repo: run `make install-skill`.
2. From any deployed Droplane server: sign in to **`/admin/skills`** to download individual `SKILL.md` files, grab `droplane-skills.zip`, or copy the pre-filled server-binding command.

---

## More Docs

- [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md) — Full deployment matrix, upgrades, backups, and recovery
- [deploy/oidc-authentik.md](deploy/oidc-authentik.md) — TOTP 2FA and OIDC SSO setup (authentik, Authelia, Keycloak, Pocket ID)
- [deploy/preflight.sh](deploy/preflight.sh) — Read-only pre-deploy check for remote Linux servers
- [LICENSE](LICENSE) — MIT License
