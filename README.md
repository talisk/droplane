<img src="assets/icon.svg" width="64" height="64" alt="Droplane">

# Droplane

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[中文文档](README.zh-CN.md)

**Droplane** is a lightweight, self-hosted tool for sharing preview builds with your team or testers.

Build a **Web site**, **Android APK**, or **iOS app**, then run one command to get an HTTPS link and QR code. **Anyone with the link can access the build.** Expiring links stop working at the deadline. Background cleanup reclaims disk space later.

The Go binary includes a web console and uses SQLite and local files. It suits small QA teams that can tolerate brief downtime during restarts. Run one instance per data directory. Multi-node failover and off-site replication require separate infrastructure. Review the [self-audit and remediation record](SECURITY_AUDIT.md) and [recovery procedure](deploy/DEPLOYMENT.md#operations) before deployment.

---

## What It Publishes

- **Web (`web`)**: Turns a build folder (`dist/`, `build/`, etc.) or `.zip` into a live HTTPS preview URL (supports SPA routing).
- **Android (`android`)**: Uploads an `.apk` and generates a mobile install page + QR code.
- **iOS Ad-Hoc (`ios-adhoc`)**: Signs/exports on macOS (or via optional server `zsign`) and gives testers a one-tap `itms-services://` OTA install QR code.
- **iOS TrollStore (`ios-trollstore`)**: Strips the expiring profile, ad-hoc signs a `.tipa`, and serves a one-tap `apple-magnifier://` install button.
- **iOS TestFlight (`ios-testflight`)**: Uploads via `xcrun altool` (optional) and creates a matching release card + QR code.
- **Multi-OS Bundle (`bundle`)**: Combines Web + Android + iOS builds into **one smart QR code** (`/g/<token>`) that automatically shows each phone the right install button.

Links use random tokens. Choose `--ttl 24h`, `7d`, `30d`, or `never` for permanent access. The root path `/` returns `404`. Keep preview hostnames, complete URLs and QR codes out of proxy logs and analytics.

---

## Deploy the Server

> **Deploying with an AI Agent?** Point your agent to [skill/droplane-deploy/SKILL.md](skill/droplane-deploy/SKILL.md) (or let it follow the 4 steps below directly).

### Prerequisites
- A Linux server with a DNS name that your testers can resolve (e.g. `drop.example.com`).
- Use HTTPS for remote access. Private DNS on a LAN or VPN works when clients trust the certificate. Plain HTTP is limited to loopback. For iOS Ad-Hoc OTA, the device must reach and trust both the manifest and package URLs.
- **Optional**: a wildcard DNS record `*.p.example.com` if you want isolated subdomain previews (`https://<token>.p.example.com/`). Leave `DROPLANE_PREVIEW_DOMAIN` empty for sandboxed previews under `/w/<token>/`. Prefer wildcard mode for apps that need cookies, localStorage, root paths or ES modules.
- **Build toolchain** *(when building from source)*: Option A requires Docker Compose; Option B and the local CLI require **Go `>= 1.27.5`** and **`make`** on your build machine (distro packages such as Debian 12's `golang-go` 1.19 are too old — cross-compile from your workstation or use Docker Compose).

Check [GitHub Releases](https://github.com/talisk/droplane/releases) for available binaries, or run `make dist` to build for Linux amd64, Linux arm64 and macOS arm64. See [build and verification steps](deploy/DEPLOYMENT.md#releases).

### Step 1: Start Droplane

Choose **either** Docker Compose or a single static binary (`systemd`).

#### Option A: Docker Compose (Fastest)
```bash
git clone https://github.com/talisk/droplane.git && cd droplane
umask 077 && cp deploy/env.example .env && chmod 600 .env
```
Edit `.env` using your HTTPS origin with no subpath, query or fragment. Replace the trusted addresses with your proxy peer IPs. Leave the preview domain empty for a single domain or use a wildcard base such as `p.example.com`.

```ini
DROPLANE_BASE_URL=https://drop.example.com
DROPLANE_PREVIEW_DOMAIN=
DROPLANE_ADMIN_TOKEN=
DROPLANE_UPLOAD_TOKENS=
DROPLANE_DATA_ENCRYPTION_KEY=
DROPLANE_TRUST_PROXY=true
DROPLANE_TRUSTED_PROXY_CIDRS=127.0.0.1/32,172.18.0.1/32
```

**Fill in the blank secrets before starting.** Run `openssl rand -hex 24` separately for each secret to generate distinct 48-character hex strings. The admin token is required. Prefix the upload secret with the app slug and a colon, e.g. `my-app:`, and give CI only the secret after the colon. Back up the independent TOTP data encryption key separately. Each API token needs at least 32 characters. In Compose `.env` files, single-quote entire values containing `$`, including password hashes, OIDC secrets, signing passwords and notification URLs.

**Upgrading from v0.1.0?** Follow the [key migration and rollback steps](deploy/DEPLOYMENT.md#upgrade) first. If you used an example token, restrict access and rotate it immediately. Disabling token login in the console leaves admin API access enabled.

Run `bash deploy/preflight.sh --check-env .env` to review the file locally. Revisit token login warnings once you have completed the initial sign-in.

Start the container (listens on `127.0.0.1:8090`):
```bash
docker compose up -d --build
```

#### Option B: Single Static Binary + `systemd`
Clone and cross-compile a static binary on your workstation (requires Go `>= 1.27.5` and `make`):
```bash
git clone https://github.com/talisk/droplane.git && cd droplane
ARCH=amd64                      # use arm64 for ARM64 / Apple Silicon VMs
make "build-linux-${ARCH}"

# Upload the binary and templates to your Linux server:
scp "bin/droplane-linux-${ARCH}" deploy/env.example deploy/droplane.service.example user@your-vps:/tmp/
```
Install and start on the Linux server (`ssh user@your-vps`):
```bash
ARCH=amd64                      # match the binary you uploaded (amd64 or arm64)
sudo useradd --system --home /var/lib/droplane --shell /usr/sbin/nologin droplane
sudo install -d -o droplane -g droplane -m 0750 /var/lib/droplane
sudo install -d -m 0755 /etc/droplane /opt/droplane/releases/v1
sudo install -m 0755 "/tmp/droplane-linux-${ARCH}" /opt/droplane/releases/v1/droplane
sudo ln -sfn /opt/droplane/releases/v1 /opt/droplane/current
sudo ln -sfn /opt/droplane/current/droplane /usr/local/bin/droplane

# Create /etc/droplane/env (0640) — set DROPLANE_BASE_URL and random tokens (`openssl rand -hex 24`)
# Optional: uncomment DROPLANE_PREVIEW_DOMAIN only if you configured wildcard DNS + DNS-01 TLS
sudo install -o root -g droplane -m 0640 /tmp/env.example /etc/droplane/env
sudo nano /etc/droplane/env

# Install & start systemd service (listens on 127.0.0.1:8090; loopback proxy headers trusted by default)
sudo install -m 0644 /tmp/droplane.service.example /etc/systemd/system/droplane.service
rm -f "/tmp/droplane-linux-${ARCH}" /tmp/env.example /tmp/droplane.service.example
sudo systemctl daemon-reload
sudo systemctl enable --now droplane.service
```

### Step 2: Put HTTPS in Front of `127.0.0.1:8090`

Pick whichever reverse proxy you already use:
- **Caddy** (easiest auto-HTTPS): start from [deploy/Caddyfile.example](deploy/Caddyfile.example). Stock `caddy` handles single-domain HTTP-01 TLS out of the box; wildcard `*.p.example.com` TLS requires a Caddy build with a DNS-01 plugin (`xcaddy` or Docker, see [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md)).
- **Nginx**: start from [deploy/nginx.conf.example](deploy/nginx.conf.example) (keeps streaming uploads enabled and sets `client_max_body_size 512m`).
- **Cloudflare Tunnel / Tailscale Funnel / Traefik**: forward `https://drop.example.com` → `http://127.0.0.1:8090`.

> **Important**: The templates default to single-domain mode. For wildcard previews enable both `Wildcard 1/2` (block primary-domain `/w/*`) and `Wildcard 2/2` (proxy the preview subdomain). Restrict `/admin` to a VPN or trusted networks where possible. Have your proxy overwrite client-supplied forwarding headers.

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
2. Go to **安全与鉴权 (`/admin/security`)** to create a username/password + TOTP 2FA (save the 8 recovery codes), then test that account in a separate browser before disabling token web login. This signs out all token-based web sessions. CLI and API access continue to work.
3. Want SSO instead (authentik, Authelia, Keycloak, Pocket ID)? See [deploy/oidc-authentik.md](deploy/oidc-authentik.md).
4. Locked out later? Run `sudo -u droplane droplane admin reset-2fa --data-dir /var/lib/droplane` or `sudo -u droplane droplane admin reset-password --data-dir /var/lib/droplane --username admin` directly on the server (always run as the `droplane` user so SQLite file ownership stays intact).

### Essential Environment Variables

| Variable | Required | What it does |
| --- | --- | --- |
| `DROPLANE_BASE_URL` | Yes | HTTPS URL reachable by testers, e.g. `https://drop.example.com` |
| `DROPLANE_ADMIN_TOKEN` | Yes | Full-access API token (`>= 32` random chars via `openssl rand -hex 24`) |
| `DROPLANE_PREVIEW_DOMAIN` | No | Wildcard domain for Web previews (e.g. `p.example.com`); leave empty for `/w/<token>/` |
| `DROPLANE_UPLOAD_TOKENS` | No | Write-only upload tokens (comma-separated; supports `app1+app2:<secret>` scoping) |
| `DROPLANE_ALLOW_TROLLSTORE` | No | Defaults to `true`. Set `false` to block new TrollStore releases and groups containing them. Revoke existing links separately |
| `DROPLANE_DEFAULT_TTL` | No | Default expiration for uploads (`7d` by default) |
| `DROPLANE_MAX_STORAGE_GB` | No | Disk cap for stored builds (`15` GiB by default) |

**iOS signing** Prefer signing on a controlled build machine. Remote signing permits admin and signing tokens by default. Set `DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN=true` to allow only dedicated signing tokens. Set the optional app, bundle and team restrictions explicitly. Check device support and team policy before enabling TrollStore distribution. See [signing and distribution controls](deploy/DEPLOYMENT.md#signing).

See [deploy/env.example](deploy/env.example) for all options (OIDC, Bark/Webhook notifications, `zsign`, quotas).

---

## Connect Your Machine & Publish

### 1. Install CLI & Connect to Your Server
```bash
make install        # installs ~/.local/bin/droplane (ensure ~/.local/bin is in your PATH)
make install-skill  # installs all 3 AI Agent Skills to ~/.agents/skills/
droplane init       # creates ~/.config/droplane/config.toml (chmod 600)
```
Put your server URL and token into `~/.config/droplane/config.toml` (or open **`/admin/skills`** on your deployed server to copy a ready-to-run bind command; for private/internal CA HTTPS, set `ca_file` in `config.toml` or `DROPLANE_CA_FILE` / `SSL_CERT_FILE`), then check everything works:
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

`--resign-remote` requires an exported `.ipa` file. Bundles validate inputs before publishing individual releases. If an upload fails or the server explicitly rejects the group, an admin client attempts to revoke confirmed releases from that run. Upload and sign tokens cannot revoke. An uncertain group result preserves the releases. Follow the CLI's [cleanup instructions](deploy/DEPLOYMENT.md#bundle-recovery) before retrying.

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
- [deploy/backup.sh](deploy/backup.sh) — Encrypted online SQLite backups and test restores. Back up artifacts and configuration separately
- [Security and private reporting](SECURITY.md) · [Contributing and validation](CONTRIBUTING.md)
- [LICENSE](LICENSE) — MIT License
