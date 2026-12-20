<img src="assets/icon.svg" width="64" height="64" alt="Droplane">

# Droplane

[![CI](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[中文文档](README.zh-CN.md)

**Droplane** is an ultra-lightweight, MIT-licensed, self-hosted **artifact acceptance platform + unified CLI + AI Agent Skill**. Publish local **Web**, **Android**, and **iOS (Ad-Hoc OTA, TrollStore, and TestFlight)** builds with a single command and hand stakeholders an unguessable HTTPS link & QR code that automatically expires.

Designed as a **single Go binary** with pure-Go SQLite, embedded Web UI, zero external runtime dependencies, and a ~20–40 MiB RAM footprint (runs comfortably on a 1–2 GiB VPS without swap).

---

## Features

| Artifact Mode | Input | Signing / Processing | Public QA Experience |
| --- | --- | --- | --- |
| **Web Preview** (`web`) | `dist/` directory or `.zip` | Auto-packs explicit build dir (skips dotfiles/keys/DBs, inspects `.zip` before upload), Zip Slip & zip-bomb safe `os.Root` extraction, SPA fallback | Wildcard subdomain (`https://<token>.p.example.com/`) with main-origin `/w/` blocked for full origin isolation (or CSP-sandboxed `/w/<token>/` in single-domain mode) |
| **Android** (`android`) | `.apk` | Parses binary `AndroidManifest.xml` (package, versionName/Code, min/target SDK, bounded icon) + v1/v2/v3 marker detection (optional `apksigner` verification & publisher pinning) | Mobile landing page (clearly separating unverified markers vs verified signatures) + QR code + direct APK download + in-app browser guard |
| **iOS Ad-Hoc** (`ios-adhoc`) | `.xcarchive`, `.ipa`, `.app` | Auto-exports/signs natively on macOS (`xcodebuild`/`codesign`), or optional Linux server `zsign` (MIT); parses `Info.plist` & `embedded.mobileprovision` | `itms-services://` OTA one-tap install, dynamic `manifest.plist`, masked authorized UDID list, iOS 16+ Developer Mode guide |
| **iOS TrollStore** (`ios-trollstore`) | `.xcarchive`, `.ipa`, `.tipa`, `.app` | Strips expiring `embedded.mobileprovision`, preserves entitlements, ad-hoc signs (`codesign -s -` / `ldid`), outputs `.tipa` | One-tap `apple-magnifier://install?url=...` button + direct `.tipa` download fallback |
| **iOS TestFlight** (`ios-testflight`) | `.xcarchive`, `.ipa`, or link | Exports & uploads via `xcrun altool` using App Store Connect API `.p8` key, registers unified release card | Unified landing page & QR code redirecting straight to TestFlight |

### Security & Lifecycle by Default
- **Unguessable tokens**: 128-bit cryptographically random tokens encoded as 26-character lowercase Base32 (safe for both URLs and DNS subdomains).
- **Zero public enumeration**: `/` and unknown paths return `404`. All token-gated public responses send `X-Robots-Tag: noindex, nofollow, noarchive`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Origin isolation**: When `DROPLANE_PREVIEW_DOMAIN` is configured, Web previews run exclusively on `*.<preview-domain>` and primary-domain `/w/*` requests are refused (`404`); in single-domain mode, `/w/<token>/` enforces an opaque-origin CSP sandbox.
- **Separated & project-scoped tokens**: Distinct `DROPLANE_ADMIN_TOKEN` (full admin & read/list/revoke API), write-only `DROPLANE_UPLOAD_TOKENS` (supports `app1+app2:secret` project scoping; cannot read releases/groups or invoke server resigning), and dedicated `DROPLANE_SIGN_TOKENS` for server-side `zsign`.
- **Automatic TTL & disk quota GC**: Releases expire automatically (`--ttl 24h`, `7d`, `30d`, `never`), per-app retention trims old builds, and global storage caps prevent VPS disk exhaustion.
- **Notifications**: Built-in generic JSON Webhook and **Bark** push notification support.

---

## Quick Start

### 1. Run the Server (Flexible Deployment Options)

Droplane supports multiple hosting runtimes, reverse proxies, DNS topologies, and `/admin` authentication models — see the full matrix in [deploy/DEPLOYMENT.md](deploy/DEPLOYMENT.md):

| Dimension | Supported Options | Templates / Guides |
| --- | --- | --- |
| **Runtime** | Single static Go binary + `systemd` (~15–30 MiB RAM), or Docker / Docker Compose | [deploy/droplane.service.example](deploy/droplane.service.example), [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml) |
| **Reverse Proxy & TLS** | Caddy (auto HTTPS / DNS-01), Nginx, Cloudflare Tunnel / Tailscale Funnel / Traefik | [deploy/Caddyfile.example](deploy/Caddyfile.example), [deploy/nginx.conf.example](deploy/nginx.conf.example) |
| **Domain Topology** | Wildcard preview domain (`*.p.example.com`) for origin-isolated SPAs, **or** single-domain mode (`/w/<token>/`, leave `DROPLANE_PREVIEW_DOMAIN` empty) | [deploy/env.example](deploy/env.example) |
| **`/admin` Auth** | 1) Private `/admin` behind VPN/Tailscale; 2) Public Standalone Account + TOTP 2FA; 3) Public OIDC SSO-only; 4) **Hybrid Dual-Mode** (Private LAN/Tailnet OIDC SSO + Public Standalone 2FA) | [deploy/oidc-authentik.md](deploy/oidc-authentik.md) |

#### Option A: Single Binary / systemd
```bash
make build
DROPLANE_ADMIN_TOKEN="$(openssl rand -hex 24)" \
DROPLANE_BASE_URL="https://drop.example.com" \
DROPLANE_PREVIEW_DOMAIN="p.example.com" \
./bin/droplane serve
```

#### Option B: Docker Compose
```bash
cp deploy/env.example .env
# Edit .env (set DROPLANE_BASE_URL, DROPLANE_ADMIN_TOKEN, and optional preview domain / OIDC)
docker compose up -d
```

### 2. Install the Local CLI & Agent Skill
```bash
make install        # installs ~/.local/bin/droplane
make install-skill  # installs ~/.agents/skills/droplane/SKILL.md (+ Claude/Codex symlinks)
droplane init       # creates ~/.config/droplane/config.toml (mode 0600)
droplane doctor     # verifies local Xcode/codesign/altool & server connectivity
```

### 3. Publish from Any Project
```bash
# Web static build
droplane publish web ./dist --app my-web --ttl 7d --notes "Login redesign"

# Android APK
droplane publish android ./app-release.apk --app my-app --ttl 7d

# iOS Ad-Hoc OTA (auto-signs .xcarchive on macOS)
droplane publish ios ./build/App.xcarchive --mode adhoc --app my-app

# iOS TrollStore (strips profile, pseudo-signs, packs .tipa)
droplane publish ios ./build/App.xcarchive --mode trollstore --app my-app

# iOS TestFlight (uploads via xcrun altool ASC API key + registers landing card)
droplane publish ios ./build/App.xcarchive --mode testflight \
  --tf-url https://testflight.apple.com/join/XXXXXXXX --app my-app

# Manage releases
droplane list --app my-app
droplane revoke <token>
droplane stats
```

---

## Admin Console Auth, 2FA & Self-Hosted OIDC (authentik)

The `/admin` console provides full app/release inventory, storage & orphan auditing, retention-based pruning, batch revocation, and dedicated security management (`/admin/security`):

- **Standalone Auth + TOTP 2FA**: Create an independent admin username & PBKDF2-HMAC-SHA256 (600k) password, enroll RFC 6238 TOTP 2FA with replay protection and 8 one-time recovery codes, manage active sessions, and disable raw `DROPLANE_ADMIN_TOKEN` web login (while keeping CLI/API tokens untouched).
- **Self-Hosted OIDC SSO**: Native OIDC Authorization Code + PKCE (`S256`) + JWKS (`RS256`/`PS256`/`ES256`) verification + `groups`/`email`/`subject` allowlists for **authentik**, Authelia, Keycloak, Pocket ID, etc. Register `<DROPLANE_BASE_URL>/admin/auth/oidc/callback` and set `DROPLANE_OIDC_ISSUER` + `DROPLANE_OIDC_CLIENT_ID` (+ `DROPLANE_OIDC_CLIENT_SECRET`).
- **Offline Recovery CLI**: `droplane admin hash-password`, `droplane admin reset-password`, and `droplane admin reset-2fa`.

Full step-by-step setup guide: [deploy/oidc-authentik.md](deploy/oidc-authentik.md).

---

## License

MIT License — see [LICENSE](LICENSE). Built clean-room in Go using only MIT/BSD/Apache-2.0 dependencies.
