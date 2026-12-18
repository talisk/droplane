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
| **Web Preview** (`web`) | `dist/` directory or `.zip` | Auto-packs dir (skips `.env*`, `.git`, `node_modules`), Zip Slip & zip-bomb safe extraction, SPA fallback | Wildcard subdomain (`https://<token>.p.example.com/`) for zero-config root-path SPAs & full origin isolation (plus `/w/<token>/` fallback) |
| **Android** (`android`) | `.apk` | Parses `AndroidManifest.xml` (package, versionName/Code, min/target SDK, icon) + v1/v2/v3 signature check | Mobile landing page + QR code + direct APK download + in-app browser guard |
| **iOS Ad-Hoc** (`ios-adhoc`) | `.xcarchive`, `.ipa`, `.app` | Auto-exports/signs natively on macOS (`xcodebuild`/`codesign`), or optional Linux server `zsign` (MIT); parses `Info.plist` & `embedded.mobileprovision` | `itms-services://` OTA one-tap install, dynamic `manifest.plist`, masked authorized UDID list, iOS 16+ Developer Mode guide |
| **iOS TrollStore** (`ios-trollstore`) | `.xcarchive`, `.ipa`, `.tipa`, `.app` | Strips expiring `embedded.mobileprovision`, preserves entitlements, ad-hoc signs (`codesign -s -` / `ldid`), outputs `.tipa` | One-tap `apple-magnifier://install?url=...` button + direct `.tipa` download fallback |
| **iOS TestFlight** (`ios-testflight`) | `.xcarchive`, `.ipa`, or link | Exports & uploads via `xcrun altool` using App Store Connect API `.p8` key, registers unified release card | Unified landing page & QR code redirecting straight to TestFlight |

### Security & Lifecycle by Default
- **Unguessable tokens**: 130-bit cryptographically random lowercase base32 tokens (safe for both URLs and DNS subdomains).
- **Zero public enumeration**: `/` and unknown paths return `404`. All public pages send `X-Robots-Tag: noindex, nofollow, noarchive` and `Referrer-Policy: no-referrer`.
- **Origin isolation**: Web previews served on `*.<preview-domain>` can never access the primary domain's `/admin` session cookies or API.
- **Separated tokens**: Distinct `DROPLANE_ADMIN_TOKEN` (full admin & `/admin` console) and optional upload-only `DROPLANE_UPLOAD_TOKENS`.
- **Automatic TTL & disk quota GC**: Releases expire automatically (`--ttl 24h`, `7d`, `30d`, `never`), per-app retention trims old builds, and global storage caps prevent VPS disk exhaustion.
- **Notifications**: Built-in generic JSON Webhook and **Bark** push notification support.

---

## Quick Start

### 1. Run the Server

#### Option A: Single Binary / systemd
```bash
make build
DROPLANE_ADMIN_TOKEN="$(openssl rand -hex 24)" \
DROPLANE_BASE_URL="https://drop.example.com" \
DROPLANE_PREVIEW_DOMAIN="p.example.com" \
./bin/droplane serve
```
See [deploy/droplane.service.example](deploy/droplane.service.example) and [deploy/Caddyfile.example](deploy/Caddyfile.example) for hardened production deployment with Caddy.

#### Option B: Docker Compose
```bash
export DROPLANE_ADMIN_TOKEN="$(openssl rand -hex 24)"
export DROPLANE_BASE_URL="https://drop.example.com"
export DROPLANE_PREVIEW_DOMAIN="p.example.com"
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

## License

MIT License — see [LICENSE](LICENSE). Built clean-room in Go using only MIT/BSD/Apache-2.0 dependencies.
