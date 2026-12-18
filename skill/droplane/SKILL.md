---
name: droplane
description: Build, package, sign (iOS Ad-Hoc / TrollStore / TestFlight), and publish Web, Android APK, and iOS preview artifacts to a self-hosted Droplane server over public HTTPS, returning acceptance URLs and QR codes. Works on any macOS/Linux/cloud device via the `droplane` CLI or zero-install `curl` API fallback. Use whenever the user asks to publish, ship, preview, or share a build artifact from any project for mobile QR install or public web QA.
---

# Droplane Artifact Publisher Skill

Use this skill when the user wants to publish a build artifact from the current project to a self-hosted **Droplane** server for public QA / acceptance:
- **Web** static sites / SPAs (Vite, Next.js static export, Nuxt, Vue, React, Flutter Web) → live wildcard-subdomain preview URL + QR code
- **Android** `.apk` → public acceptance page + QR code direct install
- **iOS** in any of three modes:
  - `adhoc`: Apple Developer Ad-Hoc OTA (`itms-services://`) for registered test devices (auto-signs `.xcarchive` / `.ipa` natively on macOS, or optionally via server `zsign`)
  - `trollstore`: TrollStore permanent install (`apple-magnifier://install?url=...` + `.tipa` direct download; strips `embedded.mobileprovision` and ad-hoc pseudo-signs)
  - `testflight`: Exports & uploads via `xcrun altool` (App Store Connect API `.p8` key) and publishes a unified TestFlight acceptance card + QR code

## Security & Secret Rules

- **NEVER** commit `~/.config/droplane/config.toml`, API tokens, `.p8` keys, `.p12` certs, or `.mobileprovision` files into any project repository.
- **NEVER** print raw Bearer tokens, `.p8` key contents, or `.p12` passwords in chat output or logs.
- On shared or remote public devices, prefer a **least-privilege upload-only token** (`DROPLANE_UPLOAD_TOKENS` on the server) instead of the admin token; upload-only tokens can publish releases (`POST /api/v1/releases`) but cannot list all apps, revoke releases, or access `/admin`.
- Optional non-sensitive project defaults belong in `.droplane.yaml` only.

## Configuration Resolution (Any Public Device)

Droplane accepts credentials from either:
1. **Environment variables** (ideal for remote/CI/cloud agents):
   - `DROPLANE_SERVER` (e.g. `https://drop.example.com`)
   - `DROPLANE_TOKEN` (upload-only or admin Bearer token)
2. **Private user config file**: `~/.config/droplane/config.toml` (mode `0600`):
   ```toml
   server = "https://drop.example.com"
   token = "<your-upload-or-admin-token>"
   default_ttl = "7d"
   ```

If neither `DROPLANE_SERVER`/`DROPLANE_TOKEN` nor `~/.config/droplane/config.toml` is configured, ask the user to configure them locally (mode `0600`) — never invent server URLs or tokens.

## Standard Workflow

### 1. Detect Transport Mode (CLI vs Zero-Install `curl` Fallback)

Check if `droplane` is installed:
```bash
command -v droplane && droplane doctor
```
- **If `droplane` CLI is installed** → use Path A (`droplane publish ... --json`), which supports automatic artifact detection, Git metadata, local macOS iOS signing (`xcodebuild` / `codesign` / `xcrun altool`), and local QR PNG output.
- **If `droplane` CLI is NOT installed** (e.g. a fresh Linux/cloud/public device without Go) → use Path B (zero-install `curl` + `zip` directly against the Droplane REST API over public HTTPS). Note: local `.xcarchive` signing/TestFlight upload requires macOS Xcode tools + `droplane` CLI, whereas Web, Android `.apk`, pre-signed `.ipa`/`.tipa`, and TestFlight link registration work from **any** OS with `curl`.

### 2. Locate or Build the Artifact

Check if the project already has a fresh build artifact or needs a build first. Check `.droplane.yaml` if present.

- **Web**:
  - Build commands: `pnpm build`, `npm run build`, `yarn build`, `flutter build web`
  - Common output dirs: `dist/`, `build/web/`, `build/`, `out/`, `.output/public/`
  - Verify `index.html` exists in the output dir. Always exclude `.env`, `.env.*`, `.git`, `node_modules`, `.DS_Store`.
- **Android**:
  - Build commands: `./gradlew assembleRelease` (or `assembleDebug`), `flutter build apk --release`
  - Common output paths: `app/build/outputs/apk/`, `build/app/outputs/flutter-apk/`
- **iOS**:
  - `adhoc`: `.xcarchive` or Ad-Hoc signed `.ipa`
  - `trollstore`: unsigned `.xcarchive`/`.app` (macOS CLI strips profile & pseudo-signs) or pre-built `.tipa`
  - `testflight`: requires `--tf-url https://testflight.apple.com/join/...` (or `external_url`)

### 3A. Publish with `droplane` CLI (Preferred)

Always pass `--json` (for clean parsing) and optionally `--qr-out /tmp/droplane-qr-<app>.png`:

```bash
# Web preview
droplane publish web ./dist --app <slug> --ttl 7d --notes "<summary>" --qr-out /tmp/droplane-qr.png --json

# Android APK
droplane publish android ./path/to/app-release.apk --app <slug> --ttl 7d --notes "<summary>" --qr-out /tmp/droplane-qr.png --json

# iOS Ad-Hoc OTA
droplane publish ios ./build/App.xcarchive --mode adhoc --app <slug> --ttl 7d --notes "<summary>" --qr-out /tmp/droplane-qr.png --json

# iOS TrollStore
droplane publish ios ./build/App.xcarchive --mode trollstore --app <slug> --ttl 7d --notes "<summary>" --qr-out /tmp/droplane-qr.png --json

# iOS TestFlight
droplane publish ios ./build/App.xcarchive --mode testflight --tf-url https://testflight.apple.com/join/<code> --app <slug> --ttl 14d --notes "<summary>" --qr-out /tmp/droplane-qr.png --json
```

### 3B. Zero-Install `curl` Fallback (Any Public Linux/macOS/Cloud Device)

Load `DROPLANE_SERVER` and `DROPLANE_TOKEN` from environment or `~/.config/droplane/config.toml` (never echo the token):

```bash
# Helper: load from ~/.config/droplane/config.toml if env vars are unset
if [ -z "${DROPLANE_SERVER:-}" ] || [ -z "${DROPLANE_TOKEN:-}" ]; then
  eval "$(python3 - <<'PY'
import os, shlex, tomllib
p = os.path.expanduser("~/.config/droplane/config.toml")
cfg = tomllib.load(open(p, "rb"))
print("DROPLANE_SERVER=" + shlex.quote(cfg.get("server", "").rstrip("/")))
print("DROPLANE_TOKEN=" + shlex.quote(cfg.get("token", "")))
PY
)"
fi
BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
SHA="$(git rev-parse HEAD 2>/dev/null || true)"

# 1) Web directory -> safe zip (skips .env*, .git, node_modules) -> upload
(cd ./dist && zip -qr /tmp/droplane-web.zip . -x "*.git*" "*node_modules/*" ".env" ".env.*" "*/.env" "*/.env.*" "*.DS_Store" "__MACOSX/*")
curl -fsS -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -H "Authorization: Bearer ${DROPLANE_TOKEN}" \
  -F "kind=web" -F "app=<slug>" -F "ttl=7d" -F "spa_fallback=true" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@/tmp/droplane-web.zip"
rm -f /tmp/droplane-web.zip

# 2) Android APK
curl -fsS -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -H "Authorization: Bearer ${DROPLANE_TOKEN}" \
  -F "kind=android" -F "app=<slug>" -F "ttl=7d" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@./path/to/app-release.apk"

# 3) iOS Ad-Hoc (.ipa; add -F "resign=true" if server zsign is enabled)
curl -fsS -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -H "Authorization: Bearer ${DROPLANE_TOKEN}" \
  -F "kind=ios-adhoc" -F "app=<slug>" -F "ttl=7d" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@./path/to/App.ipa"

# 4) iOS TrollStore (.tipa)
curl -fsS -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -H "Authorization: Bearer ${DROPLANE_TOKEN}" \
  -F "kind=ios-trollstore" -F "app=<slug>" -F "ttl=7d" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@./path/to/App.tipa"

# 5) iOS TestFlight (link registration)
curl -fsS -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -H "Authorization: Bearer ${DROPLANE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"app":"<slug>","kind":"ios-testflight","version":"1.0.0","build_number":"1","ttl":"14d","notes":"<summary>","external_url":"https://testflight.apple.com/join/<code>"}'
```

### 4. Present Acceptance Summary

Parse the JSON response and report clearly:
1. **Acceptance Landing URL** (`urls.landing_url`) and (for Web) **Direct Preview URL** (`urls.web_preview_url`).
2. **QR Code** (`urls.qr_png_url`, plus embed `/tmp/droplane-qr.png` if generated locally and supported by the client UI).
3. **Artifact Metadata**: platform mode, version/build, bundle ID / package, file size, SHA-256 prefix, and expiration time (`expires_at`).
4. **Platform-specific tip**:
   - *iOS Ad-Hoc*: Open in Safari; iOS 16+ requires Developer Mode enabled once; device UDID must be in the Ad-Hoc profile (`meta.provisioned_device_count` devices included).
   - *iOS TrollStore*: Open in Safari with TrollStore "URL Scheme Enabled", or tap secondary button to download `.tipa` and import via Share sheet.
   - *iOS TestFlight*: Tap TestFlight link (note Apple processing may take a few minutes for newly uploaded builds).

### 5. Lifecycle Management (Admin Token Only)

- List recent releases: `droplane list --app <slug>` (or `GET ${DROPLANE_SERVER}/api/v1/releases`)
- Immediately revoke & delete a preview: `droplane revoke <token>` (or `DELETE ${DROPLANE_SERVER}/api/v1/releases/<token>`)
- Check server storage quota: `droplane stats` (or `GET ${DROPLANE_SERVER}/api/v1/stats`)
