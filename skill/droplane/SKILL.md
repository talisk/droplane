---
name: droplane
description: Build, package, sign (iOS Ad-Hoc / TestFlight / TrollStore), and publish Web, Android APK, and iOS preview artifacts to a self-hosted Droplane server over public HTTPS, returning direct-install QR codes and acceptance URLs. Works identically on local macOS and remote/public Linux or cloud devices via the `droplane` CLI or zero-install `curl` fallback, with interactive onboarding when credentials are not yet configured. Use whenever the user asks to publish, ship, preview, or share a build artifact from any project for mobile QR install or public web QA.
---

# Droplane Artifact Publisher Skill

Use this skill when the user wants to publish build artifacts from the current project to a self-hosted **Droplane** server for public QA / acceptance:
- **Multi-OS Unified Release Hub (`bundle` / `/g/<group_token>`)** (**Preferred whenever publishing multiple platforms or multiple iOS install methods!**): Publishes all available build variants (Web + Android + iOS Ad-Hoc + iOS TestFlight + iOS TrollStore) together under **one smart OS-routing landing page & universal QR code** (`/g/<group_token>` & `/qg/<group_token>.png`). Any device (iOS 17.1+/18+/26+/27+, legacy iOS 14–17.0 TrollStore, Android, or Desktop) automatically gets routed to its compatible install method, while also providing direct per-platform links & QR codes!
- **Web** static sites / SPAs (Vite, Next.js static export, Nuxt, Vue, React, Flutter Web) → live wildcard-subdomain preview URL + QR code
- **Android** `.apk` → public acceptance page + QR code direct install
- **iOS** in any of three modes (and can be published **simultaneously** in one bundle!):
  - `adhoc` (modern iOS 16–27 iPhones with registered UDID): Apple Developer Ad-Hoc OTA (`itms-services://?action=download-manifest&url=...`) → iPhone Camera scans the **iOS Direct-Install QR** and pops up **"Open in iTunes"** for direct one-tap install (skips the landing page).
  - `testflight` (any modern iPhone without registering UDIDs): Exports & uploads via `xcrun altool` (App Store Connect API `.p8` key) and publishes a unified TestFlight card + direct QR code.
  - `trollstore` (iOS 14.0–17.0 devices with TrollStore installed & "URL Scheme Enabled" ON): Strips `embedded.mobileprovision`, preserves entitlements, ad-hoc pseudo-signs `.tipa`, and serves `apple-magnifier://install?url=...`. On iOS 17.1+ / 18+ / 26+ / 27+ devices without TrollStore, the OS-routing hub automatically hides/warns on TrollStore and recommends Ad-Hoc / TestFlight / Web instead.

## Security & Secret Rules

- **NEVER** commit `~/.config/droplane/config.toml`, API tokens, `.p8` keys, `.p12` certs, or `.mobileprovision` files into any project repository.
- **NEVER** print raw Bearer tokens, `.p8` key contents, or `.p12` passwords in chat output or logs.
- On shared or remote public devices, prefer a **least-privilege upload-only token** (`DROPLANE_UPLOAD_TOKENS` on the server) instead of the admin token; upload-only tokens can publish releases (`POST /api/v1/releases`) but cannot list all apps, revoke releases, or access `/admin`.
- Optional non-sensitive project defaults belong in `.droplane.yaml` only.

## Standard Workflow

### 1. Verify Configuration (Interactive Onboarding When Missing)

Check whether Droplane credentials are already configured via environment variables (`DROPLANE_SERVER` + `DROPLANE_TOKEN`) or `~/.config/droplane/config.toml` (checking only presence/non-placeholder status — never print the token value):

```bash
python3 - <<'PY'
import os, tomllib
srv = os.environ.get("DROPLANE_SERVER", "").strip()
tok = os.environ.get("DROPLANE_TOKEN", "").strip()
cfg_path = os.path.expanduser("~/.config/droplane/config.toml")
if (not srv or not tok) and os.path.exists(cfg_path):
    cfg = tomllib.load(open(cfg_path, "rb"))
    srv = srv or str(cfg.get("server", "")).strip()
    tok = tok or str(cfg.get("token", "")).strip()
valid_srv = srv.startswith("http://") or srv.startswith("https://")
valid_tok = bool(tok) and "replace-with" not in tok.lower() and not tok.startswith("<")
print(f"CONFIGURED={str(valid_srv and valid_tok).lower()} HAS_SERVER={str(valid_srv).lower()} HAS_TOKEN={str(valid_tok).lower()}")
PY
```

**If `CONFIGURED=false` (server URL or token is missing / placeholder)**:
Do **NOT** fail abruptly or invent URLs/tokens. Actively guide the user using **`ask_question` / `AskUserQuestion`** (or the harness's interactive question tool):
1. Call `ask_question` / `AskUserQuestion` to confirm:
   - **Where to store credentials**:
     - `(Recommended) Save to ~/.config/droplane/config.toml (mode 0600)`
     - `Use current shell environment variables (DROPLANE_SERVER / DROPLANE_TOKEN)`
   - **Whether they already have their Droplane Server URL and Upload/Admin Token**:
     - `(Recommended) Yes, I have the Droplane Server URL and Token ready`
     - `No, show me how to generate an upload-only token on the Droplane server first`
2. If the user needs to generate a least-privilege upload-only token on the server first, provide:
   ```bash
   # On the Droplane server: generate a random upload-only token, append to DROPLANE_UPLOAD_TOKENS in /etc/droplane/env, and restart droplane
   openssl rand -hex 24
   ```
3. To collect and write the actual Server URL + Token cleanly:
   - **If the harness provides a private secret-input tool** (e.g. `request_secret` with `delivery: "file"`), open it for `server` and `token`, then write `~/.config/droplane/config.toml` (`chmod 600`) directly from those files without echoing the token.
   - **Otherwise** (never ask the user to paste raw tokens into plain chat logs), instruct the user to run a local silent terminal command:
     ```bash
     mkdir -p ~/.config/droplane && chmod 700 ~/.config/droplane
     read -r "S?Droplane Server URL (must be https:// for remote servers): "
     read -rs "T?Droplane Token: " && echo
     umask 077 && printf 'server = "%s"\ntoken = "%s"\ndefault_ttl = "7d"\n' "${S%/}" "$T" > ~/.config/droplane/config.toml
     chmod 600 ~/.config/droplane/config.toml && unset S T && echo "Saved ~/.config/droplane/config.toml (0600)"
     ```
     *(In bash, replace `read -r "S?..."` with `read -rp "..." S` and `read -rs "T?..."` with `read -rsp "..." T`.)*
4. Once configured, verify connectivity (`droplane doctor` if installed, otherwise `curl -fsS "${DROPLANE_SERVER}/healthz"`). Remote servers MUST use `https://`.

### 2. Detect Transport Mode (CLI vs Zero-Install `curl` Fallback)

Check if the `droplane` CLI is installed:
```bash
command -v droplane && droplane doctor
```
- **Path A (`droplane` CLI installed)** → preferred; supports auto-detection, Git metadata, local macOS iOS signing (`xcodebuild` / `codesign` / `xcrun altool`), and local QR PNG output (`--qr-out`, `--qr-install-out`).
- **Path B (`droplane` CLI NOT installed)** → zero-install `curl` + `zip` directly against `${DROPLANE_SERVER}/api/v1/releases` over public HTTPS. Note: local `.xcarchive` signing/TestFlight upload requires macOS Xcode tools + `droplane` CLI, whereas Web, Android `.apk`, pre-signed `.ipa`/`.tipa`, and TestFlight link registration work from **any** OS with `curl`.

### 3. Locate or Build the Artifact (Confirm iOS Mode When Unspecified)

Check `.droplane.yaml` if present, then locate or build the artifact:

- **Web**:
  - Build commands: `pnpm build`, `npm run build`, `yarn build`, `flutter build web`
  - Common output dirs: `dist/`, `build/web/`, `build/`, `out/`, `.output/public/`
  - Verify `index.html` exists. Always exclude `.env`, `.env.*`, `.git`, `node_modules`, `.DS_Store`.
- **Android**:
  - Build commands: `./gradlew assembleRelease` (or `assembleDebug`), `flutter build apk --release`
  - Common output paths: `app/build/outputs/apk/`, `build/app/outputs/flutter-apk/`
- **iOS & Multi-Platform Strategy**:
  - **Whenever multiple platforms OR multiple iOS install methods are available** (e.g. Web + Android + iOS Ad-Hoc + iOS TrollStore + TestFlight), **publish ALL compatible variants together as a single Multi-OS Bundle** (`droplane publish bundle ...`, or upload each with `silent=true` and aggregate with `POST /api/v1/groups`)! That way **any device** scanning the universal QR (`/g/<group_token>`) automatically detects its OS & iOS version and presents the working installation button immediately.
  - When publishing iOS builds: if Ad-Hoc signing credentials/profile are available on macOS AND TrollStore is also useful for legacy iOS 14–17.0 devices, publish **both** `--ios-adhoc` and `--ios-trollstore` (plus `--ios-testflight-url` if configured) into one bundle! If only one iOS mode can be built or the user hasn't specified, use **`ask_question` / `AskUserQuestion`** to confirm which variants to include (recommending `Ad-Hoc OTA` / `TestFlight` for modern iOS 17.1+ / 18+ / 26+ / 27+ devices, and optional `TrollStore` for iOS 14.0–17.0).

### 4A. Publish with `droplane` CLI (Preferred)

Always pass `--json` (for clean parsing):

```bash
# Always allocate a private 0700 per-task temp directory for local QR files
QR_DIR="$(mktemp -d -t droplane-qr.XXXXXX)" && chmod 700 "$QR_DIR"

# Multi-OS / Multi-Variant Bundle (Recommended when publishing >=2 targets — one OS-routing hub + all QR codes!)
droplane publish bundle --app <slug> --version 1.0.0 --ttl 7d --notes "<summary>" \
  --web ./dist \
  --android ./path/to/app-release.apk \
  --ios-adhoc ./build/App.xcarchive \
  --ios-trollstore ./build/App.xcarchive \
  --ios-testflight-url https://testflight.apple.com/join/<code> --skip-asc-upload \
  --qr-out "${QR_DIR}/qr-hub.png" \
  --qr-ios-out "${QR_DIR}/qr-ios-install.png" \
  --json

# Or combine already-uploaded release tokens into a unified OS-routing hub:
droplane group create --app <slug> --version 1.0.0 --tokens "<tok1>,<tok2>,<tok3>" \
  --qr-out "${QR_DIR}/qr-hub.png" --json

# Single-target publishes (also pass --qr-install-out for iOS so iPhone Camera scans iTunes OTA directly!)
droplane publish web ./dist --app <slug> --ttl 7d --notes "<summary>" --qr-out "${QR_DIR}/qr.png" --json
droplane publish android ./path/to/app-release.apk --app <slug> --ttl 7d --notes "<summary>" --qr-out "${QR_DIR}/qr.png" --json
droplane publish ios ./build/App.xcarchive --mode adhoc --app <slug> --ttl 7d --notes "<summary>" \
  --qr-install-out "${QR_DIR}/qr-ios-install.png" --qr-out "${QR_DIR}/qr-landing.png" --json
droplane publish ios ./build/App.xcarchive --mode testflight --tf-url https://testflight.apple.com/join/<code> --app <slug> --ttl 14d --notes "<summary>" \
  --qr-install-out "${QR_DIR}/qr-ios-install.png" --qr-out "${QR_DIR}/qr-landing.png" --json
droplane publish ios ./build/App.xcarchive --mode trollstore --app <slug> --ttl 7d --notes "<summary>" \
  --qr-install-out "${QR_DIR}/qr-ios-install.png" --qr-out "${QR_DIR}/qr-landing.png" --json
```

### 4B. Zero-Install `curl` Fallback (Any Public Linux/macOS/Cloud Device)

Load `DROPLANE_SERVER` and `DROPLANE_TOKEN` from environment or `~/.config/droplane/config.toml` (never echo the token):

```bash
set -euo pipefail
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
# Strictly validate HTTPS (or exact loopback host for local dev) via URL parser (no loose prefix checks)
DROPLANE_SERVER="${DROPLANE_SERVER}" python3 - <<'PY'
import os, sys, urllib.parse
u = urllib.parse.urlparse(os.environ.get("DROPLANE_SERVER", "").strip())
host = (u.hostname or "").lower()
if u.scheme == "https" and host and not u.username and not u.password:
    sys.exit(0)
if u.scheme == "http" and host in ("127.0.0.1", "localhost", "::1") and not u.username and not u.password:
    sys.exit(0)
sys.exit("Refusing insecure or invalid DROPLANE_SERVER (require https:// or loopback http://)")
PY

BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
SHA="$(git rev-parse HEAD 2>/dev/null || true)"

umask 077
TMP_DIR="$(mktemp -d -t droplane-upload.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT
chmod 700 "$TMP_DIR"
printf 'header = "Authorization: Bearer %s"\n' "${DROPLANE_TOKEN}" > "${TMP_DIR}/curl-auth.cfg"
chmod 600 "${TMP_DIR}/curl-auth.cfg"

# 1) Web directory -> verify no symlinks in build output -> private safe zip -> upload (no redirects)
if find ./dist -type l | grep -q .; then
  echo "Refusing web directory containing symlinks" >&2; exit 1
fi
(cd ./dist && zip -qr "${TMP_DIR}/web.zip" . -x "*.git*" "*node_modules/*" ".env" ".env.*" "*/.env" "*/.env.*" "droplane.yaml" "droplane.yml" ".droplane.*" "*.DS_Store" "__MACOSX/*" "*.pem" "*.key" "*.p12" "*.p8" "*.mobileprovision" "*.db" "*.sqlite*")
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -F "kind=web" -F "app=<slug>" -F "ttl=7d" -F "spa_fallback=true" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@${TMP_DIR}/web.zip"

# 2) Android APK
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -F "kind=android" -F "app=<slug>" -F "ttl=7d" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@./path/to/app-release.apk"

# 3) iOS Ad-Hoc (.ipa; add -F "resign=true" only when using a dedicated sign token & server zsign)
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -F "kind=ios-adhoc" -F "app=<slug>" -F "ttl=7d" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@./path/to/App.ipa"

# 4) iOS TrollStore (.tipa — iOS 14.0–17.0 TrollStore devices ONLY)
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -F "kind=ios-trollstore" -F "app=<slug>" -F "ttl=7d" \
  -F "branch=${BRANCH}" -F "commit_sha=${SHA}" -F "notes=<summary>" \
  -F "file=@./path/to/App.tipa"

# 5) iOS TestFlight (Apple testflight.apple.com invite URL only)
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X POST "${DROPLANE_SERVER}/api/v1/releases" \
  -H "Content-Type: application/json" \
  -d '{"app":"<slug>","kind":"ios-testflight","version":"1.0.0","build_number":"1","ttl":"14d","notes":"<summary>","external_url":"https://testflight.apple.com/join/<code>"}'

# 6) Combine multiple uploaded release tokens into ONE Multi-OS Smart-Routing Hub (/g/<group_token>):
#    (Tip: pass -F "silent=true" or "silent":true on steps 1-5 so only the unified group fires a notification)
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X POST "${DROPLANE_SERVER}/api/v1/groups" \
  -H "Content-Type: application/json" \
  -d '{"app":"<slug>","version":"1.0.0","notes":"<summary>","tokens":["<tok1>","<tok2>","<tok3>"]}'
```

### 5. Present Acceptance Summary

Parse the JSON response and report clearly:
1. **Multi-OS Smart-Routing Hub (when a bundle/group was created — show FIRST!)**:
   - **Unified Routing URL**: `urls.group_url` (`.../g/<group_token>`) — any device (iOS 17.1+/27+, legacy iOS 14–17.0 TrollStore, Android, Desktop) automatically gets routed to its compatible install button.
   - **Universal Hub QR**: `urls.qr_png_url` (`.../qg/<group_token>.png`, or embed a QR PNG created inside a task-private `mktemp -d` directory and cleaned up after display).
2. **iOS Direct-Install QR Code (for all iOS releases)**:
   - Remote PNG URL: `urls.qr_install_png_url` (`.../q/<token>.png?target=install`)
   - Local PNG embed: write to a task-private `mktemp -d` file via `--qr-install-out` / `--qr-ios-out` (never a shared predictable `/tmp/droplane-qr-*.png` path) and clean up after display.
   - Encodes `urls.install_url`:
     - `ios-adhoc`: `itms-services://?action=download-manifest&url=...` — iPhone native Camera scans it and shows **"Open in iTunes"** for direct one-tap OTA installation (skips the landing page).
     - `ios-testflight`: `https://testflight.apple.com/join/...` — opens TestFlight directly.
     - `ios-trollstore`: `apple-magnifier://install?url=...` — opens TrollStore directly ONLY on iOS 14.0–17.0 devices with TrollStore installed and **URL Scheme Enabled**.
3. **Per-Platform Direct URLs & QR Codes**: list every published variant's `urls.landing_url`, `urls.qr_png_url`, `urls.qr_install_png_url` (and `urls.web_preview_url` for Web).
4. **Artifact Metadata**: platform modes included, version/build, bundle ID / package, file size, SHA-256 prefix, and expiration time (`expires_at`).
5. **Platform-specific tip**:
   - *Modern iOS (17.1+ / 18+ / 26+ / 27+)*: Scan the **Universal Hub QR** or **iOS Ad-Hoc Direct-Install QR** (`itms-services://`) with iPhone Camera; iOS 16+ requires Developer Mode enabled once; device UDID must be in the Ad-Hoc profile (`meta.provisioned_device_count` devices included), or use TestFlight.
   - *Legacy iOS TrollStore (14.0–17.0 ONLY)*: Requires **TrollStore → Settings → URL Scheme Enabled** ON (run **Rebuild Icon Cache** if it opens stock Magnifier); otherwise download `.tipa` via the landing page and share to TrollStore.
   - *Android*: Open in system browser and allow installing unknown apps.

### 6. Companion Skills (Cleanup, Maintenance & Server Deployment)

This skill focuses on **building, signing, and publishing** artifacts. For other lifecycle operations, use the dedicated companion skills:

- **Artifact inspection, deletion, retention pruning, disk GC, & history purge** → use **`droplane-manage`** (`skill/droplane-manage/SKILL.md`). Quick single-item admin commands:
  - List recent releases: `droplane list --app <slug>` (or `GET ${DROPLANE_SERVER}/api/v1/releases`)
  - Revoke a single release: `droplane revoke <token>` (or `DELETE ${DROPLANE_SERVER}/api/v1/releases/<token>`)
  - Revoke a release group (optionally cascade-deleting child releases): `droplane group revoke --revoke-releases <group-token>` (or `DELETE ${DROPLANE_SERVER}/api/v1/groups/<group-token>?revoke_releases=1`)
  - Check server storage quota: `droplane stats` (or `GET ${DROPLANE_SERVER}/api/v1/stats`)
- **Deploying, upgrading, configuring reverse proxy/OIDC/2FA, backing up, or recovering a Droplane server** → use **`droplane-deploy`** (`skill/droplane-deploy/SKILL.md`).
- **Downloading skills & server-binding snippets from a deployed instance** → sign in to `${DROPLANE_SERVER}/admin/skills`.
