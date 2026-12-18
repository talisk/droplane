---
name: droplane
description: Build, package, sign (iOS Ad-Hoc / TestFlight / TrollStore), and publish Web, Android APK, and iOS preview artifacts to a self-hosted Droplane server over public HTTPS, returning direct-install QR codes and acceptance URLs. Works identically on local macOS and remote/public Linux or cloud devices via the `droplane` CLI or zero-install `curl` fallback, with interactive onboarding when credentials are not yet configured. Use whenever the user asks to publish, ship, preview, or share a build artifact from any project for mobile QR install or public web QA.
---

# Droplane Artifact Publisher Skill

Use this skill when the user wants to publish a build artifact from the current project to a self-hosted **Droplane** server for public QA / acceptance:
- **Web** static sites / SPAs (Vite, Next.js static export, Nuxt, Vue, React, Flutter Web) → live wildcard-subdomain preview URL + QR code
- **Android** `.apk` → public acceptance page + QR code direct install
- **iOS** in any of three modes:
  - `adhoc` (**Recommended for modern iOS 17.1+ / 18+ / 26+ / 27+ iPhones with registered UDID**): Apple Developer Ad-Hoc OTA (`itms-services://?action=download-manifest&url=...`) → iPhone Camera scans the **iOS Direct-Install QR** and pops up **"Open in iTunes"** for direct one-tap install (skips the landing page). Auto-signs `.xcarchive` / `.ipa` natively on macOS, or optionally via server `zsign`.
  - `testflight` (**Recommended for any iPhone without registering UDIDs**): Exports & uploads via `xcrun altool` (App Store Connect API `.p8` key) and publishes a unified TestFlight acceptance card + direct QR code.
  - `trollstore` (**ONLY for iOS 14.0–17.0 devices with TrollStore installed & "URL Scheme Enabled" ON**): Strips expiring `embedded.mobileprovision`, preserves entitlements, ad-hoc pseudo-signs `.tipa`, and serves `apple-magnifier://install?url=...`. **Never default to `trollstore` for modern iOS 17.1+ / 18+ / 26+ / 27+ devices** — `apple-magnifier://` will simply open Apple's stock Magnifier app on devices without TrollStore.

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
   - **Otherwise** (if only `ask_question` / chat is available), offer a safe choice via `ask_question`:
     - `(Recommended) Run a local silent terminal one-liner (keeps token out of chat logs)`:
       ```bash
       mkdir -p ~/.config/droplane && chmod 700 ~/.config/droplane
       read -r "S?Droplane Server URL (e.g. https://drop.example.com): "
       read -rs "T?Droplane Token: " && echo
       umask 077 && printf 'server = "%s"\ntoken = "%s"\ndefault_ttl = "7d"\n' "${S%/}" "$T" > ~/.config/droplane/config.toml
       chmod 600 ~/.config/droplane/config.toml && unset S T && echo "Saved ~/.config/droplane/config.toml (0600)"
       ```
       *(In bash, replace `read -r "S?..."` with `read -rp "..." S` and `read -rs "T?..."` with `read -rsp "..." T`.)*
     - Or let the user reply with the values so you write `~/.config/droplane/config.toml` (`chmod 600`) without ever echoing the token back.
4. Once configured, verify connectivity (`droplane doctor` if installed, otherwise `curl -fsS "${DROPLANE_SERVER}/healthz"`).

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
- **iOS**:
  - If the user did **not** explicitly specify `adhoc`, `testflight`, or `trollstore` (and `.droplane.yaml` does not fix `ios.default_mode`), use **`ask_question` / `AskUserQuestion`** to confirm the target device & mode:
    - `(Recommended) Ad-Hoc OTA (itms-services:// direct install QR — works on modern iOS 17.1+ / 18+ / 26+ / 27+ iPhones whose UDID is in your Apple Developer Ad-Hoc profile)`
    - `TestFlight (works on any modern iPhone without collecting UDIDs; requires App Store Connect upload)`
    - `TrollStore (.tipa — ONLY for iOS 14.0–17.0 devices with TrollStore installed and URL Scheme Enabled)`

### 4A. Publish with `droplane` CLI (Preferred)

Always pass `--json` (for clean parsing). For **all iOS releases**, ALWAYS pass BOTH `--qr-install-out` (**iOS Camera Direct-Install QR** encoding `itms-services://` / TestFlight / `apple-magnifier://`) AND `--qr-out` (landing page QR):

```bash
# Web preview
droplane publish web ./dist --app <slug> --ttl 7d --notes "<summary>" --qr-out /tmp/droplane-qr.png --json

# Android APK
droplane publish android ./path/to/app-release.apk --app <slug> --ttl 7d --notes "<summary>" --qr-out /tmp/droplane-qr.png --json

# iOS Ad-Hoc OTA (iOS Camera direct-install QR via itms-services:// iTunes OTA + landing QR)
droplane publish ios ./build/App.xcarchive --mode adhoc --app <slug> --ttl 7d --notes "<summary>" \
  --qr-install-out /tmp/droplane-qr-ios-install.png --qr-out /tmp/droplane-qr-landing.png --json

# iOS TestFlight (direct TestFlight QR + landing QR)
droplane publish ios ./build/App.xcarchive --mode testflight --tf-url https://testflight.apple.com/join/<code> --app <slug> --ttl 14d --notes "<summary>" \
  --qr-install-out /tmp/droplane-qr-ios-install.png --qr-out /tmp/droplane-qr-landing.png --json

# iOS TrollStore (iOS 14.0–17.0 TrollStore devices ONLY)
droplane publish ios ./build/App.xcarchive --mode trollstore --app <slug> --ttl 7d --notes "<summary>" \
  --qr-install-out /tmp/droplane-qr-ios-install.png --qr-out /tmp/droplane-qr-landing.png --json
```

### 4B. Zero-Install `curl` Fallback (Any Public Linux/macOS/Cloud Device)

Load `DROPLANE_SERVER` and `DROPLANE_TOKEN` from environment or `~/.config/droplane/config.toml` (never echo the token):

```bash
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

# 4) iOS TrollStore (.tipa — iOS 14.0–17.0 TrollStore devices ONLY)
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

### 5. Present Acceptance Summary

Parse the JSON response and report clearly:
1. **iOS Direct-Install QR Code (for all iOS modes — show FIRST!)**:
   - Remote PNG URL: `urls.qr_install_png_url` (`.../q/<token>.png?target=install`)
   - Local PNG embed: `/tmp/droplane-qr-ios-install.png` (if generated via `--qr-install-out` and supported by the UI)
   - Encodes `urls.install_url`:
     - `ios-adhoc`: `itms-services://?action=download-manifest&url=...` — iPhone native Camera scans it and shows **"Open in iTunes"** for direct one-tap OTA installation (skips the landing page).
     - `ios-testflight`: `https://testflight.apple.com/join/...` — opens TestFlight directly.
     - `ios-trollstore`: `apple-magnifier://install?url=...` — opens TrollStore directly ONLY on iOS 14.0–17.0 devices with TrollStore installed and **URL Scheme Enabled**.
2. **Acceptance Landing URL & QR Code**: `urls.landing_url`, `urls.qr_png_url` (and `urls.web_preview_url` for Web, plus embed `/tmp/droplane-qr-landing.png` / `/tmp/droplane-qr.png`).
3. **Artifact Metadata**: platform mode, version/build, bundle ID / package, file size, SHA-256 prefix, and expiration time (`expires_at`).
4. **Platform-specific tip**:
   - *iOS Ad-Hoc*: Scan the **iOS Direct-Install QR** with iPhone Camera (or open landing page in Safari); iOS 16+ requires Developer Mode enabled once; device UDID must be in the Ad-Hoc profile (`meta.provisioned_device_count` devices included).
   - *iOS TestFlight*: Tap TestFlight link (note Apple processing may take a few minutes for newly uploaded builds).
   - *iOS TrollStore*: Requires a TrollStore-supported device (iOS 14.0–17.0) with **TrollStore → Settings → URL Scheme Enabled** ON (run **Rebuild Icon Cache** if it opens stock Magnifier); on iOS 17.1+ / 18+ / 26+ / 27+ devices without TrollStore, publish with `--mode adhoc` or `--mode testflight` instead.

### 6. Lifecycle Management (Admin Token Only)

- List recent releases: `droplane list --app <slug>` (or `GET ${DROPLANE_SERVER}/api/v1/releases`)
- Immediately revoke & delete a preview: `droplane revoke <token>` (or `DELETE ${DROPLANE_SERVER}/api/v1/releases/<token>`)
- Check server storage quota: `droplane stats` (or `GET ${DROPLANE_SERVER}/api/v1/stats`)
