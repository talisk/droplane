---
name: droplane
description: Build, sign (iOS Ad-Hoc / TrollStore / TestFlight), and publish Web, Android APK, and iOS preview artifacts to a self-hosted Droplane server, returning public acceptance URLs and QR codes. Use whenever the user asks to publish, ship, preview, or share a build artifact from any local project for mobile QR install or public web QA.
---

# Droplane Artifact Publisher Skill

Use this skill when the user wants to publish a local build artifact from the current project for QA / acceptance:
- **Web** static sites / SPAs (Vite, Next.js static export, Nuxt, Vue, React, Flutter Web) → live public preview URL + QR code
- **Android** `.apk` → public acceptance page + QR code direct install
- **iOS** in any of three modes:
  - `adhoc`: Apple Developer Ad-Hoc OTA (`itms-services://`) for registered test devices (auto-signs `.xcarchive` / `.ipa` natively on macOS, or optionally via server `zsign`)
  - `trollstore`: TrollStore permanent install (`apple-magnifier://install?url=...` + `.tipa` direct download; strips `embedded.mobileprovision` and ad-hoc pseudo-signs)
  - `testflight`: Exports & uploads via `xcrun altool` (App Store Connect API `.p8` key) and publishes a unified TestFlight acceptance card + QR code

## Security & Secret Rules

- **NEVER** commit `~/.config/droplane/config.toml`, API tokens, `.p8` keys, `.p12` certs, or `.mobileprovision` files into any project repository.
- **NEVER** print raw Bearer tokens, `.p8` key contents, or `.p12` passwords in chat output or logs.
- Optional non-sensitive project defaults belong in `.droplane.yaml` only.

## Standard Workflow

### 1. Verify CLI & Local Readiness

Run `droplane doctor` first if this is the first publish in the session or if configuration/toolchain errors appear:

```bash
droplane doctor
```

If `~/.config/droplane/config.toml` is missing, tell the user to run `droplane init` and fill in `server` and `token` (keeping mode `0600`). Do not invent server URLs or tokens.

### 2. Locate or Build the Artifact

Check if the project already has a fresh build artifact or needs a build first. Check `.droplane.yaml` if present.

- **Web**:
  - Common build commands: `pnpm build`, `npm run build`, `yarn build`, `flutter build web`
  - Common output dirs: `dist/`, `build/`, `out/`, `build/web/`, `.output/public/`
  - Verify `index.html` exists in the output dir. (`droplane publish web` automatically skips `.env*`, `.git`, `.DS_Store`, `node_modules`.)
- **Android**:
  - Common build commands: `./gradlew assembleRelease` (or `assembleDebug` when unsigned release is unavailable), `flutter build apk --release`
  - Locate the resulting `.apk` under `app/build/outputs/apk/` or `build/app/outputs/flutter-apk/`.
- **iOS**:
  - Confirm or infer which of the three modes the user wants:
    - **Ad-Hoc (`--mode adhoc`)**: Archive via `xcodebuild archive ... -archivePath build/App.xcarchive` (or reuse existing `.xcarchive` / signed `.ipa`). `droplane publish ios <path> --mode adhoc` exports/signs automatically on macOS (or uses `--resign-remote` if server `zsign` is enabled).
    - **TrollStore (`--mode trollstore`)**: Archive or build unsigned `.app`/`.xcarchive` (e.g. `xcodebuild ... CODE_SIGNING_ALLOWED=NO` or `flutter build ios --release --no-codesign`). `droplane publish ios <path> --mode trollstore` strips `embedded.mobileprovision`, preserves entitlements, ad-hoc signs with `codesign -s -`, and uploads a `.tipa`.
    - **TestFlight (`--mode testflight`)**: Requires `--tf-url https://testflight.apple.com/join/...` (or `ios.testflight_url` in `.droplane.yaml`). Uploads `.xcarchive` / `.ipa` via `xcrun altool` using App Store Connect API `.p8` key, or pass `--skip-asc-upload` if already uploaded.

### 3. Publish with Structured Output + QR Image

Always pass `--json` (so URLs and metadata are parsed cleanly) and optionally `--qr-out /tmp/droplane-qr-<app>.png` when presenting a scannable QR image to the user:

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

If the user explicitly wants to inspect preparation locally without uploading, add `--dry-run`.

### 4. Present Acceptance Summary

Parse the JSON response and report clearly:
1. **Acceptance Landing URL** (`urls.landing_url`) and (for Web) **Direct Preview URL** (`urls.web_preview_url`).
2. **QR Code** (`urls.qr_png_url`, plus embed `/tmp/droplane-qr.png` if the client UI supports local images).
3. **Artifact Metadata**: platform mode, version/build, bundle ID / package, file size, SHA-256 prefix, and expiration time (`expires_at`).
4. **Platform-specific tip**:
   - *iOS Ad-Hoc*: Open in Safari; iOS 16+ requires Developer Mode enabled once; device UDID must be in the Ad-Hoc profile (`meta.provisioned_device_count` devices included).
   - *iOS TrollStore*: Open in Safari with TrollStore "URL Scheme Enabled", or tap secondary button to download `.tipa` and import via Share sheet.
   - *iOS TestFlight*: Tap TestFlight link (note Apple processing may take a few minutes for newly uploaded builds).

### 5. Lifecycle Management

- List recent releases: `droplane list --app <slug>`
- Immediately revoke & delete a preview: `droplane revoke <token>`
- Check server storage quota: `droplane stats`
