# Droplane Deployment Guide

Plan for one process per data directory. SQLite, uploaded packages and extracted Web previews live on local disk. Keep the data directory on a persistent volume. Replacing the host, restarting the process or losing the disk can interrupt every link. Multiple replicas on a shared volume are unsupported.

> **AI Agent Deployment Skill**: To drive host preflight, installation, reverse-proxy TLS, `/admin` auth hardening, upgrades, or offline recovery with an AI coding assistant, use [skill/droplane-deploy/SKILL.md](../skill/droplane-deploy/SKILL.md). Once deployed, sign in to **`/admin/skills`** to download all bundled Agent Skills (`droplane`, `droplane-manage`, `droplane-deploy`) and copy ready-to-run server-binding commands.

---

## 1. Choose Your Runtime

### Option A: Single Static Binary + `systemd`
Requires **Go `>= 1.27.5`** and **`make`** on the build machine (cross-compile from your workstation when deploying to minimal Linux servers whose distro Go is older).

```bash
# On your workstation (cross-compile static Linux binary with CGO_ENABLED=0):
git clone https://github.com/talisk/droplane.git && cd droplane
ARCH=amd64   # or: arm64
make "build-linux-${ARCH}"
scp "bin/droplane-linux-${ARCH}" deploy/env.example deploy/droplane.service.example user@your-vps:/tmp/

# On the server:
ARCH=amd64   # match uploaded binary
sudo useradd --system --home /var/lib/droplane --shell /usr/sbin/nologin droplane
sudo install -d -o droplane -g droplane -m 0750 /var/lib/droplane
sudo install -d -m 0755 /etc/droplane /opt/droplane/releases/v1
sudo install -m 0755 "/tmp/droplane-linux-${ARCH}" /opt/droplane/releases/v1/droplane
sudo ln -sfn /opt/droplane/releases/v1 /opt/droplane/current
sudo ln -sfn /opt/droplane/current/droplane /usr/local/bin/droplane

# Configure /etc/droplane/env (root:droplane 0640) from deploy/env.example
sudo install -o root -g droplane -m 0640 /tmp/env.example /etc/droplane/env
# Edit /etc/droplane/env with your domain and tokens, then install unit:
sudo install -m 0644 /tmp/droplane.service.example /etc/systemd/system/droplane.service
rm -f "/tmp/droplane-linux-${ARCH}" /tmp/env.example /tmp/droplane.service.example
sudo systemctl daemon-reload
sudo systemctl enable --now droplane.service
```

### Option B: Docker / Docker Compose
Ideal when you already manage services with Docker or Portainer.

```bash
umask 077 && cp deploy/env.example .env && chmod 600 .env
# Edit .env: set DROPLANE_BASE_URL and DROPLANE_ADMIN_TOKEN (plus optional OIDC / preview domain)
DROPLANE_BUILD_COMMIT="$(git describe --always --dirty --abbrev=40 --match '')" docker compose up -d --build
```

- Use a fresh `openssl rand -hex 24` value for each credential. Single-quote the entire value of any Compose `.env` setting containing `$`, including PBKDF2 hashes, OIDC secrets, signing passwords and notification URLs. See the [literal hash example](oidc-authentik.md#bootstrap-via-environment-variables-optional). A rendered Compose config can expose all credentials. Keep it out of build logs.
- `docker-compose.yml` passes through the supported service settings (core, standalone admin bootstrap, OIDC SSO, quotas, notifications, optional `zsign`) and sets `DROPLANE_TRUST_PROXY=true` by default for reverse-proxied deployments.
- To connect a Dockerized Droplane to a **private LAN/Tailnet IdP** (e.g. homelab `authentik`), uncomment `extra_hosts` (and optional CA mount) in [docker-compose.yml](../docker-compose.yml).

---

## 2. Choose Your Domain & Reverse Proxy Topology

| Topology | DNS Required | Web Preview URL | Best For |
| --- | --- | --- | --- |
| **Wildcard Preview Domain** (Recommended) | `drop.example.com` + `*.p.example.com` (DNS-01 TLS) | `https://<token>.p.example.com/` | Full origin isolation from `/admin` (primary-domain `/w/<token>/` is disabled) + zero-config root-path SPAs (Vite, Next, Vue, React) |
| **Single-Domain Mode** | `drop.example.com` only (standard HTTP-01 TLS) | `https://drop.example.com/w/<token>/` | Fastest setup when DNS-01 wildcard certs are unavailable (leave `DROPLANE_PREVIEW_DOMAIN=` empty; `/w/<token>/` runs under an opaque-origin CSP sandbox without `allow-same-origin` to isolate `/admin` — note that apps requiring `localStorage`, cookies, or same-origin credentialed fetches/ES module cross-checks should use Wildcard Preview Domain mode instead) |

### Reverse Proxy Templates

Both templates default to single-domain mode. For wildcard mode enable **both** numbered sections. `Wildcard 1/2` rejects primary-host `/w` and `/w/*` requests, and `Wildcard 2/2` forwards the preview hostname. Check with a real, short-lived preview on a test instance. An invented token returns 404 even if isolation is misconfigured. Keep preview hostnames, request URLs and OIDC query parameters out of logs, including upstream tunnel and CDN logs.

Private DNS and VPN deployments work if clients can resolve and reach the service and trust its HTTPS certificate. Only loopback can use HTTP. Forwarded headers are trusted from loopback by default. When setting `DROPLANE_TRUSTED_PROXY_CIDRS`, list the actual peers and have the last trusted proxy replace incoming forwarding headers.

- **Caddy** (recommended for automatic HTTPS & DNS-01 wildcards): [Caddyfile.example](Caddyfile.example). Stock distro `caddy` (e.g. `apt install caddy`) handles single-domain HTTP-01 TLS out of the box; for wildcard `*.p.example.com` DNS-01 TLS, build Caddy with your DNS plugin via `xcaddy` or the optional Docker builder [caddy-dns-tencentcloud.Dockerfile.example](caddy-dns-tencentcloud.Dockerfile.example) (swap the `--with` module for `cloudflare`, `route53`, `alidns`, etc.).
- **Nginx** (standard VPS / 1Panel / existing Nginx): [nginx.conf.example](nginx.conf.example) — includes streaming uploads (`proxy_request_buffering off`), large upload body limit (`512m`), forwarding headers set from `$remote_addr`, and optional `/admin` CIDR restriction.
- **Cloudflare Tunnel / Tailscale Funnel / Traefik**: Point the tunnel/router target to `http://127.0.0.1:8090`, set `DROPLANE_BASE_URL=https://drop.example.com`, set `DROPLANE_TRUST_PROXY=true` (and set `DROPLANE_TRUSTED_PROXY_CIDRS` to your proxy peer IP/CIDR if the proxy connects over a non-loopback interface such as a Docker bridge), and leave `DROPLANE_PREVIEW_DOMAIN` empty for single-domain mode (or configure a wildcard route for `*.p.example.com`).

> **iOS OTA requirement**: iOS `itms-services://` Ad-Hoc installs require a publicly trusted HTTPS certificate on `DROPLANE_BASE_URL`.

---

## 3. Choose Your `/admin` Authentication Model

Droplane separates **CLI / CI automation tokens** (`DROPLANE_ADMIN_TOKEN`, `DROPLANE_UPLOAD_TOKENS`) from **Web Console (`/admin`) human authentication**, letting you deploy any of four security models:

| Model | Public `/admin`? | Public IdP? | Configuration Summary |
| --- | --- | --- | --- |
| **1. Hybrid Dual-Mode (Private OIDC + Public 2FA)** | Yes | **No** (LAN/Tailnet only) | Set `DROPLANE_OIDC_*` + `DROPLANE_OIDC_AUTO_REDIRECT=false` + `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false`; enroll **Standalone Account + TOTP 2FA** in `/admin/security`. Use 1-click SSO on LAN/VPN, and Password + 6-digit TOTP on public 4G/5G without exposing your homelab IdP. |
| **2. Standalone Account + TOTP 2FA** | Yes | None needed | Zero external dependencies. Sign in once (or bootstrap via `DROPLANE_ADMIN_USERNAME` + `DROPLANE_ADMIN_PASSWORD_HASH`), enroll TOTP 2FA in `/admin/security`, and set `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false`. |
| **3. Enforced OIDC SSO-Only** | Yes | Yes | Set `DROPLANE_OIDC_*` + `DROPLANE_OIDC_ALLOWED_GROUPS` + `DROPLANE_ADMIN_OIDC_ONLY=true`. Server-side disables local password login, token web login, online local account edits, and revokes non-OIDC sessions. Emergency recovery uses offline host CLI only. |
| **4. Network-Restricted `/admin`** | **No** (VPN/Tailnet/LAN only) | Optional | Uncomment the `/admin` IP/CIDR allowlist block in [Caddyfile.example](Caddyfile.example) or [nginx.conf.example](nginx.conf.example); pair with Standalone 2FA, OIDC, or Admin Token inside your private network. |

A token login skips TOTP. Keep the bootstrap console private, test another sign-in method in a separate browser, then disable token web login. Doing so in the console revokes all token-based web sessions immediately. Restarting with the environment override set to false, or with a different admin token, also revokes them. The first upgrade to a build with this check discards older unbound token sessions. The web login switch leaves bearer API access intact.

Set a separate `DROPLANE_DATA_ENCRYPTION_KEY` before enrolling TOTP. For an existing installation using the default key, set the independent key while retaining the old admin token, restart, and verify a new TOTP login before rotating the token. Keep the matching key for each backup. Losing it can require offline 2FA recovery.

Set an OIDC group, verified email or exact subject allowlist. These lists are alternatives. A match in any configured list grants access. Without a list, every user admitted by the IdP can administer Droplane. Startup and preflight warn about this case. Check a denied account before enabling SSO-only mode.

See [oidc-authentik.md](oidc-authentik.md) for complete TOTP 2FA, authentik, Authelia, Keycloak, and Pocket ID setup guides.

---

<a id="signing"></a>

## 4. iOS signing and distribution controls

Prefer local signing on a controlled build machine. For [Ad-Hoc distribution](https://developer.apple.com/help/account/provisioning-profiles/create-an-ad-hoc-provisioning-profile/) the profile needs the matching App ID, a distribution certificate and registered devices. TestFlight invite registration alone does not upload a build or complete Apple's external testing process.

- Server-side signing is optional. The stock container lacks `zsign` and signing credentials. A signing host needs trusted tools, restricted host access, read-only credentials outside the data directory and a plan for certificate expiry or compromise.
- By default the **admin API token** and **sign tokens** can request signing. Upload tokens cannot. Set `DROPLANE_ZSIGN_REQUIRE_SIGN_TOKEN=true` to exclude admins from signing. Without a dedicated token this disables all remote signing requests. Give each CI project its own scoped token. For a signing job, set `DROPLANE_SIGN_TOKENS=my-app:<unique-secret>`, `DROPLANE_ZSIGN_APP_BUNDLES=my-app=com.example.myapp` and `DROPLANE_ZSIGN_ALLOWED_TEAM_IDS=<team-id>`. The client receives just the secret. These extra restrictions are optional, so review startup warnings before accepting uploads. A role's `can_resign` flag indicates permission only.
- The configured files must be readable, nonempty regular files up to 8 MiB each. Symlinks are rejected. Use mode `0400` or `0600` for the service user's private key or .p12. Group and other users must have no write access to the profile and public certificate. A failed material check warns on startup and blocks re-signing while downloads continue. Profile and certificate time checks do not establish Apple trust, revocation status or build provenance.
- Set `DROPLANE_ALLOW_TROLLSTORE=false` if this channel is outside your policy. It defaults to true for compatibility. The server refuses new releases declared as `ios-trollstore` and new groups containing them for all roles. Existing links retain their expiry and must be revoked separately. The switch does not inspect arbitrary uploads. Consult [upstream device support](https://github.com/opa334/TrollStore#supported-versions) and your team's policies. Browsers cannot reliably identify 16.7 RC build 20H18 or detect an installed app.

<a id="bundle-recovery"></a>

### Recovering from a failed bundle

`--resign-remote` requires an exported IPA for Ad Hoc. The CLI checks the inputs before sending releases to Droplane. A bundle still consists of several separate requests.

1. Check the CLI report for the app, UTC start time, child kinds and token prefixes. An authenticated admin client tries to revoke confirmed children after an upload failure or explicit group rejection. Upload and signing tokens have no revocation rights.
2. On a timeout or ambiguous response, check whether the last upload or group exists before retrying. The CLI preserves children when group creation may have succeeded. An administrator can check the console or run `droplane list --app my-app --all --json` privately. This output contains access links. Match the full records before revoking unwanted releases. Run GC if file cleanup is pending.
3. Check existing builds in App Store Connect. A successful external upload cannot be undone by Droplane. Use `--skip-asc-upload` when reusing it. Automatic retention may already have removed older releases.

<a id="releases"></a>

## 5. Builds and releases

Run `make dist` on a trusted checkout with Go 1.27.5 or later. This builds three binaries with CGO disabled and embeds a version and commit. An untagged build defaults to `0.2.0-dev`. The commit gets a `-dirty` suffix for tracked local changes. For Compose builds set `DROPLANE_BUILD_COMMIT` and optionally `DROPLANE_BUILD_VERSION` before building. Without metadata the image reports a development version and `docker`.

The [CI workflow](../.github/workflows/ci.yml) tests pull requests, main pushes and version tags. Successful pushes retain binaries and `SHA256SUMS` as Actions artifacts for 14 days. A stable `vMAJOR.MINOR.PATCH` tag also stages a **draft** GitHub Release. Protect version tags, review the commit, assets and release notes, and publish manually. No public image is pushed. Check [Releases](https://github.com/talisk/droplane/releases) for published versions.

Download the checksums and binary from a trusted release, then verify before running. A checksum detects a changed file but cannot establish the identity of whoever published both files.

```bash
cd dist  # or the download directory
# Linux, for a single downloaded binary
grep '  droplane-linux-amd64$' SHA256SUMS | sha256sum -c -
chmod +x droplane-linux-amd64
./droplane-linux-amd64 version
# macOS arm64 alternative
# grep '  droplane-darwin-arm64$' SHA256SUMS | shasum -a 256 -c -
```

For tags built with the updated workflow, check the [GitHub build provenance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) for the downloaded binary and confirm the expected repository, workflow and source revision. The original v0.1.0 release predates this step.

```bash
gh attestation verify droplane-linux-amd64 --repo talisk/droplane
```

<a id="operations"></a>

## 6. Preflight, upgrades and recovery

### Before exposure

```bash
bash deploy/preflight.sh --check-env .env  # or /etc/droplane/env
bash deploy/preflight.sh user@your-vps drop.example.com probe.p.example.com
```

The local check reads literal `KEY=value` assignments without executing them. Exit 0 means no warnings, 1 means review warnings, and 2 means a usage or input error. Verify Compose overrides, the stored login policy, TOTP and proxy ACLs separately. The SSH check reports host conditions and looks up DNS from the invoking machine. It accepts `SSH_OPTS` for connection settings.

SQLite uses a single writer and up to two read-only WAL connections for public release and group lookups. Download counters still use the writer.

Storage admission checks the database and disk when the logical quota is enabled. During streaming and extraction, outstanding reservations cover new bytes before writes. Publication, abandoned work or a GC retry can trigger another scan. Do not modify the data directory while the service is running. The console may cache directory sizes for 30 seconds. Quota enforcement never relies on this display cache. Allow space for the ZIP and its extracted contents to coexist.

### Back up and rehearse recovery

Use [backup.sh](backup.sh) with Bash, SQLite CLI, age and the standard `link` utility. Generate the age identity on a separate recovery machine. Give only its public recipient to the server. Choose a trusted temporary volume with room for the database and SQLite working files. The private temporary directory holds plaintext until cleanup. The destination must already exist and support hard links.

```bash
# On the backup host with local access to the data volume, as the service user
umask 077
backup="/var/backups/droplane/droplane-$(date -u +%Y%m%dT%H%M%SZ).db.age"
bash deploy/backup.sh create /var/lib/droplane/droplane.db "$backup" "$AGE_RECIPIENT"

# On an isolated recovery machine with the encrypted file and offline identity
bash deploy/backup.sh verify "$backup" /secure/backup-identity.txt
```

The tool takes an online SQLite snapshot, strips web sessions and pending 2FA challenges from the copy, checks integrity and writes an encrypted file without overwriting an existing backup. Verification decrypts to temporary storage, checks the schema, integrity and absence of sessions and challenges, then cleans up. Schedule creation and copy ciphertext off-host using your backup system. Test decryption regularly.

**Scope** Only the database is included. Back up the environment and encryption keys separately under independent protection. To preserve working links, stop writes and GC by stopping the service, then take a matching database backup and an encrypted snapshot of `artifacts/`. For Docker use the actual persistent volume. Keep the signing material under separate controls.

**Recovery drill** Start with a new, private data directory on an isolated host. After verification, run `umask 077` and `age -d -i /secure/backup-identity.txt -o /new/data/droplane.db "$backup"` as the service user. Restore the matching `artifacts/` and key configuration. Never reuse another database's WAL or SHM files. Start the matching binary with external traffic and notifications disabled. Check health, TOTP login and a known download. Reconcile revocations, account changes and consumed recovery codes since the snapshot before exposing traffic. Preserve the old volume until checks pass.

<a id="upgrade"></a>

### Upgrade and rollback

**Before upgrading from v0.1.0**, restrict access, record the running version and rehearse recovery from a verified backup. Preserve the matching artifacts, configuration and encryption key.

1. **Protect TOTP first.** If TOTP uses the default admin-derived key, set a new independent `DROPLANE_DATA_ENCRYPTION_KEY` **on the old binary with the old admin token still set**. Restart privately and verify a fresh TOTP login before changing the token. If you already use an independent key, retain it. Legacy keys of 16–31 characters are still accepted if they pass the other checks. If an old key fails validation, disable and re-enroll TOTP privately on the old version with a new key before upgrading. Preserve the keys for earlier backups.
2. **Rotate weak credentials.** Each admin, upload and signing token requires at least 32 printable non-space ASCII characters, at least eight distinct characters and no placeholder or repeating pattern. Generate independent secrets and update CLI and CI credentials. If the old example token was deployed, treat it as exposed. Revoke sessions, inspect releases and account changes, and review signing access before restoring traffic. Disabling console token login leaves the admin API enabled.
3. **Check settings.** Use a bare HTTPS origin for `DROPLANE_BASE_URL`. Invalid numeric limits or durations stop startup. `DROPLANE_ADMIN_SESSION_TTL` must be at least one second. Run the updated preflight. Stop the old service and take another matched snapshot after the credential changes.
4. **Start the new binary.** For systemd, install under `/opt/droplane/releases/<tag>/droplane`, update `/opt/droplane/current` and restart `droplane.service`. SQLite upgrades from unversioned schema 0 via baseline 1 to 2, which indexes group membership. All pending migrations and `PRAGMA user_version` updates commit together. Startup rejects unknown versions. Leave the version field alone if a migration fails.
5. **Verify** `droplane version`, `/healthz`, login, a known download and a group link. HTTPS sessions now use `__Host-` cookies, so sign in again after upgrading. Restart any interrupted OIDC or 2FA login. Regenerate recovery codes to replace older 8-symbol codes with new 16-symbol codes. Store the new set offline.

**Rollback** Stop writes and preserve the failed volume. Restore the previous binary and its matching snapshot into a fresh directory using the recovery drill above. Reconcile changes since the snapshot before reopening traffic. There is no automatic down migration.

### Account recovery and maintenance

- **Offline admin recovery** (lost 2FA device or forgotten standalone password — always run as the `droplane` user on systemd hosts so SQLite WAL/SHM ownership stays `droplane:droplane`):
  ```bash
  # Disable 2FA and revoke active web sessions
  sudo -u droplane droplane admin reset-2fa --data-dir /var/lib/droplane

  # Enter a new password at the terminal prompt and revoke active web sessions
  sudo -u droplane droplane admin reset-password --data-dir /var/lib/droplane --username admin
  ```
  *(In Docker: `docker exec -i droplane droplane admin reset-2fa --data-dir /data`)*
- **Pinned build inputs & CI updates**: `Dockerfile` base images are pinned by multi-arch digest and `.github/workflows/ci.yml` pins GitHub Actions by full commit SHA plus `govulncheck` and `gitleaks` by explicit module version. When upgrading base images, Actions, or Go versions, verify the new upstream digest/SHA, run `go mod verify`, `go test -race ./...`, `govulncheck`, and `gitleaks`, and record the updated versions in the release commit.
