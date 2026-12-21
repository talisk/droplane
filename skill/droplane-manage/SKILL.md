---
name: droplane-manage
description: Inspect, search, revoke, delete, retention-prune, garbage-collect, and purge expired or obsolete Web, Android, and iOS preview artifacts and release groups on a self-hosted Droplane server. Use whenever the user asks to list, audit, clean up, revoke, take down, delete, prune old builds, reclaim disk space, run GC, or clear history on Droplane.
---

# Droplane Artifact Lifecycle & Cleanup Skill

Use this skill when the user wants to **inspect, search, revoke, delete, retention-prune, garbage-collect, or purge** artifacts and release groups on a self-hosted **Droplane** server.

- For building, signing, and publishing new artifacts, use the **`droplane`** skill.
- For deploying, upgrading, configuring, backing up, or recovering the Droplane server itself, use the **`droplane-deploy`** skill.

## Security & Permission Rules

- **Admin Token Required**: Every read/list/stats endpoint (`GET /api/v1/releases`, `GET /api/v1/groups`, `GET /api/v1/stats`) and every destructive/maintenance endpoint (`DELETE /api/v1/releases/{token}`, `DELETE /api/v1/groups/{token}`, `POST /api/v1/prune`, `POST /api/v1/gc`, `POST /api/v1/purge-closed`) requires **`DROPLANE_ADMIN_TOKEN`**.
  - A least-privilege `DROPLANE_UPLOAD_TOKENS` credential is write-only and will receive `HTTP 401 admin token required`. Do **NOT** fail cryptically — explain that cleanup requires the Admin Token (or signing into `${DROPLANE_SERVER}/admin` in a browser) and guide the user cleanly.
- **NEVER** print raw Bearer tokens in chat output, logs, or shell command arguments (`ps` can expose `-H "Authorization: Bearer ..."`). Always pass tokens to `curl` via a private `0600` temp config file (`curl -K`).
- **Always validate `DROPLANE_SERVER`**: Require `https://` for all remote hosts (only loopback `127.0.0.1` / `localhost` / `::1` may use `http://`).
- **Preview Before Destructive Actions**:
  - Before revoking multiple releases, running retention prune (`POST /api/v1/prune`), cascade-deleting a group (`--revoke-releases`), or permanently purging closed history (`POST /api/v1/purge-closed`), **always** inspect and present the exact targets (app, platform, version, token prefix, size, expiration) and confirm with **`ask_question` / `AskUserQuestion`**.
  - Exception: if the user explicitly named a single specific release token to revoke immediately, proceed directly and report the exact outcome.
- **Truthful Partial-Failure Reporting**: Droplane tracks `access_revoked`, `files_deleted`, `metadata_cleared`, and `reclaimed_bytes` separately. If any command returns exit code `3`, `status: "revoked_pending_cleanup"`, or non-empty `failed_tokens` / `pending_cleanup` / `pending_metadata_cleanup`, report the exact state honestly and offer to run `POST /api/v1/gc` to finish cleanup.

---

## Standard Workflow

### 1. Verify Server Binding & Admin Capability

First check whether `DROPLANE_SERVER` + `DROPLANE_TOKEN` (env or `~/.config/droplane/config.toml`) are configured without echoing the token:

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

If `CONFIGURED=false`, guide the user to bind the server (`~/.config/droplane/config.toml` mode `0600` or env vars via `request_secret` / silent `read -rs`), or point them to `<DROPLANE_SERVER>/admin` to manage artifacts visually.

Load and validate `DROPLANE_SERVER` + `DROPLANE_TOKEN` safely in a subshell whenever using `curl`:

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

umask 077
TMP_DIR="$(mktemp -d -t droplane-manage.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT
chmod 700 "$TMP_DIR"
printf 'header = "Authorization: Bearer %s"\n' "${DROPLANE_TOKEN}" > "${TMP_DIR}/curl-auth.cfg"
chmod 600 "${TMP_DIR}/curl-auth.cfg"
```

Verify admin capability:
- If `droplane` CLI is installed: `droplane stats`
- Otherwise: `curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" "${DROPLANE_SERVER}/api/v1/stats"`

If this returns `401 admin token required`, tell the user their configured credential is an upload-only token and cannot list or delete artifacts. Offer:
1. Managing artifacts directly in the web console (`${DROPLANE_SERVER}/admin`), or
2. Supplying `DROPLANE_ADMIN_TOKEN` privately for this management session (e.g. via `request_secret` or silent `read -rs`).

---

### 2. Read-Only Inventory & Storage Audit

Always start by inspecting current state:

```bash
# A. Server storage quota, reclaimable dirs, per-app breakdown
droplane stats
# or via REST API:
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" "${DROPLANE_SERVER}/api/v1/stats"

# B. List releases (filter by app, kind, keyword, or include expired/revoked)
droplane list --app <slug> --kind <web|android|ios-adhoc|ios-trollstore|ios-testflight> --limit 100 --json
droplane list --all --limit 100 --json
# or via REST API (supports keyword search `q`):
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  "${DROPLANE_SERVER}/api/v1/releases?app=<slug>&kind=<kind>&q=<keyword>&include_closed=0&limit=100"

# C. Inspect a single release
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  "${DROPLANE_SERVER}/api/v1/releases/<token>"

# D. List or inspect Multi-OS Release Groups (/g/<token>)
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  "${DROPLANE_SERVER}/api/v1/groups?app=<slug>&q=<keyword>&include_closed=0&limit=100"
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  "${DROPLANE_SERVER}/api/v1/groups/<group-token>"
```

Summarize the audit cleanly for the user:
- Total active releases / active groups / closed records
- Disk usage vs `max_storage_bytes` (`storage.artifact_disk_bytes`, `storage.db_bytes`, `storage.reclaimable_dirs`, `storage.reclaimable_bytes`)
- Per-app breakdown (`apps` array: active count, closed count, platforms, bytes)

---

### 3. Execute Cleanup Operations (Confirm Scope First)

#### 3A. Revoke & Delete a Single Release
Immediately takes the public link offline (`410 Gone`) and removes underlying artifact files on disk:

```bash
# CLI (preferred)
droplane revoke <token>

# Zero-install curl
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X DELETE \
  "${DROPLANE_SERVER}/api/v1/releases/<token>"
```

#### 3B. Batch Revoke Multiple Releases
When deleting by app, platform, version, branch, or age:
1. Query matching active releases from Step 2 and display the exact candidate list (app, kind, version, token prefix, size, created/expires time).
2. Confirm with the user via **`ask_question` / `AskUserQuestion`**.
3. Revoke each confirmed token (CLI `droplane revoke <tok>` or `DELETE /api/v1/releases/<tok>`), accumulating `revoked`, `files_deleted`, `reclaimed_bytes`, and any failures or `revoked_pending_cleanup` tokens.

#### 3C. Revoke a Multi-OS Release Group (`/g/<group-token>`)
Before revoking a group, clarify whether to:
- **Revoke group routing link only** (child releases remain accessible via their individual `/r/<token>` URLs), OR
- **Cascade-revoke the group AND all child releases** (`--revoke-releases` / `?revoke_releases=1`, deletes all child files).

```bash
# CLI: group link only
droplane group revoke <group-token>

# CLI: group + cascade delete all child releases
droplane group revoke --revoke-releases <group-token>

# Zero-install curl:
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" -X DELETE \
  "${DROPLANE_SERVER}/api/v1/groups/<group-token>?revoke_releases=1"
```

#### 3D. Retention-Based Prune (Keep Latest N per App + Platform)
Groups active releases by `(app_slug, kind)`, keeps the newest `keep` (`1`–`100`) builds per `(app_slug, kind)`, and immediately revokes + deletes all older active builds.
- Setting `"app": ""` applies **globally across all apps** — always confirm scope explicitly!
- Preview affected builds using `GET /api/v1/releases` before calling `POST /api/v1/prune`.

```bash
# Prune a single app (keep latest 3 per platform)
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  -X POST -H "Content-Type: application/json" \
  -d '{"app":"<slug>","keep":3}' \
  "${DROPLANE_SERVER}/api/v1/prune"

# Prune ALL apps globally (confirm explicitly with user first!)
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  -X POST -H "Content-Type: application/json" \
  -d '{"app":"","keep":3}' \
  "${DROPLANE_SERVER}/api/v1/prune"
```

#### 3E. Manual Disk Garbage Collection (GC)
Safely scans and removes expired, revoked, and orphan artifact directories as well as stale staging/tmp files (never deletes active or in-flight uploads). Ideal whenever `storage.reclaimable_dirs > 0` or after a `revoked_pending_cleanup` result:

```bash
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  -X POST "${DROPLANE_SERVER}/api/v1/gc"
```

#### 3F. Permanently Purge Closed History Records (Irreversible)
Runs disk GC first, then permanently deletes expired/revoked release and group rows from SQLite (for records whose files are cleaned). Always confirm explicitly with the user before running:

```bash
curl -fsS --proto '=https,http' -K "${TMP_DIR}/curl-auth.cfg" \
  -X POST "${DROPLANE_SERVER}/api/v1/purge-closed"
```

---

### 4. Verify & Report Result

After any cleanup operation, re-check `GET /api/v1/stats` (or `droplane stats`) and present a concise summary:
1. **Actions completed**: number of releases/groups revoked, files deleted, history rows purged (if applicable).
2. **Storage reclaimed**: bytes freed by this operation, plus updated disk usage vs quota and remaining `reclaimable_dirs`.
3. **Partial failures (if any)**: list any `failed_tokens`, `pending_cleanup`, or `pending_metadata_cleanup` items clearly and recommend re-running `POST /api/v1/gc` or checking server filesystem permissions.
