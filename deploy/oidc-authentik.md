# Self-Hosted Admin Authentication, TOTP 2FA & OIDC (authentik) Guide

Droplane supports three authentication methods for `/admin`. The admin API token also grants console access until you disable token web login.

1. **Standalone Admin Account + RFC 6238 TOTP 2FA** (PBKDF2-HMAC-SHA256 600k iterations, 30s TOTP with replay protection, 8 one-time recovery codes, per-session CSRF tokens, sliding-window brute-force rate limiting).
2. **Native OIDC Single Sign-On** (Authorization Code + PKCE `S256` + JWKS `RS256`/`PS256`/`ES256` signature verification + `UserInfo` enrichment + `groups` / `email` / `subject` allowlists).
3. **Emergency Admin Token Login** (enabled by default for initial bootstrap; can be disabled in `/admin/security` or via `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false` once standalone auth or OIDC is active).

---

## Option A: Standalone Account + TOTP 2FA (Zero External Dependencies)

### Setup via Web UI (Recommended)
1. Sign in to `/admin` with `DROPLANE_ADMIN_TOKEN` and open **安全与鉴权 (`/admin/security`)**.
2. Create your standalone **Username** and **Password** (`>= 10` characters).
3. Click **开始配置 2FA**, scan the QR code in Apple Passwords / 1Password / Bitwarden / Google Authenticator, and confirm with a live 6-digit code.
4. Save the **8 one-time recovery codes** offline. Each new code has 16 symbols in four groups. Existing 8-symbol codes still work. Regenerate the set to invalidate old codes.
5. Verify the new account in another browser, then click **禁用令牌网页登录**. This immediately revokes all token-based web sessions. CLI and REST API access still work.

### Bootstrap via Environment Variables (Optional)
Generate a PBKDF2-HMAC-SHA256 hash offline without storing a plaintext password in `/etc/droplane/env`:

```bash
droplane admin hash-password
```

Paste the complete output in place of the abbreviated hash below. Keep the single quotes in `/etc/droplane/env` or Compose `.env`. [Compose interpolates variables](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/) in unquoted and double-quoted values. Single-quote other values containing `$` too.

```ini
DROPLANE_ADMIN_USERNAME=admin
DROPLANE_ADMIN_PASSWORD_HASH='$pbkdf2-sha256$i=600000$...'
DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false
```

### Offline Emergency Recovery (Lost 2FA Phone or Forgotten Password)
Run directly on the Droplane host against the SQLite data directory:

```bash
# Disable TOTP 2FA and revoke all active sessions
droplane admin reset-2fa --data-dir /var/lib/droplane

# Reset standalone admin password (reads password from stdin) and revoke all sessions
droplane admin reset-password --data-dir /var/lib/droplane --username admin
```

---

## Option B: Self-Hosted OIDC with authentik

Set at least one group, verified email or exact subject allowlist. With all three lists empty, every user admitted to the application by the IdP gets administrator privileges. Startup and preflight warn about this configuration. Test both an allowed and a denied account before enabling OIDC-only login.

### 1. Create an OAuth2/OpenID Provider in authentik
In **authentik Admin Interface → Applications → Providers → Create → OAuth2/OpenID Provider**:

| Field | Recommended Value |
| --- | --- |
| Name | `Droplane` |
| Authorization flow | `default-provider-authorization-implicit-consent` (or explicit consent) |
| Client type | **Confidential** |
| Client ID | Copy generated value → `DROPLANE_OIDC_CLIENT_ID` |
| Client Secret | Copy generated value → `DROPLANE_OIDC_CLIENT_SECRET` |
| Redirect URIs / Origins (Strict) | `https://drop.example.com/admin/auth/oidc/callback` |
| Signing Key | Any RSA (`RS256`) or ECDSA (`ES256`) signing certificate |
| Scopes (Property Mappings) | `openid`, `email`, `profile`, `groups` (`authentik default OAuth Mapping: OpenID 'openid' / 'email' / 'profile'`) |
| Subject mode | Based on User's hashed ID (default) |

> **authentik `2026.5+` API / Blueprint / Terraform note**: When creating an OAuth2 Provider outside the Web UI, explicitly set `grant_types: ["authorization_code"]` (and `redirect_uri_type: "authorization"`). Omitting `grant_types` via API leaves it as `[]`, causing `/application/o/authorize/` to reject logins with `invalid_request (The request is otherwise malformed)`.

### 2. Create the Application & Policy Binding in authentik
In **authentik Admin Interface → Applications → Applications → Create**:
- **Name**: `Droplane`
- **Slug**: `droplane` (determines the Issuer URL: `https://auth.example.com/application/o/droplane/`)
- **Provider**: select the `Droplane` provider created above
- **Policy / Group / User Bindings**: bind a dedicated group such as `droplane-admins` so only authorized administrators can pass authentik's application access check.

### 3. Configure Droplane `/etc/droplane/env`
```ini
DROPLANE_OIDC_ISSUER=https://auth.example.com/application/o/droplane/
DROPLANE_OIDC_CLIENT_ID=<client_id>
DROPLANE_OIDC_CLIENT_SECRET='<client_secret>'
DROPLANE_OIDC_DISPLAY_NAME=authentik
DROPLANE_OIDC_SCOPES=openid profile email groups

# Strongly recommended: defense-in-depth group allowlist (in addition to authentik policy bindings)
DROPLANE_OIDC_ALLOWED_GROUPS=droplane-admins

# Optional: also allow specific verified emails (requires email_verified=true) or exact case-sensitive OIDC sub values
# DROPLANE_OIDC_ALLOWED_EMAILS=admin@example.com
# DROPLANE_OIDC_ALLOWED_SUBJECTS=<exact-oidc-sub-claim>

# Optional: enforce true SSO-only mode (disables local password/token web login and online local account edits)
# DROPLANE_ADMIN_OIDC_ONLY=true

# Optional (hybrid mode only): auto-redirect /admin straight to authentik (append /admin?local=1 to bypass)
DROPLANE_OIDC_AUTO_REDIRECT=false

# Optional: disable raw admin token web login (CLI/API unaffected)
DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false

# Optional: custom root CA PEM file if authentik uses a private/homelab CA
# DROPLANE_OIDC_CA_FILE=/etc/droplane/homelab-ca.pem
```

Restart Droplane (`systemctl restart droplane.service`) and open `/admin` — the **使用 authentik 单点登录** button appears immediately, and `/admin/security` displays the active OIDC provider, callback URI, and authorization rules.

### 4. Other Self-Hosted OIDC Providers
Droplane uses standard OIDC Discovery (`<issuer>/.well-known/openid-configuration`) + PKCE `S256` + JWKS verification, so the same environment variables work with:
- **Authelia**: `DROPLANE_OIDC_ISSUER=https://auth.example.com`, scopes `openid profile email groups`, `DROPLANE_OIDC_ALLOWED_GROUPS=admins`
- **Keycloak**: `DROPLANE_OIDC_ISSUER=https://keycloak.example.com/realms/<realm>`
- **Pocket ID / Zitadel / Dex**: set `DROPLANE_OIDC_ISSUER` to the provider's base issuer URL and register `<DROPLANE_BASE_URL>/admin/auth/oidc/callback`.

### 5. Hybrid Dual-Mode: Private Homelab authentik + Public `/admin` Access (Recommended for Private IdPs)
During an OIDC login, two separate network legs happen:
1. **Browser leg**: the user's browser must reach `authorization_endpoint` (`https://auth.example.com/...`) to sign in.
2. **Server-to-server leg**: the Droplane server calls `/.well-known/openid-configuration`, `token_endpoint`, `jwks_uri`, and `userinfo_endpoint` over HTTPS.

If your `authentik` instance is intentionally **private-only** (LAN / Tailscale, with no public DNS record) while `drop.example.com/admin` is publicly accessible:
- Keep `authentik` private — **do not** expose it to the public internet.
- Ensure the Droplane host can reach `authentik` over Tailnet/VPN (e.g., Tailscale + `/etc/hosts` or Docker `extra_hosts`), with valid TLS (or `DROPLANE_OIDC_CA_FILE`).
- Set `DROPLANE_OIDC_AUTO_REDIRECT=false` and `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false`.
- Sign in once from your LAN/Tailnet via authentik SSO, open **`/admin/security`**, and create a **Standalone Admin Account + TOTP 2FA** (saving the 8 one-time recovery codes).

Result:
- **On LAN / Tailnet**: click **使用 authentik 单点登录** for 1-click SSO.
- **On public 4G/5G (without VPN)**: sign in directly on `/admin` using your standalone username + strong password + 6-digit TOTP 2FA code, while your homelab IdP remains completely invisible to the public internet.

For all hosting, reverse proxy (Caddy / Nginx / Tunnel), single-domain vs. wildcard, and auth deployment combinations, see [DEPLOYMENT.md](DEPLOYMENT.md).
