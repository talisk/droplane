# Self-Hosted Admin Authentication, TOTP 2FA & OIDC (authentik) Guide

Droplane supports three complementary authentication mechanisms for the `/admin` console while keeping `DROPLANE_ADMIN_TOKEN` and `DROPLANE_UPLOAD_TOKENS` strictly for CLI / CI / REST API automation:

1. **Standalone Admin Account + RFC 6238 TOTP 2FA** (PBKDF2-HMAC-SHA256 600k iterations, 30s TOTP with replay protection, 8 one-time recovery codes, per-session CSRF tokens, sliding-window brute-force rate limiting).
2. **Native OIDC Single Sign-On** (Authorization Code + PKCE `S256` + JWKS `RS256`/`PS256`/`ES256` signature verification + `UserInfo` enrichment + `groups` / `email` / `subject` allowlists).
3. **Emergency Admin Token Login** (enabled by default for initial bootstrap; can be disabled in `/admin/security` or via `DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false` once standalone auth or OIDC is active).

---

## Option A: Standalone Account + TOTP 2FA (Zero External Dependencies)

### Setup via Web UI (Recommended)
1. Sign in to `/admin` with `DROPLANE_ADMIN_TOKEN` and open **安全与鉴权 (`/admin/security`)**.
2. Create your standalone **Username** and **Password** (`>= 10` characters).
3. Click **开始配置 2FA**, scan the QR code in Apple Passwords / 1Password / Bitwarden / Google Authenticator, and confirm with a live 6-digit code.
4. Save the **8 one-time recovery codes** (displayed only once).
5. Click **禁用令牌网页登录** so `/admin` only accepts your standalone account + 2FA (or OIDC), while `droplane` CLI continues using tokens seamlessly.

### Bootstrap via Environment Variables (Optional)
Generate a PBKDF2-HMAC-SHA256 hash offline without storing a plaintext password in `/etc/droplane/env`:

```bash
printf '%s\n' 'YourStrongPasswordHere' | droplane admin hash-password
```

Add the output to `/etc/droplane/env`:

```ini
DROPLANE_ADMIN_USERNAME=admin
DROPLANE_ADMIN_PASSWORD_HASH=$pbkdf2-sha256$i=600000$...
DROPLANE_ADMIN_ALLOW_TOKEN_LOGIN=false
```

### Offline Emergency Recovery (Lost 2FA Phone or Forgotten Password)
Run directly on the Droplane host against the SQLite data directory:

```bash
# Disable TOTP 2FA and revoke all active sessions
droplane admin reset-2fa --data-dir /var/lib/droplane

# Reset standalone admin password (reads password from stdin) and revoke all sessions
printf '%s\n' 'NewStrongPasswordHere' | droplane admin reset-password --data-dir /var/lib/droplane --username admin
```

---

## Option B: Self-Hosted OIDC with authentik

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
DROPLANE_OIDC_CLIENT_SECRET=<client_secret>
DROPLANE_OIDC_DISPLAY_NAME=authentik
DROPLANE_OIDC_SCOPES=openid profile email groups

# Strongly recommended: defense-in-depth group allowlist (in addition to authentik policy bindings)
DROPLANE_OIDC_ALLOWED_GROUPS=droplane-admins

# Optional: also allow specific emails or usernames/subjects
# DROPLANE_OIDC_ALLOWED_EMAILS=admin@example.com
# DROPLANE_OIDC_ALLOWED_SUBJECTS=akadmin

# Optional: auto-redirect /admin straight to authentik (append /admin?local=1 to bypass)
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

### 5. Network Connectivity Note (Hybrid VPS + Homelab authentik)
During the OIDC callback, the **Droplane server itself** makes outbound HTTPS requests to `DROPLANE_OIDC_ISSUER` (`/.well-known/openid-configuration`, `token_endpoint`, `jwks_uri`, and `userinfo_endpoint`), while the **user's browser** is redirected to `authorization_endpoint`.
- If authentik is hosted inside a private homelab (e.g. behind Tailscale) and Droplane runs on a VPS joined to the same Tailnet, ensure the VPS can resolve and reach the authentik issuer URL over HTTPS (and if authentik is private-only, access `/admin` from a device on the same Tailnet so the browser can also reach `authorization_endpoint`).
