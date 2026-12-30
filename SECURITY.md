# Security policy

Droplane is intended for a single trusted team distributing test builds. Anyone with a link or QR code can access the corresponding build until expiry or revocation. Revocation cannot erase downloaded copies. Keep links and request paths out of analytics, shared logs and public tickets.

## Reporting a vulnerability

Use **Report a vulnerability** on the [repository security page](https://github.com/talisk/droplane/security) when available. Otherwise, ask [the maintainer](https://github.com/talisk) for a private channel in a generic issue. Do not include vulnerability details in a public issue or pull request.

In private, provide the version or commit, deployment mode, affected role, prerequisites, impact and minimal reproduction with synthetic data. Redact tokens, link paths, session cookies, certificates, real builds and user data. Use only systems you control or have permission to test. Coordinate disclosure with the maintainer while a fix is prepared.

This early project has no guaranteed response time or long-term support schedule. Include whether the issue also affects the current branch if you can check safely. [Security audit notes](SECURITY_AUDIT.md) describe historical self-review and its limits.

## Operator checklist

- Use HTTPS and a separate wildcard preview domain when possible. Restrict the console to trusted networks. Limit proxy header trust to actual proxy peers.
- Use fresh, independent credentials. Keep the admin token out of CI. Require a dedicated, scoped token and app, bundle and team restrictions for remote signing. Disable unneeded distribution channels.
- Verify TOTP or an OIDC allowlist before disabling token web login. This switch does not disable the admin API. Treat copied example credentials as exposed and follow the [rotation procedure](deploy/DEPLOYMENT.md#upgrade).
- Protect the SQLite database, artifacts and signing host. Back up the matching configuration and keys separately. [Rehearse recovery](deploy/DEPLOYMENT.md#operations) before upgrades.
