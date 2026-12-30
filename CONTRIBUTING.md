# Contributing to Droplane

For security-sensitive reports, follow [SECURITY.md](SECURITY.md). For other changes, describe the problem, expected behavior, compatibility impact and how you tested it. Keep unrelated changes separate. Include a regression test for bug fixes. Use synthetic fixtures and redact access links and secrets from logs.

## Local checks

Use the Go version in [go.mod](go.mod) or newer. Install Node.js for routing tests, SQLite CLI and age for backup tests, and Docker Compose for config checks.

```bash
go mod verify
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go test -race -count=1 -shuffle=on ./...
bash deploy/preflight_test.sh
bash deploy/backup_test.sh
bash deploy/compose_test.sh
node --test internal/server/group_routing_test.cjs
```

Run `bash deploy/image_test.sh` against a local Docker daemon to build and start a disposable image. See [CI](.github/workflows/ci.yml) for the Android SDK test, fuzz targets, vulnerability and secret scans, cross-builds and release checks.

For upload changes, compare the same machine and filesystem before and after. The benchmark creates 30,000 temporary files and uses an 8 MiB stored ZIP with both chunked and fixed-length requests. The regression tests check scan counts without timing thresholds.

```bash
go test -run '^$' -bench '^BenchmarkQuotaWebUpload$' -benchtime=1x ./internal/server
```

## Before a release

Record the commit, actual tools and environments tested, results and any gaps. Seek independent review for auth, signing, upload isolation and schema changes.

- Test upgrades from a populated previous release, encrypted restore, old links, revocation and rollback on an isolated volume. Append versioned migrations and update backup verification and Docker build inputs together.
- Exercise a real OIDC provider with allowed and denied users, TOTP recovery and session revocation. Test cookie and CSP behavior over HTTPS behind the intended proxy.
- Verify Android signer policy with the SDK. Use dedicated test credentials for iOS signing and check installation on supported devices. Keep signing material out of fixtures and CI logs.
- Exercise interrupted bundles, disk pressure, concurrent uploads and cleanup with a representative workload. Verify both single-domain and wildcard previews.
- Review the draft release, provenance, checksums, upgrade instructions and remaining risks before publishing. Keep the English and Chinese quick starts in sync.
