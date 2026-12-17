# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.3] - 2026-12-17

### Security

- Rebuild with Go 1.27.5 to fix 5 reachable standard-library vulnerabilities:
  GO-2026-7052 (excessive CPU in `ReverseProxy` trailer forwarding),
  GO-2026-7051 (excessive CPU in `net/http` IDNA processing), GO-2026-7049
  (HTTPS proxy HTTP/2 connections pooled under the target authority),
  GO-2026-7038 (`encoding/json` excessive memory on unused errors) and
  GO-2026-7037 (excessive allocations in media type parsing). The `go` directive
  in `go.mod`, `.tool-versions`, and both CI workflows are raised to 1.27.5, so
  release binaries are built with the fixed standard library.

## [0.5.2] - 2026-12-17

### Security

- Rebuild with Go 1.27.4 to fix GO-2026-6859 (`CVE-2026-97054`): a header race in
  `net/http` `MaxBytesReader` that can crash an HTTP/1 server. The `go` directive
  in `go.mod`, `.tool-versions`, and both CI workflows are raised to 1.27.4, so
  release binaries are built with the fixed standard library.

### Fixed

- `oauth status` now reports `reauth_required` when the refresh token itself
  has expired (`refresh_expires_at`). Previously an entry whose access token was
  still present but whose refresh token had expired was reported as `valid`.
  `Refresh` also fails fast with `ErrReauthRequired` instead of calling the
  token endpoint when the refresh token is expired.
- `dlp scrub-db` / `dlp scrub-text`: run SQLite statements from stdin instead of
  argv. Linux caps a single argument at 128 KiB (`MAX_ARG_STRLEN`) and rewritten
  values are hex-encoded (2x), so one value larger than 64 KiB aborted the whole
  scrub with `argument list too long`. Row scanning now streams one row at a time
  instead of buffering a whole column (opencode.db peaked at 5.9 GB RSS), and
  rewrites are replayed from a batched temp file through a single process.
- `dlp scrub-db`: skip the SQLite-managed `sqlite_*` tables (`sqlite_schema`,
  `sqlite_sequence`). SQLite refuses direct writes there (`table sqlite_master
  may not be modified`) and the `-bail` batch stopped at `sqlite_schema`, leaving
  every table sorting after it unscanned in the same run.
- `dlp scrub-db --backup`: copy with a fixed-size buffer instead of
  `os.ReadFile`/`os.WriteFile`. The backup loaded the entire database into memory
  (opencode.db: 1.9 GB) on every run.
- `dlp scrub-db`: cap the size of a single scanned value (`maxScanValue`). A
  51 MiB `message.data` row in opencode.db becomes 102 MiB of hex and ended a
  13-minute scrub with `bufio.Scanner: token too long`, which also discarded the
  scrub for every table after it. Larger values are now skipped without being
  transferred and reported as `; N value(s) skipped (over scan limit)`.
- `dlp scrub-text`: report how many files were scanned (`N hits in M of K files`).
  The line printed the number of files *with hits*, so a clean directory and a
  walk that visited nothing both read as `0 hits in 0 files`.
- `dlp scrub-db`: keep each row's storage class when rewriting it.
  The row-rewrite path wrote `X'..'`, which is a BLOB literal, so every TEXT
  row it touched came back as a blob (`typeof` changed) and broke readers that
  expect text -- `state.db` `messages.content` / `sessions.model_config`,
  `bizmeshi.db` `shops.details`. TEXT rows now use `CAST(X'..' AS TEXT)`;
  rows that are not text/blob (INTEGER etc.) are left alone.
- `dlp scrub-db`: decide "is this a text column" from the rows, not the first
  row. A mixed column whose first row is numeric was skipped entirely, leaving
  its text rows unscanned (silent miss).
- `run --json`: bound the captured output at 64 MiB per stream and report it.
  `io.ReadAll` on both pipes buffered whatever the child produced, so a runaway
  command could OOM the agent, and reading stdout to EOF before touching stderr
  deadlocked as soon as the child filled the stderr pipe. Both streams are now
  drained concurrently, the overflow past the cap is discarded (a child must not
  block on a full pipe), `stdout_bytes`/`stderr_bytes` report the true byte
  counts and `stdout_truncated`/`stderr_truncated` flag the cap.

### Security

- Update Go toolchain to 1.27.3 — fixes 9 standard-library vulnerabilities
  (GO-2026-6603, 6605, 6607, 6608, 6610, 6611, 6612, 6613, 6617) that
  `govulncheck` reports as reachable from the OAuth device flow, MITM proxy,
  DLP server, audit sink, and scrub paths. `govulncheck` reports zero findings
  again; CI and the release workflow now build on Go 1.27.3.
- Update Go toolchain to 1.26.6 — fixes 5 standard-library vulnerabilities
  (GO-2026-6218 net/url, GO-2026-6090 crypto/tls, GO-2026-6089 + GO-2026-5026
  net/http, GO-2026-5972 encoding/asn1) that were reachable via the OAuth
  device flow, MITM proxy, DLP server, and CA loading paths. `govulncheck`
  now reports zero findings.
- Add SECURITY.md with private vulnerability reporting channels and response SLA.
- Add cosign (keyless, OIDC) signing of release artifacts.
- Add SBOM (SPDX) generation to the release pipeline.

### Changed

- `go` directive in go.mod raised to 1.27.3 (requires Go 1.27.3+ to build).
- CI now runs `govulncheck` and reports test coverage on every push.
- `trustless version` now reports the build-embedded version; release
  binaries embed the tag via ldflags (`-X main.version=vX.Y.Z`) instead of a
  hardcoded string. `go build` without ldflags reports `dev`.
- `trustless doctor` now adapts to the configured credential backend:
  Bitwarden setups get a BITWARDEN group (CLI presence + unlocked session)
  instead of pass/GPG checks. Agent-integration detection also recognizes
  DLP/injection proxy references (`127.0.0.1:8787` / `127.0.0.1:8080`), so
  proxies-configured agents (Hermes, OpenCode) are no longer misreported as
  unconfigured.

## [0.5.0] - 2026-08-14

### Added

- **OAuth credential management** (`trustless oauth`): device-code flow
  (RFC 8628), refresh-grant client, google/lark provider definitions,
  entry minimization with zlib compression (works around Bitwarden's
  5000-char field limit), backend decorator with cache + CAS guard.
- **Structured audit log** (`trustless audit`): event/sink architecture
  (file, journald, off), async drop, SIGHUP reopen, wired into
  proxy/dlp/run/oauth/serve.
- **DLP pattern layer 2**: gitleaks-compatible 40-rule pattern set
  (keyword → RE2 → entropy), `rules_file` / `pattern_mode` config,
  hot-reloadable PatternSet, FP/FN test matrix.
- **Single-process egress** (`trustless serve`): unified run-injection
  proxy + DLP reverse proxy with SIGHUP and periodic hot reload.
- **`trustless dlp scrub-db` / `scrub-text`**: SQLite and text datastore
  scrubbing with pattern layer 2 support.
- **Agent Plugins 1.0.0** packaging (`plugin.json` + `skills/trustless-usage`).
- Shell completion generation (`trustless completion`: bash, fish).

### Changed

- Proxy injection unified to host-based injection (placeholder mode removed),
  query-parameter injection support added (e-Stat, Alpha Vantage).
- Bitwarden `Set` uses `-m` mode with piped input; documented 5000-char
  field limitation and mitigations.
- Config load warns on loose permissions for files containing
  `client_secret`.

### Fixed

- CONNECT routing 404 bug and MITM certificate SAN bug.
- OAuth device-poll interruption on 400 + `pending` (Lark observed).
- `invalid_grant` non-200 responses mapped to `ErrInvalidGrant`
  (Lark single-use refresh tokens).
- Empty timestamp fields tolerated; exit-code propagation fixed.
- `serve`: silent client-abort handler no longer recovered as error.

### Security

- Repo scrubbed for public release: internal paths removed, test emails
  replaced with dummy values, LICENSE (MIT) + NOTICE added, secrets-check
  gate (git diff scan) enforced via Makefile.
- CI: `go test ./... -race` + `go vet`; release automation with
  multi-arch binaries and SHA256SUMS.

[Unreleased]: https://github.com/ikkun1222/trustless/compare/v0.5.2...HEAD
[0.5.2]: https://github.com/ikkun1222/trustless/releases/tag/v0.5.2
[0.5.0]: https://github.com/ikkun1222/trustless/releases/tag/v0.5.0
