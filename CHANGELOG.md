# Changelog

## [0.2.6] — 2026-12-29

### Security

- **`SigningCertURL` must be the URL of a certificate file.** The `.pem` check
  looked at the end of the whole URL, so other URLs on the SNS host were accepted
  too. URLs with a query string, fragment, port or percent-encoding, or with
  anything but a single `.pem` file name as their path, are now rejected with
  `:invalid_cert_url`. The certificate URLs that AWS sends are not affected, in
  any partition.
- **The downloaded body must be an X.509 certificate file.** A certificate found
  inside another document is rejected with `:invalid_cert_format`, and so is a
  bare RSA public key.
- A certificate is cached only after a message signature has been verified with
  it, and has a single cache key. Messages with an invalid signature could make
  the cache grow.
- `allowed_regions` also applies when the certificate is already cached.
- The `SubscribeURL` of `SubscriptionConfirmation` and `UnsubscribeConfirmation`
  messages must point at SNS in an allowed region. Otherwise `verify/2` returns
  `:invalid_subscribe_url`, which was documented but never checked.

### Added

- `ExAwsSnsVerifier.Cert.CacheBehaviour`, which the README mentioned but did not
  exist. It documents what a custom cache must return.

### Changed

- `new/1` and `ExAwsSnsVerifier.Plug` raise `ArgumentError` when
  `allowed_regions` is not a list of region names. Names are matched literally;
  they used to be inserted into a regular expression.
- `ExAwsSnsVerifier.Cert.fetch/2` no longer stores the key it downloads;
  `verify/2` does.
- A custom HTTP client that returns anything but `{:ok, body}` or
  `{:error, reason}` raises an `ArgumentError` that names the client, instead of a
  `WithClauseError`.

### Fixed

- The default `allowed_regions` has all commercial regions. Genuine messages from
  15 newer ones, such as `eu-south-1`, `eu-central-2` and `me-central-1`, were
  rejected with `:invalid_cert_url`.
- A truncated certificate returns `:invalid_cert_format` instead of raising.
- A `SignatureVersion` other than `"1"` and `"2"` is reported as
  `:unsupported_signature_version`, not `:missing_signature_version`.
- README: the `rotating_options` example raised for visitors with an unreadable
  session cookie, the custom HTTP client example raised on every message, and the
  custom cache example did not compile without warnings. All three now work and
  are run by the test suite.
- README: Jason and Plug are listed as runtime dependencies.
- The documentation no longer lists `:type_header_mismatch`. `verify/2` does not
  see request headers, so it never returned this reason.

## [0.2.5] — 2026-12-29

Maintenance release. The library code is the same as in 0.2.4.

### Changed

- Development uses Elixir 1.20.5 and OTP 29.2.1.

## [0.2.4] — 2026-12-29

### Fixed

- **Messages signed with an X.509 certificate are now verified.** AWS serves its
  signing certificates in this format, but only bare RSA public keys were
  decoded, so genuine messages were rejected with `:invalid_cert_format` when
  using the built-in certificate handling.
- `ExAwsSnsVerifier.Plug` answers `403` when the certificate download fails. It
  used to raise, which resulted in a `500`. The response only says
  `cert_fetch_failed`; the full reason is in `conn.assigns.sns_verification`.
- Message fields that are not strings return an error instead of raising:
  `:invalid_timestamp`, `:invalid_cert_url`, or the new `:invalid_field`.
- The `verify/2` typespec includes the non-atom errors it can return, such as
  `{:cert_fetch_failed, 404}`.

### Security

- Require `plug >= 1.20.5`, fixing CVE-2026-130409 and CVE-2026-135639 (HIGH).
  The lockfile uses 1.21.0, which also fixes CVE-2026-155471 (LOW).

### Changed

- Updated `ex_doc` to 0.40.5 (dev-only).
- Tests now verify messages end to end with X.509 certificates and run the
  default `:httpc` client against local HTTP and HTTPS servers.

## [0.2.3] — 2026-10-28

### Security

- Require `plug_crypto >= 2.2.1` and update the lockfile to 2.2.1, fixing
  CVE-2026-105963 (secret key base exposure in stack trace arguments on
  wrong-typed `Plug.Crypto` arguments).

### Changed

- Updated development dependencies (`credo`, `dialyxir`, `ex_doc`) and
  `actions/checkout` to v7. No runtime API changes.

### Upgrade notes

- Encrypted sessions must use `key_length: 32`; values of `16` or `24` now raise
  when a session is written. Old cookies can be read through
  `rotating_options` where supported. Do not run a mixed Plug.Crypto 1.x/2.x
  rollout — see the README section “Upgrading to plug_crypto 2.2.1”.

## [0.2.2] — 2026-08-30

### Security

- Upgrade `plug` 1.19.2 → 1.20.3 to fix three advisories:
  - EEF-CVE-2026-54892 (HIGH) — quadratic-time decoding of nested query/body parameters enables denial of service
  - EEF-CVE-2026-56813 (LOW) — cookie attribute injection in `Plug.Conn.Cookies.encode/2`
  - EEF-CVE-2026-56814 (MEDIUM) — multipart `:length` limit is not charged for part headers, enabling unbounded temp-file creation
- Raise the `plug` requirement from `~> 1.0` to `>= 1.19.5 and < 2.0.0` so consumers cannot resolve vulnerable versions
- Update `plug_crypto` 2.1.1 → 2.2.0

### Changed

- Bump dev Elixir pin from 1.20.0 to 1.20.4 (`.tool-versions`)

## [0.2.1] — 2026-06-05

### Added

- Support for Elixir 1.20.0 and OTP 29
- CI: quality checks (format, credo, dialyzer) now run inside the test matrix on every OTP/Elixir combination

### Fixed

- Elixir 1.20 compatibility: verified clean compilation, tests, credo, and dialyzer on OTP 29

### Changed

- Updated `ex_doc` 0.40.2 → 0.40.3 (dev-only)
- Test coverage: 61.63% → 81.98% with new tests for `Url`, `Cert`, and `HttpClient` modules

## [0.2.0] — 2026-05-16

### Added

- `ExAwsSnsVerifier.Plug` — a Plug behaviour module for verifying SNS messages in Plug/Phoenix pipelines
- `{:plug, "~> 1.0"}` runtime dependency

## [0.1.0] — 2026-05-13

Initial release.

### Added

- RSA-SHA256 signature verification for `Notification`, `SubscriptionConfirmation`, and `UnsubscribeConfirmation` messages
- Canonical string construction per AWS SNS specification
- URL hardening: HTTPS enforcement, host whitelist (`sns.<region>.amazonaws.com`), no credentials in URL, `.pem` extension for certs
- Certificate fetching via `:httpc` with automatic caching in `:persistent_term` (24h TTL)
- Configurable timestamp window for replay protection
- Topic ARN allowlist for origin restriction
- Pluggable HTTP client via `ExAwsSnsVerifier.Cert.HttpClientBehaviour`
- `ExAwsSnsVerifier.Plug` for Phoenix/Plug integration (module stub)
- Comprehensive test suite with locally generated RSA keypairs
- CI workflow with OTP 26–29 × Elixir 1.16–1.20 matrix
- Full credo and dialyzer compliance
