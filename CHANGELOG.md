# Changelog

## Upcoming Release

Versioning:

- The module path is now `github.com/snowflakedb/gosnowflake/v2` and the version is 2.3.0, the upstream release with the same CVE fixes as this fork (CVE-2026-86597, CVE-2026-85525 and CVE-2026-86600 are fixed upstream in 2.2.0, CVE-2026-114456 in 2.3.0). The API is still that of 1.17: only the import path changes.

Security fixes:

- Hardened the external-browser callback listener: callbacks whose `Origin` header does not match the connected Snowflake account endpoint are rejected, CORS headers are only sent for matching Origins, matching-Origin POST callbacks are accepted, and the listener keeps waiting after rejected or incomplete requests (CVE-2026-114456; snowflakedb/gosnowflake@386bbc9).
- Restricted workload identity authentication to recognized Snowflake hosts and hardened Azure identity requests (CVE-2026-86600; snowflakedb/gosnowflake#1844).

Bug fixes:

- Hardened OCSP response verification, cache validation, fail-open handling, and URL construction (CVE-2026-85525; snowflakedb/gosnowflake#1844).

- Fixed a panic when a corrupt OCSP cache key is encountered in the remote cache server or local cache file (snowflakedb/gosnowflake#1819).

- Fixed slow OCSP cache ingest that stalled concurrent TLS handshakes, a regression from the CVE-2026-85525 backport (dbt-labs/dbt#17571).

- OCSP cache server downloads are now shared between concurrent handshakes and not repeated within 5 minutes of a success (dbt-labs/dbt#17571).

Bug fixes:

- Handle HTTP307 & 308 in drivers to achieve better resiliency to backend errors (snowflakedb/gosnowflake#1616).

- Fix unsafe reflection of nil pointer on DECFLOAT func in bind uploader (snowflakedb/gosnowflake#1604).
- Added temporary download files cleanup (snowflakedb/gosnowflake#1577)
- Marked fields as deprecated (snowflakedb/gosnowflake#1556)
- Exposed `QueryStatus` from `SnowflakeResult` and `SnowflakeRows` in `GetStatus()` function (snowflakedb/gosnowflake#1556)
- Split timeout settings into separate groups based on target service types (snowflakedb/gosnowflake#1531)
- Fixed nil pointer dereference while calling long running queries (snowflakedb/gosnowflake#1592)
- Fixed external-browser authentication hanging when an idle connection reaches the callback listener before the real browser redirect (snowflakedb/gosnowflake#1830).

## 1.17.0

- Added ability to configure OCSP per connection (snowflakedb/gosnowflake#1528)
- Added `DECFLOAT` support, see details in `doc.go` (snowflakedb/gosnowflake#1504, snowflakedb/gosnowflake#1506)
- Added support for Go 1.25, dropped support for Go 1.22 (snowflakedb/gosnowflake#1544)
- Added proxy options to connection parameters (snowflakedb/gosnowflake#1511)
- Added `client_session_keep_alive_heartbeat_frequency` connection param (snowflakedb/gosnowflake#1576)
- Added support for multi-part downloads for S3, Azure and GCP (snowflakedb/gosnowflake#1549)
- Added `singleAuthenticationPrompt` to control whether only one authentication should be performed at the same time for authentications that need human interactions (like MFA or OAuth authorization code). Default is true. (snowflakedb/gosnowflake#1561)
- Fixed missing `DisableTelemetry` option in connection parameters (snowflakedb/gosnowflake#1520)
- Fixed multistatements in large result sets (snowflakedb/gosnowflake#1539, snowflakedb/gosnowflake#1543, snowflakedb/gosnowflake#1547)
- Fixed unnecessary retries when context is cancelled (snowflakedb/gosnowflake#1540)
- Fixed regression in TOML connection file (snowflakedb/gosnowflake#1530)

## Prior Releases

Release notes available at https://docs.snowflake.com/en/release-notes/clients-drivers/golang
