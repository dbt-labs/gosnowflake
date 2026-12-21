# dbt Fork Conflict Resolution Playbook

Reference distilled from `doc.md` for resolving conflicts during `git merge --no-ff <upstream-sha>`.

## 1. Earlier dbt Cherry-Picks → Take Upstream's Version

When these upstream commits arrive, git may conflict with our earlier cherry-pick or backport.
Take **upstream's version** for the cherry-picked hunk, while preserving any unrelated dbt-only code in the same file:

| Upstream PR / Topic | Arrives At | Our Earlier Commit(s) |
| --- | --- | --- |
| `#1592` nil pointer deref in `restful.go` | Step 1 (`9c2fa0f8`) | `3cfff89b` |
| `#1584` `errors.Is` / presigned URL context | Step 3 (`fda861cc`) | `0a6a4da7` |
| `#1598` release memory earlier | Step 3 (`19045810`) | `14a696cb` |
| `#1614` secrets detector rework | Step 4 (`faefff1b`) | `21608385` (keep extra dbt CVE-2026-86597 patterns!) |
| `#1616` HTTP 307/308 handling | Step 6 (`d4129fcb`) | `6a859f20` |
| `#1819` corrupt OCSP cache nil panic | Post-v2.0.0 | `d8270e71` |
| `#1830` external-browser callback race | Post-v2.0.0 | `c561c463` |
| OCSP / workload-identity security fixes | v2.2.0 | `e149d615` |

## 2. dbt-Only Behaviour → Always Preserve

Never drop these during conflict resolution (if upstream refactored the surrounding code, adapt our code in a **separate follow-up commit**):

1. **File-based credential cache & permissions** (`secure_storage_manager.go`, `os_specific_posix.go`, `os_specific_windows.go`):
   - File-based storage on Linux, macOS, and Windows (DPAPI encryption).
   - `SNOWFLAKE_CREDENTIAL_CACHE_DIR` env var override.
   - `ensureFileOwner` & cache permission auto-healing on *nix.
2. **Cross-process lease** (`lease.go`, `lease_test.go`, `auth.go`, `auth_oauth.go`):
   - Double-checked lease protecting ID token, MFA token, and OAuth token caching + nil-lease guard (`b13a1086`).
3. **External-browser login** (`authexternalbrowser.go`, `authexternalbrowser_test.go`):
   - Browser launch + manual return-URL paste in non-canonical mode + headless/dev-container handling.
   - Smart failure handling to prevent browser tab storms.
   - Account region stripping via `parseAccount` (`fe9c5791`, `8cfa3501`).
4. **Authentication HTTP timeout** (`dsn.go`, `connection.go`, `auth.go`):
   - `AuthClientTimeout` (`defaultAuthClientTimeout`) on `Config`.
5. **Arrow stream & query stats** (`connection.go`, `chunk_downloader.go`, `query_result_stats_test.go`):
   - `QueryID()` and `QueryResultFormat()` (`QueryResultFormatProvider`) on `snowflakeArrowStreamChunkDownloader`.
   - Query result stats exposure on `QueryArrowStream`.
6. **OCSP ingest memoization & download coalescing** (`ocsp.go`, `ocsp_ingest_test.go`, `ocsp_cache_server_download_test.go`):
   - Memoize unverified OCSP cache ingest parses & coalesce concurrent OCSP cache server downloads (`dbt-labs/dbt#17571`).
7. **Secrets masking** (`secret_detector.go`, `internal/logger/secret_detector*.go`):
   - Ensure dbt CVE-2026-86597 patterns survive `#1614` (Step 4) and `slog` migration (Step 18).
8. **dbt CI & skills** (`.github/workflows/dbt-ci.yml`, `ci/dbt/`, `.agents/`):
   - Fork-only files; should never conflict.

## 3. High-Risk Milestone Traps

- **Step 2 (`8c48f5dd`)**: Upstream splits `secure_storage_manager.go` into keyring and non-keyring files. Re-verify our file-based cache, Windows DPAPI encryption, and perm-healing stay wired on all 3 OSes.
- **Step 4 (`faefff1b`)**: Secrets detector becomes chainable/thread-safe. Port any extra dbt regexes onto the new detector.
- **Step 7 (`b477061c`) / Step 11 (`a9400b71`) / Step 19 (`ea8a4b47`)**: Minicore integration. Check `auth.go` and `log.go`, and verify `arrow-adbc` shared library build (`libadbc_driver_snowflake`).
- **Step 13 (`a7ff2583`)**: Go 1.23 dropped, Go 1.26 added. Check `go.mod` and `.github/workflows/dbt-ci.yml` Go version.
- **Step 14 (`554e2e6a`)**: Module path becomes `github.com/snowflakedb/gosnowflake/v2` (isolated 1-commit step). Update any dbt-only imports.
- **Step 16 (`982f953b`)**: `Config` struct cleanup (isolated 1-commit step). Keep `AuthClientTimeout` and DSN parsing intact.
- **Step 17 (`537bf728`)**: Arrow batches moved to separate package. Preserve `QueryID()` and `QueryResultFormat()`.
- **Step 18 (`b579eef8`)**: `logrus` → `slog` + `internal/logger`. Upstream adds `internal/logger/secret_detector*.go` at our path; merge secret patterns and update `lease.go` / `os_specific_*` logger calls in a follow-up commit.
