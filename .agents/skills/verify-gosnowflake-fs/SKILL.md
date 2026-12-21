---
name: verify-gosnowflake-fs
description: >-
  Verify a gosnowflake branch locally against sibling arrow-adbc and fs repos by
  wiring a local replace, building libadbc_driver_snowflake, running arrow-adbc and
  fs tests (dbt-auth-tests, dbt-sa-adapter-tests, dbt-adapter-tests) with
  DISABLE_CDN_DRIVER_CACHE=true, and generating a manual testing checklist (hard-coded
  core checks + diff-triggered checks). Use when the user asks to verify gosnowflake
  commits locally, test against fs or arrow-adbc, or generate a manual test checklist.
---

# Local Verification Against `arrow-adbc` & `fs`

CI in `gosnowflake` only covers unit/wiremock tests. This skill runs real downstream
consumer verification against local `arrow-adbc` and `fs` checkouts and produces the
committer's manual testing checklist.

## Prerequisites & Repo Discovery

By default, scripts auto-detect sibling `arrow-adbc` and `fs` repos next to the main
`gosnowflake` checkout (works inside git worktrees too). Override with env vars if needed:
- `ARROW_ADBC_DIR=/path/to/arrow-adbc`
- `FS_DIR=/path/to/fs`

## Step-by-Step Procedure

### 1. Check Module Path & Sibling Repos

Run the check-only preflight:
```bash
bash .agents/skills/verify-gosnowflake-fs/scripts/verify_adbc.sh --check-only
```
- If `gosnowflake`'s `go.mod` module path is `github.com/snowflakedb/gosnowflake/v2` and `arrow-adbc` still imports v1, this is expected during the v2 transition (Steps 14–18). Report the consumer break clearly, skip Steps 2–3 unless the user points `ARROW_ADBC_DIR` at a v2 branch, and still run Step 4 for the manual checklist.

### 2. Wire `arrow-adbc`, Run Offline Driver Tests & Build Shared Library

Run:
```bash
bash .agents/skills/verify-gosnowflake-fs/scripts/verify_adbc.sh
```
What this does safely:
1. Backs up `arrow-adbc/go/adbc/go.mod` and `go.sum` and restores them automatically on exit (`trap`) so `arrow-adbc` stays clean.
2. Replaces `github.com/snowflakedb/gosnowflake` with the current `gosnowflake` checkout path.
3. Runs `go test ./driver/snowflake/...` (offline unit tests; also runs live tests if `SNOWFLAKE_URI` and `SNOWFLAKE_DATABASE` are set).
4. Builds `make -C go/adbc/pkg libadbc_driver_snowflake.<dylib|so|dll>` and leaves the compiled driver artifact in `arrow-adbc/go/adbc/pkg/` for `fs` to load.
5. Pass `--check-cgo0` (recommended whenever commits touch minicore/CGO) to also verify `CGO_ENABLED=0 go build ./driver/snowflake/...` and inspect linked libraries (`otool -L` / `ldd`).

### 3. Run `fs` End-to-End Tests Against the Local Driver

From `$FS_DIR`, run with:
```bash
export DISABLE_CDN_DRIVER_CACHE=true
export DISABLE_AUTO_DRIVER_REBUILD=true
```
Confirm the test output contains the debug warning confirming the local driver was loaded (not CDN):
`WARNING: Snowflake ADBC driver is being loaded from ...`

Run these suites in order (report **PASS / FAIL / SKIPPED** for each):

1. **`dbt-auth-tests` (live Snowflake auth suite)**:
   - Check if `$AUTH_TEST_CREDS` is set or `/tmp/dbt-auth-tests/creds.json` exists.
   - If present:
     ```bash
     cargo test -p dbt-auth-tests --features local-test-hook --test snowflake -- --nocapture
     ```
   - If missing: report `SKIPPED (missing /tmp/dbt-auth-tests/creds.json or AUTH_TEST_CREDS)`.

2. **`dbt-sa-adapter-tests` (Snowflake adapter replay tests — offline)**:
   ```bash
   cargo xtask test -p dbt-sa-adapter-tests adapter::snowflake::
   ```
   - If the user asks for a live adapter smoke test and `~/credentials/fusion.env.json` / `~/.dbt/profiles.yml` is hydrated:
     ```bash
     cargo xtask test --adapter-record -p dbt-sa-adapter-tests repros::snowflake::snowflake_use_schema
     ```

3. **`dbt-adapter-tests` (`adapter_auth` — live auth integration)**:
   - Check if `$HOME/credentials/adapter_auth_creds.json` exists.
   - If present:
     ```bash
     cargo test -p dbt-adapter-tests --test adapter_auth snowflake
     ```
   - If missing: report `SKIPPED (missing ~/credentials/adapter_auth_creds.json)`.

### 4. Generate Committer Manual Testing Checklist

Run:
```bash
python3 .agents/skills/verify-gosnowflake-fs/scripts/manual_checklist.py --base dbt/wip
```
This outputs a ready-to-paste markdown checklist containing:
- **Part 1 — Hard-Coded Core Manual Checks** (always included for the committer).
- **Part 2 — Diff-Triggered Targeted Checks** (automatically matched from files changed in `dbt/wip..HEAD` using [manual-test-matrix.json](./references/manual-test-matrix.json)).
- **Part 3 — Release-Point OS Matrix** (automatically added when `HEAD` merges up to an upstream release tag).

### 5. Summarize & Optionally Post to Draft PR

Present a concise summary table:
- `arrow-adbc` offline tests + shared library build
- `fs` `dbt-auth-tests`, `dbt-sa-adapter-tests`, `dbt-adapter-tests`
- The generated manual testing checklist (offer to append it to the open draft PR via `gh pr comment` if one exists).
