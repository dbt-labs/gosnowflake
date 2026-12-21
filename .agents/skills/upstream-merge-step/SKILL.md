---
name: upstream-merge-step
description: >-
  Iteratively merge the next batch of commits from upstream snowflakedb/gosnowflake
  into dbt/wip using git merge (default 10 commits, stopping at upstream release tags
  and v2 breaking walls), resolve conflicts per the dbt fork playbook, run the dbt CI
  gate and fork safety guards, and open a draft PR via gh. Use when the user asks to
  merge upstream commits, advance dbt/wip, or run the next upstream merge step.
---

# Upstream Merge Step (`dbt/wip`)

Advance `dbt/wip` forward along `upstream/master` in clean `git merge --no-ff` steps
with minimal human intervention. **Never cherry-pick, squash, or rebase** merge steps:
git must remember upstream ancestry so future merges stay conflict-free.

## Inputs (optional from user prompt)

- **Commit count** (`N`): defaults to **10**. User can ask for any count (e.g. "merge 15 commits") or an explicit tag/SHA (e.g. "merge up to v1.18.0").
- **Cross release tags**: by default, stop early at an upstream release tag (`v1.17.1`, `v1.18.0`, `v1.18.1`, `v2.0.0`, etc.) if one falls within the batch. Pass `--cross-tags` only if the user explicitly asks to cross a release tag.

## Step-by-Step Procedure

### 1. Preflight & Sync

1. Verify working tree is clean (`git status --porcelain` is empty) and `dbt/wip` is checked out or up to date.
2. Enable conflict memory if not already set:
   ```bash
   git config rerere.enabled true
   ```
3. Fetch latest remotes and tags:
   ```bash
   git fetch upstream --tags && git fetch origin
   ```
4. Check if `origin/v1.17.0+dbt` has side-branch fixes not yet in `dbt/wip`:
   ```bash
   git rev-list --count dbt/wip..origin/v1.17.0+dbt
   ```
   If non-zero, tell the user and ask whether to merge `origin/v1.17.0+dbt` into `dbt/wip` first (with `git merge --no-ff`) before starting the upstream step.

### 2. Select Target Commit

Run the target selector script:
```bash
python3 .agents/skills/upstream-merge-step/scripts/select_target.py --count 10
```
- Override with `--count <N>`, `--target <tag-or-sha>`, or `--cross-tags` if requested by the user.
- The script automatically enforces **v2 isolation walls** (`554e2e6a` module `/v2`, `982f953b` `Config` cleanup, `537bf728` Arrow package split, `b579eef8` `logrus` → `slog`) and stops at upstream release tags by default.
- Review the printed commit list and any boundary/conflict warnings.

### 3. Branch & Merge

1. Determine the next branch name from existing `wip/step-*` branches (or use `wip/step-<NN>-<short-sha>`):
   ```bash
   git switch -c wip/step-<NN>-<short-sha> dbt/wip
   ```
2. Merge the selected target commit with a merge commit:
   ```bash
   git merge --no-ff <target-sha>
   ```

### 4. Resolve Conflicts & Adapt dbt Code

1. If conflicts occur, read [conflict-playbook.md](./references/conflict-playbook.md) before resolving.
2. Core conflict rules:
   - **Earlier dbt cherry-picks of upstream PRs** (#1592, #1598, #1616, #1819, #1830, CVE-2026-86597, OCSP/WIF backports arriving in v2.2.0): **take upstream's version**, then verify no adjacent dbt-only hunks in the same file were lost.
   - **dbt-only behaviour** (file-based credential cache, Windows DPAPI encryption, perm healing, `lease.go`, external-browser paste/no-browser/tab-storm guard, `AuthClientTimeout`, `parseAccount`, `QueryID`/`QueryResultFormat`, `query_result_stats`, OCSP ingest memo/coalescing): **always preserve**.
   - **Test files (`*_test.go`)**: never blindly take upstream's version; merge both sets of tests.
   - If a conflict is genuinely ambiguous and cannot be safely resolved from the playbook + git history, stop and ask the user one focused question.
3. Stage resolved files and finish the merge commit:
   ```bash
   git merge --continue
   ```
4. If dbt-only files need code changes to compile or pass tests against the new upstream code (e.g. `Config` field moves, `slog` logger migration), make those changes in a **separate follow-up commit** on the same branch.

### 5. Build, Gate & Safety Guards

1. Build, vet, and format check:
   ```bash
   go build ./... && go vet ./...
   gofmt -l $(git ls-files '*.go')
   ```
   Fix any formatting issues (`gofmt -w`) in a follow-up commit if caused by our code.
2. Run the dbt CI test gate (wiremock + baseline comparison):
   ```bash
   python3 ci/dbt/test.py
   ```
   - Do **not** blindly grow `ci/dbt/baseline/<os>.json`. Investigate every new failure.
   - If previously failing baseline tests now pass, note them for the PR (and shrink the baseline if appropriate).
3. Run the fork safety guards:
   ```bash
   python3 .agents/skills/upstream-merge-step/scripts/step_guards.py --upstream <target-sha> --base dbt/wip
   ```
   Verify:
   - **Fork manifest**: 0 missing dbt symbols or tests.
   - **Delta report**: patch size on top of upstream is consistent (no silently dropped files).
   - **Test inventory diff**: every disappeared test is accounted for.
   - **New upstream workflows**: if any new `.github/workflows/*.yml` appeared, record `gh workflow disable <file>.yml` as a required action.
   - **Dependencies**: inspect `go.mod`/`go.sum` diff (and `govulncheck ./...` output if installed).

### 6. Push & Open Draft PR via `gh`

1. Push the step branch:
   ```bash
   git push -u origin HEAD
   ```
2. Open a **draft PR** targeting `dbt/wip`:
   ```bash
   gh pr create --draft --base dbt/wip --title "chore(upstream): merge up to <short-sha> (<tag-if-any>)" --body-file <pr-body.md>
   ```
   Include in the PR body:
   - Commit range & commit list merged
   - Conflict resolution summary (and any adaptation commit)
   - Output of `step_guards.py` (delta report, fork manifest status, test inventory diff, dependency diff, any new workflows to disable)
   - Local `ci/dbt/test.py` result
   - **Explicit merge rule**: *"Merge with a **merge commit** (do NOT squash or rebase)."*
3. Hand off to the **`verify-gosnowflake-fs`** skill to run local `arrow-adbc` + `fs` verification and generate the committer's manual testing checklist.
