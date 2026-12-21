#!/usr/bin/env python3
"""Run fork safety guards after an upstream merge step.

Checks:
  1. Fork manifest: required dbt-only files, symbols, and test functions still exist.
  2. Delta report: git diff <upstream> HEAD --stat (our net patch on top of upstream).
  3. Test inventory diff: Test* functions present on <base> that disappeared on HEAD.
  4. New upstream workflows: newly added .github/workflows/*.yml that must be disabled.
  5. Dependency diff: go.mod / go.sum changes (+ optional govulncheck).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Set

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = SCRIPT_DIR.parent / "references" / "fork-manifest.json"
TEST_FUNC_RE = re.compile(r"^func\s+(Test[A-Za-z0-9_]+)\s*\(")


def git(*args: str, check: bool = True) -> str:
    res = subprocess.run(
        ["git", *args],
        check=check,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return res.stdout


def repo_root() -> Path:
    return Path(git("rev-parse", "--show-toplevel").strip())


def check_manifest(root: Path, manifest_path: Path) -> List[str]:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    failures: List[str] = []

    for rel in data.get("required_files", []):
        if not (root / rel).exists():
            failures.append(f"Missing required dbt file: {rel}")

    # Collect all tracked .go file contents once for fast symbol/test checks
    go_files = [
        line.strip()
        for line in git("ls-files", "*.go").splitlines()
        if line.strip()
    ]
    all_go_text: Dict[str, str] = {}
    for rel in go_files:
        p = root / rel
        if p.exists():
            all_go_text[rel] = p.read_text(encoding="utf-8", errors="ignore")

    combined = "\n".join(all_go_text.values())

    for entry in data.get("required_symbols", []):
        sym = entry["pattern"]
        desc = entry.get("description", sym)
        if not re.search(sym, combined, re.MULTILINE):
            failures.append(f"Missing required dbt symbol ({desc}): /{sym}/")

    for test_name in data.get("required_tests", []):
        pat = rf"^func\s+{re.escape(test_name)}\s*\("
        if not re.search(pat, combined, re.MULTILINE):
            failures.append(f"Missing required dbt test: {test_name}")

    return failures


def list_tests_at_ref(ref: str) -> Set[str]:
    files = [
        line.strip()
        for line in git("ls-tree", "-r", "--name-only", ref).splitlines()
        if line.strip().endswith("_test.go")
    ]
    found: Set[str] = set()
    for rel in files:
        content = git("show", f"{ref}:{rel}", check=False)
        for line in content.splitlines():
            m = TEST_FUNC_RE.match(line)
            if m:
                found.add(f"{rel}::{m.group(1)}")
    return found


def check_new_workflows(base_ref: str) -> List[str]:
    raw = git("diff", "--name-status", "--diff-filter=A", f"{base_ref}..HEAD", "--", ".github/workflows/")
    added: List[str] = []
    for line in raw.splitlines():
        parts = line.split("\t", 1)
        if len(parts) == 2 and parts[1].endswith((".yml", ".yaml")):
            added.append(parts[1])
    return added


def check_deps(base_ref: str) -> str:
    return git("diff", "--stat", f"{base_ref}..HEAD", "--", "go.mod", "go.sum").strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run dbt fork safety guards after an upstream merge.")
    parser.add_argument("--upstream", required=True, help="Upstream commit SHA merged up to")
    parser.add_argument("--base", default="dbt/wip", help="Previous dbt branch ref (default: dbt/wip)")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Path to fork-manifest.json")
    parser.add_argument("--run-vulncheck", action="store_true", help="Run govulncheck if installed")
    args = parser.parse_args()

    root = repo_root()
    exit_code = 0

    print("## 1. Fork Manifest Check")
    failures = check_manifest(root, args.manifest)
    if failures:
        exit_code = 1
        for f in failures:
            print(f"  FAIL: {f}")
    else:
        print("  PASS: All required dbt files, symbols, and tests are present.")

    print("\n## 2. Delta Report (dbt patch on top of upstream)")
    delta = git("diff", f"{args.upstream}..HEAD", "--stat").strip()
    print(delta if delta else "  (empty diff)")

    print("\n## 3. Test Inventory Diff (vs " + args.base + ")")
    before_tests = list_tests_at_ref(args.base)
    after_tests = list_tests_at_ref("HEAD")
    removed = sorted(before_tests - after_tests)
    added = sorted(after_tests - before_tests)
    print(f"  Tests before: {len(before_tests)} | Tests after: {len(after_tests)} | +{len(added)} / -{len(removed)}")
    if removed:
        print("  Removed tests (explain each in PR description):")
        for item in removed:
            print(f"    - {item}")

    print("\n## 4. New Upstream GitHub Workflows")
    new_wfs = check_new_workflows(args.base)
    if new_wfs:
        print("  ACTION REQUIRED: Disable newly merged upstream workflows:")
        for wf in new_wfs:
            print(f"    gh workflow disable {os.path.basename(wf)}")
    else:
        print("  None.")

    print("\n## 5. Dependency Changes (go.mod / go.sum)")
    dep_diff = check_deps(args.base)
    print(dep_diff if dep_diff else "  No go.mod / go.sum changes.")
    if args.run_vulncheck:
        if shutil.which("govulncheck"):
            print("\n  Running govulncheck ./...")
            res = subprocess.run(["govulncheck", "./..."], check=False)
            if res.returncode != 0:
                print(f"  WARNING: govulncheck exited with code {res.returncode}")
        else:
            print("  (govulncheck not installed; skipping)")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
