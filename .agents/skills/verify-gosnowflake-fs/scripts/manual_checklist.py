#!/usr/bin/env python3
"""Generate a committer manual testing checklist for a gosnowflake merge step.

Combines:
  1. Hard-coded core manual checks (always required).
  2. Diff-triggered targeted manual checks matched from references/manual-test-matrix.json.
  3. Release-point OS matrix reminder if the merged upstream commit is a release tag.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Set

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_MATRIX = SCRIPT_DIR.parent / "references" / "manual-test-matrix.json"
RELEASE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")


def git(*args: str, check: bool = True) -> str:
    res = subprocess.run(
        ["git", *args],
        check=check,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return res.stdout.strip()


def changed_files(base_ref: str, head_ref: str) -> List[str]:
    raw = git("diff", "--name-only", f"{base_ref}..{head_ref}")
    return [line.strip() for line in raw.splitlines() if line.strip()]


def upstream_release_tags_at_head(head_ref: str) -> List[str]:
    # Check both HEAD and its second parent (if HEAD is a merge commit)
    candidates = [head_ref]
    p2 = git("rev-parse", "--verify", f"{head_ref}^2", check=False)
    if p2:
        candidates.append(p2)

    tags: Set[str] = set()
    for ref in candidates:
        raw = git("tag", "--points-at", ref, check=False)
        for t in raw.splitlines():
            t = t.strip()
            if RELEASE_TAG_RE.match(t):
                tags.add(t)
    return sorted(tags)


def match_rules(files: List[str], rules: List[Dict]) -> List[Dict]:
    matched: List[Dict] = []
    for rule in rules:
        globs = rule.get("file_globs", [])
        hits: List[str] = []
        for f in files:
            base = Path(f).name
            if any(fnmatch.fnmatch(f, g) or fnmatch.fnmatch(base, g) for g in globs):
                hits.append(f)
        if hits:
            matched.append({"rule": rule, "files": sorted(set(hits))})
    return matched


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate manual testing checklist for a gosnowflake branch.")
    parser.add_argument("--base", default="dbt/wip", help="Base ref to diff against (default: dbt/wip)")
    parser.add_argument("--head", default="HEAD", help="Target ref to check (default: HEAD)")
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX, help="Path to manual-test-matrix.json")
    args = parser.parse_args()

    matrix = json.loads(args.matrix.read_text(encoding="utf-8"))
    files = changed_files(args.base, args.head)
    matched = match_rules(files, matrix.get("diff_triggered_checks", []))
    rel_tags = upstream_release_tags_at_head(args.head)

    print("## Manual Testing Checklist (Committer)")
    print(f"\nDiff scope: `{args.base}..{args.head}` ({len(files)} file(s) changed)")
    if rel_tags:
        print(f"**Release point detected:** `{', '.join(rel_tags)}` — run checks across **macOS, Linux, and Windows** before cutting a release branch.")

    print("\n### Part 1: Core Manual Checks (Always Run)")
    for item in matrix.get("core_always_run", []):
        print(f"- [ ] **{item['title']}**: {item['instructions']}")

    print("\n### Part 2: Targeted Checks (Triggered by This Diff)")
    if not matched:
        print("- _No extra area-specific manual checks triggered by changed files._")
    else:
        for entry in matched:
            rule = entry["rule"]
            sample = ", ".join(f"`{f}`" for f in entry["files"][:5])
            extra = f" (+{len(entry['files']) - 5} more)" if len(entry["files"]) > 5 else ""
            print(f"\n#### {rule['area']} ({sample}{extra})")
            for check in rule.get("checks", []):
                print(f"- [ ] {check}")

    if rel_tags:
        print("\n### Part 3: Release-Point Gate")
        print("- [ ] Confirm every automated layer (CI matrix, `arrow-adbc`, `fs` e2e) is green.")
        print("- [ ] Complete Part 1 + Part 2 checks on **macOS, Linux, and Windows** and record results in the release PR.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
