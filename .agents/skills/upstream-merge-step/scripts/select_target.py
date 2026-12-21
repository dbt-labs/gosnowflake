#!/usr/bin/env python3
"""Select the next upstream commit target for a dbt/wip merge step.

Default batch size is 10 commits. Automatically stops at:
  1. Upstream release tags (e.g. v1.17.1, v1.18.0, v2.0.0) unless --cross-tags is set.
  2. Major v2 breaking isolation walls so mechanical/invasive refactors stay isolated.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

# v2 rewrite isolation walls from doc.md (Steps 14-18).
# Each entry maps commit prefix -> (mode, label):
#   "alone": commit must be merged as a single-commit step.
#   "end_group": commit ends an isolated multi-commit group starting at group_start.
ISOLATION_SINGLE = {
    "554e2e6a": "v2 module path bump (github.com/snowflakedb/gosnowflake/v2, 30 files)",
    "982f953b": "Config struct cleanup (20 files; touches AuthClientTimeout & DSN)",
}

# Multi-commit isolated groups: (start_prefix, end_prefix, label)
ISOLATION_GROUPS: List[Tuple[str, str, str]] = [
    ("8d7fa6ba", "537bf728", "Remove streamChunkDownloader/SnowflakeTransport & extract arrow batches (42 files)"),
    ("cd42c8df", "b579eef8", "Drop logrus and migrate logger to internal slog package (53 files)"),
]

RELEASE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")

# Upstream release commits whose tag name is shadowed by dbt-labs fork tags on origin
SHADOWED_UPSTREAM_RELEASES: Dict[str, str] = {
    "8853b49f": "upstream/v1.17.1",
}


def git(*args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return res.stdout.strip()


def get_release_tags_by_sha() -> Dict[str, List[str]]:
    raw = git("tag", "--format=%(objectname:short=8) %(refname:short)")
    mapping: Dict[str, List[str]] = {}
    for sha, label in SHADOWED_UPSTREAM_RELEASES.items():
        mapping.setdefault(sha, []).append(label)
    for line in raw.splitlines():
        if not line.strip():
            continue
        sha, tag = line.split(" ", 1)
        if not RELEASE_TAG_RE.match(tag):
            continue
        # Dereference annotated tags to commit sha
        commit_sha = git("rev-parse", "--short=8", f"{tag}^{{commit}}")
        mapping.setdefault(commit_sha, []).append(tag)
    return mapping


def get_remaining_commits(base_ref: str, upstream_ref: str) -> Tuple[str, List[Tuple[str, str, str]]]:
    merge_base = git("merge-base", base_ref, upstream_ref)
    raw = git(
        "log",
        "--first-parent",
        "--reverse",
        "--format=%H%x09%h%x09%s",
        f"{merge_base}..{upstream_ref}",
    )
    commits: List[Tuple[str, str, str]] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        full, short, subj = line.split("\t", 2)
        commits.append((full, short[:8], subj))
    return merge_base, commits


def prefix_match(sha: str, prefix: str) -> bool:
    return sha.startswith(prefix)


def select_batch(
    commits: List[Tuple[str, str, str]],
    count: int,
    cross_tags: bool,
    explicit_target: Optional[str],
    tags_by_sha: Dict[str, List[str]],
) -> Tuple[List[Tuple[str, str, str]], List[str]]:
    notes: List[str] = []
    if not commits:
        return [], ["Already up to date with upstream."]

    if explicit_target:
        target_full = git("rev-parse", f"{explicit_target}^{{commit}}")
        for idx, (full, _, _) in enumerate(commits):
            if full == target_full:
                return commits[: idx + 1], [f"Explicit target {explicit_target} selected ({idx + 1} commits)."]
        raise SystemExit(f"Target {explicit_target!r} is not ahead of base on upstream first-parent history.")

    # Check if commit 0 itself is an isolated single commit
    first_full = commits[0][0]
    for pref, label in ISOLATION_SINGLE.items():
        if prefix_match(first_full, pref):
            notes.append(f"Isolated single-commit wall: {label}")
            return commits[:1], notes

    # Check if commit 0 starts an isolated group
    for start_p, end_p, label in ISOLATION_GROUPS:
        if prefix_match(first_full, start_p):
            for idx, (full, _, _) in enumerate(commits):
                if prefix_match(full, end_p):
                    notes.append(f"Isolated v2 group: {label}")
                    return commits[: idx + 1], notes

    # Walk up to `count` commits, stopping BEFORE any isolation wall and AT any release tag
    limit = min(count, len(commits))
    selected: List[Tuple[str, str, str]] = []
    for idx in range(limit):
        full, short, _ = commits[idx]

        # Stop BEFORE hitting an isolated single commit or group start (if we already have >= 1 commit)
        if idx > 0:
            for pref, label in ISOLATION_SINGLE.items():
                if prefix_match(full, pref):
                    notes.append(f"Stopped before v2 single-commit wall {pref}: {label}")
                    return selected, notes
            for start_p, _, label in ISOLATION_GROUPS:
                if prefix_match(full, start_p):
                    notes.append(f"Stopped before v2 group wall {start_p}: {label}")
                    return selected, notes

        selected.append(commits[idx])

        # Stop AT an upstream release tag unless --cross-tags is set
        if not cross_tags and short in tags_by_sha:
            tag_str = ", ".join(tags_by_sha[short])
            notes.append(f"Stopped at upstream release tag {tag_str} (pass --cross-tags to continue past it).")
            return selected, notes

    return selected, notes


def main() -> int:
    parser = argparse.ArgumentParser(description="Select next upstream merge target for dbt/wip.")
    parser.add_argument("--base", default="dbt/wip", help="Base branch (default: dbt/wip)")
    parser.add_argument("--upstream", default="upstream/master", help="Upstream ref (default: upstream/master)")
    parser.add_argument("--count", type=int, default=10, help="Max commits per step (default: 10)")
    parser.add_argument("--target", default=None, help="Explicit upstream tag or commit SHA")
    parser.add_argument("--cross-tags", action="store_true", help="Do not stop early at upstream release tags")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    merge_base, remaining = get_remaining_commits(args.base, args.upstream)
    tags_by_sha = get_release_tags_by_sha()
    batch, notes = select_batch(remaining, args.count, args.cross_tags, args.target, tags_by_sha)

    if not batch:
        print("No remaining upstream commits to merge.")
        return 0

    target_full, target_short, target_subj = batch[-1]
    target_tags = tags_by_sha.get(target_short, [])

    payload = {
        "base": args.base,
        "merge_base": merge_base[:8],
        "remaining_total": len(remaining),
        "selected_count": len(batch),
        "target_sha": target_full,
        "target_short": target_short,
        "target_tags": target_tags,
        "notes": notes,
        "commits": [
            {
                "index": i + 1,
                "sha": short,
                "tags": tags_by_sha.get(short, []),
                "subject": subj,
            }
            for i, (_, short, subj) in enumerate(batch)
        ],
    }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    tag_badge = f" [{', '.join(target_tags)}]" if target_tags else ""
    print(f"Base: {args.base} (merge-base with {args.upstream}: {merge_base[:8]})")
    print(f"Remaining upstream commits: {len(remaining)}")
    print(f"Selected batch: {len(batch)} commit(s) -> {target_short}{tag_badge}")
    for note in notes:
        print(f"  Note: {note}")
    print("\nCommits in this step:")
    for c in payload["commits"]:
        t = f" ({', '.join(c['tags'])})" if c["tags"] else ""
        print(f"  {c['index']:2d}. {c['sha']}{t} {c['subject']}")
    print(f"\nMerge command:\n  git merge --no-ff {target_short}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
