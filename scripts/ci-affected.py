#!/usr/bin/env python3
"""Which crates a change affects, and whether it touches the fuzz critical path.

Used by CI (from the base branch's copy, so a change cannot narrow its own verification) and by
`scripts/verify-local.sh fast`. Anything uncertain widens to `all`. It never narrows on error.

  scope=all            run the whole workspace (a root, fixture, program, script, toolchain,
                       workflow or dependency input changed, or the diff could not be read)
  scope=crates         run only `crates=`: the changed crates and every crate that depends on them
  scope=none           only documentation that no source includes changed

Outputs `scope`, `crates` (space separated package names), `fuzz` and `reason`.
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import PurePosixPath

# Changes here are on the critical path of the parsers the fuzz targets exercise. They keep the
# fuzz smoke test mandatory even though routine fuzzing runs on a schedule.
FUZZ_CRITICAL = ("fuzz/", "scripts/fuzz.sh", "crates/tokenscope-fuzz-harness/",
                 "crates/tokenscope-model/", "rust-toolchain", "Cargo.toml", "Cargo.lock")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def changed_files(args):
    if args.staged:
        out = git("diff", "--name-only", "-z", "--cached", "--no-renames")
        return [p for p in out.split("\0") if p]
    if args.local:
        base = git("merge-base", args.base, "HEAD").strip()
        out = git("diff", "--name-only", "-z", "--no-renames", base)
        untracked = git("ls-files", "-z", "--others", "--exclude-standard")
        return sorted({p for p in (out + "\0" + untracked).split("\0") if p})
    out = git("diff", "--name-only", "-z", "--no-renames", args.base, "HEAD")
    return [p for p in out.split("\0") if p]


def included_by_source(path):
    name = PurePosixPath(path).name
    pattern = rf"include_(str|bytes)!\([^)]*{name.replace('.', '[.]')}"
    return subprocess.run(["git", "grep", "-qE", pattern, "--", "*.rs"]).returncode != 1


def ignorable(path):
    """Documentation that no source reads."""
    if path == "docs/claims.json":
        return not included_by_source(path)
    return (path.endswith(".md") and (path.startswith("docs/") or "/" not in path)
            and not included_by_source(path))


def workspace():
    meta = json.loads(subprocess.check_output(["cargo", "metadata", "--no-deps", "--locked",
                                               "--format-version", "1"], text=True))
    root = meta["workspace_root"].rstrip("/") + "/"
    members = {}
    for package in meta["packages"]:
        directory = os.path.dirname(package["manifest_path"]).removeprefix(root)
        deps = {d["name"] for d in package["dependencies"]}
        members[package["name"]] = (directory + "/", deps)
    names = set(members)
    return {name: (directory, deps & names) for name, (directory, deps) in members.items()}


def closure(changed, members):
    """The changed crates plus every crate that depends on one of them, directly or not."""
    affected = set(changed)
    grew = True
    while grew:
        grew = False
        for name, (_, deps) in members.items():
            if name not in affected and deps & affected:
                affected.add(name)
                grew = True
    return affected


def decide(files):
    if not files:
        return "all", [], "no changed files were found", False
    members = workspace()
    by_directory = sorted(((d, n) for n, (d, _) in members.items()), key=lambda x: -len(x[0]))
    crates, wide = set(), []
    for path in files:
        owner = next((n for d, n in by_directory if path.startswith(d)), None)
        if owner:
            # A crate manifest can change its own dependency set, which the lock records.
            crates.add(owner)
        elif not ignorable(path):
            wide.append(path)
    fuzz = any(path.startswith(FUZZ_CRITICAL) for path in files)
    if wide:
        return "all", [], f"workspace-wide input changed: {wide[0]}" + (
            f" (+{len(wide) - 1} more)" if len(wide) > 1 else ""), fuzz
    if not crates:
        return "none", [], "only documentation changed", False
    affected = sorted(closure(crates, members))
    return "crates", affected, f"changed {sorted(crates)}", fuzz


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="HEAD^1")
    parser.add_argument("--local", action="store_true", help="working tree and untracked files against --base")
    parser.add_argument("--staged", action="store_true")
    args = parser.parse_args()
    try:
        scope, crates, reason, fuzz = decide(changed_files(args))
    except Exception as error:  # fail closed: never narrow on error
        scope, crates, reason, fuzz = "all", [], f"could not decide ({error})", True
    lines = {"scope": scope, "crates": " ".join(crates), "fuzz": str(fuzz).lower(), "reason": reason}
    for key, value in lines.items():
        print(f"{key}={value}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            for key, value in lines.items():
                output.write(f"{key}={value}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
