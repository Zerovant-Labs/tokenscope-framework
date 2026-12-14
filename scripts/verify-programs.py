#!/usr/bin/env python3
"""Verify the Framework's pinned SBF fixture outputs."""

import argparse
import hashlib
from pathlib import Path


PROGRAMS = (
    "demo_escrow_corrected.so",
    "demo_escrow_vulnerable.so",
    "demo_forwarder.so",
    "demo_hook.so",
    "demo_share_ledger_corrected.so",
    "demo_share_ledger_faulty.so",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program_dir", type=Path)
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args()

    actual = []
    for name in PROGRAMS:
        path = args.program_dir / name
        with path.open("rb") as program:
            if program.read(4) != b"\x7fELF":
                parser.exit(1, f"{path}: expected an ELF program\n")
            program.seek(0)
            digest = hashlib.file_digest(program, "sha256").hexdigest()
        actual.append(f"{digest}  {name}\n")

    expected = Path(__file__).resolve().parents[1] / "fixtures/SHA256SUMS"
    if expected.read_text().splitlines(keepends=True) != actual:
        parser.exit(1, f"{args.program_dir}: SBF fixture digest differs from {expected}\n")

    if args.write_manifest:
        (args.program_dir / "SHA256SUMS").write_text("".join(actual))
    print(f"Verified all {len(actual)} SBF fixtures in {args.program_dir}")


if __name__ == "__main__":
    main()
