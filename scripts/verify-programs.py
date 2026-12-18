#!/usr/bin/env python3
"""Verify the Framework's pinned SBF fixture outputs."""

import argparse
import hashlib
from pathlib import Path
import platform


PROGRAMS = (
    "demo_escrow_corrected.so",
    "demo_escrow_fault_open_withdraw.so",
    "demo_escrow_fault_partial_clear.so",
    "demo_escrow_fault_reinit.so",
    "demo_escrow_fault_unbacked.so",
    "demo_escrow_fault_unbacked_withdraw.so",
    "demo_escrow_vulnerable.so",
    "demo_forwarder.so",
    "demo_hook.so",
    "demo_share_ledger_corrected.so",
    "demo_share_ledger_faulty.so",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program_dir", type=Path)
    parser.add_argument("--anchor-demo", action="store_true")
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args()

    names = ("escrow-idl.json", "escrow.so") if args.anchor_demo else PROGRAMS
    manifest = "ANCHOR_SHA256SUMS" if args.anchor_demo else "SHA256SUMS"
    actual = []
    for name in names:
        path = args.program_dir / name
        with path.open("rb") as program:
            if name.endswith(".so") and program.read(4) != b"\x7fELF":
                parser.exit(1, f"{path}: expected an ELF program\n")
            program.seek(0)
            digest = hashlib.file_digest(program, "sha256").hexdigest()
        actual.append(f"{digest}  {name}\n")

    expected = Path(__file__).resolve().parents[1] / "fixtures"
    if args.anchor_demo:
        host = f"{platform.system().lower()}-{platform.machine().lower()}"
        expected /= f"anchor-{host}.SHA256SUMS"
        if not expected.is_file():
            parser.exit(1, f"no pinned Anchor demo checksums for {host}\n")
    else:
        expected /= manifest

    if expected.read_text().splitlines(keepends=True) != actual:
        observed = "".join(actual)
        parser.exit(
            1,
            f"{args.program_dir}: SBF fixture digest differs from {expected}\n"
            f"Observed SHA-256 values:\n{observed}",
        )

    if args.write_manifest:
        (args.program_dir / manifest).write_text("".join(actual))
    print(f"Verified all {len(actual)} SBF fixtures in {args.program_dir}")


if __name__ == "__main__":
    main()
