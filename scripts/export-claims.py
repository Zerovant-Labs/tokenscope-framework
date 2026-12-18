#!/usr/bin/env python3
"""Export the supported extensions and the pilot claims as JSON, derived from the documents.

  scripts/export-claims.py            rewrite docs/claims.json
  scripts/export-claims.py --check    fail if docs/claims.json differs from what the documents say

The export adds nothing the documents do not say. Every table in docs/supported-extensions.md is
exported with its section heading, and every section of docs/pilot-claims.md with its statements
and the links each cites. Text keeps its wording with Markdown links reduced to their labels and the
link targets listed beside it. The source digests make a stale export visible, and `--check`
regenerates the whole file and compares it byte for byte.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "claims.json"
SOURCES = ("docs/supported-extensions.md", "docs/pilot-claims.md")
LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")


def plain(text):
    """Markdown links become their labels and code spans lose their backticks."""
    return re.sub(r"\s+", " ", LINK.sub(r"\1", text).replace("`", "")).strip()


def links(text):
    return [target for _, target in LINK.findall(text)]


def split_row(line):
    cells, current, code = [], "", False
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    for char in line:
        if char == "`":
            code = not code
        if char == "|" and not code:
            cells.append(current)
            current = ""
        else:
            current += char
    cells.append(current)
    return [cell.strip() for cell in cells]


def is_separator(line):
    return bool(re.fullmatch(r"\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?", line.strip()))


def sections(text):
    """(heading path, lines) for every heading. Code fences are skipped."""
    path, current, fenced = [], [], False
    out = []
    heading = None
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
            continue
        match = None if fenced else re.match(r"(#{1,6}) +(.*)", line)
        if match:
            out.append((heading, current))
            level = len(match.group(1))
            path = path[: level - 1] + [plain(match.group(2))]
            heading, current = list(path), []
        else:
            current.append(line)
    out.append((heading, current))
    return [(h, lines) for h, lines in out if h]


def tables(lines):
    found, i = [], 0
    while i < len(lines) - 1:
        if lines[i].lstrip().startswith("|") and is_separator(lines[i + 1]):
            header = split_row(lines[i])
            rows, i = [], i + 2
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                cells = split_row(lines[i])
                if len(cells) != len(header):
                    raise SystemExit(f"table row has {len(cells)} cells, header has {len(header)}: {lines[i][:80]}")
                rows.append(cells)
                i += 1
            found.append((header, rows))
        else:
            i += 1
    return found


def bullets(lines):
    """Top-level list items with their continuation lines. Tables and fences are not items."""
    items, current = [], None
    for line in lines:
        if re.match(r"(\* |- |\d+\. )", line):
            current = [re.sub(r"^(\* |- |\d+\. )", "", line)]
            items.append(current)
        elif current is not None and line.startswith("  ") and line.strip():
            current.append(line.strip())
        else:
            current = None
    return [" ".join(item) for item in items]


def paragraphs(lines):
    out, buffer = [], []
    for line in lines + [""]:
        prose = line.strip() and not re.match(r"(\* |- |\d+\. |\||>|#)", line)
        if prose and not line.startswith("  "):
            buffer.append(line.strip())
        elif buffer and not (line.startswith("  ") and line.strip()):
            out.append(" ".join(buffer))
            buffer = []
    return out


def build():
    digests = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    extensions = (ROOT / SOURCES[0]).read_text()
    extension_tables = []
    for heading, lines in sections(extensions):
        for header, rows in tables(lines):
            extension_tables.append({
                "section": heading,
                "columns": [plain(h) for h in header],
                "rows": [{"cells": [plain(c) for c in row], "links": [t for c in row for t in links(c)]}
                         for row in rows],
            })
    claims = []
    for heading, lines in sections((ROOT / SOURCES[1]).read_text()):
        text = "\n".join(lines)
        claims.append({
            "section": heading,
            "statements": [{"text": plain(s), "links": links(s)} for s in paragraphs(lines) + bullets(lines)],
            "links": links(text),
        })
    return {
        "generated_from": digests,
        "note": "Derived by scripts/export-claims.py from the two documents named above. Edit the documents, not this file.",
        "supported_extensions": {"tables": extension_tables},
        "pilot_claims": {"sections": claims},
    }


def main():
    rendered = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv[1:]:
        current = OUTPUT.read_text() if OUTPUT.exists() else ""
        if current != rendered:
            print("docs/claims.json disagrees with the documents. Run scripts/export-claims.py and commit the result.",
                  file=sys.stderr)
            return 1
        print("docs/claims.json matches the documents")
        return 0
    OUTPUT.write_text(rendered)
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
