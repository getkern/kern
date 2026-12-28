#!/usr/bin/env python3
"""A document that was published keeps its address: moved or merged, it leaves a pointer behind.

The program, PyPI, npm and other people's pages link to these files, and a published link cannot be
corrected afterwards. On 2026-12-28 nineteen documents were merged into five and removed, among them
the three that kern 0.63.8 and its Python and Node packages send their readers to.

`scripts/published-docs.txt` lists every `.md` that was ever published. This refuses:

  1. a listed document that is not in the tree;
  2. one left empty, or so short that it can only be a pointer, with no link in it
     (`md-links.py` checks that the link and its section exist);
  3. a tracked document missing from the list, so that a new one is protected from its first day.

To move a document, leave at the old address its title and one line:
`This page moved: [Section](NEW.md#section).`

Usage:  python3 scripts/published-docs.py [--add]     --add puts the new documents on the list
Exit:   0 clean, 1 if a published address is gone.
"""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST = ROOT / "scripts" / "published-docs.txt"
POINTER_LINES = 3


def main(argv: list[str]) -> int:
    listed = LIST.read_text(encoding="utf-8").split()
    tracked = subprocess.run(["git", "ls-files", "-z", "--", "*.md"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    new = sorted(p for p in tracked.split("\0") if p and p not in set(listed) and (ROOT / p).exists())
    if argv == ["--add"]:
        listed, new = sorted({*listed, *new}), []
        LIST.write_text("\n".join(listed) + "\n", encoding="utf-8")
    elif argv:
        sys.exit("usage: published-docs.py [--add]")
    problems = []
    if not listed:
        problems.append("scripts/published-docs.txt is empty: the check cannot run")
    for name in listed:
        path = ROOT / name
        if not path.is_file():
            problems.append(f"{name} was published and is gone. Leave its title and `This page moved: [Section](NEW.md#section).`")
            continue
        text = path.read_text(encoding="utf-8")
        if sum(bool(line.strip()) for line in text.splitlines()) <= POINTER_LINES and "](" not in text:
            problems.append(f"{name} has almost nothing left and does not say where its content went")
    problems += [f"{name} is not on the list yet: run `python3 scripts/published-docs.py --add`" for name in new]
    for p in problems:
        print(f"published-docs: {p}")
    if not problems:
        print(f"published-docs: {len(listed)} published documents, each at its address")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
