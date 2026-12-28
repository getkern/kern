#!/usr/bin/env python3
"""Write docs/CLI.md, the CLI reference, from kern's own help.

`kern --help` is the index: one section per group it prints, one row per command, in its order.
Then each verb that has a help of its own (`kern <verb> --help`) gets its options verbatim. That part
is never written by hand, so it says what the binary says. What follows the HAND marker in the page
(settings, limits, volumes, names) is written by hand, and kept as it is.

usage: gen-cli-reference.py [KERN_BINARY] [OUT]   (defaults: kern on PATH, docs/CLI.md)
"""
import html
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
HAND = "<!-- by hand from here on: scripts/gen-cli-reference.py keeps it -->"
VERBS = ["box", "run", "compose", "pod", "volume", "image", "config", "top"]


def helptext(kern: str, *args: str) -> str:
    r = subprocess.run([kern, *args, "--help"], capture_output=True, text=True, timeout=30)
    return (r.stdout or r.stderr).replace("\r", "")


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    kern = argv[1] if len(argv) > 1 else "kern"
    out = pathlib.Path(argv[2]) if len(argv) > 2 else ROOT / "docs" / "CLI.md"
    top = helptext(kern)
    lines = top.splitlines()
    try:
        start = lines.index("COMMANDS:") + 1
    except ValueError:
        print("no COMMANDS: section in kern --help", file=sys.stderr)
        return 1
    groups: list[tuple[str, list[tuple[str, str]]]] = []
    for line in lines[start:]:
        if line.startswith("OPTIONS:") or line.startswith("Docs"):
            break
        if not line.strip():
            continue
        if line.startswith("  ") and not line.startswith("    "):
            groups.append((line.strip(), []))
            continue
        if line.startswith("    ") and groups:
            parts = re.split(r"\s{2,}", line.strip(), maxsplit=1)
            usage, desc = (parts + [""])[:2]
            groups[-1][1].append((usage, desc))
    if not groups:
        print("no command groups found in kern --help", file=sys.stderr)
        return 1

    md = [
        "# Kern CLI reference",
        "",
        "Every command, as `kern --help` lists it, in its groups and its order. Each verb also "
        "answers `kern <verb> --help`; the options of the verbs that have their own are below the "
        "tables.",
        "",
        "Also here: [settings](#settings-kerntoml), [stacks in TOML](#stacks-in-toml-boxname), [limits](#limits), "
        "[volumes](#volumes), [local names](#local-names), [JSON for programs](#json-for-programs) and "
        "[another computer](#from-another-computer).",
        "",
    ]
    # An HTML table, not a Markdown one: a Markdown cell needs `|` escaped, and inside backticks the
    # backslash would print, in exactly the text a reader copies.
    for name, cmds in groups:
        md += [f"## {name}", "", '<table><thead><tr><th>Command</th><th>What it does</th></tr></thead><tbody>']
        for usage, desc in cmds:
            md.append(f"<tr><td><code>kern {html.escape(usage)}</code></td><td>{html.escape(desc)}</td></tr>")
        md += ["</tbody></table>", ""]
    for verb in VERBS:
        text = helptext(kern, verb)
        body = [l for l in text.splitlines() if not l.startswith(f"kern {verb} - ")]
        if not "".join(body).strip():
            continue
        title = "kern box and kern run" if verb == "box" else f"kern {verb}"
        if verb == "run":
            continue  # the same options as box, printed once under "kern box and kern run"
        md += [f"## Options: {title}", "", "```text", *[l.rstrip() for l in body], "```", ""]
    page = "\n".join(md).rstrip() + "\n"
    if out.is_file():
        _, mark, by_hand = out.read_text(encoding="utf-8").partition(HAND)
        if not mark:
            print(f"{out}: no line {HAND!r}, so what is written by hand cannot be told apart; nothing written", file=sys.stderr)
            return 1
        page += "\n" + mark + by_hand
    out.write_text(page, encoding="utf-8")
    print(f"{out}: {sum(len(c) for _, c in groups)} commands in {len(groups)} groups")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
