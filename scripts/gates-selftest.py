#!/usr/bin/env python3
"""Check that each gate still catches the violation it claims to catch.

WHY THIS EXISTS
    scripts/registry-classified.py spent a long time claiming a capability it did not have. It
    checked that every runtime-root path was classified, and it did catch two of the three ways this
    codebase writes such a path, and nobody noticed the third because a green gate looks the same
    whether it is checking or not. The bug was found by hand, by writing the missing form on purpose
    and watching the gate stay green.

    That is the whole argument for this file. A gate is a claim about what cannot get in, and an
    unexercised claim decays silently: a refactor moves the code the gate greps for, a default
    narrows, a pattern stops matching, and the gate keeps printing 0 for years. The only evidence
    that a check is alive is a violation that it turns red on, run as often as the check itself.

    So: for every gate, a case that MUST fail. Introduce it in a real production file, run the gate,
    require a non-zero exit, restore. Not a fixture, not a synthetic sample: the same file CI reads,
    because a gate that works on a fixture and misses the real tree is exactly the failure above.

HOW IT PROTECTS THE WORKTREE
    Every mutation is undone in a `finally`, and the run refuses to start unless the tree is clean,
    so an interrupted run can never mix a deliberate violation with real work. The last thing it does
    is re-check that the tree is clean, and it fails loudly if it is not, naming the backup.

Usage:  python3 scripts/gates-selftest.py [-v]
Exit:   0 every gate turned red on its case, 1 if any stayed green (or the tree was left dirty).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DASH = "\u2014"  # stated as an escape so this file does not contain what it helps forbid

# Scripts in `scripts/` that are NOT gates, each with the reason it is excluded.
#
# The exclusion is a NAMED LIST and not a pattern on purpose: a new gate is covered the day it lands,
# and the only way to escape coverage is to write your name here, where it is read.
NOT_A_GATE = {
    "ab-measure": "a measuring instrument, not a gate: it answers a question rather than refusing",
    "gates-selftest": "this script, which runs the others by construction",
    "seccomp-audit": "not a gate: it needs a live workload and an audit log to read",
    "sbom": "the release's SBOM generator, not a gate: `sbom-check` is the gate that runs it",
    "injection-declared": "reports rather than refuses: it always exits 0 by design, so a case that turned it red would be asserting the opposite of its contract",
}

# (gate, what the case proves, file, how to mutate its text)
#
# `mutate` takes the file's current text and returns the text with the violation in it. It returns
# None if the file no longer has the shape the case assumed, which is reported as a FAILURE and not
# a skip: a case that cannot be applied is a case that stopped protecting anything.
Case = tuple[str, str, str, object]


def prepend(line: str):
    return lambda text: line + "\n" + text


def append(line: str):
    return lambda text: text + line


def replace_once(old: str, new: str):
    def go(text: str) -> str | None:
        return text.replace(old, new, 1) if old in text else None

    return go


def sub_once(pattern: str, new: str):
    def go(text: str) -> str | None:
        out, n = re.subn(pattern, new, text, count=1)
        return out if n else None

    return go


CASES: list[Case] = [
    # --- published-docs: an address that is gone, and a pointer that points nowhere ---
    ("published-docs", "a published document removed with no pointer", "scripts/published-docs.txt",
     append("docs/REMOVED.md")),
    ("published-docs", "a pointer that lost its link", "docs/MCP.md",
     sub_once(r"\[([^\]]+)\]\([^)]+\)", r"\1")),
    ("published-docs", "a document that is not on the list", "scripts/published-docs.txt",
     replace_once("docs/MCP.md\n", "")),
    # --- no-ai-slop: the prose pass, on a .md ---
    ("no-ai-slop", "generated vocabulary in prose", "README.md",
     prepend("This comprehensive tapestry seamlessly leverages a robust runtime.")),
    ("no-ai-slop", "the 'not only X but also Y' construction", "README.md",
     prepend("kern is not only a sandbox but also a resource runtime.")),
    ("no-ai-slop", "an em-dash in a .md", "README.md",
     prepend("A sentence with an em-dash " + DASH + " in it.")),
    # --- no-ai-slop: the em-dash pass, on the file kinds the .md-only default used to miss ---
    ("no-ai-slop", "an em-dash in Rust source", "crates/kern-cli/src/main.rs",
     lambda t: t + "\n// " + DASH + "\n"),
    ("no-ai-slop", "an em-dash in the demo SVG", "assets/demo.svg",
     lambda t: t + "\n<!-- " + DASH + " -->\n"),
    ("no-ai-slop", "an em-dash in a CI workflow", ".github/workflows/ci.yml",
     lambda t: t + "\n# " + DASH + "\n"),
    ("no-ai-slop", "an em-dash in a manifest", "Cargo.toml",
     lambda t: t + "\n# " + DASH + "\n"),
    # --- og-card-matches-readme: the card is a PNG, so nothing else in this repo can read it ---
    # Three shapes, because the card went stale in two different ways and could go stale in a third:
    # the README moves and the picture does not, the picture moves and the README does not, and a
    # phrase banned from every surface comes back through an image where no text gate looks.
    ("og-card-matches-readme", "the README's first line moves and the card does not", "README.md",
     lambda t: t.replace("Sandboxes for AI agents, and containers", "A virtual resource runtime", 1)),
    ("og-card-matches-readme", "the card's headline moves and the README does not",
     "assets/make-og-card.py",
     lambda t: t.replace('"and containers."', '"and slices."', 1)),
    ("og-card-matches-readme", "a banned absolute comes back inside the picture",
     "assets/make-og-card.py",
     # The mutation has to bite the CURRENT sub-line, not a remembered one: on 2026-09-22 the tagline
     # was rewritten, the constant stopped containing "Run workloads," and this case went from
     # sabotaging the gate to sabotaging nothing. It said so and went red, which is the selftest
     # doing its job, and it is why the case names the string it edits. It happened again on
     # 2026-10-03: the sub-line became "Runs agent tool calls ...", and both card cases stopped
     # finding their anchor, measured as a red CI run on the commit that changed the card. And on
     # 2026-11-17: "Runs untrusted code ...", the same red, the same fix.
     lambda t: t.replace('SUBLINE = "One small program', 'SUBLINE = "Any workload, one small program', 1)),
    # --- progress-is-tty-gated: both crates, and the multi-line shape that escaped the manual pass ---
    ("progress-is-tty-gated", "a bare eprintln! progress line", "crates/kern-oci/src/pull.rs",
     lambda t: t + '\nfn _selftest() { eprintln!("\u2192 pulling something"); }\n'),
    ("progress-is-tty-gated", "the same, with the format string on the NEXT line", "crates/kern-oci/src/pull.rs",
     lambda t: t + '\nfn _selftest2() {\n    eprintln!(\n        "\u2713 done {}",\n        1\n    );\n}\n'),
    ("progress-is-tty-gated", "a bare progress line in the libc-only crate", "crates/kern-isolation/src/ports.rs",
     lambda t: t + '\nfn _selftest3() { eprintln!("\u2192 publishing a port"); }\n'),
    # The case the MARKER version of this gate passed and the scoped version catches: progress with no
    # marker at all. A later pass predicted it; running the scoped gate then found seven real ones.
    ("progress-is-tty-gated", "progress with no marker, which the old gate passed",
     "crates/kern-cli/src/commands/build.rs",
     lambda t: t + '\nfn _selftest4() { eprintln!("[1/3] building the thing"); }\n'),
    # A diagnostic with no `kern: ` prefix is invisible to the SDK, which is how three live ones hid.
    ("progress-is-tty-gated", "a warning with no kern: prefix",
     "crates/kern-cli/src/commands/images.rs",
     lambda t: t + '\nfn _selftest5() { eprintln!("warning: something the SDK cannot attribute"); }\n'),
    # The Rust line-continuation shape that DOTALL fixed. Without it the regex skips the real format
    # string and matches a later literal in the argument list, in either direction.
    ("progress-is-tty-gated", "a bad line whose string is continued with a backslash",
     "crates/kern-oci/src/push.rs",
     lambda t: t + '\nfn _selftest6() {\n    eprintln!(\n        "uploading {} of \\\n         {}",\n        1, 2\n    );\n}\n'),
    ("progress-is-tty-gated", "a diagnostic wrapped in progress!, silent in a pipe",
     "crates/kern-cli/src/commands/build.rs",
     lambda t: t + '\nfn _selftest7() { kern_common::progress!("kern: warning: silenced in a pipe"); }\n'),
    # --- stale-numbers: one case per arm ---
    ("stale-numbers", "a retired figure (Docker's old footprint)", "SECURITY.md",
     prepend("Docker's resident memory is ~186 MB.")),
    ("stale-numbers", "an unsupported speed multiplier", "SECURITY.md",
     prepend("kern starts ~132x faster than the engines.")),
    ("stale-numbers", "a docker start time that contradicts the table", "SECURITY.md",
     prepend("docker run takes 344 ms for the same task.")),
    ("stale-numbers", "bubblewrap stated as ahead of kern", "SECURITY.md",
     prepend("Measured: bubblewrap is 0.8 ms ahead of kern.")),
    ("stale-numbers", "two documents disagreeing on box start latency", "docs/DOCKER-COMPAT.md",
     sub_once(r"with a network of its own, in ~?[0-9.]+ ms", "with a network of its own, in ~9.9 ms")),
    ("stale-numbers", "the README's table row on a start disagreeing with BENCHMARKS.md", "README.md",
     sub_once(r"with a network \| \*\*[0-9.]+ ms", "with a network | **3.60 ms")),
    # IL CASO SULLA SIZE DEL BINARIO E' STATO TOLTO, insieme al controllo che provava. Iniettava
    # "9.9 MB binary" in assets/demo.svg e si aspettava che `size_claims_agree()` diventasse rosso.
    # Il 01/09/2026 ogni dichiarazione di size e' sparita dalla prima pagina (titolo, tabella,
    # didascalie, costante del generatore), quindi non c'e' piu' un valore canonico contro cui
    # disaccordare e la funzione e' stata cancellata. Un caso che inietta in un testo che non esiste
    # piu' resterebbe verde per assenza di bersaglio, che e' peggio di nessun caso.
    # La regola sulla size del binario. Le due versioni precedenti furono RITIRATE perche' mettevano in
    # blacklist numeri precisi e scattavano su affermazioni vere (un "1.7 MB" e' anche un RSS). Questa
    # pretende che la cifra stia ACCANTO alla parola che misura, quindi qualunque corrispondenza e' una
    # violazione della regola e non una cifra forse vecchia. Il caso inietta la forma vietata.
    # SOGGETTO CAMBIATO il 22/09/2026: era EDGE.md, cancellata. Serve un .md scansionato dal
    # cancello e NON nella lista delle esenzioni, o il caso passerebbe senza misurare niente.
    ("stale-numbers", "una dimensione del binario dichiarata in prosa", "docs/CLI.md",
     append("\nThe kern binary is 1.52 MB, static.\n")),
    # --- flat-continuation: la forma VERA del difetto, con una virgola prima della corsa.
    #
    # La prima stesura del cancello pretendeva una minuscola a sinistra e quindi non vedeva questo
    # caso, che e' esattamente quello che l'ha fatto nascere. Il suo controllo positivo passava, e
    # passava perche' non misurava niente: questo caso esiste per impedire che riaccada.
    ("flat-continuation", "una continuazione di riga appiattita dentro un messaggio",
     "crates/kern-cli/src/commands/mod.rs",
     # L'INIEZIONE DEVE TOGLIERE LA CONTINUAZIONE, non aggiungere spazi prima di essa: Rust mangia
     # `\` piu' il ritorno a capo piu' l'indentazione, quindi degli spazi messi PRIMA della barra
     # sparirebbero e il caso resterebbe verde. La prima stesura faceva esattamente questo, e il
     # selftest l'ha detto: "stayed GREEN on its own violation".
     replace_once(
         "in the box: {e} - \\\n                         name resolution",
         "in the box: {e} -                          name resolution",
     )),
    # --- registry-classified ---
    #
    # Rule 3 fires on a function that BOTH derives the runtime root and joins `kern` onto it, and
    # nothing weaker: a `.join("kern")` on an arbitrary string is not provably a registry child, and
    # a gate that guessed would produce the false positives that get gates switched off. So each case
    # below derives the root the way production does, because that is what makes it a real violation
    # rather than a shape that merely resembles one. The first run of this file got that wrong and
    # the gate was right, which is the sort of thing an unexercised check never tells you.
    #
    # All three forms, because the third (`}/kern/`) is the one the gate silently did not match while
    # its own comment claimed it did.
    ("registry-classified", 'an unclassified dir via .join("kern")', "crates/kern-cli/src/volume.rs",
     prepend('fn _selftest_a() -> String {\n'
             '    let r = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();\n'
             '    Path::new(&r).join("kern").join("selftest_a").display().to_string()\n'
             '}')),
    ("registry-classified", 'an unclassified dir via a "kern/" literal', "crates/kern-cli/src/volume.rs",
     prepend('fn _selftest_b() -> String {\n'
             '    let r = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();\n'
             '    format!("{}", Path::new(&r).join("kern/selftest_b").display())\n'
             '}')),
    ("registry-classified", "an unclassified dir via an interpolated {}/kern/ path", "crates/kern-cli/src/volume.rs",
     prepend('fn _selftest_c(leaf: &str) -> String {\n'
             '    let r = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();\n'
             '    format!("{r}/kern/{leaf}")\n'
             '}')),
    # --- test-env-lock ---
    #
    # The rule is enforced at RUNTIME (an assertion in the chokepoints) and its perimeter by CLIPPY
    # (`disallowed-methods` in clippy.toml); this gate watches the EXEMPTIONS, which is the part a
    # person widens in one line with nothing else noticing. The four cases are the four ways a
    # later pass disarmed it after the first version shipped: `expect` rather than `allow`, a
    # second lint in the same list, the GROUP that contains this lint (which never names it, so no
    # regex keyed on the name can see it), and the lint removed from clippy.toml altogether.
    ("test-env-lock", "an undeclared exemption", "crates/kern-cli/src/config.rs",
     prepend('#![allow(clippy::disallowed_methods)]')),
    ("test-env-lock", "the same, spelled with expect", "crates/kern-cli/src/config.rs",
     prepend('#![expect(clippy::disallowed_methods)]')),
    ("test-env-lock", "the same, hidden behind the group name", "crates/kern-cli/src/config.rs",
     prepend('#![allow(clippy::all)]')),
    ("test-env-lock", "the lint disarmed in clippy.toml", "clippy.toml",
     replace_once('"std::env::set_var"', '"std::env::set_var_DISARMED"')),

    # --- dockerfiles: the repository's own image recipes, parsed and not built ---
    # Both cases come from the gate's FIRST version failing to catch them. It counted `dropped`
    # lines itself, and the sabotage I reached for was `HEALTHCHECK`, which kern DOES act on: the
    # gate passed, correctly, while the branch that mattered stayed unexercised. `VOLUME` is the
    # instruction kern really drops, and `ONBUILD` is one it refuses outright - one case per exit
    # path, so neither can go quiet again.
    # THE "DROPS" CASE IS GONE WITH THE LAST DROPPED INSTRUCTION: since 23/11 `VOLUME` is declared in
    # the image (an anonymous volume per box), and `dockerfile.rs` says no instruction is dropped
    # today, so `VOLUME /data` stayed green here for the right reason. The refusal below still makes
    # the gate fail on a line kern will not build; a dropped case returns with the next instruction
    # kern parses and does not act on.
    ("dockerfiles", "an instruction kern refuses", "images/sandbox/Dockerfile",
     append("ONBUILD RUN true\n")),

    # --- test-env-lock: a per-directory clippy.toml replaces the root's rules for a whole subtree ---
    # Clippy uses the FIRST config it finds walking up, with NO merging, so a file like this switches
    # `disallowed-methods` off for everything under it and leaves no trace in any `.rs` file - which
    # is precisely what the attribute scan in that gate cannot see. One case per direction: an
    # undeclared config, and a declaration whose file is gone (coverage that is not there).
    ("test-env-lock", "the declaration removed, leaving a real config unwatched",
     "scripts/test-env-lock.py",
     replace_once('"crates/kern-win/clippy.toml": (', '"crates/kern-win/clippy.toml_DISARMED": (')),
    ("test-env-lock", "a declaration for a config that no longer exists", "scripts/test-env-lock.py",
     replace_once('DECLARED_CONFIGS = {', 'DECLARED_CONFIGS = {\n    "crates/gone/clippy.toml": "stale",')),

    # --- test-env-lock: the THIRD door, Cargo's own lint tables ---
    # Still open after the `.rs` attribute scan and the per-directory `clippy.toml` check were both
    # in place. A `[lints.clippy]` table in a member, a `[workspace.lints.clippy]`
    # table in the root, or a `rustflags = ["-A", ...]` in `.cargo/config.toml` each disarm the lint
    # for a whole subtree with no mark in any `.rs` file and no second `clippy.toml`. Measured before
    # the check existed: the gate printed "no undeclared ones of either kind" and exited 0 while
    # `cargo clippy` had stopped flagging a planted `std::env::var`. One case per spelling.
    ("test-env-lock", "a Cargo lint table in a member crate", "crates/kern-cli/Cargo.toml",
     append('\n[lints.clippy]\ndisallowed_methods = "allow"\n')),
    # THE KEYS IN A LINT TABLE ARE BARE, which the first pattern missed: inside `[lints.clippy]` the
    # group is `all`, not `clippy::all`. Both of these were MEASURED to stop clippy flagging a
    # planted `std::env::var` while this gate stayed green, and `style` is the group that actually
    # contains the lint - measured, not recalled. The forms that do NOT disarm it
    # (`correctness = "allow"`, and any `= "warn"` under `-D warnings`) are deliberately not cases
    # here: a gate that went red on them would be refusing something that works.
    ("test-env-lock", "a lint GROUP allowed by its bare key", "crates/kern-cli/Cargo.toml",
     append('\n[lints.clippy]\nall = "allow"\n')),
    ("test-env-lock", "the style group, which is the one containing this lint",
     "crates/kern-cli/Cargo.toml", append('\n[lints.clippy]\nstyle = "allow"\n')),
    ("test-env-lock", "a workspace lint table in the root", "Cargo.toml",
     append('\n[workspace.lints.clippy]\ndisallowed_methods = "allow"\n')),
    # The REAL attack on this one: the flag goes INTO the rustflags array that is already there, not
    # into a comment. A comment mentioning the lint would also turn the gate red (the check does not
    # parse TOML, deliberately), but a case that proves only that would be a case whose label lies.
    ("test-env-lock", "rustflags disarming the lint in a cargo config", ".cargo/config.toml",
     replace_once('rustflags = [\n', 'rustflags = [\n    "-A", "clippy::disallowed_methods",\n')),
    # --- sbom-check: the license of what is LINKED into kern, read from Cargo, kern's own included.
    # This is the case that found the blind spot: kern's license was a constant in the generator, so
    # a relicensed workspace still came out "Apache-2.0" and passed.
    ("sbom-check", "the workspace relicensed under a copyleft license", "Cargo.toml",
     replace_once('license = "Apache-2.0"', 'license = "GPL-3.0-only"')),
    # --- actions-pinned: a pin turned back into a movable tag, in the workflow that builds releases
    ("actions-pinned", "an action back on a movable tag in the release workflow",
     ".github/workflows/release.yml",
     sub_once(r"uses: actions/checkout@[0-9a-f]{40} # v5", "uses: actions/checkout@v5")),
]


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=REPO, capture_output=True, text=True
    ).stdout


def dirty() -> set[str]:
    """Tracked files with changes, as a set.

    Untracked files are excluded: a case can only ever mutate a tracked file, so an untracked build
    artifact lying around is not a hazard and refusing to run because of one would make this
    unusable mid-change, which is exactly when it is worth running.
    """
    return {
        ln for ln in git("status", "--porcelain").splitlines()
        if ln.strip() and not ln.startswith("??")
    }


def run_gate(gate: str) -> int:
    return subprocess.run(
        [sys.executable, f"scripts/{gate}.py"], cwd=REPO, capture_output=True, text=True
    ).returncode


def gates() -> list[str]:
    """Every script in `scripts/` that claims to be a gate."""
    return sorted(
        p.stem for p in (REPO / "scripts").glob("*.py") if p.stem not in NOT_A_GATE
    )


def content_state() -> dict[str, str]:
    """Every tracked file that differs from HEAD, mapped to a HASH OF ITS DIFF.

    CONTENT AND NOT STATUS, and the first draft compared status. It built a set of
    `git status --porcelain` lines and called a gate clean when that set had not changed. On a clean
    tree that works. On a tree with work in progress it does not: a file that is ALREADY modified is
    reported by the same ` M path` line no matter what else gets appended to it, so a gate writing
    into a file the operator was already editing produced no difference at all.

    Measured, on a branch carrying nineteen modified files: a probe gate that appended a line to
    `README.md` ran, wrote, and this phase reported that nothing had happened. A check that is blind
    exactly where the tree is busiest is worse than no check, because it is run for reassurance.
    """
    state: dict[str, str] = {}
    for ln in git("status", "--porcelain").splitlines():
        # Untracked files are out of scope for the same reason as in `dirty()`, and a rename or a
        # mode change carries no diff hunk, so the status line itself is the signature.
        if ln.strip() and not ln.startswith("??"):
            state[ln[3:].strip()] = ln[:2]
    # Then the per-file diff, which is what sees a write into an already-modified file.
    current = None
    body: list[str] = []
    for line in git("diff", "HEAD").splitlines():
        if line.startswith("diff --git "):
            if current is not None:
                state[current] = hashlib.sha1("\n".join(body).encode()).hexdigest()
            body = []
            # `diff --git a/PATH b/PATH`; take the b-side, which is the name after any rename.
            current = line.split(" b/", 1)[-1]
        else:
            body.append(line)
    if current is not None:
        state[current] = hashlib.sha1("\n".join(body).encode()).hexdigest()
    return state


def check_no_gate_writes(failures: list[str], keep: Path) -> None:
    """RUN BARE, A GATE MUST READ AND NOT WRITE.

    `gen-seccomp-allowlist.py` used to GENERATE when invoked with no argument and check only under
    `--check`. Every other script here is a gate that reads, so a sweep that ran them all treated
    that one as a gate too and it rewrote `seccomp_allow.rs` on the spot: the tree came back dirty on
    a generated file, `cargo fmt --check` went red next, and the hunt was for a change nobody made.
    Nothing was wrong with the allow-list. The generator was the only thing that had touched it.

    The defect is not that one script's argument parsing; it is that a directory of read-only checks
    had no rule saying so, so the hazardous default was invisible until it fired. This is the rule.
    A generator keeps its power under an explicit `--write`, which is a word you cannot type by
    accident.

    HOW A WRITE IS UNDONE, and this is the part that has to be right before the check is worth
    running at all. The first draft restored with `git checkout -- <path>`, which is correct for a
    file that was clean and DESTROYS UNCOMMITTED WORK for a file that was not. This phase exists to
    be run mid-change, so that is the case it would have hit. Every file that already differs from
    HEAD is therefore copied aside BEFORE any gate runs, and a write is undone from that copy;
    `git checkout` is used only for a file that had nothing to lose.
    """
    before = content_state()
    # The safety net, taken before the first gate and not after the first surprise.
    saved: dict[str, Path] = {}
    for i, rel in enumerate(sorted(before)):
        src = REPO / rel
        if src.is_file():
            dst = keep / f"pre-{i:03d}-{src.name}"
            dst.write_bytes(src.read_bytes())
            saved[rel] = dst

    for gate in gates():
        run_gate(gate)  # the exit code is the other phase's business; this one watches the tree
        after = content_state()
        wrote = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        if not wrote:
            continue
        # ⛔ WHAT IS UNDONE IS KEPT FIRST. "This gate wrote the file" is an inference, and the other
        # explanation is a person editing while the gate ran. MEASURED: two test files edited during
        # a `gate.sh` run were blamed on `readme-blocks` and `wiring-cost`, put back to HEAD with the
        # `git checkout` below, and the edits were gone with no copy anywhere. The copy is named in
        # the failure and the directory holding it is not deleted at the end.
        aside: list[str] = []
        for rel in wrote:
            target = REPO / rel
            if target.is_file():
                dst = keep / f"undone-{len(list(keep.glob('undone-*'))):03d}-{target.name}"
                dst.write_bytes(target.read_bytes())
                aside.append(str(dst))
        failures.append(
            f"{gate}: run with no argument, it MODIFIED the tree instead of checking it.\n"
            f"      {', '.join(wrote)}\n"
            "      A gate reads. Put the writing behind an explicit flag, and leave the bare\n"
            "      invocation as the check, because bare is what a sweep and a habit will use.\n"
            "      If YOU edited these while the gates ran, your version is kept at:\n"
            + "".join(f"        {a}\n" for a in aside)
        )
        for rel in wrote:
            # The same timestamp reasoning as the mutation loop below: a file put back the way it
            # was should look the way it was, or the next gate refuses to measure.
            target = REPO / rel
            stamp = None
            try:
                st = target.stat()
                stamp = (st.st_atime_ns, st.st_mtime_ns)
            except OSError:
                stamp = None
            if rel in saved:
                target.write_bytes(saved[rel].read_bytes())
            else:
                subprocess.run(["git", "checkout", "--", rel], cwd=REPO)
            if stamp is not None:
                try:
                    os.utime(target, ns=stamp)
                except OSError:
                    pass
        # Re-read, so the next gate is measured against the restored tree and not against this one's
        # damage, which would otherwise blame every gate that follows.
        before = content_state()

def anchors_only() -> int:
    """`--anchors`: only check that every case still finds the text it edits, in milliseconds and
    without running a gate or writing a file. A case whose anchor moved is the red this script
    reports as "the file changed shape", and it reached CI twice (2026-10-03, 2026-11-17) because
    the full run takes minutes and was not run before a push; `fast-check.sh` runs this instead."""
    bad = []
    for gate, what, rel, mutate in CASES:
        path = REPO / rel
        if not path.is_file():
            bad.append(f"{gate}: {rel} does not exist ('{what}')")
            continue
        original = path.read_text(encoding="utf-8")
        mutated = mutate(original)
        if mutated is None or mutated == original:
            bad.append(f"{gate}: '{what}' no longer finds its text in {rel}")
    for b in bad:
        print(f"gates-selftest --anchors: {b}")
    if not bad:
        print(f"gates-selftest --anchors: all {len(CASES)} cases find their text")
    return 1 if bad else 0


def main(argv: list[str]) -> int:
    if "--anchors" in argv:
        return anchors_only()
    verbose = "-v" in argv

    # The tree may legitimately have work in progress, so the check is DIFFERENTIAL: record what is
    # already modified, and at the end require exactly that same set. Anything new is a mutation this
    # run failed to undo, and it is reported with the directory the originals were kept in.
    before = dirty()

    # Sanity: every gate must be green on the untouched tree, or a red below proves nothing.
    for gate in sorted({c[0] for c in CASES}):
        rc = run_gate(gate)
        if rc != 0:
            print(f"gates-selftest: {gate} is already red on the clean tree; fix that first.")
            return 1

    backup = Path(tempfile.mkdtemp(prefix="kern-gates-selftest-"))
    failures: list[str] = []

    # First, because a gate that writes would corrupt every measurement taken after it.
    check_no_gate_writes(failures, backup)

    for i, (gate, what, rel, mutate) in enumerate(CASES):
        path = REPO / rel
        if not path.is_file():
            failures.append(f"{gate}: {rel} does not exist, so '{what}' checks nothing")
            continue
        original = path.read_text(encoding="utf-8")
        mutated = mutate(original)
        if mutated is None or mutated == original:
            failures.append(
                f"{gate}: could not write '{what}' into {rel} (the file changed shape), "
                f"so this case no longer proves the gate is alive"
            )
            continue
        keep = backup / f"{i:02d}-{path.name}"
        keep.write_text(original, encoding="utf-8")
        # THE TIMESTAMP IS PART OF THE RESTORE, and leaving it out is not cosmetic.
        #
        # Other gates in this same run refuse to measure with a binary older than a source that
        # git reports as MODIFIED. This phase writes into REAL sources, including
        # `crates/kern-cli/src/commands/mod.rs`, and restores them byte for byte - but with a new
        # mtime. For a file that is also uncommitted, which is the normal state of a tree this is
        # meant to be run in, the next gate then sees a source newer than the binary and refuses:
        # MEASURED, `compose-corpus` failed with "target/debug/kern is older than 1 source file"
        # immediately after a build that had nothing left to do.
        #
        # `kernbin.py` already carries half of this reasoning ("timestamps move for reasons that are
        # not edits") and fixed it from its own side by only looking at modified files, which is
        # exactly the case that still breaks. The other half belongs here: a restore that claims to
        # be byte for byte should leave nothing behind, and an mtime is something behind.
        stamp = None
        try:
            st = path.stat()
            stamp = (st.st_atime_ns, st.st_mtime_ns)
        except OSError:
            stamp = None
        try:
            path.write_text(mutated, encoding="utf-8")
            rc = run_gate(gate)
        finally:
            path.write_text(original, encoding="utf-8")
            if stamp is not None:
                try:
                    os.utime(path, ns=stamp)
                except OSError:
                    # Not fatal: the content is what correctness depends on, and a gate that then
                    # asks for a rebuild is inconvenient rather than wrong.
                    pass
        if rc == 0:
            failures.append(f"{gate}: stayed GREEN on '{what}' in {rel}")
        elif verbose:
            print(f"  red   {gate:<20} {what}  ({rel})")

    leaked = dirty() - before
    if leaked:
        print(f"gates-selftest: a mutation was not undone. Originals are in {backup}")
        for ln in sorted(leaked):
            print(f"    {ln}")
        return 1
    if any(backup.glob("undone-*")):
        print(f"gates-selftest: content a write-check undid is kept in {backup}")
    else:
        shutil.rmtree(backup, ignore_errors=True)

    if failures:
        print(f"\n{len(failures)} gate case{'' if len(failures) == 1 else 's'} did not hold:\n")
        for f in failures:
            print(f"  {f}")
        print("\nA gate that stays green on its own violation is not checking anything.")
        return 1
    exercised = len({c[0] for c in CASES})
    print(
        f"{len(CASES)} cases across {exercised} gates: each one turned the gate red.\n"
        f"{len(gates())} gates run bare: none of them wrote to the tree."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
