#!/usr/bin/env python3
"""Write a release's version and the SHA-256 of each of its files into install.sh and install.ps1.

    python3 scripts/stamp-installers.py 0.63.1 ASSETS_DIR OUT_DIR [--allow-missing]

ASSETS_DIR holds the release's files, each with its `<file>.sha256` beside it (what the release
workflow makes). Every digest is computed again here and must equal its `.sha256`: a stamp is the
installer's promise about those bytes, so it is never copied from a file that might be stale.

The block between `@@KERN-STAMP-BEGIN@@` and `@@KERN-STAMP-END@@` is replaced; everything else is
left byte for byte, so the stamped installer behaves as the repository's except that it checks its own
release against the digests it carries. OUT_DIR receives install.sh, install.ps1 and uninstall.ps1
(copied as is), each with a `.sha256`. `--allow-missing` stamps only the files present (a local test
against an older release that lacks one); a real release never passes it.
"""

import hashlib
import os
import re
import shutil
import sys

# Every release has these four; a release with the Mac's own tarball has it too, and it is stamped
# when it is there.
ASSETS = (
    "kern-x86_64-unknown-linux-musl.tar.gz",
    "kern-aarch64-unknown-linux-musl.tar.gz",
    "kern-windows-x86_64.exe",
    "kern-wsl-rootfs.tar.gz",
)
OPTIONAL = ("kern-aarch64-apple-darwin.tar.gz",)
BEGIN = "@@KERN-STAMP-BEGIN@@"
END = "@@KERN-STAMP-END@@"
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def die(msg):
    sys.stderr.write("stamp-installers: %s\n" % msg)
    sys.exit(1)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def read_digests(assets_dir, allow_missing):
    digests = []
    for name in ASSETS + OPTIONAL:
        path = os.path.join(assets_dir, name)
        side = path + ".sha256"
        if not os.path.isfile(path):
            if allow_missing or name in OPTIONAL:
                continue
            die("%s is missing from %s" % (name, assets_dir))
        if not os.path.isfile(side):
            die("%s has no %s.sha256 beside it" % (name, name))
        with open(side, "r", encoding="ascii") as f:
            fields = f.read().split()
        if not fields or not HEX64_RE.match(fields[0]):
            die("%s.sha256 does not hold a SHA-256" % name)
        got = sha256_file(path)
        if got != fields[0]:
            die("%s does not match its .sha256 (%s, file says %s)" % (name, got, fields[0]))
        digests.append((name, got))
    if not digests:
        die("no release file found in %s" % assets_dir)
    return digests


def replace_block(text, block, label):
    lines = text.split("\n")
    starts = [i for i, l in enumerate(lines) if l.strip().endswith(BEGIN)]
    ends = [i for i, l in enumerate(lines) if l.strip().endswith(END)]
    if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
        die("%s: expected exactly one %s ... %s block" % (label, BEGIN, END))
    return "\n".join(lines[: starts[0] + 1] + block + lines[ends[0]:])


def stamp_sh(text, version, digests):
    body = "\n".join("%s  %s" % (d, n) for n, d in digests)
    block = ['script_ver="%s"' % version, 'script_sums="%s"' % body]
    return replace_block(text, block, "install.sh")


def stamp_ps1(text, version, digests):
    block = ["$KernScriptVer = '%s'" % version, "$KernScriptSums = @{"]
    block += ["    '%s' = '%s'" % (n, d) for n, d in digests]
    block.append("}")
    return replace_block(text, block, "install.ps1")


def write(path, data):
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(data)
    digest = sha256_file(path)
    with open(path + ".sha256", "w", encoding="ascii") as f:
        f.write("%s  %s\n" % (digest, os.path.basename(path)))


def main(argv):
    args = [a for a in argv[1:] if a != "--allow-missing"]
    allow_missing = "--allow-missing" in argv[1:]
    if len(args) != 3:
        die("usage: stamp-installers.py X.Y.Z ASSETS_DIR OUT_DIR [--allow-missing]")
    version, assets_dir, out_dir = args
    version = version[1:] if version.startswith("v") else version
    if not VERSION_RE.match(version):
        die("not a release version: %s" % version)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    digests = read_digests(assets_dir, allow_missing)
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(root, "install.sh"), "r", encoding="utf-8", newline="") as f:
        sh = f.read()
    with open(os.path.join(root, "install.ps1"), "r", encoding="utf-8", newline="") as f:
        ps1 = f.read()
    write(os.path.join(out_dir, "install.sh"), stamp_sh(sh, version, digests))
    write(os.path.join(out_dir, "install.ps1"), stamp_ps1(ps1, version, digests))
    # The uninstallers carry no digest: copied as they are, each with its .sha256.
    for u in ("uninstall.ps1", "uninstall.sh"):
        shutil.copyfile(os.path.join(root, u), os.path.join(out_dir, u))
        write(os.path.join(out_dir, u), open(os.path.join(out_dir, u), encoding="utf-8", newline="").read())
    for n, d in digests:
        print("%s  %s" % (d, n))
    print("stamped kern %s: install.sh, install.ps1 (+ uninstall.ps1, uninstall.sh) in %s" % (version, out_dir))


if __name__ == "__main__":
    main(sys.argv)
