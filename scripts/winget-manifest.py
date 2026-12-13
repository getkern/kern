#!/usr/bin/env python3
"""Write the winget manifest of a release (getkern.kern), for a pull request to microsoft/winget-pkgs.

    python3 scripts/winget-manifest.py 0.63.1 PATH/TO/kern-windows-x86_64.exe OUT_DIR

`scripts/sign-release.sh` runs it on the kern-windows-x86_64.exe it has just checked and signed, so
the InstallerSha256 is of a signed file. OUT_DIR receives the three files of a multi-file manifest in
winget-pkgs' layout: manifests/g/getkern/kern/<version>/getkern.kern{,.installer,.locale.en-US}.yaml.

The installer type is `portable`: winget puts the release's kern.exe on PATH as `kern`, nothing else.
kern.exe runs kern in WSL2; on a machine without kern's distro it says the one command that sets it
up (install.ps1, which then uses this kern.exe rather than adding a second one).
"""

import hashlib
import os
import re
import sys

MANIFEST_VERSION = "1.9.0"
IDENT = "getkern.kern"


def die(msg):
    sys.stderr.write("winget-manifest: %s\n" % msg)
    sys.exit(1)


def main(argv):
    if len(argv) != 4:
        die("usage: winget-manifest.py X.Y.Z kern-windows-x86_64.exe OUT_DIR")
    version, exe, out = argv[1], argv[2], argv[3]
    version = version[1:] if version.startswith("v") else version
    if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+$", version):
        die("not a release version: %s" % version)
    if not os.path.isfile(exe):
        die("no such file: %s" % exe)
    with open(exe, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest().upper()
    url = "https://github.com/getkern/kern/releases/download/v%s/kern-windows-x86_64.exe" % version
    d = os.path.join(out, "manifests", "g", "getkern", "kern", version)
    os.makedirs(d, exist_ok=True)
    head = "# yaml-language-server: $schema=https://aka.ms/winget-manifest.%s.%s.schema.json\n"
    files = {
        IDENT + ".yaml": (head % ("version", MANIFEST_VERSION)) + (
            "PackageIdentifier: %s\n"
            "PackageVersion: %s\n"
            "DefaultLocale: en-US\n"
            "ManifestType: version\n"
            "ManifestVersion: %s\n" % (IDENT, version, MANIFEST_VERSION)),
        IDENT + ".installer.yaml": (head % ("installer", MANIFEST_VERSION)) + (
            "PackageIdentifier: %s\n"
            "PackageVersion: %s\n"
            "InstallerType: portable\n"
            "Commands:\n"
            "- kern\n"
            "MinimumOSVersion: 10.0.19041.0\n"
            "Installers:\n"
            "- Architecture: x64\n"
            "  InstallerUrl: %s\n"
            "  InstallerSha256: %s\n"
            "ManifestType: installer\n"
            "ManifestVersion: %s\n" % (IDENT, version, url, digest, MANIFEST_VERSION)),
        IDENT + ".locale.en-US.yaml": (head % ("defaultLocale", MANIFEST_VERSION)) + (
            "PackageIdentifier: %s\n"
            "PackageVersion: %s\n"
            "PackageLocale: en-US\n"
            "Publisher: kern\n"
            "PublisherUrl: https://getkern.dev\n"
            "PublisherSupportUrl: https://github.com/getkern/kern/issues\n"
            "PackageName: kern\n"
            "PackageUrl: https://getkern.dev\n"
            "License: Apache-2.0\n"
            "LicenseUrl: https://github.com/getkern/kern/blob/main/LICENSE\n"
            "ShortDescription: Rootless container runtime and sandbox for AI agents\n"
            "Description: \"kern runs OCI containers, docker-compose files and untrusted code under "
            "kernel-enforced isolation, rootless and without a daemon. On Windows it runs in WSL2, and "
            "the first `kern` command says the one command that sets kern's WSL distro up.\"\n"
            "Moniker: kern\n"
            "Tags:\n"
            "- containers\n"
            "- sandbox\n"
            "- wsl\n"
            "- ai-agents\n"
            "ReleaseNotesUrl: https://github.com/getkern/kern/releases/tag/v%s\n"
            "ManifestType: defaultLocale\n"
            "ManifestVersion: %s\n" % (IDENT, version, version, MANIFEST_VERSION)),
    }
    for name, text in files.items():
        with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print("winget manifest for %s %s in %s" % (IDENT, version, d))


if __name__ == "__main__":
    main(sys.argv)
