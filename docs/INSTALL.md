# Installing Kern

kern is one static binary, with no daemon. It needs a Linux kernel with unprivileged user namespaces
and cgroup v2; on Windows and macOS the installer provides one.

## Linux

```sh
curl -fsSL https://getkern.dev/install.sh | sh
kern doctor
kern run -it alpine sh
```

The script picks your architecture (`x86_64` or `aarch64`), checks the download against the SHA-256
it carries and puts `kern` in `~/.local/bin`. With `minisign` installed it also checks the signature,
which must name the file, your architecture and the version ([what the installer checks](#what-the-installer-checks)).
`kern doctor` tells you what your machine can and cannot do.

**Debian, Ubuntu and Fedora packages.** Each release carries a `.deb` and an `.rpm` for `x86_64` and
`aarch64` (any 64-bit Arm Linux): the same static binary, at `/usr/bin/kern`. Download
`kern_<version>_amd64.deb` (`_arm64.deb`) or `kern-<version>-1.x86_64.rpm` (`.aarch64.rpm`) from the
[latest release](https://github.com/getkern/kern/releases/latest), then:

```sh
sudo apt install ./kern_*_amd64.deb
sudo dnf install ./kern-*.x86_64.rpm
```

The `.deb` also installs and loads kern's AppArmor profile (`/etc/apparmor.d/kern`: one permission,
`userns`, nothing confined) where the machine's AppArmor reads it (4.0 and newer), so on Ubuntu 23.10
and newer the step below is already done; a profile already there is left as it is, and removing the
package removes only the one it put there. A packaged kern is updated and removed by its package
manager.

**With Homebrew**: `brew install getkern/tap/kern`. On Linux, Homebrew may first install its own
compiler toolchain (gcc, glibc) for a formula it has no bottle of, though kern compiles nothing: the
line above or a package is lighter.

For Kern Sandbox alone, `pip install kern-sandbox` or `npm install kern-sandbox` is enough: on
`x86_64` and `aarch64` each brings the same binary.

**Ubuntu 23.10 and newer need one root step before the first box:**

```sh
kern doctor --apparmor-profile | sudo tee /etc/apparmor.d/kern >/dev/null
sudo apparmor_parser -r /etc/apparmor.d/kern
```

**Ubuntu 22.04 (and JetPack 6 on a Jetson) has no `passt` package:** a box starts without outbound
network, and kern says so. pasta builds from its source in about 20 seconds (measured on a Jetson Orin
Nano), and x86_64 also has static builds at [passt.top/builds](https://passt.top/builds/latest/x86_64/):

```sh
git clone --depth 1 https://passt.top/passt && cd passt && make && sudo make install
```

**SELinux hosts whose policy refuses pasta (openSUSE Leap 16):** boxes get no internet until kern is
labelled as a container runtime. The script does it where needed; for any other install, `kern doctor`
says whether this host needs it:

```sh
chcon -t container_runtime_exec_t "$(command -v kern)"   # the type comes with container-selinux
```

To keep the label across a `restorecon`, as root (for a binary under `/usr/local`, name its `/usr`
equivalent, as semanage requires):

```sh
sudo semanage fcontext -a -t container_runtime_exec_t "$(command -v kern)"
sudo restorecon -F "$(command -v kern)"
```

**Without the script:**

```sh
f=kern-x86_64-unknown-linux-musl.tar.gz
u=https://github.com/getkern/kern/releases/latest/download
curl -fsSL -O $u/$f -O $u/$f.sha256
sha256sum -c $f.sha256
tar xzf $f && install -Dm755 kern ~/.local/bin/kern
```

To pin a release, run the script with `KERN_VERSION=vX.Y.Z`. To build from source:
`cargo install --git https://github.com/getkern/kern getkern --locked`.

## Windows

In **Windows PowerShell** (its prompt starts with `PS`; the command fails in a Command Prompt or a WSL
shell):

```powershell
irm https://getkern.dev/install.ps1 | iex
```

It sets up WSL2 (one reboot, if it was not there yet) and a small Linux distro with kern inside, and
puts `kern.exe` on your PATH. It checks the SHA256 of each download, and with minisign installed
(`winget install jedisct1.minisign`) the signatures too; it ends by saying what was checked.
`KERN_WSL_DISTRO=<name>` and `KERN_INSTALL_DIR=<folder>` install into another distro and folder. For
more than a few commands, work inside the distro, where each box is much faster:

```powershell
wsl -d kern
```

In the distro kern runs boxes as its user `kern` (uid 1000). Running `install.ps1` again updates kern
and keeps images and volumes.

The distro has no systemd, so `--restart` runs a box again while the distro is up, not after Windows
restarts (kern says so when the box starts). The box is kept: `kern start <name>` runs it again.

### What install.ps1 trusts

`kern.exe` carries no Authenticode signature. Each release file is signed with minisign instead:

| | what is checked |
|---|---|
| first install | the SHA256 of each file, against the digests the installer from getkern.dev carries (for another `KERN_VERSION`, the `.sha256` beside the file on github.com); the signature too when `minisign.exe` is installed |
| update | the signature of the new `kern.exe`, distro and binary, checked by the kern installed before (no `minisign.exe` needed) |

`KERN_RELEASE_URL=<url>` with `KERN_VERSION` installs from a mirror of one release, trusted only
through the signatures (`install.sh` takes the same variables). To check a file by hand, with either
release key:

```sh
minisign -Vm kern-windows-x86_64.exe -P RWSuYG/qtD8AV5p5IzIqfRuCwh5eJlT7ed5+7lVKrgILE1qvIpPGv+Ej
minisign -Vm kern-windows-x86_64.exe -P RWRLQt2lFPXXsC0g2+1SPfSmOdjpxJ/f+t5DU+xPOaRNjElnisOR0Uo3
```

### Which WSL2 distro kern uses

`kern.exe` runs the real kern inside one WSL2 distro: `kern wsl list` shows which (`--probe` also
kern's version in each, starting every stopped distro), `kern wsl use Ubuntu` changes it, `kern wsl
reset` detects again. `KERN_WSL_DISTRO` takes precedence over both.

### Files on `C:\`

In the distro, the files on `C:\` (`/mnt/c`) belong to the user `kern` and keep a `chown` or `chmod`
(`install.ps1` writes `[automount]` in `/etc/wsl.conf`). A file saved from Windows gets the default
mode again (`755`), so a file a service wants at `600` (a private key, `.pgpass`) is best created
inside the distro or kept in a volume. `git config core.filemode false` stops `git` in the distro
reporting those mode changes.

Keep projects, databases and anything you mount into a box in the distro's own filesystem
(`~/project`) or a named volume, not under `/mnt/c`: every file access there crosses to Windows.
Measured on 2000 small files, a `kern build` COPY took 0.18 s in the distro and 17 s under `/mnt/c`.

`install.ps1` also turns off starting Windows programs from inside the distro (`[interop]
enabled=false`), so a process that leaves a box cannot start them as your Windows user. `kern.exe` and
`wsl -d kern` from Windows work as usual.

## macOS

kern runs in a Linux VM on a Mac, and Homebrew or the Linux line sets it up.

### Which Macs

- **Apple silicon or Intel.** The installer takes either; MEASURED on Apple silicon (macOS 27). An Intel
  Mac takes the same path and has not been measured.
- **macOS 13.5 or newer.** Lima runs its VM with Apple's Virtualization framework from macOS 13.5 on
  ([Lima's documentation](https://lima-vm.io/docs/config/vmtype/)); an older macOS would need QEMU,
  which the installer does not set up.
- **amd64 images on Apple silicon** (`--platform linux/amd64`) need Apple's Rosetta:
  `softwareupdate --install-rosetta --agree-to-license`, then run the install line again.

With Homebrew, or with the line:

```sh
brew install getkern/tap/kern
```

```sh
curl -fsSL https://getkern.dev/install.sh | sh
```

On a first install from the tap, a recent Homebrew asks two questions: whether to trust the
getkern/tap formula, then whether to install kern with Lima. Answer `y` to both.

From Homebrew, the first `kern` after an install or an upgrade does what follows, with the release's
own install.sh.

It installs Lima (with Homebrew if you have it, else the latest Lima release, checked against its
SHA256SUMS, in `~/.kern/lima`), creates a VM named `kern` from Ubuntu 24.04 LTS minimal (about 200 MB,
once) with your home mounted writable, installs kern in it with what it needs (AppArmor profile,
`uidmap`, `passt`, `zstd`), and puts `kern` in `~/.local/bin` on the Mac (from Homebrew, in
`~/.kern/brew`, which Homebrew's `kern` runs). From one and a half to two and a half minutes from
nothing to a box, measured on Apple Silicon; the VM step says what it is doing while it runs. Lima
is a dependency of the formula, so brew also upgrades a Lima already there (its other VMs then run
with it). `kern --version` answers at once, before the VM exists.

That `kern` starts the VM when needed and runs kern in it:

- Under your home, the current directory is the same path in the VM, so `-v "$PWD:/w"` works. A bind
  source outside your home (`/tmp`, `/Volumes/...`) is refused.
- Your shell's environment reaches kern, so `-e TOKEN` and `${VAR}` in a compose file work.
- File changes on the Mac reach the boxes, and on Apple Silicon with Rosetta `--platform linux/amd64`
  images run. Running the install line again adds both to a VM an older install made.
- A box reaches the Mac at `host.kern.internal`.
- `KERN_VM` names the VM (default `kern`); `KERN_LIMA_ARGS` adds `limactl start` flags
  (`--vm-type qemu` on an Intel Mac without `vz`).

To remove it, the VM and its images included, from the line or from Homebrew: `kern uninstall`
shows what it would remove, `kern uninstall --yes` removes it. That is the Lima VM, Lima when the
installer downloaded it, the Ubuntu image in Lima's download cache, the `kern` command and what
`kern compat docker enable` set up; after Homebrew, the `getkern/tap/kern` package too, and with it
the Lima Homebrew installed for kern only. Any other Lima stays, and the uninstall names it. With a
kern older than 0.63.5, or none on PATH:

```sh
curl -fsSL https://getkern.dev/uninstall.sh | sh -s -- --yes
```

**Kern Sandbox for Python runs on the Mac itself.** `pip install kern-sandbox` finds the `kern`
above, also from an app with no shell PATH such as an MCP client; the workspace is under
`~/.cache/kern-sandbox`, which the VM shares. A Python `run_code` took about 70-110 ms on Apple
Silicon. More in the [FAQ](FAQ.md#does-it-run-on-macos).

## Update

```sh
kern self-update              # the newest release; its signature is checked before anything is replaced
kern self-update --check      # only say whether a newer release exists
kern self-update --rollback   # put back the binary the last update replaced
```

A kern installed by pip, npm, cargo or a package manager is updated by that tool (`brew upgrade
kern`, `sudo apt install --only-upgrade kern`, `sudo dnf upgrade kern`); `self-update` says which
command to run. On Windows, `kern self-update` updates the kern in the distro, then `kern.exe`,
checking its signature first. On a Mac it runs the release's installer again, which updates the
`kern` command and the kern in the VM and keeps the VM (`--to X.Y.Z` installs that release); from
Homebrew it runs `brew upgrade getkern/tap/kern`.

## Uninstall

```sh
kern uninstall          # shows what it would remove
kern uninstall --yes    # removes it
```

The same command on Linux, on a Mac (the VM included, see [macOS](#macos)) and on Windows, where
it removes the distro, `kern.exe` and its PATH entry. From a Linux package: `sudo apt remove kern`,
`sudo dnf remove kern`.

When `kern` is not at hand, or is older than 0.63.5, on Linux and macOS:

```sh
curl -fsSL https://getkern.dev/uninstall.sh | sh            # shows what it would remove
curl -fsSL https://getkern.dev/uninstall.sh | sh -s -- --yes # removes it
```

On Windows, in PowerShell:

```powershell
irm https://getkern.dev/uninstall.ps1 | iex
```

## What the installer checks

`install.sh` and `install.ps1` are published with each release, with that release's version and the
SHA-256 of each of its files written in, and signed with the release key; getkern.dev serves the
latest release's, after checking that signature. The copies in the repository carry no digests.

- **The checksum, always.** A published installer installs its own release and checks each download
  against the SHA-256 it carries, with `sha256sum`, `shasum` or `openssl`: a file swapped on the
  download server is refused even without minisign. For another release (`KERN_VERSION`) it reads
  the `.sha256` published beside the file, as the repository's copy does.
- **The signature, with minisign installed** (`brew install minisign`, `apt install minisign`,
  `winget install jedisct1.minisign`). It must be made with one of the two kern release keys, and its
  signed comment must name the file, your architecture and the version, so an older or another
  platform's signed file cannot stand in. Without minisign the installer says it did not check it.
- **A mirror** (`KERN_RELEASE_URL`, with `KERN_VERSION`) is trusted only through the signature, or
  through the checksums of the installer's own release.

The same checks by hand, for a manual download:

```sh
sha256sum -c kern-x86_64-unknown-linux-musl.tar.gz.sha256
minisign -Vm kern-x86_64-unknown-linux-musl.tar.gz -P RWSuYG/qtD8AV5p5IzIqfRuCwh5eJlT7ed5+7lVKrgILE1qvIpPGv+Ej
```

The second key, for a file the first does not verify:
`RWRLQt2lFPXXsC0g2+1SPfSmOdjpxJ/f+t5DU+xPOaRNjElnisOR0Uo3`.

## Requirements and limitations

- A Linux kernel with unprivileged user namespaces and cgroup v2.
- `curl` and `tar`, to pull images.
- Memory and process limits need a systemd user session, or root. Without one the box still runs
  and kern warns; `--require-limits` refuses to start instead.
- `uidmap` (`newuidmap` and `/etc/subuid`) for images that switch to another user.
- It is not a microVM. For hostile, multi-tenant code, use one: see the
  [threat model](../SECURITY.md).

## Platforms

| Platform | Status |
|---|---|
| Linux x86_64 | automated CI |
| Linux aarch64 | automated CI; v0.63.1 installed with the line above and run on a Jetson Orin Nano (JetPack 6) |
| Windows 10 and 11 | through WSL2 |
| macOS | in the Lima VM the installer creates; weekly CI on an Intel runner |
