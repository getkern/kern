# Installing Kern

[Linux](#linux) · [macOS](#macos) · [Windows](#windows) · [Update](#update) · [Uninstall](#uninstall)

After the install, `kern doctor` says what your machine can do, and `kern run -it alpine sh` opens a shell in a container.
For Kern Sandbox alone, on Linux, `pip install kern-sandbox` or `npm install kern-sandbox` is enough.

## Linux

```sh
curl -fsSL https://getkern.dev/install.sh | sh
```

For `x86_64` and 64-bit ARM. It puts `kern` in `~/.local/bin`, after [checking the download](#what-the-installer-checks).
`KERN_VERSION=vX.Y.Z` installs that release.

**Ubuntu 23.10 and newer need one root step before the first container** (the `.deb` below does it for you):

```sh
kern doctor --apparmor-profile | sudo tee /etc/apparmor.d/kern >/dev/null
sudo apparmor_parser -r /etc/apparmor.d/kern
```

**Ubuntu 22.04, and JetPack 6 on a Jetson, have no `passt` package**, which gives a container its network. Build it, in
about 20 seconds:

```sh
git clone --depth 1 https://passt.top/passt && cd passt && make && sudo make install
```

**openSUSE Leap 16 and other SELinux hosts that refuse `passt`**: the script labels kern where needed. For any other
install, `kern doctor` says if you need this:

```sh
sudo semanage fcontext -a -t container_runtime_exec_t "$(command -v kern)"   # for /usr/local/..., write /usr/...
sudo restorecon -F "$(command -v kern)"
```

### Other ways to install

**A package**, from the [latest release](https://github.com/getkern/kern/releases/latest), for either architecture:

```sh
sudo apt install ./kern_*_amd64.deb
sudo dnf install ./kern-*.x86_64.rpm
```

**By hand**:

```sh
f=kern-x86_64-unknown-linux-musl.tar.gz
u=https://github.com/getkern/kern/releases/latest/download
curl -fsSL -O $u/$f -O $u/$f.sha256
sha256sum -c $f.sha256
tar xzf $f && install -Dm755 kern ~/.local/bin/kern
```

**From source**: `cargo install --git https://github.com/getkern/kern getkern --locked`

## macOS

```sh
brew install getkern/tap/kern
```

Without Homebrew, the Linux line works too. Homebrew may ask to trust the formula and to install Lima: answer `y`.

kern runs in a small Linux VM, made the first time: about 200 MB to download, and one and a half to two and a half
minutes on Apple silicon. After that, `kern` works as on Linux:

- **Files**: the VM sees your home folder, so `-v "$PWD:/w"` works. A folder outside it (`/tmp`, `/Volumes/...`) is refused.
- **Logs and files that are replaced while open**: keep them in a volume, `-v logs:/dir`. In a folder of your Mac
  (`-v ./dir:/dir`), when a file is replaced by another of the same name while a program has it open, and that program
  then empties the file it holds (`: > /dev/stdout`), macOS's folder sharing empties the new file, and the program gets
  "No such file or directory".
- **The Mac from a container**: `host.kern.internal`.
- **If the setup fails**, it says why and what to do; every step is in `~/.kern/install.log`.
- **Kern Sandbox for Python** runs on the Mac itself and finds this `kern`. The Node package is for Linux only for now.

### Which Macs

- **Apple silicon or Intel**, though only Apple silicon has been measured.
- **macOS 13.5 or newer.**
- **amd64 images on Apple silicon** need Rosetta: `softwareupdate --install-rosetta --agree-to-license`, then run the
  `curl` install line again.

## Windows

In **PowerShell**, not in a Command Prompt or a WSL shell:

```powershell
irm https://getkern.dev/install.ps1 | iex
```

For Windows 10 and 11. It sets up WSL2 (one reboot, if it was not there), a small Linux distro with kern inside, and
`kern.exe` on your PATH. For more than a few commands, work inside the distro, where kern is much faster:

```powershell
wsl -d kern
```

- **Keep projects and databases inside the distro** (`~/project`) or in a volume, not under `/mnt/c`: copying 2000 small
  files took 0.18 s inside and 17 s from `C:\`.
- **A file that needs `chmod 600`** (a private key, `.pgpass`) belongs inside the distro too: saving it from Windows
  resets its mode.
- **`--restart`** works while the distro is up, not after Windows restarts. `kern start <name>` runs the container again.
- **Windows programs do not start from inside the distro**: the installer turns that off, for safety.
- **Another distro**: `kern wsl list` shows which one kern uses, `kern wsl use Ubuntu` changes it.

## Update

```sh
kern self-update              # the newest release, its signature checked first
kern self-update --check      # only say whether there is one
kern self-update --rollback   # put back the previous one
```

Images, volumes and containers stay. If kern came from Homebrew, a package, pip, npm or cargo, that tool updates it, and
`self-update` tells you the command.

**On Windows, do not use an `install.ps1` you saved from 0.63.8 or earlier**: if one of its downloads fails, it can make
kern's distro again, empty, and the images, containers and volumes are lost. `kern self-update` never removes the distro,
whatever version you have. To keep a copy of everything first, in PowerShell (it stops your containers):

```powershell
wsl --terminate kern
wsl --export kern "$HOME\kern-backup.tar"
```

## Uninstall

```sh
kern uninstall          # shows what it would remove
kern uninstall --yes    # removes it
```

On a Mac it removes the VM and its images too, and on Windows the distro. For a Linux package: `sudo apt remove kern` or
`sudo dnf remove kern`.

If `kern` does not start, or is older than 0.63.5, on Linux and macOS:

```sh
curl -fsSL https://getkern.dev/uninstall.sh | sh             # shows what it would remove
curl -fsSL https://getkern.dev/uninstall.sh | sh -s -- --yes # removes it
```

On Windows, in PowerShell:

```powershell
irm https://getkern.dev/uninstall.ps1 | iex
```

## What the installer checks

- **The checksum, always.** The installer carries the SHA-256 of each file of its release, and refuses one that differs.
  For another `KERN_VERSION` it reads the `.sha256` published beside the file.
- **The signature, if `minisign` is installed.** It must come from one of kern's two keys and name the file, the
  architecture and the version. Without minisign, the installer says it did not check it.
- **`kern self-update`** on Linux and Windows always checks the signature, with the kern you have.
- **A mirror** (`KERN_RELEASE_URL` with `KERN_VERSION`) is trusted only through the signature, or the checksums the
  installer carries.

`kern.exe` has no Authenticode signature: it is signed with minisign, like every file of a release. To check one by hand,
with either key:

```sh
minisign -Vm kern-x86_64-unknown-linux-musl.tar.gz -P RWSuYG/qtD8AV5p5IzIqfRuCwh5eJlT7ed5+7lVKrgILE1qvIpPGv+Ej
minisign -Vm kern-x86_64-unknown-linux-musl.tar.gz -P RWRLQt2lFPXXsC0g2+1SPfSmOdjpxJ/f+t5DU+xPOaRNjElnisOR0Uo3
```

## Requirements and limitations

- A Linux kernel with unprivileged user namespaces and cgroup v2.
- `curl` and `tar` to pull images, `passt` for a container's network, and `uidmap` for images that switch to another user.
- A systemd user session, or root, for memory and process limits. Without one the container still runs and kern warns;
  `--require-limits` refuses to start instead.
- Sending a lot of data to a slow program on the same machine can pause for a moment. The data is always complete.
  `--network host` avoids it, but the container then shares your machine's network: use it only for code you trust.
- kern is not a microVM. For hostile code from many customers, use one: see the [threat model](../SECURITY.md).
