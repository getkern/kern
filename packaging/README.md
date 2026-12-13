# packaging

Host-integration files that are **not** part of the binary.

## Nothing in here ships in a release tarball

The release job tars one file:

```
# .github/workflows/release.yml
tar -C dist -czf "${name}.tar.gz" kern
```

A release tarball contains the `kern` binary and nothing else, and `cargo install` copies one file.
The `.deb` (`scripts/build-packages.sh`) is the one release file that carries a file from here, the
AppArmor profile; the Homebrew formula is filled in from its template at each release.
**Anything you add here has no delivery path until you give it one**: a user who installed from a
tarball has no checkout, so a message telling them to run `something packaging/whatever` fails with
"No such file".

## The three ways out, in the order to try them

1. **Embed it in the binary and emit it**, as `apparmor/kern` is: `include_str!` compiles it in, and
   `kern doctor --apparmor-profile` writes it to stdout. The shipped and emitted copies are the same
   bytes, and it works for every install method. Right for small text files a user installs.
2. **Add it to the release artifacts.** Right for anything too large to embed, or needed before the
   binary. Costs a change to `release.yml` and a second file to verify.
3. **Leave it here and reference it by URL**, for files only a contributor needs. Never for anything
   an end user is told to run.

## Contents

| | what | how it reaches a user |
|---|---|---|
| `apparmor/kern` | AppArmor profile granting `userns`, needed on Ubuntu 23.10+ | embedded, `kern doctor --apparmor-profile`; installed and loaded by the `.deb` |
| `homebrew/kern.rb.in` | the Homebrew formula template, macOS and Linux | filled in by `scripts/homebrew-formula.sh` for the tap `getkern/homebrew-tap` |

## `homebrew/kern.rb.in`: `brew install getkern/tap/kern`

On a Mac the formula installs Lima (`depends_on "lima"`), the release's stamped `install.sh` and a
`kern` command. The first `kern`, and the first after `brew upgrade`, runs that `install.sh`, which
creates kern's Lima VM and installs that version of kern in it; the Mac's `kern` command it writes
lives in `~/.kern/brew` (`KERN_INSTALL_DIR`), and nothing is added to `~/.zshrc`. On Linux the
formula installs the release's static binary as it is.

`scripts/homebrew-formula.sh vX.Y.Z DIR` fills in the version and the SHA-256 of the release's
stamped `install.sh` and of its two Linux tarballs, read from `DIR`; `scripts/sign-release.sh` runs it
on the files it has just checked and signed, and writes the result for the tap's `Formula/kern.rb`.
The VM gets the `install.sh` of that release, never `main`'s.
