# packaging

Host-integration files that are **not** part of the binary.

## Nothing in here ships in a release

The release job tars one file:

```
# .github/workflows/release.yml
tar -C dist -czf "${name}.tar.gz" kern
```

A release tarball contains the `kern` binary and nothing else, and `cargo install` copies one file.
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
| `apparmor/kern` | AppArmor profile granting `userns`, needed on Ubuntu 23.10+ | embedded, `kern doctor --apparmor-profile` |
| `homebrew/kern.rb.in` | the Homebrew formula template for the Mac | filled in by `scripts/homebrew-formula.sh` for homebrew-core |

## `homebrew/kern.rb.in`: `brew install kern`

The formula installs a `kern` command and Lima (`depends_on "lima"`). The first `kern` creates kern's
Lima VM and installs that version of kern in it with the formula's copy of `install.sh`; after
`brew upgrade`, the next `kern` installs the new version there. The Mac's `kern` command lives in
`~/.kern/brew` (`KERN_INSTALL_DIR`), and nothing is added to `~/.zshrc`.

`scripts/homebrew-formula.sh vX.Y.Z` fills in the version and the SHA-256 of the tag's source
archive; the result is homebrew-core's `Formula/k/kern.rb`. The VM gets the `install.sh` of that tag,
never `main`'s, since homebrew-core refuses an install that fetches from a moving branch. Measured on
a Mac from nothing: the first `kern run --rm alpine echo` took 59 s including Lima and the VM, the
next `kern --version` 28 ms, an upgrade 1 s.
