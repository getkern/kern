# Contributing to kern

Thanks for considering a contribution. kern runs untrusted images as a sandbox, so the bar on the
sandbox and OCI paths is high, and the tests are the proof.

## Before you start

- **CLA required.** All contributions are under the [CLA](CLA.md), accepted on your first PR.
- Read [how kern is built](#how-kern-is-built). Match the surrounding code's idioms.

## How kern is built

One static binary and no daemon: a box is one short tree of processes.

1. **Namespaces**: `unshare` into new user, pid, mount, network, UTS, IPC and cgroup namespaces. The network is a NAT made by
   `pasta`; two are kept ready between boxes.
2. **Files**: the image is a read-only overlay layer, a private one takes the writes, then `pivot_root`.
3. **Devices, volumes, secrets**: a new `/dev`, and only what was named.
4. **Lockdown**: capabilities dropped, cgroup limits, seccomp, then `exec`.

`kern box <name> --plan` prints the exact steps for your command, from the code.

| crate | what is in it |
|---|---|
| `kern-cli` | the `kern` binary (published as `getkern`) |
| `kern-isolation` | namespaces, cgroups, mounts, seccomp |
| `kern-oci` | pulling images and unpacking layers |
| `kern-compose` | the compose parser |
| `kern-compat` | Docker's API on a socket |
| `kern-win` | `kern.exe`, which passes commands to kern in WSL2 |
| `kern-common` | shared types |

- **Mounts go through the `MountOps` trait**, so a test can compare the list of calls, and their order is checked by the
  compiler: making the root read-only too early does not build.
- **After `fork` and before `exec`** the code only calls `exit()`: an error cannot return across a fork.

## Build and test

```sh
cargo build
cargo test            # unit + integration + characterization (hardware tests skip with a reason)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

CI runs these on x86 and on a native aarch64 runner, plus `cargo-audit` and `cargo-deny`.
Hardware-dependent tests skip when the hardware is absent.

## Run `sh scripts/gate.sh`, not the commands by hand

It runs what CI runs, with CI's flags. `cargo clippy` without `RUSTFLAGS=-D warnings` exits 0 on a
tree that fails CI. `sh scripts/fast-check.sh` is the quicker check, sized to what your change
touches.

- **`git add` first.** Several gates read tracked files only, so a new file is invisible to them.
- **Run `rustup update stable` first.** CI uses the current stable, and a newer clippy has more
  lints, so an older local toolchain is the weaker gate.
- **Read a gate's exit code bare**, never through a pipe.

## Tests

- **Unit** tests go inline (`#[cfg(test)] mod tests`) next to the code.
- **Integration/CLI** tests go in `crates/<crate>/tests/`.
- **Anything touching the sandbox path** must keep the **characterization** assertion (the recorded
  mount/pivot sequence) green and, where behaviour changes, add or keep a **real-syscall** test
  (escape blocked, canary unreadable).
- **Security fixtures are synthetic, minimal and self-contained**: no private paths, no real-world
  exploit payloads. See `kern-oci`'s symlink-escape regression for the template.
- **See a new test fail before trusting it.** Break the fix on purpose and watch the test go red;
  confirm the break really broke the thing. Clear `__pycache__` (or use `python -B`) between runs.
- **One `XDG_RUNTIME_DIR` per worktree** for the compose and residue suites, or two builds share one
  registry:

  ```sh
  export XDG_RUNTIME_DIR=/run/user/$(id -u)/kern-$(basename "$PWD")
  mkdir -p "$XDG_RUNTIME_DIR" && chmod 700 "$XDG_RUNTIME_DIR"
  ```

- **Count kern's processes by `readlink /proc/<pid>/exe`**, not by `pgrep -f`, which matches your own
  shell.

## Measurements

- Check that the thing you timed actually happened: assert the exit status of every timed command.
- An A/B needs a null control (the same binary in both columns). Use `scripts/ab-measure.py`, which
  reports paired differences with an interval and requires the null control.
- A re-measured figure must change in every file that states it; `scripts/stale-numbers.py` checks the
  ones it knows.

## Code rules

- **Use `strip_prefix` / `strip_suffix` to remove a marker.** `trim_start_matches` and friends strip
  every repeat, so `0o0o755` would parse as mode 755. Refuse input you do not understand.
- **Progress goes through `progress!`, never `eprintln!`.** kern and the box's workload share one
  stderr, and a progress line must not land in a pipe, `kern logs` or an SDK caller's output. The
  macro writes only when stderr is a terminal:

  ```rust
  kern_common::progress!("-> resolving {image}");        // kern-cli, kern-oci
  crate::progress!("-> publishing {hp} -> box :{bp}");   // kern-isolation
  ```

- **A diagnostic starts with `kern: `** (errors, warnings, `kern: note:`), so the SDK can tell kern's
  voice from the workload's. `python3 scripts/progress-is-tty-gated.py` enforces both rules.
- **Insert new code after the whole unit above it** (doc comment, decorators, item), so it does not
  take over another item's doc or decorator.
- **Do not bump a caret dependency to a patch you just published.** `^0.2.12` already resolves
  0.2.13. Raise the floor only when you need something new, and push after the registry serves it.

## Changing a flag or config key

The CLI and config surface may change before 1.0, but not silently. This blocks merge, like tests:

- **Rename with the same meaning**: keep the old name as a deprecated alias that parses to the same
  `Command` field and prints one warning (`warning: --old is deprecated; use --new`). Keep it for at
  least 2 minor releases. Record it under **Deprecated** in the CHANGELOG, and under **Removed** when
  dropped.
- **Rename or repurpose with a different meaning**: do not alias it. Reject the old name with a
  `Usage` error that explains the difference and names the replacement. The `--memory-swap` rejection
  in `cli.rs` is the reference (`X is not supported (why); use Y`).
- A new flag lands with a parser test for its `Command` field; a rejection lands with a test for the
  `Usage` error (see `cpu_ram_flag_freeze`).

## Claims about a boundary

- Ship a tier, mode or guarantee only if the code can assign it on hardware someone can reach. A
  branch that can only grant less than it should may ship untested and say so; one that can grant
  more may not.
- When a defence is not a boundary, put the demonstration in the repo with the announcement
  (`pentest/pentest-gpu-claims.sh` is the example).
- Tie a claim to the code that prints it with a gate (`scripts/stale-numbers.py`), and see that gate
  fail once before trusting it.

## Before a tag: the acceptance matrix

`sh scripts/acceptance-matrix.sh <path-to-kern>` runs every compose lifecycle transition in both
network modes. It checks that the output agrees with the state, that a payload crosses with no
settling time, and that `down` leaves no process and no file behind. `--self-check` tests its own
assertions. Run it against the binary the tag will publish, not a local `cargo build --release`.

## Documentation

CI's `docs` step runs more gates than the four below (`docker-vocabulary.py`,
`readme-blocks-complete.py`, `registry-classified.py` and others); `sh scripts/fast-check.sh` and
`sh scripts/gate.sh` run them for you. The ones a documentation change trips most often:

```sh
python3 scripts/no-ai-slop.py                      # every tracked .md; exit 1 on a hit
LC_ALL=C.UTF-8 grep -rlP '\x{2014}' --include='*.md' .   # the em-dash: must print nothing
python3 scripts/md-links.py                        # relative links and anchors resolve
python3 scripts/stale-numbers.py
```

`no-ai-slop.py` refuses words such as `delve`, `leverage`, `seamless`, `robust`, `comprehensive`,
`utilize`, and sentence-opening `Furthermore`. It ignores code spans, link targets and fenced blocks.
Under `LC_ALL=C` the em-dash search returns zero whatever the file holds.

A published document keeps its address, because kern, PyPI and npm link to it. When you move one, leave its title and
a link to the new section at the old address, as [docs/MCP.md](../docs/MCP.md) does; `scripts/published-docs.py` checks it.

## Commits, PRs and the changelog

- Fill in the [PR template](PULL_REQUEST_TEMPLATE.md) checklist; it lists what CI runs.
- The commit message explains how a defect was found and why the fix has its shape.
- A CHANGELOG entry tells a user whether the version changes anything for them, in its first line,
  and stops there. Leave the diagnosis to the commit. Past about eight lines it is telling a story.
- A behaviour change leads with the symptom as a user sees it, and says how to keep the old
  behaviour.

## Reporting security issues

Do **not** open a public issue, see [SECURITY.md](../SECURITY.md).

## Scope reminder

kern grants a whole GPU and caps nothing on it, so there is no GPU cap to report against. A report
about the grant is in scope: which nodes a box gets, what it can learn about a card it was not given,
and whether CUDA can reach a card whose node is absent. See [SECURITY.md](../SECURITY.md) for what is
and is not a boundary today.
