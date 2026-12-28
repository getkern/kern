# Security

## Reporting a vulnerability

**Please do not open a public issue.** Use GitHub's "Report a vulnerability" on this repository, or write to
hello@getkern.dev. You will get an answer and a date for the disclosure. Security fixes land on `main`.

## kern or a microVM

kern isolates with the Linux kernel: a bug in the kernel that gives root is a way out, as for every container.

- **Use kern** for your own or semi-trusted code: CI, builds, development, the code your agent writes.
- **Use a microVM** (Firecracker, Kata) or gVisor for hostile code from strangers on a shared machine.

## What holds, and what does not

A **boundary** is held by the kernel, against the code in the box. A **limit by agreement** works for honest code, and hostile
code can get around it.

| boundary | how |
|---|---|
| Processes, files and mounts of the host, and other boxes | namespaces and `pivot_root`; the box cannot see them |
| Root in the box | without root, it is your own user on the host, nothing more |
| Dangerous system calls | a seccomp allowlist, always on |
| Capabilities | Docker's default set, no more; the SDKs' sandboxes and `--security-profile untrusted` have none |
| Devices | five harmless ones; others only by name |
| Memory and processes | cgroup limits, where your user has a cgroup: `--require-limits` refuses to start without |
| Services on the host's `127.0.0.1` | out of reach from the default network |
| A box without a network | `--network none`, and every SDK sandbox: loopback only |
| Images | every layer checked against its SHA-256, and unpacked without following links out |

| not a boundary | why |
|---|---|
| `--egress-allow` | it checks names. Over HTTPS, an allowed site on a shared CDN opens the other sites of that CDN ([details](docs/SANDBOX.md#network-rules)) |
| `workspace_max_bytes` | it measures and stops the box, so a little more can be written |
| A GPU | the code gets the whole card and the host's driver, with all its attack surface |
| `--network host`, `-v` without `:ro`, `--ssh` | they open the box, because you asked |
| Boxes of the same pod | they share the network and the user: one trust domain |
| Processes inside one box | they can read each other |

**The code of an agent** is two different risks. A bad package is stopped by the missing network and files. An agent that was
tricked runs what it was told to, and only one thing helps: **keep credentials out of the box**. kern refuses to mount the known
credential folders and does not pass your environment; `--egress-secret` gives a key to a site without showing it to the box.

## System calls

Allowlist by default: Docker's own, minus the **37 escape syscalls** kern always lists. A call outside the list answers
`ENOSYS`.

- 25 that answer `EPERM`: kexec, kernel modules, mount, `bpf`, `setns`, `unshare`, `pivot_root` and the like. With
  `--security-opt seccomp-deny=kill` or `--security-profile untrusted`, and in every SDK sandbox, they end the program instead
  (`escape_blocked`). `ptrace` is one of the 25 and is allowed by default, as under Docker, inside the box only.
- the 12 that return an error and never kill, because programs try them and go on. Twelve, in eight families: io_uring,
  `userfaultfd`, `perf_event_open`, the keyring, `syslog`, `open_by_handle_at`, `clone3`, `listns`.

Also refused, by argument: `clone` with new namespaces, `AF_VSOCK` and `AF_XDP` sockets, two raw-packet options, and pushing
input into your terminal. `KERN_SECCOMP=denylist` goes back to a wider list. `kern box <name> --image <ref> --show-config`
prints what is in force.

## Options that change the protection

| option | what it changes |
|---|---|
| `--security-profile untrusted` | tighter: no capabilities, read-only root, no new privileges, a refused call kills. Add `--network none` |
| `--security-opt no-new-privileges` | `sudo` and setuid programs gain nothing |
| `--landlock-rw <path>` | writes only there. It does not cover permissions, owners and times of files, nor a named pipe inside the path |
| `--apparmor <profile>` | adds a profile; refuses to start if it is not loaded |
| `--privileged` | looser: five more system calls (`mount`, `umount2`, `unshare`, `setns`, `pivot_root`) and every capability, inside the box's own user namespace. No host devices, no host kernel settings. Refused when kern runs as real root |
| `--security-opt nested-userns` | looser: lets a browser build its own sandbox. `kern browser` sets it |
| `--ssh` | an SSH server in the box that runs without the seccomp filter, as the box's root |
| `-p` | open on every interface unless you name an address |
| `kern exec` | without a cgroup kern can write, the command runs outside the box's limits, and kern warns |

`kern logs` prints what the program wrote, terminal codes included, as Docker does.

## Secrets and registries

- `--secret` puts a file in `/run/secrets`, in memory, `0400`. `NAME=value` on the command line is visible in `ps`: use a file, or
  `NAME=-` to read it from stdin.
- `--env-file` keeps values out of `ps`, not from other programs of your own user.
- Registry passwords are stored `0600`, never on a command line, and are sent only to that registry's own domain, over TLS.
- kern's folders are `0700`: only your user can enter.

## GPU

`--gpus` gives a whole card, never a part, and kern does not limit it. A granted card is NOT a boundary against malicious code in the box.
A card you did not name has no device there, but the box can work out how many the machine has, and the driver shows it the
process numbers of the others who use the same card. If two programs must not know of each other, give them different cards.

## Windows and macOS

- **Windows**: kern runs in a WSL2 distro of its own, as an ordinary user. Code that got out of a box would reach what that user
  reaches, your `C:` drive included. WSL distros are not isolated from each other.
- **macOS**: kern runs in a small Linux VM. Code that got out of a box would be in that VM, which can write in your home.

## Known escapes, tried on kern

20 published ones, each tried on kern:

| | result |
|---|---|
| runc: CVE-2019-5736, CVE-2024-21626 (Leaky Vessels), CVE-2016-9962, CVE-2019-16884, CVE-2019-19921, CVE-2023-27561 | not exposed |
| cgroup `release_agent`: CVE-2022-0492 | not exposed |
| copy out of a container: CVE-2018-15664, CVE-2019-14271 | not exposed |
| inherited capabilities: CVE-2022-24769, CVE-2022-29162 | not exposed |
| image layers and registry passwords: CVE-2022-23648, CVE-2020-15157 | not exposed |
| hidden text direction: CVE-2021-42574 | not exposed |
| BuildKit: CVE-2024-23651, CVE-2024-23652, CVE-2024-23653 | another builder; the same attacks are refused |
| a daemon's: CVE-2020-15257, CVE-2024-41110 | kern has no daemon |
| empty root password in Alpine: CVE-2019-5021 | no effect: root in the box is your user |

Bugs of the Linux kernel itself (Dirty Pipe, nf_tables and the next ones) are not in the table: only a kernel update fixes
them.

## Check it yourself

The suites in [pentest/](pentest/README.md) attack a real box and ask the kernel, not kern, whether it held:

```sh
cargo build --release
sh pentest/run-with-local-registry.sh ./target/release/kern pentest/pentest-ports.sh
```

Every release carries `kern.spdx.json`, the list of what is inside each file, signed as the binaries are. How to check a
signature: [INSTALL.md](docs/INSTALL.md#what-the-installer-checks).
