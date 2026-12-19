# Roadmap

Nothing here is a commitment or a date. Shipped work is in [CHANGELOG.md](../CHANGELOG.md).

## Shipped recently

[CHANGELOG.md](../CHANGELOG.md) has every release. The latest:

- **v0.63.7**: **Kern Browser in one window**: `kern browser` opens an isolated browser and a chat,
  and you use the browser yourself or tell the AI you choose (Claude Code, a key, or a model on this
  computer) what to do, by voice or by text, on Linux, Windows and macOS.
- **v0.63.1**: installers that carry and check the release's digests, `.deb` and `.rpm` packages,
  `brew install getkern/tap/kern`, and `--restart` boxes that come back after a reboot.
- **v0.63.0**: **`kern browser`**, a browser for AI agents in a kern container with Chromium's own
  sandbox on, `--desktop` for a visible one in a web page, and `browser()` in kern sandbox 0.5.0 for
  Python and Node; **`--security-opt nested-userns`**; `kern push` and `kern save` keep each file's
  owner.
- **v0.62.0**: `kern compat opensandbox`, `kern port-forward`, `kern exec --isolate` and
  `--security-opt seccomp-deny-extra`.
- **v0.61.0**: `kern run` with a NAT of its own per box, `kern compat docker enable`, `kern sandbox
  run`, `kern attach`, and the Mac in full (the SDK and `kern-mcp` on the Mac, amd64 images with
  Rosetta). A page on [running a coding agent in a box](CLAUDE-CODE.md).

## In development

- **VM tier**: a microVM with its own kernel for hostile and multi-tenant code, where the machine
  has KVM, on x86_64 first and then arm64: `--isolation vm` for a box or a sandbox, a whole machine
  with `kern vm`, the same network policy applied from the host ([SECURITY.md](../SECURITY.md)).
  Where there is no KVM, the container with `--security-profile untrusted`.
- **A desktop app for kern.** One-click install (on Windows it sets up the WSL
  distro), your boxes and stacks with their logs and ports, a tray icon, and `kern doctor`'s
  findings explained.

## Planned

In this order:

1. **Kubernetes YAML**: `kern kube play`, `generate` and `scale`, with real replicas and one
   policy shared by boxes, sandboxes and pods.
2. **kern as a Kubernetes container runtime (CRI)**: the kubelet talks to kern directly, with
   runtime classes for a box, a sandbox and the VM tier.
3. **Snapshot and restore**: checkpoint a running box and resume it, rootless, on the same host;
   with the VM tier, snapshot a VM.
4. **`kern kube up`**: a local cluster in a kern VM, using kern as its runtime.
5. **Local clusters from cluster tools**: their nodes run in a kern VM.
6. **The desktop app, with all of the above.**

Alongside:

- **Native on macOS**: kern's own VM on Apple's Virtualization.framework, with kern's own kernel,
  init and vsock in place of today's Lima VM.
- **The VM tier on Windows without WSL**: the same microVM on the Windows Hypervisor Platform.

## Under consideration

- **Desktop for computer use**: a virtual screen with Chromium, mouse, keyboard and screenshots,
  from Python, Node and MCP. Part of it shipped in v0.63.0: `kern browser --desktop` runs Chromium
  on a virtual display shown in a web page, and the SDKs' `browser()` returns its DevTools URL for a
  CDP client to drive; in v0.63.7 Kern Browser's window lets the AI you choose see the page and act
  on it while you watch. Still to come: mouse, keyboard and screenshots as calls of their own, and
  MCP. For pages you trust; arbitrary browsing needs the VM tier.
- **Kubernetes pod**: kern runs in a privileged container today; next is the least privilege it
  needs.
- **Remote machines in the desktop app**: pick a machine from `~/.ssh/config` and see its boxes,
  sandboxes and GPUs, over plain SSH: no agent, no daemon, no open port.
