# Roadmap

Nothing here is a commitment or a date. Shipped work is in [CHANGELOG.md](../CHANGELOG.md).

## Shipped in v0.61.0

- **`kern run` runs an image**, as `docker run` does, and keeps its box until `kern rm` unless
  `--rm`; a box's default network is a NAT of its own.
- **Docker's API beside Docker**: `kern compat docker enable` serves the Engine API and makes a `kern`
  docker context, changing nothing of Docker's; its answers carry Docker's fields.
- **`kern sandbox run`**: a sandbox from the shell, with the SDKs' posture.
- **`kern attach`**, **`kern build --build-context`**, and **HTTPS for the `.localhost` names**.
- **A Mac in full**: Kern Sandbox for Python and `kern-mcp` run on the Mac, the Mac's environment and file
  changes reach the boxes, and amd64 images run on Apple silicon with Rosetta. A page on
  [running a coding agent in a box](CLAUDE-CODE.md).

## In development

- **VM tier, the release after v0.61.0**: a microVM with its own kernel for hostile and
  multi-tenant code, where the machine has KVM, on x86_64 first and then arm64: `--isolation vm`
  for a box or a sandbox, a whole machine with `kern vm`, the same network policy applied from
  the host ([SECURITY.md](../SECURITY.md)). Where there is no KVM, the container with
  `--security-profile untrusted`.
- **kern desktop**: a desktop app for kern. One-click install (on Windows it sets up the WSL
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
6. **kern desktop with all of the above.**

Alongside:

- **Native on macOS**: kern's own VM on Apple's Virtualization.framework, with kern's own kernel,
  init and vsock in place of today's Lima VM.
- **The VM tier on Windows without WSL**: the same microVM on the Windows Hypervisor Platform.

## Under consideration

- **Desktop for computer use**: a virtual screen with Chromium, mouse, keyboard and screenshots,
  from Python, Node and MCP. For pages you trust; arbitrary browsing needs the VM tier.
- **Kubernetes pod**: kern runs in a privileged container today; next is the least privilege it
  needs.
- **Remote machines in kern desktop**: pick a machine from `~/.ssh/config` and see its boxes,
  sandboxes and GPUs, over plain SSH: no agent, no daemon, no open port.
