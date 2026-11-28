# Roadmap

Nothing here is a commitment or a date. Shipped work is in [CHANGELOG.md](../CHANGELOG.md).

## Next release: v0.61.0

Done and tested on Linux and on a Mac, in the branch
[`docker-shim_2026-11-20_1405`](https://github.com/getkern/kern/tree/docker-shim_2026-11-20_1405);
the release notes will be in [CHANGELOG.md](../CHANGELOG.md).

- **`kern run` runs an image**, as `docker run` does, and keeps its box until `kern rm` unless
  `--rm`; a box's default network is a NAT of its own.
- **Docker's API beside Docker**: `kern compat docker enable` makes a `kern` docker context when
  Docker is running and changes nothing of Docker's; `status --json`, `enable --with-cli` (Docker's
  own CLI where there is none), `kern image load --from-docker`, and a port Docker holds named.
- **kern's Docker API answers in Docker's shape**: `docker inspect`, `info` and image inspect carry
  Docker's fields with real values, and a network made through the API is a bridge with an address
  per container.
- **`kern attach` into a running process** started with `-it`, and **`kern build --build-context`**.
- **HTTPS for the `.localhost` names**, on a Mac too (`kern proxy trust`).
- **A Mac in full**: Kern Sandbox and `kern-mcp` run there, the Mac's environment reaches kern,
  file changes reach the boxes, amd64 images run on Apple silicon with Rosetta, and the Docker API
  is a socket on the Mac. A page on
  [running a coding agent in a box](https://github.com/getkern/kern/blob/docker-shim_2026-11-20_1405/docs/CLAUDE-CODE.md).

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
2. **kern as a Kubernetes container runtime (CRI)**: the kubelet talks to kern directly. Runtime
   classes for a box, a sandbox and the VM tier.
3. **Snapshot and restore**: checkpoint a running box and resume it, rootless, on the same host;
   with the VM tier, snapshot a VM.
4. **`kern kube up`**: a local cluster in a kern VM, using kern as its runtime.
5. **Local clusters from cluster tools**: their nodes run in a kern VM.
6. **kern desktop with all of the above.**

- **Native on macOS**: kern's own VM on Apple's Virtualization.framework, with kern's own kernel,
  init and vsock in place of today's Lima VM: started by the first command, the Mac's folders
  shared, containers and sandboxes reached from the Mac. Developed alongside the list above.
- **The VM tier on Windows without WSL**: the same microVM on the Windows Hypervisor Platform,
  for a Windows machine where WSL is not wanted or not allowed.

## Under consideration

- **Desktop for computer use**: a virtual screen with Chromium, mouse, keyboard and screenshots,
  from Python, Node and MCP. For pages you trust; arbitrary browsing needs the VM tier.
- **Kubernetes pod**: kern runs in a privileged container today; next is the least privilege it
  needs.
- **Remote machines in kern desktop**: pick a machine from `~/.ssh/config` and see its boxes,
  sandboxes and GPUs. kern runs there as it runs here, called over plain SSH: no agent, no daemon,
  no open port.
