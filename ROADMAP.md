# Roadmap

Nothing here is a commitment or a date. Shipped work is in [CHANGELOG.md](CHANGELOG.md).

## In development

- **kern desktop**: a desktop app for kern. One-click install (on Windows it sets up the WSL
  distro), your boxes and stacks with their logs and ports, a tray icon, and `kern doctor`'s
  findings explained.
- **Live progress for `compose up` and `build`**: one line per service, redrawn in place (pull
  progress, the build step with its last output line, what a service is waiting for, elapsed time
  on a silent step), a summary of what failed and why at the end, and `--progress
  auto|tty|plain|json|quiet`, where `json` is the event stream the desktop app reads.
- **`kern attach` into a running process**: join the live terminal of a box started with `-it`
  (an agent's TUI, a shell), detach and leave it running. Today `attach` streams the output.
- **`kern build --build-context name=path`**: extra named contexts for `COPY --from=name`.
- **Running a coding agent inside a box**: a page on how, on Linux and macOS (secrets by name,
  egress to the hosts it needs, the work folder, re-joining it with `attach`).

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
6. **kern desktop with all of the above**, and kern on macOS in its own VM on Apple silicon,
   with sandboxes callable from the Mac.

- **VM tier**: a microVM boundary for hostile, multi-tenant code, as its own command
  ([SECURITY.md](SECURITY.md)). Developed alongside the list above.

## Under consideration

- **Desktop for computer use**: a virtual screen with Chromium, mouse, keyboard and screenshots,
  from Python, Node and MCP. For pages you trust; arbitrary browsing needs the VM tier.
- **Kubernetes pod**: kern runs in a privileged container today; next is the least privilege it
  needs.
- **Remote machines in kern desktop**: pick a machine from `~/.ssh/config` and see its boxes,
  sandboxes and GPUs. kern runs there as it runs here, called over plain SSH: no agent, no daemon,
  no open port.
