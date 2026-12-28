# Roadmap

Nothing here is a commitment or a date. Every release is in [CHANGELOG.md](../CHANGELOG.md).

## Shipped recently

- **v0.63.8**: published ports more than twice as fast, steadier uploads, and security fixes.
- **v0.63.7**: **Kern Browser in one window**, a sandbox for the web: you browse, or the AI you
  choose does it, by voice or by text, on Linux, Windows and macOS.
- **v0.63.1**: signed installers, `.deb` and `.rpm` packages, Homebrew, `--restart` boxes.
- **v0.63.0**: `kern browser` for AI agents over CDP, with a live view, and `browser()` in kern
  sandbox 0.5.0 for Python and Node.
- **v0.62.0**: `kern compat opensandbox`, `kern port-forward`, `kern exec --isolate`.

## In development

- **VM tier**: a microVM with its own kernel for hostile and multi-tenant code (`--isolation vm`,
  `kern vm`), where the machine has KVM ([SECURITY.md](../SECURITY.md)).
- **A desktop app** for your boxes and stacks, their logs and ports.

## Planned

1. **Kubernetes YAML**: `kern kube play`, `generate` and `scale`.
2. **kern as a Kubernetes container runtime (CRI)**, with runtime classes for a box, a sandbox and
   the VM tier.
3. **Snapshot and restore** of a running box, and with the VM tier of a VM.
4. **`kern kube up`**: a local cluster in a kern VM.

Alongside: kern's own VM on macOS (Virtualization.framework) and the VM tier on Windows without WSL.

## Under consideration

- **Computer use beyond the browser**: inside the browser it is done (Kern Browser: the AI clicks, types and reads screenshots); next, a whole desktop with any app, driven by mouse, keyboard and screenshot calls from the SDK and MCP.
- **kern in a Kubernetes pod** with the least privilege it needs.
- **Remote machines in the desktop app**, over plain SSH.
