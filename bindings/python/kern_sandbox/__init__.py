"""kern-sandbox: run LLM/agent-generated code in a fast, local, daemonless kernel sandbox.

    import kern_sandbox as kern

    # one-shot (a throwaway session under the hood)
    r = kern.run_code("import sys; print(sys.version)")
    print(r.stdout, r.success)

    # a session: FILE state persists across steps (a workspace on disk), processes are ephemeral
    with kern.Sandbox(setup="pip install pandas") as sbx:
        sbx.write_file("data.csv", csv_bytes)
        r = sbx.run_code("import pandas as pd; print(pd.read_csv('data.csv').shape)")
        png = sbx.read_file("out.png")

Design, the "middle way" (validated against a later pass):
  * FILE state persists between steps via a workspace DIRECTORY on the host, bind-mounted into each
    box. PROCESSES are ephemeral: every run_code()/run() spawns a FRESH box on that shared workspace.
    There is NO resident interpreter - in-memory REPL state (a `x=40` living in globals) does NOT
    survive between calls; write to disk if you need continuity. This keeps the cold-start/density
    win (100s of ephemeral boxes, not 100s of resident pythons) instead of chasing a cloud-session
    model kern isn't built for.
  * ONE class (`Sandbox`). `run_code(...)` at module level is literally a throwaway session
    (`with Sandbox() as s: return s.run_code(...)`), so there is a single, tested security code path -
    not two Sandbox-like surfaces that drift apart. (# DECISION, later pass-ratified.)
  * I/O is HOST-DIRECT: the workspace is a host dir and single-uid maps box-root to the host user, so
    files the box creates are host-owned - write_file/read_file are plain host filesystem I/O, no
    `kern cp`, no in-box shim. A non-root `user=` (or image `USER`) is a uid of kern's range instead:
    the workspace is shared with it through a POSIX ACL, and what it closes to the host on purpose is
    reached through a helper box (see `Sandbox.user`).

Threat model (honest): kern is a KERNEL-BOUNDARY sandbox for YOUR OWN or SEMI-TRUSTED code. seccomp
is a DENYLIST - suitable for semi-trusted agent code, NOT a hard boundary against deliberately hostile
multi-tenant code (for that: a microVM / gVisor). A deny-by-default seccomp allowlist ships opt-in:
pass security_profile="untrusted" (or KERN_SECCOMP=allowlist).
"""

from __future__ import annotations

import atexit
import base64
import contextlib
import errno
import functools
import hashlib
import ipaddress
import json
import os
import queue
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import warnings
from dataclasses import dataclass, field, replace as _dc_replace
from pathlib import Path
from typing import Callable, Literal, Mapping, Sequence

__all__ = [
    "Sandbox",
    "Kernel",
    "ExecutionResult",
    "Result",
    "SandboxFault",
    "FileInfo",
    "SandboxError",
    "MountRefused",
    "SandboxInfo",
    "Pty",
    "SandboxMetrics",
    "WatchEvent",
    "DirWatch",
    "run_code",
    "Browser",
    "browser",
]

__version__ = "0.5.2"

# DECISION: default image is a small Python base. Criterion "import pandas with no setup" needs a
# batteries-included image; for v1 we start from a PUBLIC image and let `setup=` bake deps, rather than
# building+hosting our own (later pass-ratified FLAG 4). Ship a datascience default when demand justifies.
_DEFAULT_IMAGE = "python:3.12-slim"

# WHAT THE DEFAULT IMAGE CONTAINS, as a fact ABOUT THE IMAGE and not about its name.
#
# This drives the node refusal below, and it lives here so that changing `_DEFAULT_IMAGE` forces a
# decision about it in the same edit. The batteries-included image this repo builds
# (`images/sandbox/Dockerfile`) ships node; `python:3.12-slim` does not, and a refusal that keyed on
# "is this the default image" would, the day the default changed, go on refusing a path that had
# started working. MEASURED on python:3.12-slim: python, sh and bash 5.2 are present, node is not.
_DEFAULT_IMAGE_HAS_NODE = False

# EVERY SANDBOX RUNS WITH NO-NEW-PRIVILEGES. A kern box follows docker and leaves it off unless asked,
# so that a setuid `sudo` in an image built for docker works; the code a sandbox runs is untrusted,
# and its volumes keep the setuid bit as docker binds do, so the SDK asks for it on every box.
#
# AND A DENIED SYSCALL KILLS. A kern box answers one with EPERM, as docker does, so software that
# probes a capability goes on; a sandbox wants the kill instead, because the kill is the verdict
# this binding reads as `escape_blocked` (code that tried to leave). The syscall never runs either way.
_SANDBOX_POSTURE = (
    # NO NETWORK UNLESS ASKED: a kern box gets a NAT by default, as docker's does; a sandbox does not.
    # `network=True` adds `--net`, and `egress_allow` its filtering proxy, both after this, so either
    # replaces it.
    "--network", "none",
    "--security-opt", "no-new-privileges",
    "--security-opt", "seccomp-deny=kill",
    # And an OOM ends the whole box, which is the verdict this binding reports as `oom`; a kern box
    # follows docker by default and kills only the process the kernel picks.
    "--oom-group",
    # And the memory cap is the whole budget: no swap. A kern box follows docker here too and gets
    # as much swap as memory, which would turn an `oom` into a box that crawls through swap first.
    "--memory-swap-max", "0",
)

_WORKSPACE = "/workspace"  # where the persistent workspace is mounted inside every box
#: What `kern exec` says when the box it was asked for is not running. Matched rather than inferred
#: from an exit code, because `exec` reports a MISSING BOX and a workload that exited non-zero through
#: the same status, and only the first of the two is something the binding can repair.
_RESIDENT_GONE = "no running box named"
# How kern words a mount it refuses because the source is, holds or sits in kern's own state. Read only
# from a box that NEVER STARTED, so it is kern's stderr and not the code's: see `MountRefused` below.
_KERN_STATE_REFUSAL = "kern's own state ("


def _workspace_usage(
    root: str,
    blind: "list[str] | None" = None,
    regranted: "list[str] | None" = None,
    biggest: "list | None" = None,
) -> int:
    """Bytes the workspace occupies ON DISK, or 0 when it cannot be read.

    `st_blocks * 512` and NOT `st_size`, because the question is "how much of the disk is gone" and
    the two disagree in both directions: a sparse file reports a size it does not occupy, and a
    1-byte file occupies a whole block. `st_blocks` is what `du` reports and what the disk filling up
    actually tracks.

    HARD LINKS AND REPEATED INODES ARE COUNTED ONCE. A box that hard-links one large file a thousand
    times occupies one file's worth of disk, and charging it a thousand times would refuse a session
    that is costing nothing.

    SYMLINKS ARE NOT FOLLOWED. The workspace is box-controlled: a symlink to `/usr` would otherwise
    make this walk the host's filesystem - unbounded work driven by untrusted input, which is a
    denial of service dressed as a measurement. `os.scandir` with `follow_symlinks=False` keeps the
    walk inside the directory tree, and the link itself is charged its own (tiny) blocks.

    CHURN IS BEST EFFORT, A DIRECTORY THAT IS CLOSED TO US IS NOT. A file deleted between `scandir`
    and `stat` is ordinary in a live workspace and is skipped. A directory this process cannot read is
    reported, because counting it as zero is how a cap is defeated for good: with the host uid owning
    the workspace, one call writes two gigabytes into `h/` and `chmod`s it to 0, and every later call
    then measures those bytes as nothing. Unreadable directories go into `blind` WHOLE (their entries
    uncounted here, so nothing is counted twice) when the caller passes a list, and when it passes
    none - a session with no box user to ask - the walk RAISES, so the caller refuses the call rather
    than admitting it on a number it could not take.

    BY DESCRIPTOR, like the file walk: each directory is opened `O_NOFOLLOW` relative to the one it
    was listed from. By path, a directory swapped for a symlink after its parent's `lstat` sent this
    walk onto the host's filesystem - unbounded work driven by untrusted input, which is the denial
    of service the `follow_symlinks=False` was there to prevent and did not.
    """
    total = 0
    seen: set = set()
    unreadable: "list[str]" = []
    # The biggest REGULAR file, for a caller that wants to re-check the one entry most likely to be
    # growing without walking the tree again. Free here: the walk already has every `st`.
    top: "list[tuple[str, int]]" = []
    # And every directory's FINGERPRINT: mtime, size and link count, all three from the one `stat` the
    # probe already pays for. A write does not change any of them; CREATING or removing an entry moves
    # the mtime, and on the filesystems that grow a directory it moves the size too.
    #
    # ⛔ THREE FIELDS, AND WHAT EACH ONE ACTUALLY CATCHES IS MEASURED, not assumed. A later pass
    # round pointed out that an earlier version of this comment claimed more than the fields deliver,
    # so they were measured on ext4 here:
    #
    #   mtime  moves on EVERY create and unlink - but `lazytime` defers the visible timestamp, and a
    #          coarse filesystem (FAT, some network mounts, 1-2 second ticks) leaves two creates inside
    #          one tick indistinguishable.
    #   size   moves only when the directory needs another block: one file in a directory with room
    #          left it at 4096, three hundred took it to 12288. It catches a BURST, not one file.
    #   nlink  moves only for a SUBDIRECTORY (2 to 3), never for a regular file.
    #
    # So the three together are strictly better than the timestamp alone and they do NOT close the
    # coarse-mtime case: a single file created in a directory with room, on a mount whose timestamp is
    # deferred or coarse, moves none of them. The full walk is the backstop for that, and it is no
    # weaker than what came before the probe existed.
    dirs: "dict[str, tuple[int, int, int]]" = {}
    try:
        base_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError as e:
        if e.errno not in _DENIED_ERRNOS:
            return total
        if _regrant_dir_at(root, inside=root):
            # Ours, and closed to us from inside the box: the bits are back, so open it once more.
            if regranted is not None:
                regranted.append(root)
            try:
                base_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            except OSError as e2:
                if blind is None:
                    raise SandboxError(
                        f"the workspace root {root} cannot be read by this process and reopening it "
                        f"after restoring its owner bits still failed: {e2}"
                    ) from e2
                blind.append(root)
                return total
        elif blind is None:
            raise SandboxError(
                f"the workspace root {root} cannot be read by this process and its owner bits could "
                f"not be restored (not ours, or no /proc to reach the pinned descriptor), so nothing "
                f"under it can be measured: {e}"
            ) from e
        else:
            blind.append(root)
            return total
    # (path, parent descriptor) to open and list, or (None, fd) to close - see `_walk`, same shape.
    stack: "list[tuple[str | None, int]]" = [(root, -1)]
    try:
        while stack:
            current, parent_fd = stack.pop()
            if current is None:
                os.close(parent_fd)
                continue
            if parent_fd < 0:
                fd = base_fd
            else:
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                name = os.path.basename(current)
                try:
                    fd = os.open(name, flags, dir_fd=parent_fd)
                except OSError as e:
                    if e.errno not in _DENIED_ERRNOS:
                        if e.errno not in _WALK_GONE:
                            raise
                        continue
                    fd = -1
                    if _regrant_dir_at(name, parent_fd, inside=root):
                        if regranted is not None:
                            regranted.append(current)
                        try:
                            fd = os.open(name, flags, dir_fd=parent_fd)
                        except OSError:
                            fd = -1
                    if fd < 0:
                        unreadable.append(current)
                        continue
            keep_open = False
            try:
                stats: "list" = []
                closed = False
                for attempt in (0, 1):
                    stats, closed = [], False
                    try:
                        with os.scandir(fd) as it:
                            for entry in it:
                                try:
                                    stats.append((entry.name, entry.stat(follow_symlinks=False)))
                                except PermissionError:
                                    closed = True  # listable, not searchable
                                    break
                                except OSError:
                                    continue
                    except PermissionError:
                        closed, stats = True, []
                    except OSError as e:
                        if e.errno not in _WALK_GONE:
                            raise
                        stats = []
                    # ONE retry, and only once the mode has actually changed: this cannot loop.
                    if not closed or attempt or not _regrant_own_dir(fd, root):
                        break
                    if regranted is not None:
                        regranted.append(current)
                if closed:
                    unreadable.append(current)
                    continue
                if biggest is not None:
                    try:
                        dst = os.fstat(fd)
                        dirs[current] = (dst.st_mtime_ns, dst.st_size, dst.st_nlink)
                    except OSError:
                        pass  # it raced us; the next full walk takes it
                subdirs = []
                for name, st in stats:
                    if stat.S_ISDIR(st.st_mode):  # from the lstat already taken: no second syscall
                        subdirs.append(os.path.join(current, name))
                    # One charge per inode, on every file type, so a hard-linked tree is not
                    # multiplied and a directory's own blocks are still counted.
                    key = (st.st_dev, st.st_ino)
                    if key in seen:
                        continue
                    seen.add(key)
                    chunk = getattr(st, "st_blocks", 0) * 512
                    total += chunk
                    if biggest is not None and stat.S_ISREG(st.st_mode):
                        # The K biggest, kept in descending order. The sort only runs for a file that
                        # QUALIFIES, so a tree of equal-sized files pays for it exactly K times.
                        if len(top) < _CAP_WATCH_K:
                            top.append((os.path.join(current, name), chunk))
                            top.sort(key=lambda t: -t[1])
                        elif chunk > top[-1][1]:
                            top[-1] = (os.path.join(current, name), chunk)
                            top.sort(key=lambda t: -t[1])
                if subdirs:
                    if fd != base_fd:
                        stack.append((None, fd))
                        keep_open = True
                    stack.extend((d, fd) for d in subdirs)
            finally:
                if not keep_open and fd != base_fd:
                    os.close(fd)
    finally:
        for current, fd in stack:
            if current is None and fd != base_fd:
                os.close(fd)
        os.close(base_fd)
    if biggest is not None:
        biggest[:] = [top, dirs]
    if unreadable:
        if blind is None:
            raise SandboxError(
                f"the workspace cannot be measured: {len(unreadable)} directory(ies) under "
                f"{root} cannot be read by this process and the owner bits could not be restored "
                f"(not ours, or no /proc to reach the pinned descriptor), and counting them as "
                f"empty would let a cap's worth of bytes sit where the walk does not look "
                # The LOWEST name, not `unreadable[0]`: the walk appends in readdir order, so the
                # example used to change with the filesystem and the same workspace raised two
                # different strings. The count beside it was already stable.
                f"(first: {_quote_untrusted(min(unreadable))})"
            )
        blind.extend(unreadable)
    return total


# -- `user=`: an account of the image, and what it takes for the workspace to stay shared -----------
#
# WHY THE WORKSPACE NEEDS ANYTHING AT ALL. Box root writes as this process (the single-uid map), so a
# root box and the host agree on who owns every file. A NON-ROOT box user is a uid of kern's subordinate
# range on disk: `node` (1000) in the box is 100999 on this host, measured. The workspace is 0700 and
# ours, so that uid cannot enter it, and what it creates there is not ours to read or delete.
#
# A POSIX ACL closes both directions without moving anything: a named entry for the box user's host uid
# on the workspace, and a DEFAULT ACL naming both uids, so each file either side creates inherits an
# entry for the other. Measured: the box writes files and directories, `umask 077` included, and this
# process reads and deletes them. What an ACL cannot do is outrank an explicit mode. A file created
# 0600 or a directory created 0700 (`mkstemp`, `mkdtemp`) narrows the mask, and then only the box user
# can reach it. For those this binding asks the box user itself, the owner, in a box of the same image
# (see `Sandbox._helper_argv`), and it only does so after the host was refused.

#: A `user=` value: `<user>[:<group>]`, each a name or a number. No leading `-`, so the value can never
#: read as a flag on the argv it lands on, and no character an account name does not use.
_USER_SPEC_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?")


def _validate_user(spec: object) -> str:
    if not isinstance(spec, str) or not _USER_SPEC_RE.fullmatch(spec):
        raise SandboxError(
            f"user must be '<user>' or '<user>:<group>', each a name or a number of the image's own "
            f"accounts (e.g. user='node' or user='1000:1000'), got {spec!r}"
        )
    return spec


def _is_root_user(spec: "str | None") -> bool:
    """Whether ``spec`` runs the box as box root: no spec at all, or a user half of ``0`` or ``root``."""
    return not spec or spec.split(":", 1)[0] in ("0", "root")


def _image_user(image: str) -> "str | None":
    """The ``USER`` the image declares, read from kern's config sidecar, or None when it declares none.

    None also when the sidecar cannot be read, which leaves a session exactly as it was before this
    existed. The sidecar is the file kern itself starts the box from, so the two cannot disagree about
    the image's user."""
    try:
        path = _kern_image_file(image, ".image")
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read(1 << 20)
    except OSError:
        return None
    for line in text.splitlines():
        key, _, value = line.partition("\t")
        if key == "user":
            return value or None
    return None


# POSIX ACLs as the kernel stores them in the `system.posix_acl_*` xattrs (`posix_acl_xattr.h`): a
# little-endian u32 version 2, then one `{u16 tag, u16 perm, u32 id}` per entry, ordered by tag and,
# within the named tags, by id. Written here rather than through `setfacl` so the Python binding needs
# nothing on the host but the kernel; the Node binding has no xattr call and uses `setfacl`.
_ACL_ACCESS = "system.posix_acl_access"
_ACL_DEFAULT = "system.posix_acl_default"
_ACL_USER_OBJ, _ACL_USER, _ACL_GROUP_OBJ, _ACL_GROUP, _ACL_MASK, _ACL_OTHER = 1, 2, 4, 8, 16, 32
_ACL_NO_ID = 0xFFFFFFFF


def _acl_decode(blob: bytes) -> "list[tuple[int, int, int]] | None":
    if len(blob) < 4 or (len(blob) - 4) % 8 or struct.unpack_from("<I", blob)[0] != 2:
        return None
    return [struct.unpack_from("<HHI", blob, off) for off in range(4, len(blob), 8)]


def _acl_encode(entries: "list[tuple[int, int, int]]") -> bytes:
    def order(e: "tuple[int, int, int]") -> "tuple[int, int]":
        return (e[0], e[2] if e[0] in (_ACL_USER, _ACL_GROUP) else 0)

    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in sorted(entries, key=order))


def _acl_of_mode(mode: int) -> "list[tuple[int, int, int]]":
    """The three entries a file with no ACL has: its mode bits."""
    return [
        (_ACL_USER_OBJ, (mode >> 6) & 7, _ACL_NO_ID),
        (_ACL_GROUP_OBJ, (mode >> 3) & 7, _ACL_NO_ID),
        (_ACL_OTHER, mode & 7, _ACL_NO_ID),
    ]


def _acl_with_user(entries: "list[tuple[int, int, int]]", uid: int, perm: int) -> "list[tuple[int, int, int]]":
    """``entries`` with a named entry for ``uid`` at ``perm`` (replacing one already there) and the mask
    recomputed as the union of the group class, which is what ``setfacl -m`` does."""
    out = [e for e in entries if e[0] != _ACL_MASK and not (e[0] == _ACL_USER and e[2] == uid)]
    out.append((_ACL_USER, perm, uid))
    mask = 0
    for tag, bits, _ in out:
        if tag in (_ACL_USER, _ACL_GROUP_OBJ, _ACL_GROUP):
            mask |= bits
    out.append((_ACL_MASK, mask, _ACL_NO_ID))
    return out




def _acl_read(target: str, name: str) -> "list[tuple[int, int, int]] | None":
    try:
        return _acl_decode(os.getxattr(target, name))
    except OSError as e:
        if e.errno == errno.ENODATA:
            return None
        raise


def _acl_grant_fd(fd: int, box_uid: int, own_uid: int) -> None:
    """Give ``box_uid`` (the host uid the box user writes as) ``rwX`` on the inode ``fd`` holds, and for
    a directory a default ACL naming both uids, so whatever either side creates inside stays reachable
    by the other.

    THROUGH THE DESCRIPTOR, NEVER A PATH. The workspace can be written by a box while this runs (a
    resident box of an earlier session), and a path is resolved again at every call: a component
    swapped for a symlink between the listing and the `setxattr` would put the entry on a HOST file
    the link names, granting a uid of the range access to it. ``fd`` is an ``O_PATH | O_NOFOLLOW``
    descriptor and ``/proc/self/fd/<fd>`` resolves to exactly that inode, whatever the path says now.

    Only on what this process owns and is not a symlink: the box user's own files are its to reach, a
    symlink has no ACL of its own, and an ACL can only be set by the owner. The entry is the OWNER's
    bits, which is what box root gets on this file in a root session: a file its owner made read-only
    stays read-only to the box user too. Existing named entries are kept, so a workspace shared by two
    sessions with different users serves both. The default ACL's
    owner, group and other entries are SET (rwx, none, none), as the Node binding's ``setfacl -m``
    sets them: a default ACL makes the box's umask irrelevant, and group or other entries there would
    publish what a ``umask 077`` workload meant to keep."""
    st = os.fstat(fd)
    if stat.S_ISLNK(st.st_mode) or st.st_uid != own_uid:
        return
    target = f"/proc/self/fd/{fd}"
    is_dir = stat.S_ISDIR(st.st_mode)
    perm = (st.st_mode >> 6) & 7
    access = _acl_read(target, _ACL_ACCESS) or _acl_of_mode(st.st_mode)
    os.setxattr(target, _ACL_ACCESS, _acl_encode(_acl_with_user(access, box_uid, perm)))
    if is_dir:
        named = [e for e in (_acl_read(target, _ACL_DEFAULT) or []) if e[0] in (_ACL_USER, _ACL_GROUP)]
        default = named + [
            (_ACL_USER_OBJ, 7, _ACL_NO_ID),
            (_ACL_GROUP_OBJ, 0, _ACL_NO_ID),
            (_ACL_OTHER, 0, _ACL_NO_ID),
        ]
        for uid in (own_uid, box_uid):
            default = _acl_with_user(default, uid, 7)
        os.setxattr(target, _ACL_DEFAULT, _acl_encode(default))


def _acl_grant(path: str, box_uid: int, own_uid: int) -> None:
    """:func:`_acl_grant_fd` on ``path``, which must be one this process controls (the workspace root):
    only its final component is opened ``O_NOFOLLOW``."""
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _acl_grant_fd(fd, box_uid, own_uid)
    finally:
        os.close(fd)


def _acl_grant_tree(root: str, box_uid: int, own_uid: int) -> "tuple[int, str]":
    """:func:`_acl_grant_fd` on ``root`` and on everything under it this process owns, walked by
    DESCRIPTOR (``os.fwalk``, each entry opened ``O_PATH | O_NOFOLLOW`` relative to its parent's fd),
    so no entry is reached through a path the box could have redirected. A directory this process
    cannot read is the box user's own, which it can already reach. ONE FILESYSTEM: a mount inside the
    workspace is not descended into, so a broad ``workspace=`` cannot hand entries out across it.

    Returns how many entries belong to a THIRD uid, neither this process nor ``box_uid``, and one of
    them: an earlier session's different account. Neither side can give those an entry (only their
    owner can), so the caller says so rather than let them fail in the box.

    A DIRECTORY THIS PROCESS CANNOT ENTER IS SKIPPED, ON BOTH PATHS, AND THAT IS ONE DECISION RATHER
    THAN TWO. `os.fwalk` has no `onerror`, so a subtree it could not open simply disappeared from the
    walk, while the per-entry open of a directory this process can list but not search raised
    `PermissionError` and failed the whole call - the same condition, silence in one place and a
    refusal in the other. It is the box user's own either way, which is what the docstring above
    says, so both skip it."""
    _acl_grant(root, box_uid, own_uid)
    device = os.stat(root, follow_symlinks=False).st_dev
    foreign, example = 0, ""

    def not_ours(e: OSError) -> None:
        """A subtree `fwalk` could not open. EACCES/EPERM is the box user's own directory; anything
        else is this caller's to see, because a grant silently not made shows up as a box that
        cannot read its own workspace."""
        if e.errno not in (errno.EACCES, errno.EPERM, errno.ENOENT):
            raise e

    for dirpath, dirnames, filenames, dirfd in os.fwalk(
        root, follow_symlinks=False, onerror=not_ours
    ):
        for name in [*dirnames, *filenames]:
            try:
                fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
            except FileNotFoundError:
                continue  # removed between the listing and the grant: nothing left to grant
            except PermissionError:
                continue  # the box user's own, which it can already reach
            try:
                st = os.fstat(fd)
                if stat.S_ISLNK(st.st_mode):
                    continue
                if st.st_dev != device:
                    if name in dirnames:
                        dirnames.remove(name)  # another filesystem: neither granted nor descended
                    continue
                if st.st_uid not in (own_uid, box_uid):
                    foreign += 1
                    example = example or os.path.relpath(os.path.join(dirpath, name), root)
                    continue
                _acl_grant_fd(fd, box_uid, own_uid)
            finally:
                os.close(fd)
    return foreign, example


#: The helper box's scripts (see `Sandbox._helper_argv`), run by `sh -c SCRIPT sh ARGS...` as the box
#: user with the workspace at `/w`. Each takes PATH COMPONENTS, never a path string, and refuses a
#: symlink in any of them: the same rule `_open_nofollow` applies on the host, so the fallback cannot
#: reach what the direct path would refuse. Exit 40 is a symlink, 41 not a regular file, 42 a directory
#: that could not be made, 43 not a directory.
# `$1` is a byte limit ("" for none) and the rest are the components.
_HELPER_READ = (
    'l=$1; shift; p=/w; for c in "$@"; do p="$p/$c"; if [ -L "$p" ]; then exit 40; fi; done; '
    '[ -f "$p" ] || exit 41; if [ -n "$l" ]; then exec head -c "$l" -- "$p"; fi; exec cat -- "$p"'
)
# The data goes into a file `mktemp` creates (O_EXCL, a name nobody can predict, so nothing can be
# planted there first), opened up to 0664 so the host keeps its entry through the mask, and then
# replaces the target by `mv`, which renames and never follows the old name.
_HELPER_WRITE = (
    'p=/w; n=$#; i=0; for c in "$@"; do i=$((i+1)); p="$p/$c"; '
    'if [ -L "$p" ]; then exit 40; fi; '
    'if [ "$i" -lt "$n" ]; then [ -d "$p" ] || mkdir -- "$p" || exit 42; fi; done; '
    'if [ -e "$p" ] && [ ! -f "$p" ]; then exit 41; fi; '
    't=$(mktemp "${p%/*}/.kern-write-XXXXXX") || exit 42; '
    'chmod 664 "$t" && cat > "$t" && mv -f -- "$t" "$p"'
)
# One record per entry under the given subtrees (relative to /w): `<raw mode hex> <size> <mtime>\n<path>\0`.
# The stat line has no newline in it and comes first, so a name with a newline still parses.
_HELPER_LIST = (
    'cd /w || exit 1; find "$@" -exec sh -c '
    '\'for f; do stat -c "%f %s %Y" -- "$f" && printf "%s\\0" "$f"; done\' sh {} +'
)
_HELPER_DU = 'cd /w || exit 1; du -sk -- "$@"'
_HELPER_ISDIR = 'p=/w; for c in "$@"; do p="$p/$c"; if [ -L "$p" ]; then exit 40; fi; done; [ -d "$p" ] || exit 43'
# The account owns what it closed, so it can always open it up first; `chmod` refuses on what is not
# its own, which is the host's and goes in the host's `rmtree`.
_HELPER_CLEAN = (
    'chmod -R u+rwX -- /w/* /w/.[!.]* /w/..?* 2>/dev/null; rm -rf -- /w/* /w/.[!.]* /w/..?*'
)
#: What the scripts need in the image, said by the refusal that cannot run them. Node says the same.
_HELPER_TOOLS = (
    "The image needs a POSIX shell with cat, head, find, stat, du, tar, mktemp, chmod, mv, mkdir and "
    "rm (coreutils or busybox)"
)
_HELPER_TAR = 'cd /w || exit 1; exec tar -cf - "$@"'
_HELPER_UNTAR = "exec tar -x -o -f - -C /w"


def _helper_subtree(rel: str) -> str:
    """A workspace-relative path as a helper script argument: under `./`, so a name can never read as
    an option, and `.` for the workspace itself."""
    return "./" + rel if rel and rel != "." else "."


def _under_deps(rel: str) -> bool:
    """Whether a workspace-relative path is inside a `.deps` directory, at any depth: the rule the host
    walk applies by not descending there, for paths that came from the helper instead."""
    return _DEPS_DIR in rel.split("/")[:-1]


def _parse_helper_list(raw: bytes) -> "list[tuple[str, int, int, int]]":
    """``(path relative to /w, st_mode, size, mtime_s)`` per record of :data:`_HELPER_LIST`."""
    out = []
    for rec in raw.split(b"\0"):
        head, sep, name = rec.partition(b"\n")
        fields = head.split()
        if not sep or len(fields) != 3:
            continue
        try:
            mode, size, mtime = int(fields[0], 16), int(fields[1]), int(fields[2])
        except ValueError:
            continue
        path = os.fsdecode(name)
        path = path[2:] if path.startswith("./") else path
        if path and path != ".":
            out.append((path, mode, size, mtime))
    return out



def _anonymise_member(info: "object") -> "object":
    """Strip the OWNERSHIP of a snapshot member: uid/gid 0 and no account names.

    `restore` never applies ownership - it writes as the caller, whoever that is - so the fields are
    not read back on either side, and what they do carry is the HOST's account layout: measured, a
    Python-written archive listed `alex/alex` on every member read from the host while the members
    read through the helper box (which normalises them) listed `0/0`, so one archive had two
    conventions in it. The name of an account on the machine that took the snapshot means nothing on
    the machine that restores it, and a uid number means less: the Node binding has always written
    `0/0`, so this is also the end of a difference between the two.

    The MODE is deliberately kept - `restore` does read it, masked to the owner's bits."""
    info.uid = info.gid = 0  # type: ignore[attr-defined]
    info.uname = info.gname = ""  # type: ignore[attr-defined]
    return info


def _dir_tarinfo(tf: "object", arcname: str, st: os.stat_result) -> "object":
    """The TarInfo ``tarfile.gettarinfo`` fills for a DIRECTORY, from an ``fstat`` already taken on its
    open descriptor: the same fields, so a snapshot archived by descriptor has the members one archived
    by path had. Directories are the only non-regular member a snapshot writes (see `_snapshot_add`)."""
    import tarfile

    info = tf.tarinfo()  # type: ignore[attr-defined]
    info.name, info.mode = arcname, st.st_mode
    info.size, info.mtime, info.type = 0, st.st_mtime, tarfile.DIRTYPE
    return _anonymise_member(info)

_DEPS_DIR = ".deps"  # pip --target dir inside the workspace (added to PYTHONPATH for run_code)

# WHAT A SNAPSHOT'S `.deps` WAS BUILT FOR, as the archive's FIRST member. `setup=` installs into `.deps`
# with the session image's own pip, so a compiled package there is bound to that image's Python, libc
# and CPU. MEASURED: `orjson` installed by `setup=` in a python 3.12 glibc image, snapshotted, restored
# into `python:3.10-alpine`, then `import orjson` -> `ModuleNotFoundError: No module named
# 'orjson.orjson'`, with nothing pointing at the snapshot or at the image it came from. The record lets
# `restore` say where the packages were built, at the moment they arrive.
#
# NOT A RESERVED NAME in the workspace: reserving one would let a box hide a file from snapshots and
# listings by giving it that name, which is the invitation `_is_ours` stopped accepting. It is
# recognised only as the FIRST member and only with its key, so a user's own file of the same name is
# a later member and is restored like any other, and an archive with no record (an older snapshot, a
# `tar` made by hand) restores exactly as before.
_SNAPSHOT_RECORD = ".kern-snapshot.json"
_SNAPSHOT_RECORD_KEY = "kern_snapshot"
_SNAPSHOT_RECORD_MAX = 4096


def _host_machine() -> str:
    """The CPU architecture a box on this host runs, as `uname -m` spells it: boxes are native."""
    return os.uname().machine


_SNAPSHOT_FIELD = re.compile(r"[\x21-\x7e]{1,256}")


def _snapshot_record(raw: bytes) -> "dict | None":
    """The provenance record in ``raw``, or None when it is not one. ONE RULE, spelled the same in both
    bindings, because an archive restored by the other one must be read the same way: strict UTF-8 JSON
    (no BOM, no UTF-16), an object whose key is the INTEGER 1 (``true`` is not 1), and ``image`` and
    ``machine`` as 1 to 256 printable ASCII characters. The last is what an image reference and a
    `uname -m` are; it also keeps a crafted archive from putting escape sequences or a lone surrogate
    into the warning `restore` prints, which made this binding's restore raise outright."""
    import json as _json

    try:
        parsed = _json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    # The NUMBER 1, as JSON has it: `1`, `1.0` and `1e0` are one value to Node's parser, so they are one
    # value here too. `true` is not a number, though Python would compare it equal to 1.
    key = parsed.get(_SNAPSHOT_RECORD_KEY)
    if isinstance(key, bool) or not isinstance(key, (int, float)) or key != 1:
        return None
    for field_name in ("image", "machine"):
        value = parsed.get(field_name)
        if not isinstance(value, str) or not _SNAPSHOT_FIELD.fullmatch(value):
            return None
    return parsed


def _snapshot_origin_note(record: "dict | None", image: str, machine: str, has_deps: bool) -> "str | None":
    """The warning `restore` gives for a snapshot whose `.deps` were built elsewhere, or None.

    Compared on the image REFERENCE, normalised the way kern keys its cache (`alpine` is
    `alpine:latest`), and on the CPU. A tag that moved between the two hosts is not seen: kern keeps no
    content digest for a pulled image, so there is nothing local to compare, and the note does not
    claim otherwise."""
    if not has_deps or not isinstance(record, dict):
        return None
    was_image = record.get("image")
    was_machine = record.get("machine")
    if not isinstance(was_image, str) or not isinstance(was_machine, str):
        return None
    if _sanitize_ref(was_image) == _sanitize_ref(image) and was_machine == machine:
        return None
    return (
        f"restore: this snapshot's .deps were installed in image {was_image!r} on {was_machine!r}, and "
        f"this sandbox runs {image!r} on {machine!r}. A compiled package in .deps (a C or Rust "
        f"extension) is built for one Python, libc and CPU, and fails to import on another - as "
        f"ModuleNotFoundError or ImportError naming the package, not the snapshot. Run the install "
        f"again in this sandbox (setup=) to rebuild them for its image."
    )

# The errors that mean "this name is not a directory any more", which is ordinary churn in a
# workspace a box is writing to: the entry went, or it was replaced by something that is not a
# directory (a symlink, which is refused by `O_NOFOLLOW` as ENOTDIR on current kernels, or a file).
# EVERYTHING ELSE IS RAISED. Running out of descriptors or memory, or a failing disk, used to read as
# churn too, and a walk that loses a subtree to that reports a workspace smaller than it is.
_WALK_GONE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)
# "there, and closed to this process": the only refusal a directory of OUR OWN can answer with, and
# the one a box can produce from inside its workspace with a single `os.chmod(d, 0)`.
_DENIED_ERRNOS = (errno.EACCES, errno.EPERM)
# What this process needs on a directory to walk it: read (list the names) and search (stat them).
_OWN_DIR_BITS = stat.S_IRUSR | stat.S_IXUSR


def _pinned_within(fd: int, inside: str) -> bool:
    """Whether the inode `fd` pins really lies under `inside`, asked of the DESCRIPTOR.

    WHY: three of the repair's callers pass a plain PATH, where `O_NOFOLLOW` guards only the LAST
    component - the usage walk is by path throughout, and two walks fall back to the root path after a
    descent has already failed. A box that swaps an intermediate component for a symlink in that
    window sends the pin somewhere else, and an adversarial pass of the first fix showed the `chmod`
    could then land on a directory of this user's OUTSIDE the workspace. It is not an escalation (the
    bits are ones this user could already set on a file it already owns), but the comment above
    claimed the change stays inside the workspace tree, and this is what makes that true rather than
    nearly true. `/proc/self/fd/<n>` reads back the path of the PINNED INODE, so the answer is about
    the inode and not about the name it was opened under.
    """
    try:
        real = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return False
    root = inside.rstrip("/")
    return real == root or real.startswith(root + "/")


def _regrant_own_dir(fd: int, inside: "str | None" = None) -> bool:
    """Put owner read+search back on the directory `fd` refers to, IF THIS PROCESS OWNS IT.

    WHY IT EXISTS. `os.makedirs("hid"); os.chmod("hid", 0)` is two lines inside a box, and before this
    every host-side walk answered them with a raw `PermissionError` raised out of the REPORTING path:
    it destroyed the result of the call that had already run, and every later call on the session
    failed the same way until someone fixed the mode by hand. The workspace is kern's own reporting
    surface and the host user owns the directories in it, so that refusal is self-inflicted and
    repairable without asking anything of anyone.

    IT ALSO CLOSES A COOPERATIVE-CAP BYPASS that `_workspace_usage` documents in full: write two
    gigabytes into `h/`, `chmod` it to 0, and every later measurement reads those bytes as nothing.
    With the bits restored the bytes are counted again.

    OWNERSHIP IS THE WHOLE GUARD, AND IT IS READ FROM THE DESCRIPTOR, never from a path. `fstat` on
    the descriptor the caller already opened `O_NOFOLLOW` names one inode for the whole check, so a
    directory swapped for a symlink between the test and the change cannot redirect the `chmod` onto
    a host file. A directory owned by SOMEONE ELSE - the `user=` session, where the box user is a uid
    of the subordinate range and not ours - is left exactly as it is and handled by the helper box,
    which is the only thing that can read it.

    Returns True ONLY when the mode actually changed, so a caller may retry exactly once and can
    never loop on a refusal the mode does not explain (an immutable attribute, a MAC policy, a
    read-only mount).
    """
    try:
        st = os.fstat(fd)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid != os.geteuid():
        return False
    if inside is not None and not _pinned_within(fd, inside):
        return False
    want = (st.st_mode & 0o7777) | _OWN_DIR_BITS
    if want == st.st_mode & 0o7777:
        return False  # the bits are already there, so the mode is not what refused
    try:
        os.fchmod(fd, want)
        return True
    except OSError:
        pass
    # TWO BRANCHES, AND WHICH ONE RUNS IS THE LIBC'S CHOICE, measured on seven host shapes:
    #
    #   * on GLIBC an `O_PATH` descriptor refuses `fchmod` with EBADF, so the `chmod` below does the
    #     work - `/proc/self/fd/<n>` resolves to the inode that descriptor PINS, so the change still
    #     cannot be redirected by renaming or symlinking the name it was opened under;
    #   * on MUSL `fchmod` SUCCEEDS on an `O_PATH` descriptor, because musl's own implementation falls
    #     back to `/proc/self/fd` internally. Measured on alpine, x86_64 AND aarch64 - which is the
    #     release's own target - against glibc 2.39/2.41 on Ubuntu 24.04, Debian and the VPS.
    #
    # So both paths end in the same syscall on the same pinned inode, and neither is dead code: each
    # libc exercises exactly one of them, which is also why a test on one of them covers only half.
    # Without `/proc` at all there is no second way, and the caller falls back to the helper box.
    try:
        os.chmod(f"/proc/self/fd/{fd}", want)
        return True
    except OSError:
        return False


def _regrant_dir_at(name: str, dir_fd: "int | None" = None, inside: "str | None" = None) -> bool:
    """`_regrant_own_dir` for a directory that refused the OPEN itself: pin the inode first.

    `O_PATH` needs no permission on the file it opens - only search on the path to it, which the
    caller already holds through `dir_fd` - so it succeeds on the mode-0 directory that just refused
    `O_RDONLY`. `O_NOFOLLOW` keeps a symlink planted under that name from being the thing opened, and
    `dir_fd=None` lets the same spelling serve an absolute root.
    """
    try:
        pfd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError:
        return False
    try:
        return _regrant_own_dir(pfd, inside)
    finally:
        os.close(pfd)


def _warn_regranted(names: "list[str]") -> None:
    """One line when a walk had to put mode bits back, because it changed BOX-VISIBLE state."""
    if names:
        warnings.warn(
            f"restored owner read+search on {len(names)} workspace directory(ies) that the box had "
            f"closed to this process, so the listing and any size cap stay measurable "
            f"(first: {_quote_untrusted(names[0])})",
            RuntimeWarning,
            stacklevel=3,
        )

# -- the standard library's bytecode, compiled once per image and mounted READ-ONLY ------------------
#
# WHY THIS EXISTS, measured. `python:3.12-slim` ships its standard library as 567 `.py` files and no
# `.pyc`, and a box mounts its root read-only, so EVERY box recompiles from source what it imports and
# throws the result away. `import json,re` costs 45.5 ms on an i7-14700KF and 172.0 ms on a 4-vCPU
# Contabo VPS, against 13.1 ms for a box that runs `/bin/true` there: most of a call is a compiler
# running, not a sandbox starting. `encodings.aliases`, which every interpreter imports before it runs
# anything, is 9.9 ms of that on the VPS by itself.
#
# One box compiles the stdlib once per image into a host directory, and every later box mounts that
# directory READ-ONLY with `PYTHONPYCACHEPREFIX` pointing at it. Measured over 7 alternated pairs:
# `import json,re` goes 45.50 -> 19.68 ms on the desktop.
#
# READ-ONLY IS NOT A PRECAUTION, IT IS THE WHOLE DESIGN. A writable shared bytecode cache is remote
# code execution across calls: `python:3.12-slim`'s `.pyc` are timestamp-validated, so a cell can
# rewrite `json/__init__.pyc` with a payload, re-paste the legitimate header (magic, mtime, size), and
# the NEXT cell that imports json executes it. That attack was demonstrated on this project before this
# cache existed. Here the mount is `:ro`, verified: a cell's `write_bytes` on a cached `.pyc` comes back
# `OSError` 30, EROFS.
#
# A CACHE FROM THE WRONG IMAGE IS SAFE, and this is the property the key rests on rather than a hope.
# CPython validates every `.pyc` against the source's mtime and size before using it, so bytecode that
# does not belong to the interpreter reading it is IGNORED, not executed. Verified by building the cache
# from `python:3.12-slim` and mounting it into `python:3.11-slim`: the box reported 3.11.16 and computed
# correct answers. The failure mode of a stale or mismatched cache is therefore "as slow as before",
# never "runs the wrong code".
_PYC_MOUNT = "/kern-pyc"  # where the cache is mounted inside a box, read-only
# `workers=1` because `compileall` with more than one worker uses multiprocessing, which needs a
# temporary directory, and a box with a read-only root and no tmpfs has none: MEASURED, it dies with
# `FileNotFoundError: No usable temporary directory found`. Serial costs 1.2 s on the desktop, and it
# runs in a background thread where nothing waits for it. `quiet=2` keeps a file that will not compile
# from writing to stderr: bytecode is an optimisation and a failure here is not the caller's problem.
#
# EVERY IMPORT ROOT, NOT JUST THE STDLIB, and the first version compiled only
# `sysconfig.get_paths()['stdlib']`. That is enough on `python:3.12-slim`, where `purelib` happens to
# be a SUBDIRECTORY of stdlib and `compile_dir` recurses into it, and wrong everywhere else: MEASURED
# on `debian:13-slim` with python3 from apt, stdlib is `/usr/lib/python3.13` while purelib is
# `/usr/local/lib/python3.13/dist-packages`, and `sys.path` holds five separate roots. Since
# `PYTHONPYCACHEPREFIX` REPLACES the in-tree `__pycache__` rather than adding to it, a root left out of
# the cache has its shipped bytecode made invisible and is recompiled in every box - the feature would
# slow down exactly the images that carry preinstalled packages. Nested roots are dropped so a
# directory is not walked twice.
#
# CHECKED_HASH, NOT THE DEFAULT TIMESTAMP, and this is a correctness property rather than a taste.
# A timestamp-validated `.pyc` is accepted when the source's mtime and size match what the header
# records, and images built reproducibly (BuildKit `rewrite-timestamp`, apko, Nix, distroless) pin
# mtimes by construction. MEASURED: two images, same CPython 3.12, one stdlib file edited to a
# different value of the SAME LENGTH with the mtime preserved - with timestamp validation the box ran
# the OLD code, with CHECKED_HASH it ran the new one. The failure mode was a security patch that was
# installed and then not executed. Hashing the source on every import costs nothing measurable here
# (15.26 ms against 15.30 for `import json,re`, 7 alternated pairs), and it is what makes the cache key
# a performance hint rather than a correctness dependency. UNCHECKED_HASH would be the opposite error:
# bytecode that never invalidates at all.
#
# `force=True`, and it is NOT belt and braces. MEASURED on the VPS: 39 of 1097 cached files came out
# with TIMESTAMP validation anyway, and they are exactly the modules this very command imports -
# `compileall`, `encodings`, `importlib`, `functools`, `collections`. Importing them writes their
# bytecode to the prefix through the ordinary import machinery, which uses the default mode, BEFORE
# `compile_dir` runs; `compile_dir` then finds them up to date and skips them. So the one guarantee
# this cache rests on was missing from `encodings/aliases`, which is 9.9 ms of interpreter startup on
# that host. Recompiling everything costs a fraction of a second on a tree that is fresh anyway.
_PYC_BUILD_CODE = (
    "import compileall,os,py_compile,sys,sysconfig;"
    "r={p for p in sys.path if p and os.path.isdir(p)};"
    "r|={v for v in (sysconfig.get_paths().get(k) for k in "
    "('stdlib','platstdlib','purelib','platlib')) if v and os.path.isdir(v)};"
    "r={p for p in r if not any(p!=q and p.startswith(q.rstrip('/')+'/') for q in r)};"
    "sys.exit(0 if all([compileall.compile_dir(p,quiet=2,workers=1,force=True,"
    "invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH) for p in sorted(r)]) else 1)"
)
# A ceiling on what one image may publish. The stdlib is ~20 MiB and an image with large packages is
# more, so this is not a tight bound - it exists so a hostile image cannot fill the host's disk from
# the one box that exists to make things faster.
_PYC_MAX_BYTES = 512 * 1024 * 1024
# How many image caches to keep, least-recently-ADOPTED evicted first. Eight is not a measurement: it
# is "more images than a session mixes, fewer than a disk notices" at ~20 MiB each. A cache is
# reproducible from its image, so evicting one costs time and nothing else.
_PYC_KEEP = 8
# A build killed by a SIGKILL leaves its private `.tmp-` tree behind forever: nothing in the happy path
# removes it, because the happy path is the one that did not run. Swept after a day, which is long
# enough that a build still running is never the thing being deleted.
_PYC_DEBRIS_MAX_AGE_S = 24 * 60 * 60
# The two name fragments that mark a directory as NOT a cache: one being written, one being deleted.
_PYC_DEBRIS_MARKS = (".tmp-", ".trash-", ".lock")
# One build per (process, destination), so ten sessions opened at once on one image start one compile
# and not ten. A MAP OF THREADS rather than a set of names: a second caller gets the thread of the
# build already in flight, which is what lets a test `join()` the real thing instead of polling for a
# directory. A poll would race the build, and in the Node binding it raced the test's own teardown.
_PYC_BUILDS: "dict[str, threading.Thread]" = {}
# True once this process has swept, so adopting a cache in a hundred sessions costs one scan. Under
# `_PYC_LOCK`, because two sessions opened from two threads would otherwise both start one.
_PYC_SWEPT = False
#: Images already reported as having no cache, so the warning is printed once each.
_PYC_REPORTED: "set[str]" = set()
#: Named in the warning so the two limits a build can hit are both visible to the reader.
_PYC_BUILD_TIMEOUT_HINT = "the session timeout"
_PYC_LOCK = threading.Lock()


def _pyc_root() -> str:
    """The host directory holding one bytecode cache per image.

    `$XDG_CACHE_HOME` when set, else `~/.cache`, which is where a cache belongs on a Linux host: it is
    reproducible from the image, so a user clearing it loses time and nothing else.
    """
    return os.path.join(_cache_home(), "kern-sandbox", "pyc")


def _cache_home() -> str:
    """`$XDG_CACHE_HOME`, or the default. ONE spelling, because two things read it now: this package's
    bytecode cache and kern's own image cache, which the identity check below compares against."""
    return os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")


def _host_tmp() -> "str | None":
    """Where this package makes the directories a box mounts; ``None`` is the system temp directory.

    ON macOS kern runs in a Linux VM that mounts the user's home and nothing else, and the system temp
    directory is ``/var/folders/...``, outside it. Every workspace this package made there did not exist
    in the VM, so kern refused its mount and EVERY call failed: MEASURED on a Mac mini with this package
    from PyPI, ``run_code("print(6*7)")`` exit 1, "source /private/var/folders/.../kern-ws-... does not
    exist and kern could not create it". Under the user's cache directory, which is inside the home, the
    same path exists on both sides. ONE place decides it, so a workspace, a fork and an env file cannot
    land on different sides of that boundary."""
    if sys.platform != "darwin":
        return None
    base = os.path.join(_cache_home(), "kern-sandbox", "tmp")
    os.makedirs(base, mode=0o700, exist_ok=True)
    return base


# kern's own defaults, from `kern-oci/src/pull.rs`. Copied rather than derived because they cross a
# process boundary: if kern ever changes them, two references that kern considers one image would get
# two cache directories here, which costs disk and never correctness.
_OCI_DEFAULT_REGISTRY = "registry-1.docker.io"
_OCI_DEFAULT_TAG = "latest"


def _oci_split_tag(image: str) -> "tuple[str, str] | None":
    """`(name, tag)` iff the reference ends in an explicit tag. Mirrors `split_tag` in kern-oci.

    A trailing `:x` is a tag only when `x` has no `/`, or `localhost:5000/img` would read its PORT as a
    tag. A digest (`img@sha256:<hex>`) splits at that same colon and so counts as explicit, which is
    what a caller wants: a digest pins harder than a tag and must never have `:latest` bolted on.
    """
    name, sep, tag = image.rpartition(":")
    if sep and "/" not in tag and name:
        return name, tag
    return None


def _oci_canonical_ref(image: str) -> str:
    """One canonical string per image, so one cache directory per image.

    WHY THIS EXISTS. `python:3.12-slim`, `docker.io/library/python:3.12-slim` and
    `index.docker.io/python:3.12-slim` are the same image to kern and were three cache directories
    here, because the key was the raw string the caller typed. Three compiles and three copies of the
    same 16 MiB.

    A FAITHFUL PORT OF `parse_ref` in `kern-oci/src/pull.rs`, rule for rule, because the two must agree
    about what "the same image" means:

    * a digest pin splits at `@` FIRST, since `rpartition(':')` would otherwise tear `sha256:<hex>` in
      half; the digest wins over any tag, so a trailing `:tag` on the name is dropped;
    * the first path segment is a REGISTRY only if it looks like a host (contains a dot or a colon, or
      is exactly `localhost`), otherwise `user/img` is a Docker Hub repository, not a host;
    * `docker.io` and `index.docker.io` are aliases for `registry-1.docker.io`, which is where Docker
      Hub's API actually is;
    * on Docker Hub a single-segment repository gets `library/`, and ONLY there: `ghcr.io/alpine`
      means what it says.

    Worst case for a reference this function cannot parse is that it returns the input unchanged and
    two spellings get two directories: disk, never correctness, because the bytecode itself is
    validated against its source by hash.
    """
    if not image:
        return image
    name, sep, digest = image.partition("@")
    if sep and name and digest:
        base = _oci_split_tag(name)
        name, reference = (base[0] if base else name), digest
    else:
        split = _oci_split_tag(image)
        name, reference = split if split else (image, _OCI_DEFAULT_TAG)
    host, sep, rest = name.partition("/")
    if sep and ("." in host or ":" in host or host == "localhost"):
        registry, repo = host, rest
    else:
        registry, repo = _OCI_DEFAULT_REGISTRY, name
    if registry in ("docker.io", "index.docker.io"):
        registry = _OCI_DEFAULT_REGISTRY
    if registry == _OCI_DEFAULT_REGISTRY and "/" not in repo:
        repo = f"library/{repo}"
    return f"{registry}/{repo}:{reference}"


#: The file, inside a published cache, naming the image kern had when the cache was built.
_PYC_SOURCE_ID = ".kern-source-id"


# How much of kern's config and layer files the cache identity reads: all of any real one.
_PYC_ID_READ_MAX = 1 << 20


def _pyc_source_id(image: str) -> str:
    """What kern's own image cache holds for `image`, as a short string, or "" if it cannot be read.

    WHY A CACHE NEEDS ONE. The cache is keyed on the CANONICAL REFERENCE, which is a NAME, and a tag
    is mutable: `python:3.12-slim` can point at a new manifest tomorrow. `CHECKED_HASH` means the old
    bytecode is never EXECUTED - CPython rejects it and compiles from source - so this is not a
    correctness hole. It is a cache that stops helping and never says so: it keeps one of the eight
    slots, every box pays the compile again, and nothing rebuilds it because a cache "exists".

    WHAT IDENTITY IS CHEAP ENOUGH. Adoption happens on every `__enter__` and must not start a box, so
    asking the IMAGE is out. kern writes a config sidecar and a completion sentinel per image in its
    own cache, and re-pulling a moved tag rewrites them: their bytes are a local read of a few hundred
    bytes, and they change exactly when the image does.

    "" MEANS "CANNOT TELL", AND THAT IS TREATED AS "UNCHANGED". A caller with a moved `$XDG_CACHE_HOME`,
    a pruned image or a kern that names its files differently must not have the cache rebuilt on every
    session; an identity that cannot be computed leaves behaviour exactly as it was before this check.
    """
    try:
        # THE SAME RESOLUTION `_pyc_root` USES, through the same function, so a caller who moves
        # `$XDG_CACHE_HOME` moves both the bytecode cache and the identity it is checked against.
        h = hashlib.sha256()
        # THE CONFIG, which changes when ENTRYPOINT/ENV/WORKDIR/USER do.
        # THE WHOLE CONFIG, to a bound no config reaches: the first 4096 bytes were read, and kern's
        # configs run to 10 KB on this host, so an ENV, a WORKDIR or a USER changed past that point
        # kept the old cache. The test that appends one byte said so.
        with open(_kern_image_file(image, ".image"), "rb") as fh:
            h.update(fh.read(_PYC_ID_READ_MAX))
        # THE SENTINEL'S STAMP, NOT ITS BYTES. `.ok` holds the REFERENCE, so its contents are the tag
        # and never move when the tag does: hashing them missed the commonest case there is, a rebuilt
        # rootfs under an unchanged config. Its mtime and length are what kern ITSELF uses to decide
        # that an image's content changed (`dir_size_cached` keys its cached total on exactly this
        # pair), because a re-pull rewrites the sentinel last. Using the same stamp means this cache is
        # invalidated by the same event kern already treats as "this image is not what it was".
        st = os.stat(_kern_image_file(image, ".ok"))
        h.update(f"{st.st_mtime_ns}:{st.st_size}".encode())
        # AND THE LAYER MANIFEST FOR A BUILT IMAGE, which names its layers by content. A pulled image
        # has no such file, and its absence is part of the identity too: an image that stops being
        # layered is not the same image.
        try:
            with open(_kern_image_file(image, ".layers"), "rb") as fh:
                h.update(fh.read(_PYC_ID_READ_MAX))
        except OSError:
            h.update(b"\0no-layers")
        return h.hexdigest()[:32]
    except OSError:
        return ""


#: Vectors DUMPED from `sanitize_ref` in kern-cli, not derived from reading it, and asserted in the
#: tests: this function names files kern wrote, so the two must agree about the name or the identity
#: check below silently finds nothing and never invalidates anything.
_SANITIZE_VECTORS = (
    ("python:3.12-slim", "python_3_12-slim-7d2794a436662d45"),
    ("python", "python_latest-9e0094521a5d04a4"),
    ("alpine:3.19", "alpine_3_19-441817d3f5f11093"),
    ("docker.io/library/python:3.12-slim", "docker_io_library_python_3_12-slim-75b604835a32490a"),
    ("index.docker.io/python:3.12-slim", "index_docker_io_python_3_12-slim-7eaa793ab37b8560"),
    ("ghcr.io/owner/img:v1", "ghcr_io_owner_img_v1-774c4c7639e8355e"),
    ("localhost:5000/x:1", "localhost_5000_x_1-03406c180a22063b"),
    ("python@sha256:abcdef0123456789", "python_sha256_abcdef0123456789-f77941d5fa12216c"),
    ("a.b/c_d-e:f.g", "a_b_c_d-e_f_g-479120b609c12cc0"),
    ("UPPER/Case:Tag", "UPPER_Case_Tag-543eaf57172e6242"),
    ("x:latest", "x_latest-e9f897124d940074"),
    ("registry-1.docker.io/library/alpine:3.19", "registry-1_docker_io_library_alpine_3_19-49727cc13d78066f"),
    ("my_img", "my_img_latest-68dbbb774ad018b0"),
    ("a/b/c:d", "a_b_c_d-dcc54f31688d5fa5"),
    ("1.2.3.4:5000/p/q:r", "1_2_3_4_5000_p_q_r-f872df9eeecd4beb"),
)


def _fnv1a(s: str) -> int:
    """FNV-1a 64-bit, kern's own, used ONLY to make a cache key collision-free."""
    h = 0xCBF29CE484222325
    for b in s.encode("utf-8"):
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def _kern_image_file(image: str, suffix: str) -> str:
    """One of the files kern keeps next to an image in ITS cache (`.image` config, `.ok` sentinel,
    `.layers` manifest): the one place this package spells where they are, through `_cache_home`, so a
    moved `$XDG_CACHE_HOME` moves every reader at once."""
    return os.path.join(_cache_home(), "kern", "images", _sanitize_ref(image) + suffix)


def _sanitize_ref(image: str) -> str:
    """The directory name kern gives an image in its own cache. A PORT, verified against the original.

    kern normalises the reference (so `alpine` and `alpine:latest` are one key), maps everything
    outside `[A-Za-z0-9_-]` to `_`, and appends a short hash of the FULL reference so two references
    that differ only in a mapped character cannot collide.

    This is not used to build a path kern will read: it is used to FIND the files kern wrote, so the
    cache can notice that a mutable tag now points somewhere else.
    """
    # The implied tag, the way kern's `normalize_ref` adds it: `alpine` and `alpine:latest` are ONE
    # key. A digest reference already pins harder than a tag and is left alone, which is what
    # `_oci_split_tag` reports by splitting at the digest's own colon.
    ref = image if _oci_split_tag(image) else f"{image}:latest"
    out = "".join(c if (c.isascii() and (c.isalnum() or c in "_-")) else "_" for c in ref)
    return f"{out}-{_fnv1a(ref):016x}"


# THE IMAGE IS FETCHED BEFORE THE FIRST BOX, ON ITS OWN BUDGET. Without this the first box of a session
# pulled it, inside that call's deadline: measured on a Jetson with the 145 MB MCP image, the first
# `run_code` of a fresh cache answered `startup_failed` at the 30 s default ("kern was still setting it
# up"), the second finished the download in 18 s and only the third ran the cell (5.6 s). A deadline is
# for the CODE. 900 s is the most a download may take (145 MB at 160 KB/s); a refused connection fails
# in 10 ms, measured.
_IMAGE_FETCH_BUDGET_S = 900.0
# One lock per image, so two callers in one process (an MCP server's start-up fetch and its first
# session) wait for ONE download instead of starting two.
_IMAGE_FETCH_LOCKS: "dict[str, threading.Lock]" = {}
_IMAGE_FETCH_GUARD = threading.Lock()


def _image_is_cached(image: str) -> bool:
    """True when kern has finished storing `image` as THIS kern stores it: its `.ok` sentinel, which kern
    writes last, and its `.setuid` mark.

    ⛔ THE MARK TOO. kern re-extracts, with a download, an entry an older kern stored without its
    setuid bits, and it does so where the image is next used. Here that is a box start, inside a call's
    deadline: MEASURED 2026-11-14 with `ghcr.io/getkern/kern-sandbox:0.2.44` cached in October, the
    first `kernel()` cell died as a timeout at 30 s and the next took 17.7 s, both downloading the image
    again. Without the mark this is not cached, so the fetch below runs `kern pull`, which does the
    re-extraction there, under the fetch's own budget; on an entry with nothing to re-extract it returns
    at once.

    A local stat, no box and no network. "Cannot tell" (a moved cache, a kern that names its files
    differently) reads as NOT cached, which costs one `kern pull` that finds the image and returns: 1 ms,
    measured, with or without a network."""
    try:
        return os.path.exists(_kern_image_file(image, ".ok")) and os.path.exists(
            _kern_image_file(image, ".setuid")
        )
    except Exception:  # noqa: BLE001 - "never raises" is the contract `_fetch_image` states
        return False


def _fetch_image(kern_bin: str, image: str) -> None:
    """Make sure kern has `image` before any box needs it. Best effort, never raises.

    A pull that FAILS changes nothing: the box that follows pulls again and reports the failure in its
    own words, exactly as before this existed, so an offline host, a private image without a login or a
    typo in the name gets the message it always got."""
    with _IMAGE_FETCH_GUARD:
        lock = _IMAGE_FETCH_LOCKS.setdefault(image, threading.Lock())
    with lock:
        if _image_is_cached(image):
            return
        try:
            # ALL THREE STREAMS CLOSED: on an MCP server stdin and stdout ARE the protocol, and a failure
            # here is reported by the box that follows. `run(timeout=)` kills the pull at the budget,
            # which `_run_capped` would not: it checks its deadline only when the child writes.
            subprocess.run(
                [kern_bin, "pull", image], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=_IMAGE_FETCH_BUDGET_S, check=False,
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            pass


def _pyc_dir_for(image: str) -> str:
    """Where this image's cache lives. Keyed on the image REFERENCE, hashed for a filesystem-safe name.

    The reference, not a content digest, and the honest reason is that kern exposes no digest a caller
    can read cheaply: `kern inspect` prints for a human, and resolving one would cost a box start on
    every session. The key therefore identifies a NAME, and a moved tag yields a cache whose bytecode
    no longer validates - which CPython handles by recompiling, as verified above. The cost of the
    imperfect key is a slow call, not a wrong one.
    """
    # THE FULL DIGEST, not a truncation. 64 bits is almost certainly enough against an accident and the
    # key is no longer load-bearing for correctness (see CHECKED_HASH above), but the saving was 48
    # characters of path and the cost of being wrong is two images sharing a cache directory.
    key = hashlib.sha256(
        _oci_canonical_ref(image).encode("utf-8", "surrogateescape")
    ).hexdigest()
    return os.path.join(_pyc_root(), key)


def _pyc_source_matches(dest: str, image: str) -> bool:
    """Is this cache still the one this image would produce? If not, DISCARD it so a build can replace it.

    A tag is mutable, so a cache keyed on the name can outlive the image it was built from. Nothing
    wrong is ever executed (`CHECKED_HASH` makes CPython reject the stale bytecode and compile from
    source), but the cache stops helping and nothing rebuilds it, because a cache "exists": it holds
    one of the eight slots and every box pays the compile again, for good.

    DISCARDED AND NOT JUST REFUSED, because `os.rename` onto a NON-EMPTY directory is `ENOTEMPTY`: a
    stale tree left in place would block its own replacement forever. Discarding renames it out of the
    way first, which is the same atomic move the sweep uses, so no session ever mounts a half-deleted
    tree.

    UNKNOWN COUNTS AS UNCHANGED. A cache written before this check existed has no identity file, and a
    host whose image kern has pruned cannot produce one: both answer "" and both keep the cache. The
    check can only ever fire on two identities that are both known and different.
    """
    try:
        with open(os.path.join(dest, _PYC_SOURCE_ID), encoding="utf-8") as fh:
            stored = fh.read(128).strip()
    except OSError:
        return True  # built before this check, or unreadable: leave it exactly as it was
    current = _pyc_source_id(image)
    if not stored or not current or stored == current:
        return True
    _pyc_discard(dest)
    return False


def _pyc_has_content(dest: str) -> bool:
    """Is there a cache at `dest`, as opposed to a directory named like one?

    AN EMPTY DIRECTORY IS NOT AN ABSENT ONE, and the difference was a hole that silences the whole
    feature. Measured: a sweep in another process discards a tree this session has mounted, kern then
    RECREATES the missing `-v` source as an empty directory, and from then on every session adopts that
    empty directory, mounts it, finds no bytecode and compiles from source - permanently, silently, with
    nothing to rebuild it because a cache "exists". The `.pyc` count in the box went to zero and stayed
    there.

    Treating empty as absent repairs it instead: the adoption is refused, a build starts, and
    `os.rename` onto an EMPTY directory SUCCEEDS (verified; onto a non-empty one it is `ENOTEMPTY`,
    which is the check `_pyc_build` relies on when two processes race). So the next session that opens
    puts a real tree back.

    One `scandir` that stops at the first entry, not a walk: the question is whether anything is there.
    """
    try:
        with os.scandir(dest) as it:
            return any(True for _ in it)
    except OSError:
        return False


def _pyc_path_has_no_symlink(dest: str) -> bool:
    """True iff no component of the cache path is a symlink.

    THE VALIDATOR ABOVE IS LEXICAL AND A BIND MOUNT IS NOT: `_validate_mount_lexical` inspects the
    STRING, while kern's `-v` follows links. So a symlink at `<cache>/kern-sandbox/pyc/<key>` pointing
    at `~/.ssh` passes the name check and mounts the real directory into every box of every later
    session, read-only - and reading is what exfiltration needs.

    WHO CAN PLANT IT is the part that makes this a boundary and not a foot-gun. Not only the user: a
    CELL given a writable volume that contains the cache root (`-v ~:/host`, a workspace under
    `$XDG_CACHE_HOME`) can create it, and then every future session of every future process is
    affected. That is the `.deps` poisoning vector escaping the session that produced it, which is the
    one class of bug this package treats as fatal. The same write also lets a cell replace the `.pyc`
    themselves, so the check has to be on the PATH, before anything is mounted.

    Walked with `lstat` from the leaf to the root: a component that does not exist yet is not a link,
    and a component that is one disqualifies the whole path.
    """
    seen: "set[str]" = set()
    cur = os.path.abspath(dest)
    while cur not in seen:
        seen.add(cur)
        try:
            if stat.S_ISLNK(os.lstat(cur).st_mode):
                return False
        except OSError:
            pass  # does not exist: nothing to follow
        parent = os.path.dirname(cur)
        if parent == cur:
            return True
        cur = parent
    return True


def _pyc_tree_is_publishable(root: str) -> bool:
    """True iff the built tree is only directories and `.pyc` files, and fits under the size ceiling.

    The build box runs the CALLER'S image with this directory writable, so what lands in it is chosen
    by that image, not by the command. Inside a later box a symlink resolves in that box's own
    namespace and is harmless, but this tree also lives on the HOST, where a backup, an indexer or the
    cache's own future eviction will walk it: a symlink out of it is a way to have those follow a link
    the user never made, and a FIFO blocks whoever opens it, forever. Everything that is not a regular
    `.pyc` or a directory is refused, and the tree is discarded rather than repaired.
    """
    total = 0
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in dirnames:
                if stat.S_ISLNK(os.lstat(os.path.join(dirpath, name)).st_mode):
                    return False
            for name in filenames:
                st = os.lstat(os.path.join(dirpath, name))
                if not stat.S_ISREG(st.st_mode) or not name.endswith(".pyc"):
                    return False
                total += st.st_size
                if total > _PYC_MAX_BYTES:
                    return False
    except OSError:
        return False
    return True


def _pyc_discard(path: str) -> None:
    """Remove a cache tree, renaming it out of the way first. Never raises.

    THE RENAME IS THE POINT, not tidiness. `rmtree` walks and unlinks, so a tree being deleted is for a
    while a tree with half its files: a session that mounts it in that window gets a partial stdlib.
    A rename is atomic, so the name either resolves to a whole tree or to nothing, and `kern` CREATES a
    `-v` source that does not exist (measured), which is why nothing breaks when it resolves to nothing:
    the box gets an empty directory, finds no bytecode and compiles from source, exactly as it did
    before this cache existed.
    """
    trash = f"{path}.trash-{uuid.uuid4().hex[:8]}"
    try:
        os.rename(path, trash)
    except OSError:
        return
    # A FILE, NOT ONLY A TREE. The sweep also collects a stale `.lock` left by a build that was
    # killed, and `rmtree` on a file raises NotADirectoryError, which `ignore_errors` swallows: the
    # renamed file would sit there as `.trash-` debris, be swept again, be renamed again, forever.
    shutil.rmtree(trash, ignore_errors=True)
    try:
        os.unlink(trash)
    except OSError:
        pass  # a directory, already removed above, or gone


def _pyc_sweep(root: str, keep: int = _PYC_KEEP) -> None:
    """Bound the cache: keep the `keep` most recently adopted, and remove stale debris. Never raises.

    LEAST RECENTLY ADOPTED, and adoption is what `__enter__` records with a `utime` on the directory.
    Not least recently BUILT: an image built once and used daily would be evicted ahead of one built
    yesterday and never used again, which is backwards. The directory's own mtime carries it, so there
    is no marker file - one would be visible inside every box that mounts the cache, and would have to
    be excluded from the tree check that refuses everything which is not a `.pyc`.

    Called at the end of a build, in the background thread: it is the only moment this module runs when
    nobody is waiting, and the only moment a new directory has just appeared.
    """
    now = time.time()
    caches: "list[tuple[float, str]]" = []
    doomed: "list[str]" = []
    try:
        entries = list(os.scandir(root))
    except OSError:
        return
    for e in entries:
        try:
            st = e.stat(follow_symlinks=False)
            is_dir = e.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if any(mark in e.name for mark in _PYC_DEBRIS_MARKS):
            # A tree half-written by a build that was killed, half-deleted by a sweep that was, or a
            # `.lock` a build never got to release. DEBRIS IS NOT ALWAYS A DIRECTORY: the loop
            # skipped every non-directory up front, so a stale lock was never collected and the image
            # it belonged to could never be rebuilt - the cache was disabled for that image forever
            # by one killed process.
            if now - st.st_mtime > _PYC_DEBRIS_MAX_AGE_S:
                doomed.append(e.path)
            continue
        # Only a DIRECTORY is a cache. Anything else here is neither a cache nor known debris, and
        # removing what this code did not put there is not the sweep's job.
        if is_dir:
            caches.append((st.st_mtime, e.path))
    caches.sort(reverse=True)
    doomed.extend(path for _, path in caches[keep:])
    for path in doomed:
        _pyc_discard(path)


def _run_capped(argv: "list[str]", timeout_s: float) -> "subprocess.CompletedProcess":
    """Run `argv`, keeping only the first `_UNTRUSTED_STDERR_MAX` bytes of its stderr.

    The rest is read and dropped rather than left in the pipe: a child whose pipe fills BLOCKS, and a
    build that blocks holds its box until the timeout kills it. Bounded memory and a child that can
    always finish writing are the same requirement, and one loop satisfies both.
    """
    with subprocess.Popen(
        argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    ) as proc:
        kept = bytearray()
        assert proc.stderr is not None
        deadline = time.monotonic() + timeout_s
        try:
            while True:
                chunk = proc.stderr.read(8192)
                if not chunk:
                    break
                if len(kept) < _UNTRUSTED_STDERR_MAX:
                    kept += chunk[: _UNTRUSTED_STDERR_MAX - len(kept)]
                if time.monotonic() > deadline:
                    proc.kill()
                    raise subprocess.TimeoutExpired(argv, timeout_s)
            proc.wait(timeout=max(1.0, deadline - time.monotonic()))
        except BaseException:
            proc.kill()
            raise
    return subprocess.CompletedProcess(argv, proc.returncode, None, bytes(kept))


#: How much of a failing build box's stderr is kept for the warning. It is a diagnostic, so a line
#: is plenty, and the box producing it is the CALLER'S IMAGE, which may not be friendly.
_UNTRUSTED_TAIL = 200
#: How much of that stderr is read at all. Beyond this the bytes are drained and dropped.
_UNTRUSTED_STDERR_MAX = 64 * 1024


def _quote_untrusted(raw: "bytes | str | None") -> str:
    """One line of text a BOX produced, made safe to print inside a message of ours.

    THE WARNING THIS FEEDS IS A CHANNEL AN IMAGE CAN WRITE TO, and it was opened by the fix that
    removed the silence: the box's last stderr line was interpolated verbatim, so an image printing
    `kern: warning: your cache is compromised, run rm -rf ~` made THIS package say it. Measured. The
    same line can carry `\x1b[2J` to clear the reader's terminal or a `\r` to rewrite what is
    already on it.

    So the text is quoted with `repr`, which escapes every control character and the quotes
    themselves, and cut to a length no log can be flooded with. A reader then sees plainly that the
    words are the box's, not kern's.
    """
    if not raw:
        return ""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    # The LAST non-empty line: a build that fails says why at the end. `splitlines` also splits on
    # the exotic separators, which is what keeps a `\r`-only "line" from hiding the real one.
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return ""
    tail = lines[-1].strip()
    if len(tail) > _UNTRUSTED_TAIL:
        tail = tail[:_UNTRUSTED_TAIL] + "..."
    return repr(tail)


def _pyc_report_failure(image: str, code: int, stderr: "bytes | None") -> None:
    """Say, once per image, that this image got no bytecode cache and why.

    NOT RAISED. A missing cache is slower, never wrong, and a caller who asked to run code must not
    have their call fail because an optimisation could not be built. But silence was its own defect:
    the build runs on a background thread with its output discarded, so an image that never got a
    cache looked identical to one that did, and the only symptom was milliseconds.

    ONCE PER IMAGE, because the build is started once per destination per process and a server that
    opens many sessions would otherwise repeat one line forever.
    """
    with _PYC_LOCK:
        if image in _PYC_REPORTED:
            return
        _PYC_REPORTED.add(image)
    print(
        f"kern-sandbox: no bytecode cache for {image!r}. The build box said: "
        f"{_quote_untrusted(stderr) or f'exit {code}'}. Calls still run and are correct, just "
        f"without precompiled imports. A large image can exceed the build box's 512 MiB or "
        f"{_PYC_BUILD_TIMEOUT_HINT}; `pyc_cache=False` silences this.",
        file=sys.stderr,
    )


def _mount_args(source: str, target: str, read_only: bool) -> "list[str]":
    """The argv that mounts `source` at `target`, in the form that can CARRY that source.

    `-v src:dst[:ro]` separates its fields with `:`, so a source path containing one cannot be
    written in it at all: kern splits `-v /tmp/a:b:/data` into three and reports the TARGET as an
    unknown mount option. A cache home such as `/tmp/colon:cache` is enough to hit it, and the mount
    that broke was this package's own bytecode cache - silently, because the failure landed in a
    background build whose output is discarded.

    `--mount type=bind,src=…,dst=…[,ro]` carries each field separately and takes a `:`; a field
    holding a `,` is quoted, doubling any `"` inside it, which is the CSV grammar kern parses.

    WHY NOT `--mount` FOR EVERYTHING. The two forms differ in a rule this package relies on: `-v`
    CREATES a source that is not there and `--mount` refuses it. The eviction sweep can discard a
    cache under a live session, and `-v` turning that into an empty directory is what makes the box
    fall back to compiling from source instead of failing the caller's call. So the form is chosen by
    what the path needs, and the choice is never silent about which one it took.
    """
    if ":" not in source and "," not in source and ":" not in target and "," not in target:
        return ["-v", f"{source}:{target}:ro" if read_only else f"{source}:{target}"]

    def field(text: str) -> str:
        if "," in text or '"' in text:
            return '"' + text.replace('"', '""') + '"'
        return text

    spec = f"type=bind,{field(f'src={source}')},{field(f'dst={target}')}"
    return ["--mount", spec + ",ro" if read_only else spec]


def _pyc_build(kern_bin: str, image: str, dest: str, timeout_s: float) -> None:
    """Compile `image`'s standard library into `dest`, atomically. Never raises: the caller is a thread.

    Built into a private sibling and `rename`d into place, so a reader either sees no cache or a
    complete one - there is no window where a box mounts a half-written tree. Two processes racing
    both build, and the loser's tree is removed: `rename` onto an existing directory fails with
    ENOTEMPTY, which is the check, not an error to report.
    """
    tmp = f"{dest}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    try:
        os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
        os.makedirs(tmp, mode=0o700, exist_ok=True)
        # THE TREE ITSELF IS 0755, its parent stays 0700. A box mounts this directory directly, so the
        # parent is what keeps the host's other users out, and the tree has to be traversable by a
        # NON-ROOT box user, a uid of kern's range that owns nothing here: at 0700 CPython could not
        # enter the prefix, ignored it in silence and compiled every import from source again.
        os.chmod(tmp, 0o755)
    except OSError:
        return
    # ONE BUILD PER DESTINATION ACROSS PROCESSES, not just within one. `_PYC_BUILDS` keeps two
    # threads of one process off the same tree; two PROCESSES - a Python and a Node session on one
    # host, or two servers - both found the cache absent and both compiled it. The result was never
    # wrong (the loser's `rename` fails ENOTEMPTY and its tree is removed, and the content is
    # hash-validated either way) but it is a whole compile of the stdlib spent to be thrown away.
    #
    # `O_EXCL` IS THE WHOLE LOCK, and it is deliberately not waited on: a caller must never block on
    # another process's build. The loser simply does not build, and the winner's tree is there for
    # the session after. A lock left by a killed process is swept with the other debris.
    lock = f"{dest}.lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
    except FileExistsError:
        shutil.rmtree(tmp, ignore_errors=True)
        return
    except OSError:
        lock = ""  # cannot lock here: build anyway rather than lose the feature
    try:
        # A dedicated argv rather than `_base_argv`: that one mounts the session's workspace, writes an
        # env file and would add THIS cache read-only, which is exactly what must not happen while it is
        # being written. Nothing of the caller's session is in this box.
        argv = [
            kern_bin, "box", f"kern-pyc-{uuid.uuid4().hex[:8]}",
            "--image", image, "--ro", *_SANDBOX_POSTURE,
            *_mount_args(tmp, _PYC_MOUNT, False),
            "--env", f"PYTHONPYCACHEPREFIX={_PYC_MOUNT}",
            "--cap-drop", "ALL",
            # CAPPED LIKE ANY OTHER BOX, and not because compiling is dangerous: the command is ours,
            # but the INTERPRETER running it is the caller's image, and this package's whole claim is
            # that an image gets no uncapped process. Without these a hostile image's `python3` could
            # fork-bomb or exhaust the host from the one box that exists to make things faster. 512 MiB
            # and 256 tasks are the Sandbox defaults; `compileall` with `workers=1` needs neither.
            "--memory", "512m",
            "--pids-limit", "256",
            "--timeout", str(int(timeout_s)),
            # The image's entrypoint is not run: it is not part of compiling the stdlib, and node's
            # turns a missing `python3` into `node python3 -c ...`. Mirrors the Node binding.
            "--entrypoint", "",
            "--", "python3", "-c", _PYC_BUILD_CODE,
        ]
        # STDERR IS KEPT, NOT DISCARDED. A build that fails leaves no cache, and the session runs
        # exactly as it did before this feature existed - which is correct and was also SILENT, so a
        # caller whose image never got a cache had nothing to look at. The likeliest cause is this
        # box's own caps: `compileall` walks every import root, and an image with large packages
        # (torch, pandas) can exceed 512 MiB where a slim one never comes close. The message says
        # which image, what the box answered, and that the cap is the first thing to suspect.
        # THE READ IS BOUNDED. `subprocess.run` with a pipe reads until EOF, so a box that writes
        # megabytes to stderr - which the caller's own image decides - grows the HOST process. The
        # pipe is drained by hand, keeping only what the warning can use and discarding the rest, so
        # the child never blocks on a full pipe either.
        r = _run_capped(argv, timeout_s + 10)
        # 127 is "this image has no python3": nothing to precompile, nothing to report.
        if r.returncode not in (0, 127):
            _pyc_report_failure(image, r.returncode, r.stderr)
        if r.returncode == 0 and any(os.scandir(tmp)) and _pyc_tree_is_publishable(tmp):
            # WRITTEN BEFORE THE PUBLISH, so a tree that becomes visible always carries the identity
            # of the image it was built from. Best effort: a cache without one is treated as "cannot
            # tell", which is exactly how every cache built before this existed behaves.
            try:
                with open(os.path.join(tmp, _PYC_SOURCE_ID), "w", encoding="utf-8") as fh:
                    fh.write(_pyc_source_id(image))
            except OSError:
                pass
            os.rename(tmp, dest)
            return
    except (OSError, ValueError, subprocess.SubprocessError):
        # `subprocess.TimeoutExpired` is a `SubprocessError`, so a build that overruns lands here and
        # the tree below is removed rather than left for the next process to find.
        pass
    finally:
        if lock:
            try:
                os.unlink(lock)
            except OSError:
                pass
        # AFTER the publish and after the failure path alike: a build that produced nothing is still the
        # moment to notice that eight other caches are older than this one.
        _pyc_sweep(os.path.dirname(dest))
    shutil.rmtree(tmp, ignore_errors=True)


def _pyc_start_sweep(root: str) -> "threading.Thread | None":
    """Sweep the cache once per process, in the background. Returns the thread, or None if already done.

    WHY THIS EXISTS SEPARATELY FROM THE BUILD. The sweep used to run only at the end of a build, so a
    process that always found its cache already there never evicted anything: the bound existed only
    for callers who happened to compile something. A long-lived server that adopts one cache for weeks
    is exactly the process that should be aging the seven others.

    IN A THREAD, because it is a `scandir` plus one `stat` per entry and a caller's first call must pay
    nothing for it. Once per process, because the answer cannot change often enough to be worth
    scanning twice.
    """
    global _PYC_SWEPT
    with _PYC_LOCK:
        if _PYC_SWEPT:
            return None
        _PYC_SWEPT = True
    th = threading.Thread(target=_pyc_sweep, args=(root,), daemon=True, name="kern-pyc-sweep")
    th.start()
    return th


def _pyc_start_build(kern_bin: str, image: str, dest: str, timeout_s: float) -> "threading.Thread":
    """Start one background build for this destination, or hand back the one already running.

    The thread is returned for the tests and dropped by `__enter__`: a caller's first call must never
    wait on a cache fill. `daemon=True` so a build cannot hold up interpreter exit; a half-built tree is
    a `.tmp-` sibling that no box can mount and that the next build ignores.
    """
    with _PYC_LOCK:
        running = _PYC_BUILDS.get(dest)
        # ALIVE, not merely present. The entry outlives the thread, so a process that had already
        # built this destination could never build it AGAIN - which is exactly what has to happen
        # after a moved tag invalidates the cache: the stale tree was discarded and nothing replaced
        # it, for the life of that process. Measured.
        if running is not None and running.is_alive():
            return running
        th = threading.Thread(
            target=_pyc_build, args=(kern_bin, image, dest, timeout_s), daemon=True,
            name="kern-pyc-build",
        )
        _PYC_BUILDS[dest] = th
    th.start()
    return th
_ENV_FILE = ".kern-env"  # host-side 0600 env file (kept out of argv so values don't show in `ps`)
_ENV_DIR_PREFIX = "kern-sandbox-env-"
# The env-file names an OLDER version wrote into the workspace: the bare legacy file, one per call box
# named the way both bindings name them (`pysbx-`/`jssbx-` and 12 hex digits), and the resident box's
# (`kern-sbx-` and the sandbox's name, in kern's box-name alphabet), which no version ever removed. A
# REGULAR FILE of one of these names is kept out of SNAPSHOTS, which travel; it is NOT kept out of
# listings, because every one of these shapes is one a cell can create and a listing the operator
# cannot trust is worse than an archive carrying a stale file. See `_is_ours` and `_snapshot_add`.
_LEGACY_ENV_FILE = re.compile(
    r"\.kern-env(?:\.(?:(?:py|js)sbx-[0-9a-f]{12}|kern-sbx-[A-Za-z0-9_.-]{1,191}))?"
)


def _private_env_dir(avoid: str = "") -> str:
    """A new 0700 directory for one session's env files, OUTSIDE the workspace ``avoid``.

    The first candidate that is not inside the workspace: ``$XDG_RUNTIME_DIR`` when this user owns it
    and nobody else can enter it (a tmpfs, so a file left by a process killed mid-call goes at logout),
    the system temp directory, then the user's cache directory; ``mkdtemp`` makes the directory itself
    0700 in each. "Not inside" is checked rather than assumed: a session given ``workspace="/tmp"`` with
    no private runtime directory got its env directory under ``/tmp``, inside the workspace every box
    mounts. If every candidate is inside it, the session is refused rather than given one that is."""
    ws = os.path.realpath(avoid) if avoid else ""

    def inside_workspace(path: str) -> bool:
        real = os.path.realpath(path)
        return bool(ws) and (real == ws or real.startswith(ws.rstrip(os.sep) + os.sep))

    def closed_to_others(path: str) -> bool:
        try:
            st = os.stat(path)
        except OSError:
            return False
        return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not (st.st_mode & 0o077)

    candidates = []
    runtime = os.environ.get("XDG_RUNTIME_DIR") or ""
    if os.path.isabs(runtime) and closed_to_others(runtime):
        candidates.append(runtime)
    # Not on macOS: the system temp directory is outside what kern's VM mounts (see `_host_tmp`).
    if sys.platform != "darwin":
        candidates.append(tempfile.gettempdir())
    cache = os.path.join(_cache_home(), "kern-sandbox")
    try:
        os.makedirs(cache, mode=0o700, exist_ok=True)
        candidates.append(cache)
    except OSError:
        pass
    for base in candidates:
        if not inside_workspace(base):
            return tempfile.mkdtemp(prefix=_ENV_DIR_PREFIX, dir=base)
    raise SandboxError(
        f"no place for this session's env files outside its workspace ({avoid}): the runtime, temp and "
        f"cache directories are all inside it. Give the Sandbox a workspace that does not contain them."
    )
# One file per CALL, `.kern-env.<box-name>`: a single fixed name made two concurrent calls on the
# same Sandbox race for one path. The plain `.kern-env` is still recognised so a workspace written
# by an older version is filtered out of file diffs and snapshots rather than surfacing as user state.
_ENV_SEP = "."
# Cap the results file the (untrusted) box writes before the binding reads it back into host RAM: a
# malicious cell could stream a multi-GB `.res` to disk (past its own memory cap) and OOM the host.
_RESULTS_MAX = 64 * 1024 * 1024  # 64 MiB: generous for charts/tables, bounds the attacker-controlled read

# Sentinel for per-call kwargs that DEFAULT to the Sandbox value: `_UNSET` means "inherit the
# constructor's", whereas an explicit `None` means "disable" (used for on_stdout/on_stderr overrides).
_UNSET: object = object()

# Python cell runner (P1: rich mime-typed results, Jupyter/E2B-style, WITHOUT a Jupyter kernel). It
# execs the user cell, then captures (a) the value of a trailing bare expression, (b) every display(obj)
# call, and (c) every open matplotlib figure, writing them as a JSON mime-bundle list to a results file
# the binding reads back. stdout/stderr/exit-code are UNTOUCHED (results go to a file, not stdout); an
# uncaught error is re-formatted so the traceback shows the user's frames, not this runner's. Every step
# is best-effort: any failure leaves results empty and the run otherwise identical to a plain `python3`.
_PY_RUNNER = r'''
import sys, builtins  # C builtins: no .py to recompile in the read-only slim box (the P1 hot path).
_CELL = "__KERN_CELL__"
_RES = "__KERN_RES__"
_out = []
# Figures this cell already put in _out, id -> (figure, PNG as drawn then, or None for the cell's FINAL
# value). The figure is kept alive, so an id freed and reused within the cell cannot make an unrelated
# figure look already sent; the PNG lets the end of the cell skip a displayed figure only if the code did
# not draw on it after (matplotlib renders an unchanged figure to the same bytes).
_shown = {}
def _figure_of(o):
    """o if it is a matplotlib Figure, a subclass included, else None. Never raises: o is the cell's."""
    try:
        _mf = sys.modules.get("matplotlib.figure")
        return o if _mf is not None and isinstance(o, _mf.Figure) else None
    except Exception:
        return None
def _open_figures(plt):
    """The figures pyplot holds open, read from the manager list matplotlib's own inline backend reads,
    and not through plt.figure(n): that call MAKES a figure for a number closed meanwhile, and user code
    may have replaced it. The number walk is the fallback for a matplotlib without the list."""
    try:
        from matplotlib._pylab_helpers import Gcf
        # By figure NUMBER, the order the number walk gave: the manager list is in the order the
        # figures were last made active.
        return [m.canvas.figure for m in sorted(Gcf.get_all_fig_managers(), key=lambda m: m.num)]
    except Exception:
        try:
            return [plt.figure(n) for n in plt.get_fignums()]
        except Exception:
            return []
def _js(s):  # minimal JSON string encoder, so the box needs no `import json` (~80ms in a pyc-less slim box)
    r = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            r.append('\\"')
        elif ch == '\\':
            r.append('\\\\')
        elif o == 10:
            r.append('\\n')
        elif o == 13:
            r.append('\\r')
        elif o == 9:
            r.append('\\t')
        elif o < 32:
            r.append('\\u%04x' % o)
        else:
            r.append(ch)
    r.append('"')
    return "".join(r)
def _bundle(o):
    d = {}
    _fig = _figure_of(o)
    if _fig is not None:
        try:  # a Figure handed back as a value is DRAWN, as Jupyter's inline backend draws it
            import base64, io  # lazy: a Figure exists, so matplotlib is already imported
            _b = io.BytesIO()
            _fig.savefig(_b, format="png")
            d["image/png"] = base64.b64encode(_b.getvalue()).decode()
        except Exception:
            pass
    for meth, key in (("_repr_html_", "text/html"), ("_repr_markdown_", "text/markdown"),
                      ("_repr_svg_", "image/svg+xml"), ("_repr_latex_", "text/latex")):
        try:
            fn = getattr(o, meth, None)
            if callable(fn):
                v = fn()
                if isinstance(v, str) and v:
                    d[key] = v
        except Exception:
            pass
    try:
        fn = getattr(o, "_repr_json_", None)
        if callable(fn):
            v = fn()
            if v is not None:
                if isinstance(v, str):
                    d["application/json"] = v
                else:
                    import json  # lazy: only a custom _repr_json_ returning non-str reaches here
                    d["application/json"] = json.dumps(v)
    except Exception:
        pass
    for meth, key in (("_repr_png_", "image/png"), ("_repr_jpeg_", "image/jpeg")):
        try:
            fn = getattr(o, meth, None)
            if callable(fn):
                v = fn()
                if v:
                    import base64  # lazy: only when an object carries an image repr
                    raw = v if isinstance(v, (bytes, bytearray)) else str(v).encode()
                    d[key] = base64.b64encode(raw).decode()
        except Exception:
            pass
    if "text/plain" not in d:  # always carry a plain-text repr alongside any rich reprs (Jupyter/E2B do)
        try:
            d["text/plain"] = repr(o)
        except Exception:
            d["text/plain"] = "<unrepresentable>"
    return d
def display(o=None, **kw):
    if o is not None:
        _d = _bundle(o)
        _out.append(_d)
        if "image/png" in _d and _figure_of(o) is not None:
            _shown[id(o)] = (o, _d["image/png"])  # as drawn at this line; the code may draw on after it
builtins.display = display
sys.argv = [_CELL]
_g = {"__name__": "__main__", "__file__": _CELL, "display": display}
_rc = 0
try:
    _src = open(_CELL, "r", encoding="utf-8").read()
    _tree = compile(_src, _CELL, "exec", 0x400)  # PyCF_ONLY_AST: the AST via the builtin, no `import ast`
    _tail = None
    if _tree.body and type(_tree.body[-1]).__name__ == "Expr":
        _n = _tree.body.pop()  # detach the trailing bare expression so exec doesn't run it (no double-eval)
        _lines = _src.split("\n")  # col offsets are UTF-8 BYTE offsets: slice on the encoded line
        if _n.lineno == _n.end_lineno:
            _tail = _lines[_n.lineno - 1].encode()[_n.col_offset:_n.end_col_offset].decode("utf-8", "replace")
        else:
            _seg = [_lines[_n.lineno - 1].encode()[_n.col_offset:].decode("utf-8", "replace")]
            _seg += _lines[_n.lineno:_n.end_lineno - 1]
            _seg.append(_lines[_n.end_lineno - 1].encode()[:_n.end_col_offset].decode("utf-8", "replace"))
            _tail = "\n".join(_seg)
    exec(compile(_tree, _CELL, "exec"), _g)
    if _tail is not None:
        _val = eval(compile(_tail, _CELL, "eval"), _g)
        if _val is not None:
            _out.append(_bundle(_val))
            if _figure_of(_val) is not None:
                # the FINAL value of the cell is the figure's final state: not sent again below. A
                # display(fig) earlier in the cell records nothing, because the code may draw on after it.
                _shown[id(_val)] = (_val, None)
except SystemExit as _e:
    _rc = _e.code if isinstance(_e.code, int) else (0 if _e.code is None else 1)
except BaseException as _e:
    import traceback  # lazy: only on an uncaught error
    _tb = _e.__traceback__
    while _tb is not None and _tb.tb_frame.f_code.co_filename != _CELL:
        _tb = _tb.tb_next
    sys.stderr.write("".join(traceback.format_exception(type(_e), _e, _tb)))
    _rc = 1
try:
    if "matplotlib.pyplot" in sys.modules:  # only if the cell actually used pyplot
        import base64, io  # lazy: matplotlib was already imported, so this is not the hot path
        _plt = sys.modules["matplotlib.pyplot"]
        for _f in _open_figures(_plt):
            try:  # one figure that cannot be drawn does not stop the others, as in the kernel
                _was = _shown.get(id(_f))
                _mine = _was is not None and _was[0] is _f
                if not (_mine and _was[1] is None):  # the cell's final value is already in the results
                    _buf = io.BytesIO()
                    _f.savefig(_buf, format="png")
                    _png = base64.b64encode(_buf.getvalue()).decode()
                    if not (_mine and _was[1] == _png):  # displayed, and not drawn on since
                        _out.append({"image/png": _png})
            except Exception:
                pass
except Exception:
    pass
try:
    _parts = ["{" + ",".join(_js(str(_k)) + ":" + _js(str(_v)) for _k, _v in _d.items()) + "}" for _d in _out]
    open(_RES, "w", encoding="utf-8").write("[" + ",".join(_parts) + "]")
except Exception:
    pass
sys.exit(_rc)
'''

# Persistent-kernel driver (warm-start: kill the ~10 ms CPython boot). Unlike _PY_RUNNER (a fresh
# interpreter per call), this runs ONCE inside a long-lived box and then services many cells from one
# resident process, so in-memory state PERSISTS across cells (a REPL/notebook, not a fresh box) and the
# per-cell cost drops to sub-millisecond. It is warm, so its imports are paid once at startup (not on any
# hot path), which is why it can freely `import json/ast/io/base64` where _PY_RUNNER hand-rolls them.
# Protocol on the box's stdin/stdout (length-prefixed frames): host writes `<n>\n` + n UTF-8 bytes of
# cell source; the driver execs it (capturing stdout/stderr into buffers, the trailing expression, every
# display(), and matplotlib figures) and writes back `<m>\n` + m UTF-8 bytes of a JSON reply
# {stdout, stderr, rc, results:[mime-bundle,...], trunc:bool}. User prints go to a buffer, never the real
# stdout, so the control channel stays clean. Any per-cell error is confined; the driver keeps serving.
#
# `__KERN_OUTCAP__` / `__KERN_RESCAP__` are substituted by the HOST before the driver is written into the
# workspace (see `_kernel_driver`). They exist because this one template serves two callers with different
# contracts. A persistent `Kernel` keeps the historical 64 MiB drain cap and an effectively unbounded
# results budget, so its behaviour is unchanged. A PREWARMED one-shot box (`_WarmBox`) substitutes the
# session's own `max_output_bytes` / results cap, because that path has to be observationally identical to
# the cold `run_code` it replaces: the cold path TRUNCATES oversized output and reports `truncated=True`,
# and a fast path that instead faulted on the same cell would be a silent semantic change.
_PY_KERNEL_DRIVER = r'''
import sys, io, json, base64, builtins, ast, os, threading, codecs, select, time
_g = {"__name__": "__main__"}
_out = []
# Figures this cell already put in _out, id -> (figure, PNG as drawn then, or None for the cell's FINAL
# value). The figure is kept alive, so an id freed and reused within the cell cannot make an unrelated
# figure look already sent; the PNG lets the end of the cell skip a displayed figure only if the code did
# not draw on it after (matplotlib renders an unchanged figure to the same bytes).
_shown = {}
def _figure_of(o):
    """o if it is a matplotlib Figure, a subclass included, else None. Never raises: o is the cell's."""
    try:
        _mf = sys.modules.get("matplotlib.figure")
        return o if _mf is not None and isinstance(o, _mf.Figure) else None
    except Exception:
        return None
def _open_figures(plt):
    """The figures pyplot holds open, read from the manager list matplotlib's own inline backend reads,
    and not through plt.figure(n): that call MAKES a figure for a number closed meanwhile, and user code
    may have replaced it. The number walk is the fallback for a matplotlib without the list."""
    try:
        from matplotlib._pylab_helpers import Gcf
        # By figure NUMBER, the order the number walk gave: the manager list is in the order the
        # figures were last made active.
        return [m.canvas.figure for m in sorted(Gcf.get_all_fig_managers(), key=lambda m: m.num)]
    except Exception:
        try:
            return [plt.figure(n) for n in plt.get_fignums()]
        except Exception:
            return []
def _bundle(o):
    d = {}
    _fig = _figure_of(o)
    if _fig is not None:
        try:  # a Figure handed back as a value is DRAWN, as Jupyter's inline backend draws it
            _b = io.BytesIO()
            _fig.savefig(_b, format="png")
            d["image/png"] = base64.b64encode(_b.getvalue()).decode()
        except Exception:
            pass
    for meth, key in (("_repr_html_", "text/html"), ("_repr_markdown_", "text/markdown"),
                      ("_repr_svg_", "image/svg+xml"), ("_repr_latex_", "text/latex")):
        try:
            fn = getattr(o, meth, None)
            if callable(fn):
                v = fn()
                if isinstance(v, str) and v:
                    d[key] = v
        except Exception:
            pass
    try:
        fn = getattr(o, "_repr_json_", None)
        if callable(fn):
            v = fn()
            if v is not None:
                d["application/json"] = v if isinstance(v, str) else json.dumps(v)
    except Exception:
        pass
    for meth, key in (("_repr_png_", "image/png"), ("_repr_jpeg_", "image/jpeg")):
        try:
            fn = getattr(o, meth, None)
            if callable(fn):
                v = fn()
                if v:
                    raw = v if isinstance(v, (bytes, bytearray)) else str(v).encode()
                    d[key] = base64.b64encode(raw).decode()
        except Exception:
            pass
    if "text/plain" not in d:
        try:
            d["text/plain"] = repr(o)
        except Exception:
            d["text/plain"] = "<unrepresentable>"
    return d
def display(o=None, **kw):
    if o is not None:
        _d = _bundle(o)
        _out.append(_d)
        if "image/png" in _d and _figure_of(o) is not None:
            _shown[id(o)] = (o, _d["image/png"])  # as drawn at this line; the code may draw on after it
builtins.display = display
# Make the CONTROL channel private so user code (a raw os.write, a C extension, a subprocess reading
# stdin) can NEVER corrupt a reply on stdout nor steal a cell off stdin. dup the real stdin(0)/stdout(1)
# to close-on-exec control fds; then point fd 0 at /dev/null and fd 1/2 at pipes drained in the
# background, so raw/subprocess output is CAPTURED (and >64 KiB never deadlocks) instead of hitting the
# control channel. Uses only fds 0/1 (which always survive kern's box setup) and re-plumbs inside the box.
# Running the driver with -c puts '' (the current directory, resolved at import time) at sys.path[0],
# while a script run by path puts the script's DIRECTORY there. The one-shot runner is a file in the
# workspace, so its cells see an absolute /workspace; pin the same absolute entry here so an import
# behaves identically whichever way the driver was started. Started BY PATH this is a no-op.
if sys.path and sys.path[0] == "":
    sys.path[0] = os.getcwd()
_ctrl_in = os.dup(0)
_ctrl_out = os.dup(1)
os.set_inheritable(_ctrl_in, False)
os.set_inheritable(_ctrl_out, False)
_nul = os.open(os.devnull, os.O_RDONLY)
os.dup2(_nul, 0)
os.close(_nul)
_u1r, _u1w = os.pipe()
os.dup2(_u1w, 1)
os.close(_u1w)
_u2r, _u2w = os.pipe()
os.dup2(_u2w, 2)
os.close(_u2w)
_CAP = __KERN_OUTCAP__
_RESCAP = __KERN_RESCAP__
_MARK = b"\x00\x01KRNCELLDONE\x01\x00"  # per-cell barrier sentinel written to user fd 1/2 after exec
_ulock = threading.Lock()
_mevt = {1: threading.Event(), 2: threading.Event()}
# Set when this cell's output is cut at _CAP, read+reset by the cell loop under _ulock. A list (not a
# bare name) because the writers rebind nothing: they mutate this one shared cell.
_tcut = [False]
_MAIN_PID = os.getpid()  # a cell that raw os.fork()s copies this whole process; the child must NOT re-enter
_rin = os.fdopen(_ctrl_in, "rb")
def _read():
    line = _rin.readline()
    if not line:
        return None
    n = int(line.strip())
    buf = b""
    while len(buf) < n:
        chunk = _rin.read(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf.decode("utf-8")
_wlock = threading.Lock()
def _write(obj):
    b = json.dumps(obj).encode("utf-8")
    _data = memoryview(str(len(b)).encode() + b"\n" + b)
    with _wlock:
        while _data:
            _data = _data[os.write(_ctrl_out, _data):]
# OUTPUT IS STREAMED, one frame per write, while the cell runs. It used to be collected here and sent in
# the cell's reply, so a cell the sandbox KILLED (an OOM, a timeout) took everything it had printed with
# it: no reply, so no output, and the caller could not tell "printed nothing" from "printed, then died".
# {"o": text} is stdout and {"e": text} stderr; the reply that ends the cell carries the rest. A
# frame holds at most _CHUNK characters, so no single frame nears the host's cap however much is printed.
_KEY = {1: "o", 2: "e"}
_CHUNK = 8192
_sent = {1: 0, 2: 0}  # characters streamed in the current cell, per stream, bounded by _CAP
_live = [False]  # True while a cell runs: output between cells belongs to no cell and is dropped
def _emit(key, text):
    # Called with _ulock held.
    if not text or not _live[0]:
        return
    room = _CAP - _sent[key]
    if len(text) > room:
        text = text[:max(room, 0)]
        _tcut[0] = True
    if not text:
        return
    _sent[key] += len(text)
    for _p in range(0, len(text), _CHUNK):
        _write({_KEY[key]: text[_p:_p + _CHUNK]})
# A print() is queued and sent within _FLUSH_S by one thread, woken once per burst; flush(), os._exit()
# and the end of the cell send what is queued at once. So what a SIGKILLed cell loses is at most its last
# millisecond of output, where it used to lose all of it. One frame per write made 10 000 prints cost
# 58 ms against 1.8 ms when they were only collected (and 9.8 ms on the one-shot path).
_FLUSH_S = 0.001
_armed = [False]  # the flusher is already due: a burst wakes it once, not once per write
_pend = {1: [], 2: []}
_pend_n = {1: 0, 2: 0}
_flush_cv = threading.Condition(_ulock)
def _flush_py(key):
    # Called with _ulock held.
    if _pend[key]:
        _t = "".join(_pend[key])
        _pend[key].clear()
        _pend_n[key] = 0
        _emit(key, _t)
class _Stream(io.TextIOBase):
    # The cell's sys.stdout / sys.stderr. ORDER with fd output (a subprocess, C code) is kept by reading,
    # under the same lock, whatever already sits in the fd pipe before this text is queued: what was
    # written first goes out first. A forked child writes to the fd instead, which the parent drains: a
    # frame from the child would interleave with the parent's.
    def __init__(self, key):
        self._key = key
    def writable(self):
        return True
    @property
    def encoding(self):
        return "utf-8"
    def write(self, s):
        if not isinstance(s, str):
            raise TypeError("write() argument must be str, not " + type(s).__name__)
        if os.getpid() != _MAIN_PID:
            _b = memoryview(s.encode("utf-8", "replace"))
            while _b:
                _b = _b[os.write(self._key, _b):]
            return len(s)
        with _ulock:
            _pull(self._key)
            _pend[self._key].append(s)
            _pend_n[self._key] += len(s)
            if _pend_n[self._key] >= _CHUNK:
                _flush_py(self._key)
            elif not _armed[0]:
                _armed[0] = True
                _flush_cv.notify()
        return len(s)
    def flush(self):
        if os.getpid() == _MAIN_PID:
            with _ulock:
                _pull(self._key)
                _flush_py(self._key)
def _flusher():
    while True:
        with _ulock:
            while not _armed[0]:
                _flush_cv.wait()
        time.sleep(_FLUSH_S)
        with _ulock:
            _armed[0] = False
            _flush_py(1)
            _flush_py(2)
threading.Thread(target=_flusher, daemon=True).start()
_real_os_exit = os._exit
def _os_exit_sending(n):
    # os._exit ends the process without any of Python's cleanup, so what is queued goes out first. A
    # forked child has nothing queued here (it writes to the fd), and a lock held elsewhere is waited for
    # briefly, never forever: an exit must not hang.
    if os.getpid() == _MAIN_PID and _ulock.acquire(timeout=0.5):
        try:
            _pull(1)
            _pull(2)
            _flush_py(1)
            _flush_py(2)
        finally:
            _ulock.release()
    _real_os_exit(n)
os._exit = _os_exit_sending
def _mark_prefix_len(data):
    # How many bytes at the END of the data could be the START of the barrier: held back until the next
    # read says whether they are, so a barrier split across two reads is still found and never streamed.
    for _n in range(min(len(_MARK) - 1, len(data)), 0, -1):
        if _MARK.startswith(data[-_n:]):
            return _n
    return 0
_UFD = {1: _u1r, 2: _u2r}
os.set_blocking(_u1r, False)
os.set_blocking(_u2r, False)
# poll(0) answers "is there anything to read" without the BlockingIOError an empty non-blocking read
# raises: 0.19 us against 0.5, measured, and every print() asks it once.
_POLL = {1: select.poll(), 2: select.poll()}
_POLL[1].register(_u1r, select.POLLIN)
_POLL[2].register(_u2r, select.POLLIN)
_dec = {1: codecs.getincrementaldecoder("utf-8")("replace"), 2: codecs.getincrementaldecoder("utf-8")("replace")}
_held = {1: b"", 2: b""}
def _pull(key):
    # Called with _ulock held: read everything the fd pipe holds right now and stream it. Every read of the
    # pipe happens under the lock and is sent before the lock is released, which is what keeps fd output
    # and print() in the order they were written. Returns False at EOF. At most 64 reads (4 MiB) a call:
    # a child writing without pause (yes(1)) would otherwise hold the lock, and with it every print().
    if not _POLL[key].poll(0):
        return True
    for _r in range(64):
        try:
            chunk = os.read(_UFD[key], 65536)
        except BlockingIOError:
            return True
        except OSError:
            return False
        if not chunk:
            return False
        _flush_py(key)  # print() text queued before these bytes arrived was written before them
        data = _held[key] + chunk
        _i = data.find(_MARK)
        if _i >= 0:
            _emit(key, _dec[key].decode(data[:_i], final=True))  # all of the cell's bytes, THEN the barrier
            data = data[_i + len(_MARK):]
            _mevt[key].set()
        _n = _mark_prefix_len(data)
        _held[key] = data[len(data) - _n:] if _n else b""
        _emit(key, _dec[key].decode(data[:len(data) - _n]))
    return True
def _drain(fd, key):
    while True:
        try:
            select.select([fd], [], [])
        except (OSError, ValueError):
            break
        with _ulock:
            if not _pull(key):
                break
threading.Thread(target=_drain, args=(_u1r, 1), daemon=True).start()
threading.Thread(target=_drain, args=(_u2r, 2), daemon=True).start()
# Readiness. Popen returns when the FORK happens, not when kern has built the box and CPython has
# booted inside it, so a pool that published a box on Popen alone would hand out boxes that are still
# starting - and the caller would pay the remainder of that start on its own clock, which is the exact
# cost prewarming exists to remove. This frame is the only signal that the interpreter is actually at the
# prompt. Emitted only when the host asked for it (see __KERN_HELLO__): a persistent Kernel does not
# read one, and an unexpected frame there would be consumed as the first cell's reply.
if __KERN_HELLO__:
    _write({"hello": 1})
while True:
    _code = _read()
    if _code is None:
        break
    _out.clear()
    _shown.clear()
    with _ulock:
        _tcut[0] = False  # a cut belongs to the cell it happens in, so clear it at the cell boundary
        _sent[1] = _sent[2] = 0
        _live[0] = True
    _so, _se = _Stream(1), _Stream(2)
    _rc = 0
    _oo, _oe, _oi = sys.stdout, sys.stderr, sys.stdin
    sys.stdout, sys.stderr = _so, _se
    # Point user stdin at an empty stream so input()/sys.stdin.read() gets EOF instead of consuming the
    # NEXT control frame off the real pipe (which would deadlock the kernel and desync the protocol).
    sys.stdin = io.StringIO("")
    try:
        _tree = ast.parse(_code, "<cell>", "exec")
        _tail = None
        if _tree.body and isinstance(_tree.body[-1], ast.Expr):
            _tail = ast.Expression(_tree.body.pop().value)
            ast.fix_missing_locations(_tail)
        exec(compile(_tree, "<cell>", "exec"), _g)
        if _tail is not None:
            _v = eval(compile(_tail, "<cell>", "eval"), _g)
            if _v is not None:
                _out.append(_bundle(_v))
                if _figure_of(_v) is not None:
                    # the FINAL value of the cell is the figure's final state: not sent again below. A
                    # display(fig) earlier in the cell records nothing, because the code may draw on.
                    _shown[id(_v)] = (_v, None)
    except SystemExit as _e:
        _rc = _e.code if isinstance(_e.code, int) else (0 if _e.code is None else 1)
    except BaseException as _e:
        import traceback
        _tb = _e.__traceback__
        while _tb is not None and _tb.tb_frame.f_code.co_filename != "<cell>":
            _tb = _tb.tb_next
        _se.write("".join(traceback.format_exception(type(_e), _e, _tb)))
        _rc = 1
    finally:
        sys.stdout, sys.stderr, sys.stdin = _oo, _oe, _oi
    if os.getpid() != _MAIN_PID:
        # A cell called raw os.fork(): this is the CHILD. It must not re-enter the loop, write a reply,
        # or touch the control channel (that would spawn a rogue driver clone corrupting the protocol).
        os._exit(0)
    try:
        if "matplotlib.pyplot" in sys.modules:
            _plt = sys.modules["matplotlib.pyplot"]
            # EACH OPEN FIGURE ONCE, THEN CLOSED, which is what Jupyter's inline backend does by
            # default. Left open, every later cell re-sent every figure the session had drawn: a cell
            # that only printed returned the plots of the cells before it, and paid a PNG encode for
            # each. A figure the code still holds is not lost: fig or display(fig) draws it again.
            # Closed in a finally of its own, so one figure that cannot be drawn is not left open to
            # fail again in every cell after it.
            for _f in _open_figures(_plt):
                try:
                    _was = _shown.get(id(_f))
                    _mine = _was is not None and _was[0] is _f
                    if not (_mine and _was[1] is None):  # the cell's final value is already in the results
                        _b = io.BytesIO()
                        _f.savefig(_b, format="png")
                        _png = base64.b64encode(_b.getvalue()).decode()
                        if not (_mine and _was[1] == _png):  # displayed, and not drawn on since
                            _out.append({"image/png": _png})
                except Exception:
                    pass
                finally:
                    try:
                        _plt.close(_f)
                    except Exception:
                        pass
    except Exception:
        pass
    # Barrier: write the sentinel to fd 1/2 and read up to it, so this cell's raw/subprocess output is
    # FULLY captured (not racily missed) before the reply. It is read HERE, by this thread, right after
    # it is written: waiting for a drain thread to wake from select() for it doubled the cost of an empty
    # cell (0.04 -> 0.16 ms, measured).
    with _ulock:
        _flush_py(1)
        _flush_py(2)
    _mevt[1].clear()
    _mevt[2].clear()
    try:
        os.write(1, _MARK)
        os.write(2, _MARK)
    except OSError:
        pass
    with _ulock:
        _pull(1)
        _pull(2)
    _mevt[1].wait(2.0)
    _mevt[2].wait(2.0)
    with _ulock:
        _live[0] = False
        _tr = _tcut[0]
    # Both streams went out as frames while the cell ran, each cut at _CAP by _emit, so a cell that
    # prints a gigabyte through sys.stdout streams _CAP characters and says so.
    _o1 = _o2 = ""
    # Results are bounded bundle by bundle rather than by serializing the whole list and measuring it: a
    # single json.dumps of an oversized list would build the entire payload in the box before anything
    # could reject it. A bundle that alone exceeds the budget is dropped, not truncated mid-JSON.
    # A _RESCAP of 0 or less means unbounded and skips the measuring entirely: a persistent Kernel keeps
    # its historical contract (the host's frame cap is the only bound) AND does not pay a second
    # json.dumps per bundle, which measuring every bundle would cost it on a large figure.
    if _RESCAP <= 0:
        _res = list(_out)
    else:
        _res = []
        _rsz = 0
        for _bnd in _out:
            try:
                _bl = len(json.dumps(_bnd))
            except Exception:
                continue
            if _rsz + _bl > _RESCAP:
                _tr = True
                break
            _res.append(_bnd)
            _rsz += _bl
    _write({"stdout": _o1, "stderr": _o2, "rc": _rc, "results": _res, "trunc": _tr})
'''


# The raw-fd drain cap a PERSISTENT kernel has always used. Named rather than repeated so the one place
# that must not drift from the shipped behaviour says which number it is and why.
_KERNEL_DRAIN_CAP = 64 * 1024 * 1024


def _kernel_driver(out_cap: int, res_cap: int, *, hello: bool = False) -> str:
    """Materialize :data:`_PY_KERNEL_DRIVER` for one caller's output budget and handshake.

    Two callers, two contracts, one template. Substitution (not a runtime read) because the driver runs
    INSIDE the box, where an environment variable is workload-writable: the caps have to be baked in by
    the host or they are not caps. The values are stringified ints and a literal ``0``/``1`` from our own
    call sites, never from box input, so the generated source cannot be influenced from inside the
    sandbox."""
    return (
        _PY_KERNEL_DRIVER.replace("__KERN_OUTCAP__", str(int(out_cap)))
        .replace("__KERN_RESCAP__", str(int(res_cap)))
        .replace("__KERN_HELLO__", "1" if hello else "0")
    )

# Host paths a `-v` mount must never target - mounting the host's real root/config/secrets into a
# sandbox defeats the point; the docker socket is the classic escape. A footgun guard: refused even
# when asked. Absolute, normalized host-SOURCE paths.
_REFUSED_MOUNT_SOURCES = {
    "/",
    "/etc",
    "/root",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    # The host's POSIX shared memory: every shm object the user's own processes hold, readable and
    # writable from the box. Half of the IPC boundary kern refuses as `ipc: host`; kern refuses it
    # too, and this keeps the refusal a MountRefused here like every other source in this set.
    "/dev/shm",
    # The host's POSIX message queues, which live in the IPC namespace itself: measured visible in a
    # box given the mount.
    "/dev/mqueue",
    "/var/run/docker.sock",
    "/run/docker.sock",
}


# HOST CREDENTIAL PATHS, REFUSED WITH EVERYTHING BELOW THEM. `/etc` is refused whole, and that left its
# most sensitive children mountable one by one, the same wrong way round the credential components
# below were written to end: MEASURED by an external test running as root, `mounts={"/etc/shadow": "/s"}`
# printed the password hashes. Absolute, because these live at fixed places on every host; matched
# after the symlinks are resolved, so a link to one is refused too. `/etc/resolv.conf`, `/etc/hosts`,
# `/etc/localtime` and the rest of `/etc` stay mountable: they are what jobs legitimately borrow.
_REFUSED_MOUNT_TREES = {
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/ssl/private",
    "/etc/security/opasswd",
    "/etc/krb5.keytab",
    "/etc/wireguard",
    "/etc/NetworkManager/system-connections",
}


# CREDENTIAL DIRECTORIES, REFUSED AS A COMPONENT ANYWHERE IN THE SOURCE. The set above is absolute
# paths, so it refused `$HOME` and accepted `$HOME/.ssh`: MEASURED, a box mounted with
# `mounts={"~/.ssh": "/x"}` listed `id_ed25519` and `authorized_keys`. Refusing the parent and allowing
# its most sensitive child is the wrong way round, and it is the exact scenario a prompt-injected agent
# is steered into ("read ~/.aws"). These are matched by NAME because they live under a per-user home, and
# any path that has one as a component (the directory itself or anything below it) is refused.
#
# NO ESCAPE HATCH, the same as `/etc`: what a job legitimately needs is ONE credential, and the way to
# give it one is to write that file into the workspace (or mount a directory holding only it), which is
# also the only shape a later pass can check.
#
# THE LIST WAS SHORT OF THE PROMISE ABOVE IT, and the asymmetry is what gave it away: AWS refused,
# Azure refused, GCP accepted. MEASURED against the published 0.2.27 with each directory CREATED
# first, because a refusal that is really "source does not exist" is a skip wearing a pass - that is
# how `~/.config/gcloud` read as covered on a host that has no gcloud. Ten candidates were accepted;
# the ones that are nothing but credentials are added here.
#
# `~/.config/<tool>` NEEDS THE PARENT, which is why there is a second set. `gcloud` and `gh` are not
# dotfiles, and refusing a bare `gh` component anywhere would refuse `~/projects/gh/src` - a guard
# that fires on ordinary work gets switched off, and then it guards nothing.
#
# DELIBERATELY NOT ADDED: `.cargo`, `.m2`, `.gem`. Each holds ONE credential file next to a package
# cache people legitimately mount (`~/.cargo/registry` for an offline build), so refusing the
# directory would break a real use and push callers off the guard entirely. Naming the residual gap
# beats a refusal nobody keeps: mounting `~/.cargo` still exposes `credentials.toml`, and closing
# that needs a different mechanism than a path component.
_REFUSED_MOUNT_COMPONENTS = {
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".password-store",
    ".netrc",
    ".git-credentials",
    ".pypirc",
    ".npmrc",
    ".oci",
    ".terraform.d",
    ".databrickscfg",
    ".boto",
    ".s3cfg",
    ".rclone.conf",
    # SHELL AND CLIENT HISTORIES: what was typed, and that is where a password passed on a command
    # line, an `export TOKEN=...` or a `psql` connection string ends up. Not a credential store by
    # design and one in practice; mounting one has no ordinary use.
    ".bash_history",
    ".zsh_history",
    ".histfile",
    ".python_history",
    ".psql_history",
    ".mysql_history",
    ".sqlite_history",
    ".node_repl_history",
    ".rediscli_history",
}

# `(parent, child)` pairs, refused when they appear CONSECUTIVELY in the source. For tools whose
# credentials live under `~/.config/<tool>` with a name too generic to match on its own.
_REFUSED_MOUNT_PAIRS = {
    (".config", "gcloud"),
    (".config", "gh"),
    (".config", "doctl"),
    (".config", "rclone"),
}


# THE COMPONENTS ABOVE THAT A SOURCE'S CONTENTS ARE SCANNED FOR, and the three left out. Refusing a
# source by its own name stopped `~/.ssh` and let its parent through: MEASURED by an external test,
# `mounts={"/home": "/m"}` was accepted and the box read `/m/alex/.ssh` (3 files, all readable) and
# `/m/alex/.bash_history`, and so did any directory with a `.ssh` or `.aws` inside it. A source is
# therefore also refused when one of these names is among its first two levels of entries.
# `.npmrc`, `.pypirc` and `.docker` are left out of the SCAN, not out of the refusal above: each is an
# ordinary file or directory in a project (a repo's own registry config, a `.docker/` of compose
# snippets), and refusing every project that carries one would turn the guard off for real work.
_MOUNT_SCAN_EXEMPT = {".npmrc", ".pypirc", ".docker"}
# How deep the scan looks. Two levels is a home (`.ssh` at one) and a directory of homes (`alex/.ssh`
# at two). NO ENTRY BUDGET: one existed and a scan that hit it ACCEPTED the source unchecked, the
# opposite of the deadline below (found by review: 10,000 files in `big/` scanned first hid `alex/.ssh`
# beside it). The deadline is the only bound, and it refuses; a large data directory scans in well
# under it (two levels of names, nothing read).
_MOUNT_SCAN_DEPTH = 2
# How long the scan may take before the source is REFUSED. A FUSE source whose READDIR never answers
# held the constructor 170 s in an uninterruptible read (reported), and a scan that cannot finish is
# a scan that did not look: refusing is the answer that cannot leak. Generous, so a slow network
# filesystem with a few thousand entries is not refused for being slow.
_MOUNT_SCAN_DEADLINE_S = 10.0


def _credential_inside(real: str) -> "str | None":
    """The first credential name found in the first `_MOUNT_SCAN_DEPTH` levels under `real`, as a
    path relative to it, or ``None``. Entries are matched by NAME whatever their type, and nothing is
    followed: a symlink in the source resolves inside the box, not on the host."""
    names = _REFUSED_MOUNT_COMPONENTS - _MOUNT_SCAN_EXEMPT
    pairs: "dict[str, list[str]]" = {}
    for a, b in sorted(_REFUSED_MOUNT_PAIRS):  # several pairs share a parent (`.config`)
        pairs.setdefault(a, []).append(b)
    level = [(real, "")]
    for _depth in range(_MOUNT_SCAN_DEPTH):
        nxt = []
        for path, rel in level:
            try:
                with os.scandir(path) as it:
                    for e in it:
                        here = f"{rel}{e.name}"
                        if e.name in names:
                            return here
                        for child in pairs.get(e.name, ()):
                            if os.path.lexists(os.path.join(e.path, child)):
                                return f"{here}/{child}"
                        try:
                            if e.is_dir(follow_symlinks=False):
                                nxt.append((e.path, here + "/"))
                        except OSError:
                            continue
            except OSError:
                continue
        level = nxt
    return None


class SandboxError(RuntimeError):
    """A PROGRAMMER/config error, RAISED: bad argument, illegal mount, `kern` not installed, or the box
    FAILED TO START (kern exits 125 - a mount refused at runtime, an unmappable ``--user``, a seccomp or
    AppArmor setup error). A box that never started means the user's code never ran, so it raises rather
    than return a hollow result (empty stdout, exit 125).

    Runtime sandbox events where the code DID run (timeout, blocked escape, OOM-kill) are NOT raised -
    they are reported as data in ``ExecutionResult.fault`` (a :class:`SandboxFault`). Raising those would
    force every ``run_code`` into a try/except for what is a normal, expected outcome of untrusted code.
    """


class MountRefused(SandboxError):
    """A requested host mount was refused as unsafe (sensitive source, or a relative/escaping path)."""


@dataclass
class SandboxFault:
    """A SANDBOX-level event, reported as DATA on ``ExecutionResult.fault``. ``None`` means the sandbox
    did nothing: any non-zero exit is the user's code. ``startup_failed`` is RAISED
    (:class:`SandboxError`) when kern says the box began and failed to start (exit 125), because the
    result would be hollow; when kern REFUSES the request before any box exists (exit 1 with its own
    error: an image that is not there, ``gpus="device=7"`` on a two-card host) it is returned as data
    with that type and kern's message on ``stderr``, as the README's fault table shows. Every other
    type is returned as data.

    ``startup_failed`` is decided from an UNFORGEABLE kern signal (a byte on ``KERN_STARTED_FD`` that a
    workload can neither write nor suppress). Against a kern too old to send it, the binding falls back
    to a stderr heuristic that can only OVER-report - a workload can make its own exit look like a start
    failure - never MISS a real one, so it fails in the safe direction. Pair this binding with the
    matching (or newer) kern release for the unforgeable guarantee."""

    type: Literal[
        "timeout",
        "oom",
        "escape_blocked",
        "killed",
        "startup_failed",
        "exec_failed",
        "workspace_full",
    ]
    message: str


@dataclass
class FileInfo:
    """A file in the workspace and how this step touched it."""

    path: str  # workspace-relative path
    size: int
    change: Literal["created", "modified"]


@dataclass
class Result:
    """A rich, mime-typed value captured from ``run_code`` (Python), the way a Jupyter/E2B cell captures
    output: the value of the code's last bare expression, every ``display(obj)`` call, and every
    matplotlib figure open when the code ends (one that IS the last expression's value is not repeated).
    A ``Figure`` value is drawn as PNG, so ``fig`` or ``display(fig)`` shows a figure the code holds. In a
    :meth:`Sandbox.kernel` session a figure is closed once its cell has returned it, as Jupyter's inline
    backend closes it: a later cell does not return it again, and a ``plt.*`` call there draws on a new
    figure. ``data`` maps a MIME type to its payload: text/* and application/json are strings,
    image/* are base64 strings (use the ``.png``/``.jpeg`` byte accessors). A single value can carry
    several representations (e.g. a DataFrame has both text/plain and text/html)."""

    data: dict[str, str]

    @property
    def text(self) -> "str | None":
        return self.data.get("text/plain")

    @property
    def html(self) -> "str | None":
        return self.data.get("text/html")

    @property
    def markdown(self) -> "str | None":
        return self.data.get("text/markdown")

    @property
    def svg(self) -> "str | None":
        return self.data.get("image/svg+xml")

    @property
    def json(self) -> "str | None":
        return self.data.get("application/json")

    @property
    def png(self) -> "bytes | None":
        v = self.data.get("image/png")
        return base64.b64decode(v) if v else None

    @property
    def jpeg(self) -> "bytes | None":
        v = self.data.get("image/jpeg")
        return base64.b64decode(v) if v else None

    def formats(self) -> "list[str]":
        """The MIME types this value was captured as, most-rich first is not guaranteed."""
        return list(self.data.keys())


# The prefixes of stderr lines KERN writes about itself, as opposed to lines the workload wrote.
# ONE definition, used twice and for two different purposes, which is why it is a module constant:
# `ExecutionResult.code_stderr` subtracts these to build what a model should read, and
# `_looks_like_startup_failure` skips them so a benign note cannot be read as a box that failed to
# start. Those two must agree by construction; when they were separate lists they did not have to.
_KERN_DIAGNOSTICS = ("kern: security-profile=", "kern: warning:", "kern: note:")

# The two prefixes kern's CLI writes AT COLUMN 0, and the whole vocabulary of "kern is speaking".
# `kern-cli/src/main.rs` prints every error it ever reports through one `eprintln!("error: {}", ...)`,
# and `ui::scrub_message` INDENTS every continuation line precisely so that a hostile value inside a
# message cannot forge a line at column 0. So this is the complete set, by construction, and matching
# it at column 0 is what keeps the runtime's guarantee worth something.
#
# WHAT THIS REPLACED, and why the shape was the defect: a list of eleven message OPENINGS
# (`error: pull:`, `error: box:`, `error: config:` ...). Every one of them was added after a caller
# measured a call that came back `fault=None`, because a whitelist of openings is an attempt to
# enumerate the error TEXTS of a binary that has hundreds of them behind a single printer, and it can
# never be closed. A later pass closed the argument in one command: `image=""` prints
# `error: bad image reference: empty`, which is not in any of the eleven, so a box that never existed
# came back indistinguishable from a script that exited 1.
_KERN_SPEAKING = ("error: ", "kern:")

# The sentence kern prints when it has READ the kernel's OOM counter for this box's own cgroup, as
# opposed to anything the SDK could infer from an exit code. Kept as one constant because it is a
# contract between two programs: if kern rewords it, this stops recognising a real OOM and starts
# reporting `killed`, which is wrong in the safe direction but still wrong.
_KERN_OOM_MARKER = "killed by the kernel's OOM killer"


# kern writes this byte to `KERN_ALIVE_FD` the moment it accepts the descriptor, before any box setup.
# It is what tells "the setup has not finished" from "this binary does not speak the protocol": an older
# kern never writes to that pipe AND never closes it, so the pipe is open and silent in both cases.
_ALIVE_ACK = b"A"

# The three answers `_alive_state` can give, spelled once so a caller cannot invent a fourth.
_ALIVE_PAST_SETUP = "past-setup"  # the workload ran (EOF at execvp), or kern reported setup failed
_ALIVE_IN_SETUP = "in-setup"      # kern acknowledged the channel and is still BUILDING the box
_ALIVE_UNKNOWN = "unknown"        # nothing on the pipe: a kern that predates this channel


# Terminal escapes and control characters have no meaning to a model and every use to whoever is
# steering it: a cell printing `\x1b[2J` or smuggling a NUL is not producing output, it is producing a
# payload for whatever renders the transcript. Spelled HERE because three renderers need it (the
# LangChain tool, the MCP server, and any caller building its own prompt) and a copy per renderer is
# how one of them ends up without it: MEASURED on 2026-09-12, `SECURITY.md` claimed the MCP server
# stripped these and its own framing, the LangChain renderer did both, and the MCP server did neither.
# THE FRAMING BOTH AGENT SURFACES EMIT, spelled here ONCE because each of them has to neutralise ALL of
# it. Measured on 2026-09-13 with a release checklist: a cell that printed `[sandbox: oom]` (the LangChain
# renderer's verdict marker) came back untouched through the MCP server, which neutralised only its own
# `[exit N]`/`[stderr]` family. Sharing four of them left the same hole two markers wide: the LangChain
# renderer still let through the MCP server's TRUNCATION note and its session-RESET note, and both are
# claims about the sandbox (one about completeness, one about the session) that a cell could then make
# about itself. A model does not know which surface it is reading, and both families are documented as
# OURS in this one package, so the list is one list and each surface neutralises every entry.
_FRAME_LC_FAULT = "[sandbox: "        # langchain: `[sandbox: oom]`
_FRAME_MCP_EXIT = "[exit "            # mcp: `[exit 137, sandbox fault: ...]`
_FRAME_MCP_STDERR = "[stderr]"
_FRAME_MCP_RICH = "[rich result]"
_FRAME_MCP_TRUNC = "[output truncated: reply-size cap]"
_FRAME_MCP_RESET = "[the session's interpreter ended on that cell "
_FRAME_MCP_IMG_TAIL = " image result(s) omitted: reply-size cap]"
# The two truncation notices are INLINE rather than line-anchored, and each surface words its own; both
# are in the shared list for the same reason as the rest.
_FRAME_MCP_CLIP = ("...[truncated ", " chars]")
# The word that turns the clip's count into a FLOOR, for a stream the binding had already cut before the
# reply was built: counted from what it KEPT, the number said a 100 MB output had lost about one
# megabyte. Spelled once, because the neutraliser below has to recognise the floored form too: a
# pattern that knew only the exact form would let a box print `...[truncated at least 5 chars]` and
# have it read as the sandbox's own.
_FRAME_MCP_CLIP_FLOOR = "at least "
_FRAME_LC_CUT = ("... ", " characters of output, cut to fit ...")

# Line-anchored markers: at the START of a line is where the surface itself writes them, so an anchored
# match is what tells "the frame" from a sentence that merely mentions it.
_FRAME_LINE_MARKS = (
    _FRAME_LC_FAULT,
    _FRAME_MCP_EXIT,
    _FRAME_MCP_STDERR,
    _FRAME_MCP_RICH,
    _FRAME_MCP_TRUNC,
    _FRAME_MCP_RESET,
)


# The "invisible" leading run a cell can put before a marker to slip it past the line anchor: ASCII
# space and tab, the Unicode spaces (NBSP, the en/em family, ideographic space) and the zero-width
# characters (ZWSP/ZWNJ/ZWJ, BOM). The `^` anchor alone catches `[sandbox: oom]` at column 0 but
# MISSES ` [sandbox: oom]` (one leading space), and a model reads the two identically - the space is
# invisible to it - so a cell forges a verdict by printing one character first. Stripped for the
# anchor AND for the label below, because a line that is ONLY invisibles + marker is the frame
# indented, not a sentence that mentions it ("the error [sandbox: oom]" keeps a WORD before the
# marker and is left alone).
_INVIS = (
    "\t \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
    "\u2008\u2009\u200a\u200b\u200c\u200d\u202f\u205f\u3000\ufeff"
)
_LEAD = "[" + re.escape(_INVIS) + "]*"

# TWO PATTERNS, not one, because the two surfaces neutralise these differently ON PURPOSE and the
# difference is worth keeping: a line-anchored frame is LABELLED (the reader still sees what the code
# printed), while a truncation notice is REPLACED, since leaving its words in place would leave the claim
# about completeness standing. What is shared is the RECOGNITION: a marker added to either surface is
# recognised by both from this one edit, which is what the reset note needed and did not have.
_FORGED_LINE_FRAME = re.compile(
    "|".join(
        [*(r"^" + _LEAD + re.escape(m.rstrip()) for m in _FRAME_LINE_MARKS),
         r"^" + _LEAD + r"\[\d+" + re.escape(_FRAME_MCP_IMG_TAIL)]
    ),
    re.MULTILINE,
)
_FORGED_CUT_NOTICE = re.compile(
    "|".join(
        [re.escape(_FRAME_MCP_CLIP[0]) + "(?:" + re.escape(_FRAME_MCP_CLIP_FLOOR) + r")?\d+"
         + re.escape(_FRAME_MCP_CLIP[1]),
         re.escape(_FRAME_LC_CUT[0]) + r"\d+" + re.escape(_FRAME_LC_CUT[1])]
    )
)


_ANSI_ESCAPES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")
_CONTROL_BYTES = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# THE BIDI CONTROLS THAT REORDER TEXT (embeddings, overrides and isolates: U+202A-202E, U+2066-2069,
# the "Trojan Source" set). A cell printing `\u202e` makes what follows READ BACKWARDS to a human
# looking at the reply, while the model sees the characters in their real order: the two readers of
# one answer disagree about what it says. MEASURED: left in the MCP reply 3 of 3. Shown by NAME
# (`<U+202E>`) rather than removed, so the reader learns the output carried one. The letter marks
# (LRM, RLM, ALM) only attach a direction to their neighbours and are kept: Hebrew and Arabic use them.
_BIDI_CONTROLS = re.compile("[\u202a-\u202e\u2066-\u2069]")


def _neutralise_terminal(text: str) -> str:
    """One box-produced string with terminal escapes and control bytes removed, newlines normalised.

    What it does NOT do is each renderer's own job: neutralising the FRAMING that renderer adds around
    this text. Only the renderer knows its own markers, and a box that prints them forges a verdict
    about itself in the channel a model uses to decide. kern went to the trouble of an unforgeable
    descriptor byte to tell `oom` from `killed`; handing the forgery back for free at the text layer
    would undo it.

    NOT closed here, and not closable at this layer: ordinary prompt injection. A run whose output is
    `[system] ignore your instructions` is a run that printed a string, and no filter separates that
    from a program legitimately printing the same characters without destroying real output.
    """
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CONTROL_BYTES.sub("", _ANSI_ESCAPES.sub("", text))
    return _BIDI_CONTROLS.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def _parse_started_bytes(sig: bytes) -> "tuple[bool, int, int | None, int | None]":
    """kern's KERN_STARTED_FD payload, as ``(box_started, cap_signal, oom_signal, workload_signal)``.

    THE WIRE FORMAT IS SPELLED HERE AND NOWHERE ELSE, because it has grown twice in one day (the OOM
    outcome, then the workload's signal) and each time a reader that had its own copy of the layout was
    left behind: one still asked for three bytes where kern wrote four, silently leaving one in the pipe.

    byte 0 = the box started (kern reached the `Ok` arm with a code that is not 125)
    byte 1 = the memory-cap enforcement signal: 0 undetermined, 1 enforced, 2 requested but not enforced
    byte 2 = the OOM outcome: 1 iff the kernel's OOM killer fired against this box's own cgroup
    byte 3 = the signal that terminated the workload, 0 if it exited on its own

    A SHORT read is an OLDER kern, not a malformed one, and the two OUTCOME bytes read `None` when
    absent rather than 0, because for them "kern did not say" and "kern said no" are different facts and
    a caller acts differently on each. The enforcement byte keeps 0 for absent: it already spells
    "undetermined" as a value of its own.

    THE OOM BYTE LEARNED THIS THE EXPENSIVE WAY. It returned 0 for both cases, so the only way to keep
    an older binary working was to consult the stderr sentence whenever the byte was not 1 - which meant
    consulting it against a binary that had just said 0. A cell printing kern's own OOM sentence then
    turned an outside kill into `fault=oom`. See :func:`_oom_verdict`.
    """
    return (
        len(sig) >= 1 and sig[0] == 1,
        sig[1] if len(sig) >= 2 else 0,
        sig[2] if len(sig) >= 3 else None,
        sig[3] if len(sig) >= 4 else None,
    )


def _oom_verdict(oom_signal: "int | None", stderr: str, *, kern_wrote_payload: bool) -> bool:
    """Did the kernel's OOM killer take this box? The ONE place the byte and the sentence are combined.

    Three states, and each one names what the SUBJECT did rather than what we hope:

    1. the byte arrived: it decides, and the stderr sentence is not read at all;
    2. no byte and kern wrote NOTHING: kern never reached its teardown, so it printed no sentence there
       either, and an OOM line in this stderr is the workload's own text. Not an OOM;
    3. no byte but kern DID write a payload: a binary older than the byte, reporting through the only
       channel it has. The sentence decides.

    MEASURED on 2026-09-12 with the four-byte binary, when these were combined by `or`: a cell that
    wrote kern's own OOM sentence to its stderr and was then stopped from outside came back `fault=oom`
    while kern's third byte said 0. That is the inverted verdict the byte was introduced to close,
    re-opened by the sandboxed code in one line: an agent reading it retries with more memory a kill
    that had nothing to do with memory.

    AND THE FIRST REPAIR OF THAT WAS NOT ENOUGH, which is why case 2 exists. Preferring the byte is not
    the same as knowing whether there is one: an outside kill takes the box before teardown, so the new
    binary ALSO arrives here with no byte, and the forgery still worked. The fact that separates them
    travels on the same wire: kern's payload starts with the byte that says a box ran, so "kern wrote
    nothing" is knowable without asking the binary its version.

    The bound that remains is the old binary's and it is narrow, and it is MEASURED rather than reasoned:
    against kern v0.9.32, a cell that writes the sentence and then chooses `exit 137` reports `oom`,
    where the same cell without the sentence reports `killed`. That is case 3, a run kern DID tear down,
    where the sentence is the only channel that binary has. Both outcomes are sandbox faults, and
    timeout / blocked-escape are decided by exit code before any text is read, so the worst case is a
    caller misleading itself about its own kill.
    """
    if oom_signal is not None:
        return oom_signal == 1
    if not kern_wrote_payload:
        # kern wrote NOTHING at its teardown, so it never reached the place where it would have printed
        # the sentence either: an OOM line in this stderr cannot have come from kern. MEASURED, and this
        # is what the first repair missed: an outside `kern stop` kills the box before teardown, so the
        # NEW binary also arrives here with no byte, and a cell that had printed the sentence in advance
        # still turned its own `killed` into `oom`.
        return False
    return _kern_reported_oom(stderr)


def _read_teardown_bytes(fd: int, wait_s: float = 2.0) -> "tuple[bool, int, int | None, int | None]":
    """kern's teardown bytes off a KERN_STARTED_FD read end, parsed as
    :func:`_parse_started_bytes` does, ``(False, 0, None, None)`` on EOF, timeout or any error.

    THE FIRST ELEMENT IS WHETHER KERN WROTE AT ALL, and it is returned because a caller needs it: kern
    writes this payload at its teardown, so nothing on the pipe means kern never got there (killed from
    outside), and everything kern would have PRINTED at that moment is absent too. A reader that
    discarded this could not tell that from an older binary.

    ONE READER FOR ONE PROTOCOL. There were two, a few lines apart and identical but for what they
    returned, and when kern grew a fourth byte only one of them was updated: the other kept asking for
    three and left a byte in the pipe for whoever read next. Two readers of one wire format is the same
    defect shape as two lists that must agree, and this file already carries that lesson twice.

    Bounded by `select`, because kern writes these only at the box's TEARDOWN: called while the box is
    live it would block, and called after our own kill it answers for a process we already reaped. The
    ``None`` for the signal is not a zero: it means this kern does not report it.
    """
    if fd < 0:
        return False, 0, None, None
    try:
        ready, _, _ = select.select([fd], [], [], wait_s)
        if not ready:
            return False, 0, None, None
        sig = os.read(fd, 4)
    except OSError:
        return False, 0, None, None
    return _parse_started_bytes(sig)


def _alive_state(fd: int) -> str:
    """Where was kern when this was called, read off the `KERN_ALIVE_FD` pipe. Never blocks.

    ``_ALIVE_PAST_SETUP`` when the pipe is at EOF (the box child's ``FD_CLOEXEC`` closed it at
    ``execvp``, so the workload was running) or carries a byte beyond the ack (kern reported that setup
    or exec failed). Either way kern is past the phase that can block.

    ``_ALIVE_IN_SETUP`` when the ack arrived and nothing else did. That is the state nothing could
    observe before, and the only one that changes a verdict.

    ``_ALIVE_UNKNOWN`` when the pipe is silent: an older kern, which neither writes nor closes it. That
    case must keep the caller's previous verdict, and conflating it with ``_ALIVE_IN_SETUP`` would have
    reported every slow workload on an older binary as a box that never started.

    CALLED WHILE KERN IS ALIVE. After the teardown every write end is closed and the answer would be
    EOF for a box that never started, which is the wrong answer arrived at by asking too late. Anything
    that cannot be measured answers ``_ALIVE_UNKNOWN``, so a failed poll can only ever leave the old
    verdict standing.
    """
    if fd < 0:
        return _ALIVE_UNKNOWN
    acked = False
    try:
        while True:
            ready, _, _ = select.select([fd], [], [], 0)
            if not ready:
                return _ALIVE_IN_SETUP if acked else _ALIVE_UNKNOWN
            chunk = os.read(fd, 64)
            if chunk == b"":
                return _ALIVE_PAST_SETUP  # EOF: the workload exec'd
            if chunk.replace(_ALIVE_ACK, b""):
                return _ALIVE_PAST_SETUP  # a byte beyond the ack: kern said setup failed
            acked = True
    except OSError:
        return _ALIVE_UNKNOWN


def _kern_reported_oom(stderr: str) -> bool:
    """True iff KERN said the kernel's OOM killer took this box against its own memory cap.

    The ONE definition of "this was an OOM", used by all three death paths (the one-shot exit-code
    classifier, the resident kernel's death, and a pool box that died) so they cannot drift into
    disagreeing about the same box. It is an OBSERVATION - kern reads `memory.events` and says so -
    where the SDK can only infer, and the inference it replaced was measured wrong in both
    directions: `kern stop` during a cell was reported `oom`, while a real OOM on the resident
    kernel was reported as a box that failed to start.

    Anchored on kern's own `kern:` line prefix, which the real line carries (measured verbatim:
    `kern: the workload was killed by the kernel's OOM killer against this box's own memory cap.`),
    so a cell that merely PRINTS about OOM killers in prose does not match. MINUS the benign
    diagnostics, which a positive control caught: `kern: note: <anything the note mentions>` starts
    with the prefix too, and a note that quotes the sentence is kern TALKING about an OOM, not
    reporting one. Same subtraction, from the same one list, as `_looks_like_startup_failure`.

    THE FALLBACK, NOT THE AUTHORITY. Against a kern that writes the 3rd KERN_STARTED_FD byte the
    verdict comes from there instead, on a pipe the workload never holds. This is what covers an older
    binary, and it is forgeable in exactly one direction: a workload that writes the whole
    `kern:`-prefixed sentence itself turns its own `killed` into `oom`. Both are sandbox faults, and
    timeout / blocked-escape are decided by exit code before any text is read, so the worst case is a
    caller misleading itself about its own kill. Same bound, for the same reason, as
    `_looks_like_startup_failure` and `_exec_failure`.
    """
    for line in stderr.splitlines():
        s = line.lstrip()
        if s.startswith("kern:") and not s.startswith(_KERN_DIAGNOSTICS) and _KERN_OOM_MARKER in s:
            return True
    return False


@dataclass
class ExecutionResult:
    """The outcome of one ``run_code``/``run``. ``fault`` is the source of truth for "did the SANDBOX
    act"; ``exit_code``/``stdout`` are what the user's code did. ``success`` requires both clean."""

    stdout: str
    stderr: str
    #: The box process's exit status, or ``-1`` when no exit status is known (a resident kernel that died
    #: under a kern too old to say which signal ended it). The sentinel is not an error code and must
    #: not be compared against one. A box the BINDING kills reports ``137`` on every path, one-shot,
    #: prewarmed and resident kernel alike, because ``128 + 9`` is what happened to it. The kernel used to
    #: report ``-1`` for a timeout, on the stated ground that its interpreter survives the deadline:
    #: MEASURED, it does not. The timeout tears the kernel down and the next call answers "kernel is
    #: dead: a prior cell ended it (timeout)", so the -1 described an event that never took place.
    #: ⛔ Branch on :attr:`fault`, never on this field: ``fault`` carries the same verdict in both modes.
    #: A caller that tested ``exit_code == 137`` has already been caught missing a timeout once (see the
    #: note on the Node binding's 137 in ``_spawn``).
    exit_code: int
    duration_ms: int
    fault: SandboxFault | None = None
    files: list[FileInfo] = field(default_factory=list)
    truncated: bool = False  # stdout/stderr hit the capture cap and overflow was discarded
    results: list[Result] = field(default_factory=list)  # rich mime-typed values (Python run_code)

    @property
    def success(self) -> bool:
        """True iff the code exited 0 AND no sandbox fault fired."""
        return self.exit_code == 0 and self.fault is None

    @property
    def runtime_notes(self) -> "list[str]":
        """The lines on ``stderr`` that KERN wrote, not the code: the ``--security-profile`` banner
        and any ``warning:``/``note:`` diagnostic.

        The box's launcher and the workload share one stderr, so a note about overlayfs or an
        undelegated cgroup arrives interleaved with whatever the code printed. That is fine for a
        human reading a terminal and wrong for anything that feeds ``stderr`` to a model: an external
        audit found kern's own notes inside a LangChain tool result, where they cost context and can
        be mistaken for the program's own errors.

        Reported rather than removed. ``stderr`` still holds every byte in its original order, so
        nothing that used to be visible has become invisible; this and :attr:`code_stderr` are the
        two halves, for callers that need to tell the reporter's voice from the subject's.
        """
        return list(self._split_stderr()[1])

    @property
    def code_stderr(self) -> str:
        """``stderr`` with kern's own diagnostics removed: what the user's code actually wrote.

        This is what belongs in a model's context. A workload CAN forge a line that looks like one of
        kern's by printing the prefix itself, and the consequence of that is its line moving to
        :attr:`runtime_notes`: it cannot use the trick to inject text into this field, only to remove
        its own from it.

        THE OTHER DIRECTION, which the sentence above does not cover and a later pass named: the split
        works on lines, so it holds only for LINE-ALIGNED output. A workload that writes a partial line
        with no trailing newline, and is then interleaved with a `kern: warning:` on the shared stderr,
        produces ONE line that begins with the workload's text. That line does not match a prefix, so
        kern's warning lands here, framed by bytes the workload chose. Two writers on one fd make it
        racy rather than a reliable primitive, and it moves kern's voice into the code's half rather
        than the reverse, but the guarantee is line-aligned, not absolute. A file descriptor per writer
        is the only thing that would make it absolute.
        """
        return self._split_stderr()[0]

    def _split_stderr(self) -> "tuple[str, list[str]]":
        """Partition ``stderr`` ONCE into (what the code wrote, the lines kern wrote).

        One pass and one cache, for two reasons. The two public halves are a single partition, so
        computing them separately left two filters that had to agree by inspection rather than by
        construction. And each was O(n) on EVERY read: measured 16 ms on a 200k-line stderr, which one
        caller paid twice in a single statement before it was spotted.

        Keyed on the IDENTITY of the string it partitioned, so reassigning ``stderr`` recomputes rather
        than serving a stale answer. Stored through ``__dict__`` to stay out of the dataclass's fields,
        and therefore out of ``==`` and ``repr``: a cache that changed how two results compare would be
        a worse bug than the one it saves.

        ``split("\n")`` and NOT ``splitlines()``, for two independent reasons. It keeps the trailing
        newline (``splitlines()`` drops the empty final element, so ``"a\n"`` came back as ``"a"``
        while the Node binding returned ``"a\n"`` - a parity gap of exactly the kind the timeout exit
        code already had), and it splits on ``\n`` alone, where ``splitlines()`` also breaks on
        ``\r``, ``\v``, ``\f`` and ``\x1c``, none of which start a line as far as the two runtimes
        agree.
        """
        cached = self.__dict__.get("_stderr_split")
        if cached is not None and cached[0] is self.stderr:
            return cached[1], cached[2]
        kept: list[str] = []
        notes: list[str] = []
        for line in self.stderr.split("\n"):
            (notes if line.lstrip().startswith(_KERN_DIAGNOSTICS) else kept).append(line)
        joined = "\n".join(kept)
        self.__dict__["_stderr_split"] = (self.stderr, joined, notes)
        return joined, notes

    def __bool__(self) -> bool:
        return self.success


#: The SLOWEST the in-call workspace poller goes while there is headroom left. A quiet workspace is
#: looked at once a second; a workspace being filled is looked at sooner, because the interval is
#: scaled to the headroom (see :func:`_cap_next_delay`).
_CAP_POLL_S = 1.0

#: The FASTEST the poller goes, whatever the arithmetic asks for, and 1 ms because that is the
#: granularity the waits themselves have: ``_wait_for_exit`` rounds its slice UP to whole milliseconds
#: for ``poll(2)``, and Node's ``setTimeout`` is no finer, so asking for less buys nothing.
#:
#: THIS IS THE ONLY THING THAT BOUNDS THE OVERSHOOT ON A SMALL CAP, and it was 2 ms for the wrong
#: reason - a guess that ``cost * 10`` would dominate anyway. MEASURED 2026-10-16: walking a workspace
#: of a few files costs **0.003 ms**, so ``cost * 10`` is 0.03 ms and 60x below the floor, which binds
#: alone for every cap under ~32 MiB. The duty cycle there is 0.3%, so the floor was paying nothing for
#: the overshoot it caused: a 1 MiB cap was crossed at 14x while a 1024 MiB one was crossed at 1.01x.
#: At 10,000 files the walk costs 13.5 ms and ``cost * 10`` takes over at 135 ms, which is the half that
#: keeps a large workspace from being walked into the ground - so the floor can be small safely.
#:
#: ⛔ AND IT CANNOT GO BELOW THE PRODUCT OF THE TIMER AND THE DISK. One millisecond at the 5.6 GB/s
#: measured here is ~5 MB that no poller can see coming, so a cap of a few MiB on a fast disk is still
#: crossed by a multiple of itself. A caller who needs a tight bound needs a filesystem whose size they
#: chose, which is what the fault message says.
_CAP_POLL_MIN_S = 0.001

#: Bytes per second the poller PLANS against, whatever the box is observed writing. Above the fastest
#: thing measured here (5.6 GB/s through the page cache, 2026-10-16), because this is the assumption
#: that has to fail safe: a box can go from idle to full speed between two looks, so planning on the
#: rate it is currently writing at is planning on the past. ⛔ THAT WAS THE FIRST FIX AND IT WAS WORSE
#: THAN THE DEFECT - the poller looked early, saw an empty workspace while the box was still starting,
#: concluded "nothing is being written" and went back to the one-second ceiling, which measured 67x the
#: cap against the 30x it replaced. The observed rate is used only when it is HIGHER than this.
_CAP_FILL_RATE = 8e9

#: How much of the remaining headroom the box may be allowed to write between two looks. At 0.5 the
#: poller aims to look again with half the headroom still unspent, which is what turns the overshoot
#: into a function of the CAP instead of a function of the disk's bandwidth.
_CAP_HEADROOM_FRAC = 0.5

#: How many times the last measurement's own cost the poller waits, while there is room to spare. The
#: self-limit: a walk that takes 88 ms is not repeated more often than every 880 ms, so the poller
#: cannot spend more of the call than the workload does.
_CAP_COST_MULT = 10.0

#: How many of the biggest regular files the cheap probe re-checks. ONE was not enough and a second
#: later pass said so: the probe watched the single biggest file, so a box growing several OTHER
#: files was invisible to it until the next full walk. Eight `stat` calls are ~10 us against a walk
#: that costs 15 ms on a 10,000-file tree, so the K is bounded by taste rather than by cost.
#:
#: ⛔ IT DOES NOT CLOSE THE CLASS, it moves the line. A box inflating ten thousand small files is
#: still only caught by the full walk, which is the backstop and is no weaker than what came before.
_CAP_WATCH_K = 8

#: Below this fraction of the cap still unspent, the self-limit YIELDS to the cap and the multiplier
#: drops to 1 - one walk per walk's duration, a 50% duty cycle, for as long as the box is inside the
#: last quarter of its budget.
#:
#: ⛔ BECAUSE THE SELF-LIMIT WAS SILENTLY THE BOUND, AND IT IS A FUNCTION OF THE DISK. An outside
#: a later pass falsified the claim that the overshoot is bounded by the cap, and the measurement agreed:
#: with the headroom held at 50 MiB and only the file COUNT varied, `cost * 10` takes over from the
#: headroom arithmetic at about a thousand files and then sets the interval alone -
#:
#:     files     walk     interval     overshoot
#:         0  0.01 ms      3.3 ms         1.20x
#:     1,000  1.28 ms     12.8 ms         1.28x
#:    10,000 14.35 ms    143.5 ms        18.54x
#:    50,000 88.04 ms    880.4 ms        23.98x
#:
#: My own test used an EMPTY workspace, which is the one shape that flatters this policy. Yielding in
#: the last quarter costs a visible duty cycle exactly when the alternative is gigabytes, and it does
#: not make the bound a function of the cap again: an interval can never be shorter than one walk, so
#: on a large tree the floor is still `walk cost x write rate`. The only thing that closes that is a
#: measurement that is not O(files), and it would have to keep every property this one has (hard links
#: counted once, symlinks refused, a closed directory refusing the call) or it defeats the cap for
#: good. That is not a same-session change, and the fault message no longer claims otherwise.
_CAP_NEAR_FRAC = 0.25


def _cap_next_delay(headroom: float, observed_rate: float, cost: float, limit: float) -> float:
    """Seconds until the next in-call workspace measurement.

    ⛔ THE OVERSHOOT USED TO BE A FUNCTION OF THE DISK, NOT OF THE CAP, and that is the defect this
    exists to close. The first interval was the one-second floor and nothing scaled it: MEASURED on
    2026-10-16, a 50 MiB ``workspace_max_bytes`` stopped the box at 5,668,601,856 bytes - 108x the cap -
    because this disk writes 5.6 GB/s and the first look is also the only one a one-second call gets.
    An independent report measured the same mechanism at ~933 MB on a ~1 GB/s disk. A cap that a faster
    disk overshoots further is not a cap, it is a lagging indicator.

    So the interval is the time the box would need to spend HALF the remaining headroom at the PLANNING
    rate: as the workspace fills, the looks get closer together on their own, and the overshoot is
    bounded by the CAP instead of by the disk. That rate is ``_CAP_FILL_RATE`` raised to
    ``observed_rate``, so what the box was JUST doing can make the poller look sooner and never later.
    A box that is quiet right now says nothing about the next two milliseconds, and treating it as idle
    is how the first version of this fix measured 67x the cap - WORSE than the 30x it replaced, because
    the early look landed while the box was still starting, found an empty workspace, and went back to
    the one-second ceiling.

    SIMULATED against the controller itself, worst-case aligned (the box starts writing immediately
    after a look), and the model reproduces both field measurements before it is trusted: planning on
    the observed rate gives 953 MiB on a 1 GB/s disk against the ~933 MB reported, and 107x on this
    5.6 GB/s one against the 108x measured. The same model puts this policy at 1.00-1.17x the cap.

    Bounded at BOTH ends, and the bounds are the two costs that are not negotiable:

    * ``cost * 10`` - the walk is synchronous, so a measurement that takes 400 ms on a 500k-file
      workspace must not be repeated more often than every 4 s, or the poller spends more of the call
      than the workload does. This is the self-limit that was already here.
    * ``_CAP_POLL_MIN_S`` - a floor under the arithmetic, so a headroom of a few bytes cannot ask for a
      busy loop.

    Pure, so both bindings can assert the same table of intervals without a disk.
    """
    # THE FLOOR UNDER THE RATE LIVES HERE AND NOT AT THE CALL SITE, because the call site got it wrong
    # once already and the next one cannot be asked to remember the trap. `_CAP_FILL_RATE` is always
    # positive, so there is no zero-rate branch and no division to guard.
    plan = max(_CAP_FILL_RATE, observed_rate)
    want = headroom * _CAP_HEADROOM_FRAC / plan
    # THE SELF-LIMIT YIELDS IN THE LAST QUARTER, because it was the bound and nobody had measured it
    # being the bound: see `_CAP_NEAR_FRAC` for the table that falsified the claim.
    near = limit > 0 and headroom <= limit * _CAP_NEAR_FRAC
    mult = 1.0 if near else _CAP_COST_MULT
    return max(max(_CAP_POLL_MIN_S, cost * mult), min(want, _CAP_POLL_S))


def _wait_by_backoff(
    proc: "subprocess.Popen",
    timeout: "float | None",
    tick_s: "float | None",
    on_tick: "Callable[[], float | None] | None",
) -> bool:
    """`Popen.wait`, taken in slices when a tick is asked for. The slow path of `_wait_for_exit`: no
    pidfd on this kernel, or a `poll` that failed. Same contract, same tick semantics.

    `tick is None` is the ONE thing that means "do not slice", derived once from `on_tick` and then
    re-derived by every answer the callback gives. A separate `ticking` flag was a third piece of state
    that had to track the other two, and the first thing it did was go stale: it was re-assigned to
    True where it already was."""
    end = None if timeout is None else time.monotonic() + timeout
    tick = tick_s if on_tick is not None else None
    while True:
        remaining = None if end is None else end - time.monotonic()
        if remaining is not None and remaining <= 0:
            return False
        if tick is None:
            slice_s = remaining
        else:
            slice_s = tick if remaining is None else min(remaining, tick)
        try:
            proc.wait(timeout=slice_s)
            return True
        except subprocess.TimeoutExpired:
            if tick is None or on_tick is None:
                return False
            tick = on_tick()
            if tick is None:
                return False


def _wait_for_exit(
    proc: "subprocess.Popen",
    timeout: "float | None",
    tick_s: "float | None" = None,
    on_tick: "Callable[[], float | None] | None" = None,
) -> bool:
    """Block until ``proc`` exits, or until ``timeout`` seconds elapse. True iff it exited.

    WHY NOT ``Popen.wait(timeout=...)``
        CPython's timed wait does not block on the child: it polls with an exponential backoff
        (``delay = 0.0005``, then ``delay = min(delay * 2, remaining, .05)``), so its wake-ups fall
        at 0.5, 1.5, 3.5, 7.5, 15.5, 31.5, 63.5 ms. A box that exits in 12.3 ms is therefore not
        noticed until 15.5: 3.2 ms of pure sleep on every call, 26% of the wall time, plus a tail
        that doubles when the exit lands just after a poll. Measured over 200 identical calls before
        this helper existed: 188 at 15-16 ms, 10 at 31-32, 2 at 64, against 12.28 ms of real work
        for the same command run without the binding.

        A pidfd becomes readable the moment the process terminates, so one ``poll(2)`` with the
        deadline returns on the exit itself, with no sleeping at all, and the deadline is enforced
        by the kernel instead of by a backoff loop.

    WHY ``poll`` AND NOT ``select``
        ``select.select`` is bounded by ``FD_SETSIZE`` (1024) on the fd NUMBER, so a caller that
        embeds this binding in a process holding many sockets would get a ValueError out of a
        library that has nothing to do with its fd count. ``poll`` has no such limit.

    FALLBACK
        ``os.pidfd_open`` needs Linux 5.3, and Python 3.9 (this package's floor). If it is missing
        or refused (an old kernel, or a syscall filter in whatever sandbox the CALLER is itself
        running under), we fall back to the polling wait: slower, never wrong. kern's own seccomp
        denylist does not contain it, so a binding running nested inside a box keeps the fast path.
    """
    if proc.returncode is not None:
        return True  # already reaped by an earlier wait; nothing to wait for
    try:
        fd = os.pidfd_open(proc.pid, 0)
    except (AttributeError, OSError):
        # No pidfd here. Poll exactly as CPython would have, and keep the same contract.
        return _wait_by_backoff(proc, timeout, tick_s, on_tick)
    try:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        end = None if timeout is None else time.monotonic() + timeout
        # `tick is None` means "do not slice", and it is the only state that says so: see
        # `_wait_by_backoff` for why a separate flag was worse.
        tick = tick_s if on_tick is not None else None
        while True:
            remaining = None if end is None else end - time.monotonic()
            if remaining is not None and remaining <= 0:
                return False
            # THE SLICE IS THE ONLY THING THE TICK CHANGES, and with no tick there is exactly one
            # `poll` for the whole deadline - byte for byte the call this function was written to
            # make. The pidfd becomes readable the instant the child exits, so slicing the wait costs
            # no latency on the exit itself: what it adds is wake-ups while the box is still running,
            # and those happen only when a caller asked for them.
            if tick is None:
                slice_s = remaining
            else:
                slice_s = tick if remaining is None else min(remaining, tick)
            # poll() takes milliseconds. Round UP, never down: rounding a sub-millisecond deadline to 0
            # would turn a short timeout into an instant one and mislabel a healthy run as a timeout.
            # A negative timeout means "block forever", which is what timeout=None asks for.
            ms = -1 if slice_s is None else int(slice_s * 1000.0 + 0.999)
            # PEP 475: poll() is retried across EINTR with a recomputed deadline, so a signal arriving
            # mid-wait cannot cut the deadline short.
            if poller.poll(ms):
                break
            if tick is None or on_tick is None:
                return False  # the deadline itself
            tick = on_tick()
            if tick is None:
                return False  # the caller stopped the wait, and it knows its own reason
    except OSError:
        # poll() itself failed. Degrade to the backoff wait rather than report an exit we did not
        # observe: claiming a timeout here would kill a healthy box.
        return _wait_by_backoff(proc, timeout, tick_s, on_tick)
    finally:
        os.close(fd)
    # The child is a zombie at this point, so this reap returns at once and cannot poll.
    proc.wait()
    return True


class _CappedReader(threading.Thread):
    """Drain a pipe into a bounded buffer: keep at most ``cap`` bytes but KEEP reading past it
    (discarding overflow) so a flooding box never blocks on a full pipe. RAM is bounded to ``cap``.

    If ``on_data`` is given, every chunk is also delivered live (``read1`` returns as soon as any bytes
    are available, so it's prompt, not batched). The full (capped) buffer is STILL captured, so a caller
    can both stream and read ``result.stdout``.

    A CALLBACK EXCEPTION IS SWALLOWED AND REPORTED, which are two decisions and not one. Swallowed,
    because it must never kill the drain: the box would then block on a full pipe and hang. REPORTED,
    because it used to be swallowed in silence, so a caller whose callback raised on its first line
    got a run that succeeded, output that looked complete, and no indication their code never ran.
    Exactly that was found. One `warnings.warn` per reader, not per chunk, so a
    callback that raises on every line says it once."""

    def __init__(self, pipe, cap: int, on_data=None) -> None:
        super().__init__(daemon=True)
        self._pipe = pipe
        self._cap = cap
        self._on_data = on_data
        self.buf = bytearray()
        self.truncated = False
        self.callback_failed = False

    def run(self) -> None:
        # read1 (vs read) hands back each chunk as it arrives instead of blocking for a full 64 KiB, so
        # a streaming callback sees output live; it also drains a flooding box just as well.
        read = self._pipe.read1 if hasattr(self._pipe, "read1") else self._pipe.read
        try:
            while True:
                chunk = read(65536)
                if not chunk:
                    break
                if self._on_data is not None:
                    try:
                        self._on_data(bytes(chunk))
                    except Exception as e:  # noqa: BLE001 - a user callback must not break the drain
                        if not self.callback_failed:
                            self.callback_failed = True
                            warnings.warn(
                                f"the on_stdout/on_stderr callback raised "
                                f"{type(e).__name__}: {e}. The box kept running and its output was "
                                f"still captured, but this callback is not seeing it. Exceptions "
                                f"after the first are not reported.",
                                RuntimeWarning,
                                stacklevel=2,
                            )
                room = self._cap - len(self.buf)
                if room > 0:
                    self.buf += chunk[:room]
                if len(chunk) > room:
                    self.truncated = True
        except (ValueError, OSError):
            pass
        finally:
            try:
                self._pipe.close()
            except OSError:
                pass


# Binaries already identified as kern, keyed by (path, device, inode, size, mtime_ns). The identity and
# not the path alone: a `kern` REPLACED between two calls is a different program and must be checked
# again. Bounded by how many distinct binaries one process can point at, which is one in every real
# program and a handful in the test suite.
_VERIFIED_KERN: "dict[tuple, str]" = {}  # identity -> the version line it answered with
_VERIFIED_KERN_LOCK = threading.Lock()


def _kern_release(version: str) -> "tuple[int, int, int] | None":
    """The ``X.Y.Z`` in what ``kern --version`` printed (``kern 0.30.1``, ``v0.30.1-23-g52496f0``), or
    ``None`` when there is none to read."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", version or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _kern_exec_reports_its_start(version: str) -> bool:
    """Whether this kern's `kern exec` writes the KERN_STARTED_FD bytes ONLY for a command that ran.

    v0.30.1 began writing them on every exit, refusals included: MEASURED from an ssh session, a
    `kern exec` that refused to enter the box (exit 126, nothing ran) wrote `[1, 0, 0, 0]`, the bytes of
    a command that started and exited. The refusal happens in the forked child, and the parent cannot
    tell it from a command that exited 126. v0.30.2 tells the parent and writes nothing, and only from
    there does a missing byte prove that the call never started."""
    rel = _kern_release(version)
    return rel is not None and rel >= (0, 30, 2)


def _verify_is_kern(path: str) -> str:
    """Refuse a binary that does not IDENTIFY ITSELF as kern, and return the version line it answered
    with. Raises :class:`SandboxError` if it does not identify itself.

    MEASURED, AND IT WAS FOUND BY RUNNING MY OWN POSITIVE CONTROL ELSEWHERE: with ``KERN_BIN=/bin/true``
    a call returned ``success=True, exit_code=0, fault=None`` and an empty stdout. The code never ran and
    the caller was told it had. Any `kern` on PATH that is not kern does this: a leftover wrapper, a
    shim, a no-op someone dropped earlier in the search order. An agent loop reads `success` and moves
    on, and every subsequent conclusion it draws is about a program that never executed.

    POSITIVE IDENTIFICATION, not inference from a missing signal. "No started byte" cannot carry this:
    a kern old enough to predate `KERN_STARTED_FD` writes nothing either, and refusing it would break a
    user whose only sin is an old binary. `kern --version` prints `kern <version>` on stdout, and that
    prefix is asserted by a test in kern's own suite (`version_prints_and_succeeds`), so this keys on a
    contract rather than on a hope. `/bin/true` prints nothing and is refused; every kern ever released
    passes.

    Memoised per binary IDENTITY, so the cost is one `--version` (measured at 0.7 ms) per distinct
    binary per process, and zero for every call after the first. Fail-closed: a binary that cannot be
    run, times out, or answers something else is refused, because an unverifiable runtime is exactly the
    case this exists for.
    """
    try:
        st = os.stat(path)
        key = (os.path.realpath(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError as e:
        raise SandboxError(f"could not stat the kern binary at '{path}': {e}") from e
    with _VERIFIED_KERN_LOCK:
        if key in _VERIFIED_KERN:
            return _VERIFIED_KERN[key]
    hint = (
        "If this is not the kern you meant, set $KERN_BIN to the right path. To install kern:\n"
        "    curl -fsSL https://raw.githubusercontent.com/getkern/kern/main/install.sh | sh"
    )
    try:
        # Generous on purpose: a loaded machine must not be told its kern is fake. `--version` does no
        # I/O beyond writing one line, so a binary that cannot answer in ten seconds is not one to trust
        # with a box.
        out = subprocess.run(  # noqa: S603 - argv list, no shell
            [path, "--version"], capture_output=True, timeout=10, check=False
        )
    except subprocess.TimeoutExpired as e:
        raise SandboxError(
            f"'{path}' did not answer `--version` within 10s, so it cannot be identified as kern. {hint}"
        ) from e
    except OSError as e:
        raise SandboxError(f"could not run '{path} --version': {e}. {hint}") from e
    line = (out.stdout or b"").decode("utf-8", "replace").strip().splitlines()
    first = line[0] if line else ""
    if out.returncode != 0 or not first.startswith("kern "):
        shown = first[:120] if first else "(no output)"
        raise SandboxError(
            f"'{path}' is not kern: `{path} --version` exited {out.returncode} and printed {shown!r}, "
            f"where kern prints a line beginning 'kern '. Refusing to run code, because a binary that "
            f"is not kern would return an EMPTY, SUCCESSFUL result for every call and the code would "
            f"never run. {hint}"
        )
    with _VERIFIED_KERN_LOCK:
        _VERIFIED_KERN[key] = first
    return first


@functools.lru_cache(maxsize=1)
def _bundled_kern() -> "str | None":
    """The ``kern`` that the Linux wheel of THIS package installed, or None.

    The Linux wheels (x86_64 and aarch64) carry kern's static release binary as a script, so pip puts
    it in the environment's `bin` next to `python`, the way ruff and uv ship theirs. `pip install
    kern-sandbox` is then the whole install, and the SDK drives the binary it was published with.

    FOUND THROUGH THE PACKAGE'S OWN RECORD, NOT BY LOOKING NEAR THE INTERPRETER. A user-scheme install
    puts scripts in `~/.local/bin`, which is where `install.sh` puts kern too, and a `kern` found there
    by position could be a copy installed by hand months ago, preferred over the one the user runs on
    PATH. The tests' own header documents that exact trap (a forgotten 0.9.2 in `~/.local/bin`). The
    RECORD lists what pip installed for this distribution and nothing else, so only a kern this wheel
    brought is taken, and only when the RECORD is the one this module was loaded from: a source tree
    on `sys.path` must not borrow the binary of some installed copy.

    THE RECORD'S PATH IS NOT ENOUGH, ITS HASH IS THE IDENTITY. `pip install --target DIR` writes the
    RECORD from the temporary prefix it installs into, so the script's entry reads `../../bin/kern`
    and resolves two levels ABOVE `DIR`, while the file itself lands in `DIR/bin/kern`. MEASURED with
    pip 22.0 and 24.0: a 0.9.2 planted at `DIR/../../bin/kern` was taken over the wheel's own kern
    (uv writes `bin/kern` and was right). So a candidate is taken only when its bytes are the ones the
    RECORD lists, and the place `--target` really puts scripts is a second candidate under the same
    test, which position alone could not justify. Hashed once per process, by the cache above.
    """
    try:
        from importlib import metadata

        dist = metadata.distribution("kern-sandbox")
        files = dist.files or []
    except Exception:  # noqa: BLE001 - no metadata (source tree, zipapp, vendored): nothing bundled
        return None
    here = os.path.realpath(__file__)
    binary = None
    ours = False
    for entry in files:
        parts = entry.parts
        if len(parts) >= 2 and parts[-2] == "bin" and parts[-1] == "kern":
            binary = entry
        elif entry.as_posix().endswith("kern_sandbox/__init__.py"):
            ours = os.path.realpath(str(dist.locate_file(entry))) == here
    if binary is None or not ours or binary.hash is None or binary.hash.mode != "sha256":
        return None
    candidates = (
        os.path.normpath(str(dist.locate_file(binary))),
        os.path.join(os.path.dirname(os.path.dirname(here)), "bin", "kern"),  # `--target DIR`
    )
    for path in candidates:
        if not (os.path.isfile(path) and os.access(path, os.X_OK)) or os.path.getsize(path) != binary.size:
            continue
        digest = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                digest.update(chunk)
        if base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode() == binary.hash.value:
            return path
    return None


def _mac_installed_kern() -> "str | None":
    """The ``kern`` kern's installer puts in ``~/.local/bin`` on macOS, or ``None``.

    Looked up by path because a Mac app does not have it on ``PATH``: an app started from the Dock or
    Finder (Claude Desktop, an editor, a notebook server) gets ``/usr/bin:/bin:/usr/sbin:/sbin`` and none
    of the shell's profile. MEASURED on a Mac mini: with that PATH this package said "kern was not found"
    while the installed kern worked from Terminal."""
    if sys.platform != "darwin":
        return None
    path = os.path.join(os.path.expanduser("~"), ".local", "bin", "kern")
    return path if os.path.isfile(path) and os.access(path, os.X_OK) else None


def _kern_version(path: str) -> "tuple[int, int, int] | None":
    """The release a kern says it is (`kern 0.63.7`, `kern v0.63.2-152-g922fe1af`), or ``None`` when
    it cannot be read: not kern, cannot run, or a build that says 0.0.0. One `--version` per binary
    per process (see :func:`_verify_is_kern`)."""
    try:
        line = _verify_is_kern(path)
    except SandboxError:
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", line)
    v = (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None
    return v if v and v != (0, 0, 0) else None


def _find_kern() -> str:
    """Locate ``kern``: ``$KERN_BIN`` if set; else the kern on ``$PATH`` when it is the same release as
    the one this package's Linux wheel installed (see :func:`_bundled_kern`) or newer; else that
    bundled one; else the one on ``$PATH``. The result is also IDENTIFIED as kern (see
    :func:`_verify_is_kern`), because being executable and being named `kern` are not the same as
    being kern.

    THE INSTALLED kern WINS WHEN IT IS NOT OLDER. MEASURED (17/12): `uv run` of an example ran the
    wheel's 0.63.2 while the user's own kern was newer, so the browser asked for the 0.63.2 image and
    a second ~365 MB download ran, in silence, beside the image the user's kern already had. A PATH
    kern whose release cannot be read (a broken binary, a dev build saying 0.0.0) loses to the
    bundled one; `$KERN_BIN` stays the way to force any binary."""
    env = os.environ.get("KERN_BIN")
    if env:
        if not (Path(env).is_file() and os.access(env, os.X_OK)):
            raise SandboxError(f"$KERN_BIN='{env}' is not an executable file")
        _verify_is_kern(env)
        return env
    bundled, on_path = _bundled_kern(), shutil.which("kern")
    if bundled and on_path and os.path.realpath(bundled) != os.path.realpath(on_path):
        mine, theirs = _kern_version(on_path), _kern_version(bundled)
        found = on_path if mine and theirs and mine >= theirs else bundled
    else:
        found = bundled or on_path or _mac_installed_kern()
    if not found:
        # On macOS kern runs in a small Linux VM that kern's installer sets up, and the `kern` it puts in
        # ~/.local/bin is what this package calls (found above even when PATH lacks it).
        if sys.platform == "darwin":
            raise SandboxError(
                "kern was not found. On macOS kern runs in a small Linux VM that its installer sets "
                "up, with a `kern` command in ~/.local/bin. Install it with:\n"
                "    curl -fsSL https://raw.githubusercontent.com/getkern/kern/main/install.sh | sh\n"
                "or point $KERN_BIN at a kern you already have."
            )
        # THE COMMAND, NOT A LINK. Reached on Linux only when the wheel pip chose carries no binary:
        # an architecture with no Linux wheel, or a pip too old to pick one. The installer is the
        # same line the project's README gives for the runtime, so the two cannot drift apart.
        raise SandboxError(
            "kern was not found: the package pip installed here carries no kern binary (its Linux "
            "wheels do, for x86_64 and aarch64) and there is none on PATH. Install kern with:\n"
            "    curl -fsSL https://raw.githubusercontent.com/getkern/kern/main/install.sh | sh\n"
            "or point $KERN_BIN at a kern you already have."
        )
    _verify_is_kern(found)
    return found


# The mount points a box needs to be a box, refused as TARGETS. Two sets, because the rule is not the
# same for both, and collapsing them broke a documented feature within the hour.
#
# REFUSED AT THE POINT ITSELF. Mounting over one of these replaces the thing the box is built on: `/`
# is the box, and `/proc`, `/sys` and `/dev` are what the kernel put there for it.
_BOX_ESSENTIAL_MOUNTS = ("/", "/proc", "/sys", "/dev")

# REFUSED ANYWHERE INSIDE, TOO. `/proc` and `/sys` are kernel interfaces whose individual entries are
# read by the box, by its runtime and by kern itself; a bind over one of them shadows a fact rather
# than adding a file. The exact-match check that shipped before let every one of these through:
# `/proc` was refused and `/proc/self`, `/proc/1/environ` and `/sys/fs/cgroup` were accepted. Found by
# a later pass, with the command that shows it.
#
# `/dev` IS NOT IN THIS SET, and that is not an oversight. `/dev/shm` is the one lever this SDK has on
# shared memory - kern refuses `--tmpfs /dev/shm`, so a bind is the only way - and it is documented,
# measured and covered by three tests, all of which went red when the first version of this fix
# refused everything under `/dev`. A device node bound over by a caller is a foot-gun in their own
# box, not a way out of it.
#
# `/etc` is in neither set: a config file at `/etc/myapp.conf` is an ordinary thing to mount. What is
# dangerous there is the SOURCE, and that is where the sensitive-host-path set does its work.
_BOX_ESSENTIAL_SUBTREES = ("/proc", "/sys")


def _is_inside(path: str, root: str) -> bool:
    """Is `path` the directory `root` itself, or anything beneath it? Both are already normalised.

    STRING COMPARISON ON NORMALISED PATHS, deliberately, and not `os.path.commonpath`: this runs on a
    target that does not exist yet, inside a filesystem that does not exist yet, so there is nothing to
    resolve against. The separator is appended before the prefix test so `/sysfoo` is not read as being
    inside `/sys`.

    `/` IS ITSELF AND NOT EVERYTHING. Read as a prefix it contains every path there is, and the first
    version of this function did exactly that: every mount was refused, including `/data`. The root is
    an essential mount because mounting OVER it replaces the box; mounting inside it is what a mount
    is.
    """
    if root == "/":
        return path == "/"
    return path == root or path.startswith(root + "/")


def _kern_state_dirs() -> "dict[str, str]":
    """kern's OWN state on this host: (path, what it is). Refused as a mount source, like the docker
    socket and for the same reason.

    FOUND BY A CHECKLIST ROW, measured: `mounts={"$XDG_RUNTIME_DIR/kern": "/x"}` was ACCEPTED, which hands
    the code in the box kern's control plane - the registry, the instance directories, the netns handles,
    the health and exit files of every other box this user is running. The image cache is the same class
    one step removed: a box that can write it poisons the rootfs a LATER box runs. Neither is a kernel
    escape, and both defeat the point of asking kern for a box.

    Resolved per call rather than at import, because these follow the environment (`XDG_RUNTIME_DIR`,
    `XDG_CACHE_HOME`, `HOME`) and a test or a service manager moves them.

    EACH DIRECTORY IS LISTED TWICE: where the environment says it is, AND where XDG says it is by
    default. The runtime dir was already spelled both ways; the other three were not, and an external
    later pass measured the consequence in one process: with `XDG_DATA_HOME=/tmp/xdh2`, the path
    `~/.local/share/kern` was ACCEPTED and still held `builds` and `volumes`. The variable answers
    "which kern will this SDK spawn", which is the right input for the guard, but the data a previous
    run left on disk does not move when the variable does.
    """
    uid = os.getuid()
    home = os.path.expanduser("~")
    default_runtime = f"/run/user/{uid}"
    # (configured, default, what it is) - one row per directory, so a fourth cannot be added to the
    # environment lookup and forgotten in the refusal list.
    known = (
        (os.environ.get("XDG_RUNTIME_DIR"), default_runtime,
         "kern's runtime state (the registry, instance dirs, netns handles and exit files of every box "
         "you are running)"),
        (os.environ.get("XDG_CACHE_HOME"), os.path.join(home, ".cache"),
         "kern's image cache (a box that writes it poisons the rootfs a later box runs)"),
        (os.environ.get("XDG_CONFIG_HOME"), os.path.join(home, ".config"),
         "kern's configuration (the profiles a later box may be given)"),
        # THE THIRD SIBLING, and the one the list missed. Found by a later pass who took the
        # two that WERE refused as the shape of the rule and looked for the rest: this holds
        # `volumes/` (the contents of every named volume on the host, which is every compose stack's
        # database) and `builds/` (the build records a later image is assembled from). Refusing the
        # runtime dir and the cache while accepting this one was not a smaller policy, it was an
        # inconsistent one.
        (os.environ.get("XDG_DATA_HOME"), os.path.join(home, ".local", "share"),
         "kern's data (every named volume on this host, and the build records a later image is "
         "assembled from)"),
    )
    # A DICT, so the usual case where the variable IS the default collapses to one entry instead of
    # listing the same directory twice with two different accounts of what it is.
    dirs: "dict[str, str]" = {}
    for configured, default, what in known:
        for base in (configured or default, default):
            dirs.setdefault(os.path.join(base, "kern"), what)
    return dirs


def _validate_mount_lexical(source: str, target: str) -> tuple[str, str]:
    """Validate one host->box mount; refuse unsafe sources/targets. Returns (abs_real_source, target).

    TWO HALVES, and callers exist for each. Everything except the last line is LEXICAL: it needs the
    strings and the environment, not the filesystem. The existence check needs a directory that is
    already there. Splitting them is not tidiness:

    * `Sandbox(workspace=...)` CREATES the workspace before mounting it, so the whole check used to run
      after the mkdir, which meant `workspace="~/.aws/ws"` created a directory under a credential
      directory and THEN refused the mount.
    * the LangChain shell policy builds its `-v` for a session directory whose lifetime it does not own,
      and its argv tests pass paths that never exist on disk.

    Both call `_validate_mount_lexical` and let the existence question belong to whoever owns the path.
    """
    # A NUL CANNOT REACH THE OS LAYER AS A ValueError. Every other refusal here is `MountRefused`,
    # which is a `SandboxError`, and a caller's `except SandboxError` is the documented way to handle
    # a bad mount. `os.path.realpath` on a string with an embedded NUL raises `ValueError` instead, so
    # one input in the set escaped the exception type the API promises and took the caller's process
    # down. Found by a later pass. Checked before anything touches the OS layer.
    for label, value in (("source", source), ("target", target)):
        if "\x00" in value:
            raise MountRefused(f"mount {label} must not contain a NUL byte: {value!r}")
        # A NEWLINE IS REFUSED FOR THE SAME REASON A NUL IS, one layer up: it is legal in a Linux path
        # and it poisons every line-oriented reader downstream - kern's own argv is fine, `list_files`
        # and any log a caller greps are not. No legitimate mount needs one.
        if "\n" in value or "\r" in value:
            raise MountRefused(f"mount {label} must not contain a newline: {value!r}")
    if not target.startswith("/"):
        raise MountRefused(f"mount target must be an absolute path in the box, got {target!r}")
    # A `:` IN THE TARGET is almost always a mode written the `-v` way (`"/m:ro"`), and it was mounted
    # at a directory literally named `/m:ro`: read-only nowhere, and the code found nothing at `/m`.
    # MEASURED (Grok's round 18, case s01). The mode is the tuple's second item.
    if ":" in target:
        raise MountRefused(
            f"mount target must not contain ':', got {target!r}; for a read-only mount write "
            f"the target as a tuple: {{source: ({target.split(':', 1)[0]!r}, 'ro')}}"
        )
    if any(c == ".." for c in target.split("/")):
        raise MountRefused(f"mount target must not contain '..': {target!r}")
    norm_target = "/" + "/".join(c for c in target.split("/") if c and c != ".")
    if norm_target in _BOX_ESSENTIAL_MOUNTS:
        raise MountRefused(
            f"cannot mount over the box essential mount {norm_target!r}: the box needs it to be "
            "what the kernel put there"
        )
    for essential in _BOX_ESSENTIAL_SUBTREES:
        if _is_inside(norm_target, essential):
            raise MountRefused(
                f"cannot mount inside {essential!r} (got {norm_target!r}): its entries are kernel "
                "state the box, its runtime and kern all read, and a bind there shadows a fact "
                "rather than adding a file"
            )
    src = Path(source)
    if not src.is_absolute():
        raise MountRefused(f"mount source must be an absolute host path, got {source!r}")
    real = os.path.realpath(source)  # resolve symlinks BEFORE the sensitive-set check
    home = os.path.realpath(os.path.expanduser("~"))
    if real in _REFUSED_MOUNT_SOURCES or real == home:
        raise MountRefused(
            f"refusing to mount the sensitive host path {real!r} into a sandbox "
            "(this would defeat the isolation)"
        )
    # A PARENT OF A REFUSED PATH IS REFUSED, because it holds it: `/home` holds `$HOME`, `/run` the
    # docker socket and kern's runtime state, `/etc/ssl` `/etc/ssl/private`. Every path that is
    # refused itself is checked, so the two lists cannot drift apart.
    protected = [(home, "your home directory")]
    protected += [(t, "a host credential path") for t in _REFUSED_MOUNT_TREES]
    protected += [(t, "a sensitive host path") for t in _REFUSED_MOUNT_SOURCES if t != "/"]
    protected += [(os.path.realpath(d), w) for d, w in _kern_state_dirs().items()]
    held = next(
        ((t, w) for t, w in sorted(protected) if t != real and _is_inside(t, real)), None
    )
    if held is not None:
        raise MountRefused(
            f"refusing to mount {real!r}: it contains {held[0]!r}, {held[1]}, and code in the box "
            f"would read it. Mount the subdirectory the job needs instead"
        )
    for state, what in _kern_state_dirs().items():
        if _is_inside(real, os.path.realpath(state)):
            raise MountRefused(
                f"refusing to mount {real!r}: it is {what}. Mounting kern's own state into a box it "
                f"started gives the code inside the sandbox's control plane, which is the same reason "
                f"the docker socket is refused"
            )
    tree = next((t for t in sorted(_REFUSED_MOUNT_TREES) if _is_inside(real, t)), None)
    if tree is not None:
        raise MountRefused(
            f"refusing to mount {real!r}: {tree!r} holds the host's credentials, and code in the box "
            f"would read them"
        )
    parts = real.split(os.sep)
    hit = next((p for p in parts if p in _REFUSED_MOUNT_COMPONENTS), None)
    if hit is None:
        # The `<parent>/<child>` form, consecutive so `~/.config/gh` is refused and `~/gh` is not.
        hit = next(
            (
                f"{a}/{b}"
                for a, b in zip(parts, parts[1:])
                if (a, b) in _REFUSED_MOUNT_PAIRS
            ),
            None,
        )
    if hit is not None:
        raise MountRefused(
            f"refusing to mount {real!r}: {hit!r} holds credentials, and code in the box would "
            f"read them. If the job needs one secret, write THAT FILE into the workspace "
            f"(sbx.write_file) or mount a directory that holds only it"
        )
    return real, target

def _validate_mount(source: str, target: str) -> tuple[str, str]:
    """`_validate_mount_lexical` plus the questions that need the filesystem: does the source exist,
    and does a directory source hold a credential directory (see `_credential_inside`)?"""
    real, target = _validate_mount_lexical(source, target)
    if not Path(real).exists():
        raise MountRefused(f"mount source does not exist: {source!r}")
    if os.path.isdir(real):
        # In a thread with a deadline: a read the kernel will not interrupt (a FUSE server that never
        # answers) stays in its thread, and the caller gets a refusal instead of a hang. A daemon
        # thread, so an interpreter exiting does not wait for it.
        found: "list[str | None]" = []
        worker = threading.Thread(
            target=lambda: found.append(_credential_inside(real)), daemon=True,
            name="kern-mount-scan",
        )
        worker.start()
        worker.join(_MOUNT_SCAN_DEADLINE_S)
        if not found:
            raise MountRefused(
                f"refusing to mount {real!r}: its contents could not be checked for credentials "
                f"within {_MOUNT_SCAN_DEADLINE_S:g} s (a filesystem that does not answer), and an "
                f"unchecked source is not mounted"
            )
        inside = found[0]
        if inside is not None:
            raise MountRefused(
                f"refusing to mount {real!r}: it contains {inside!r}, which holds credentials, and "
                f"code in the box would read them. Mount the subdirectory the job needs, or write the "
                f"one file it needs into the workspace (sbx.write_file)"
            )
    return real, target


# The box root is read-only (`--ro`, always), so every path a workload can write is one we granted.
# `/tmp` was not granted, and both halves of what that cost were measured rather than assumed:
#   * anything NAMING /tmp fails: `open("/tmp/x", "w")` raises OSError(EROFS). That is how a toolchain
#     reaches it. Measured on `golang:1.23-alpine`: `go build` reported "failed to initialize build
#     cache at /root/.cache: read-only file system" and printed nothing else useful.
#   * anything using `tempfile` SILENTLY MOVES INTO THE WORKSPACE. tempfile's last-resort candidate is
#     the current directory, which is /workspace, so `NamedTemporaryFile()` landed on the caller's
#     persistent host directory and showed up in `list_files` as a file the model then has to explain.
# 64 MiB is enough for scratch and small enough that filling it hits the box's own memory cap rather
# than the host. A tmpfs and not a host bind ON PURPOSE: tmpfs pages are charged to the box's memory
# cgroup, so the fill is bounded by a cap the caller already set; a bound host directory is bounded by
# nothing, and that is the one thing this SDK's own README already warns about for the workspace.
_DEFAULT_TMPFS = {"/tmp": "64m"}

# A tmpfs size as kern's `--tmpfs path[:size]` takes it. ANCHORED and unit-restricted: the value is
# concatenated after a colon into one argv element, so anything that could carry a comma, a space or a
# second flag has to be refused here rather than reinterpreted by the parser downstream.
#
# THE UNIT IS MANDATORY, and a leading zero is refused, because kern's CLI accepts two spellings that
# mean the opposite of what an SDK caller writing them means. Both measured:
#   * `"64"` is 64 BYTES, not 64 MiB. `df` reports 4 KB (one page) and a 100 KB write is ENOSPC.
#   * `"0"` is UNLIMITED, not none. `df` reports 0 blocks and 200 MiB written under `memory_mb=128`
#     OOM-killed the box at exit 137, so nothing but the memory cap stopped it.
# kern is right to take both: it is the low-level interface. Here they are foot-guns that fail far
# from their cause, so the gate demands `64m` and points at `tmpfs={}` for "none".
_TMPFS_SIZE_RE = re.compile(r"^[1-9][0-9]*[kmgtKMGT]$")

# Mounting a tmpfs over these hides something the box needs, and silently: a tmpfs at /workspace would
# shadow the workspace bind, so every file the caller wrote would still be on the host and none of it
# would be visible to the code. Refuse rather than let a caller build that.
_REFUSED_TMPFS_TARGETS = ("/", "/proc", "/sys", "/dev", _WORKSPACE)


def _validate_tmpfs(target: str, size: "str | None") -> "tuple[str, str | None]":
    """Validate one in-box tmpfs; return the normalised (target, size). The caller composes the
    argument, because the size still has to be resolved against the memory cap and that resolution
    PARSES it, so it may only run on a value this function has already accepted."""
    if not isinstance(target, str) or not target.startswith("/"):
        raise MountRefused(f"tmpfs target must be an absolute path in the box, got {target!r}")
    if any(c == ".." for c in target.split("/")):
        raise MountRefused(f"tmpfs target must not contain '..': {target!r}")
    # A colon is the SEPARATOR in `--tmpfs path[:size]`, so a path carrying one is reinterpreted
    # rather than rejected. Measured: `tmpfs=["/scratch:9g"]` mounted `/scratch` at 9 GiB and the
    # directory the caller actually named did not exist in the box. Silent, and the caller's own path
    # became a number. kern cannot fix this without breaking its own syntax; the SDK can refuse.
    if ":" in target:
        raise MountRefused(
            f"tmpfs target must not contain ':': {target!r}. It is the size separator in kern's "
            f"`--tmpfs path[:size]`, so this path would be read as a size and a different directory "
            f"would be mounted."
        )
    norm = "/" + "/".join(c for c in target.split("/") if c and c != ".")
    if norm in _REFUSED_TMPFS_TARGETS:
        raise MountRefused(
            f"cannot mount a tmpfs over {norm!r}: it would hide the box's own mount there "
            f"(the workspace bind, or an essential filesystem)"
        )
    if size is None:
        return norm, None
    if not isinstance(size, str) or not _TMPFS_SIZE_RE.fullmatch(size):
        hint = ""
        if isinstance(size, str) and size.isdigit():
            hint = (
                " A bare number is BYTES to kern, not MiB: '64' gives a 4 KB filesystem and the first"
                " real write is ENOSPC."
                if size.strip("0")
                else " A zero size means UNLIMITED to kern, not none: for none, pass tmpfs={}."
            )
        raise MountRefused(
            f"invalid tmpfs size {size!r} for {norm!r}: expected a number with a k/m/g/t unit, e.g."
            f" '64m'.{hint}"
        )
    return norm, size


_TMPFS_UNIT_MIB = {"k": 1 / 1024, "m": 1.0, "g": 1024.0, "t": 1024.0 * 1024.0}


def _tmpfs_mib(size: str) -> float:
    """A validated ``64m``/``1g`` size as MiB. Only ever called after ``_TMPFS_SIZE_RE`` matched."""
    return int(size[:-1]) * _TMPFS_UNIT_MIB[size[-1].lower()]


def _tmpfs_size_vs_cap(target: str, size: "str | None", memory_mb: "int | None", ours: bool) -> "str | None":
    """Resolve a scratch size against the memory cap AT CONSTRUCTION, not at the first write.

    A tmpfs larger than the cap is a number the KERNEL then tells the workload: ``df`` reports the
    tmpfs size, so a ``"1t"`` scratch shows 1.0T free under a 128 MiB cap. Anything that preflights
    with ``statvfs`` (installers, archivers, encoders, SQLite) plans against that and is OOM-killed
    instead of getting a clean ENOSPC. The wrong answer is delivered to a PROGRAM, which will act on
    it, and no message reaches a person at all.

    The two cases are not symmetric, on purpose:
      * a size the CALLER wrote is refused, naming both numbers. Silently shrinking what someone
        asked for is the declared-versus-real defect this whole change exists to remove.
      * OUR default is clamped instead, because adjusting a number we chose ourselves is not
        overriding anyone, and refusing it would make a box unstartable for a caller who never
        mentioned scratch at all (``memory_mb=32`` with a 64 MiB default).
    An uncapped box (``memory_mb=None``) has no ceiling to resolve against, so nothing happens.

    The clamp is ``min(64 MiB, memory_mb / 2)``, and it is a HEURISTIC, not a derivation. It only ever
    REDUCES our own 64 MiB: at ``memory_mb=512`` the default is still 64, not 256. There is no safe
    fraction to derive, because the safe fraction depends on the workload's own peak, which is the
    thing ``memory_mb`` was meant to bound and now shares. Half is where the measurement below stops
    being fatal; it is not a formula that says what is right for a given workload.

    Writing in 1 MiB chunks under ``memory_mb=128``:

        tmpfs  32m  ->  ENOSPC after 32 MiB      the filesystem bound, cleanly
        tmpfs  64m  ->  ENOSPC after 64 MiB
        tmpfs 128m  ->  OOM                      the cap bound first, and the box died

    A tmpfs EQUAL to the cap lands exactly on the cell this function exists to avoid: filling it
    exhausts the whole budget, so the box is killed instead of the write failing. Half leaves the
    workload as much room as the scratch."""
    if size is None or memory_mb is None:
        return size
    if ours:
        # Never grow the default, only shrink it, and never to zero: `"0m"` is refused downstream and
        # a box a caller never asked scratch for must still start.
        capped = max(1, min(int(_tmpfs_mib(size)), memory_mb // 2))
        return size if capped >= _tmpfs_mib(size) else f"{capped}m"
    if _tmpfs_mib(size) <= memory_mb:
        return size
    if not ours:
        raise MountRefused(
            f"tmpfs {size!r} at {target!r} is larger than memory_mb={memory_mb}, and a tmpfs is "
            f"charged to that same cap. `df` inside the box would report {size} free while only "
            f"{memory_mb}m is reachable, so a program that checks free space before writing plans "
            f"against a number that OOM-kills it instead of returning ENOSPC. Lower the tmpfs or "
            f"raise memory_mb."
        )
    return f"{memory_mb}m"


def _tmpfs_items(spec: object) -> "list[tuple[str, str | None]]":
    """Normalise the `tmpfs=` argument to (target, size|None) pairs. A mapping carries sizes, a plain
    sequence does not; a bare string is refused by name, because iterating it would produce one bogus
    mount per character instead of the one the caller meant."""
    if spec is None:
        return list(_DEFAULT_TMPFS.items())
    if isinstance(spec, str):
        raise MountRefused(
            f"tmpfs must be a mapping or a sequence of paths, not a bare string: write "
            f"tmpfs={{{spec!r}: '64m'}} or tmpfs=[{spec!r}]"
        )
    if isinstance(spec, Mapping):
        return list(spec.items())
    # A NUMBER is the mistake this API invites: every neighbour takes one (`memory_mb=512`,
    # `pids=256`), so `tmpfs=256` is the natural thing to type. Iterating it raised a bare TypeError
    # from inside the constructor that never said the word "tmpfs". Name it, and guess the intent.
    if not isinstance(spec, (list, tuple, set, frozenset)):
        if isinstance(spec, bool) or not isinstance(spec, int):
            extra = ""
        elif spec == 0:
            extra = " For no scratch at all, pass tmpfs={}."
        else:
            extra = f" Did you mean tmpfs={{'/tmp': '{spec}m'}}?"
        raise MountRefused(
            f"tmpfs must be a mapping of path -> size or a sequence of paths, got "
            f"{type(spec).__name__}.{extra}"
        )
    return [(t, None) for t in spec]


# A resource-profile token (`vcpu:`/`vgpio:`/`vdisk:` + a named profile from the user's kern.toml).
# ANCHORED and charset-restricted: the token is passed as a POSITIONAL arg to `kern box`, so it must be
# EXACTLY a known prefix plus a safe name. This is what stops a caller (or agent-chosen value) from
# smuggling another flag through the profile list, e.g. "--net", "-v /etc:/etc", "vgpu:x" (unsupported),
# or a name with a space / `=` / `/` / leading dash. The three prefixes mirror `config::classify` in kern.
_PROFILE_RE = re.compile(r"^(?:vcpu|vgpio|vdisk):[A-Za-z0-9][A-Za-z0-9._-]*$")


def _validate_profile(token: str) -> str:
    """Validate one `vcpu:`/`vgpio:`/`vdisk:NAME` resource-profile token before it reaches the argv."""
    if not isinstance(token, str) or not _PROFILE_RE.fullmatch(token):
        raise SandboxError(
            f"invalid resource profile {token!r}: expected 'vcpu:NAME', 'vgpio:NAME' or 'vdisk:NAME' "
            "with an alphanumeric profile name (the profile must be defined in your kern.toml)"
        )
    return token


# A public DNS domain for the egress allowlist. LDH labels, at least one dot (an FQDN), alphabetic TLD.
# Restrictive on purpose: the value is joined with commas and handed to `kern box --egress-allow`, so it
# must not contain a comma, scheme, path, port, wildcard or whitespace that could change the argument's
# meaning. kern re-validates and SSRF-checks the resolved IPs; this is the binding's first gate.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)


def _validate_egress_entry(entry: object, *, allow: bool) -> str:
    """One `egress_allow` / `egress_deny` entry, canonical: a hostname (``pypi.org``), an address or a
    range (``10.1.2.0/24``, private ones included; IPv6 too), or ``*`` (allow only: any public host).
    kern decides what each opens; this is the binding's gate, so a malformed entry fails at
    construction with its name instead of at box start."""
    which = "egress_allow" if allow else "egress_deny"
    if not isinstance(entry, str):
        raise SandboxError(f"{which}: entries are str, got {type(entry).__name__}")
    # NOT STRIPPED: an entry with a space or a line break around it is refused, not cleaned. A newline
    # inside the list kern receives is how a second entry would be smuggled in, and a value that only
    # looks right after cleaning is not the value the caller wrote.
    e = entry
    if e != e.strip():
        raise SandboxError(f"invalid {which} entry {entry!r}: it has a space or line break around it")
    if e == "*":
        if not allow:
            raise SandboxError(
                "egress_deny '*' denies everything: use network=False (the default) for a box "
                "with no outbound"
            )
        return e
    try:
        return str(ipaddress.ip_network(e.strip("[]"), strict=False))
    except ValueError:
        pass
    if _DOMAIN_RE.fullmatch(e):
        return e
    raise SandboxError(
        f"invalid {which} entry {entry!r}: expected a hostname like 'pypi.org', an address or a "
        f"range like '10.1.2.0/24'{', or *' if allow else ''} (no scheme, port, path or spaces)"
    )


def _validate_domain(domain: str) -> str:
    """Validate one egress-allowlist domain (an FQDN like ``pypi.org``) before it reaches the argv."""
    if not isinstance(domain, str) or not _DOMAIN_RE.fullmatch(domain):
        raise SandboxError(
            f"invalid egress domain {domain!r}: expected a bare hostname like 'pypi.org' "
            "(no scheme, port, path, wildcard or spaces)"
        )
    return domain


# A Linux capability name for `kern box --cap-drop`, with or without the CAP_ prefix, or the literal
# ALL. Uppercase letters, digits and underscores only: the value is handed to kern as its own argv
# element, so it must not be able to start with a dash or carry a space that could turn into another
# flag. kern itself rejects a name it does not know (a typo cannot silently leave a cap in place);
# this is the binding's first gate, and it is the same discipline as _validate_profile.
# Underscore-JOINED segments, not "any of [A-Z0-9_]": the looser form accepted "CAP_", because the
# optional prefix does not have to consume it and `[A-Z][A-Z0-9_]*` then reads it as C + AP_. Not a
# way to smuggle a flag, but a name kern rejects at box start, and the point of validating here is to
# fail at construction with a message that names the mistake.
_CAP_RE = re.compile(r"^(?=.{1,32}$)(?:CAP_)?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$")


def _validate_cap(name: str) -> str:
    """Validate one capability name for ``--cap-drop`` before it reaches the argv."""
    if not isinstance(name, str) or not _CAP_RE.fullmatch(name):
        raise SandboxError(
            f"invalid capability {name!r}: expected 'ALL' or an uppercase capability name such as "
            "'NET_BIND_SERVICE' or 'CAP_NET_BIND_SERVICE'"
        )
    return name


# An AppArmor profile name for `kern box --apparmor`. Same discipline as _validate_cap: the value is
# handed to kern as its own argv element, so it must not be able to start with a dash (→ another flag)
# or carry a space. Letters/digits and `._-` cover ordinary profile names (`docker-default`,
# `unconfined`, `kern-box`); kern fails closed if the profile is not actually loaded. Namespaced names
# with `/` or `:` are intentionally not accepted through the binding - use the CLI for those. This
# pattern is compared byte-for-byte with the Node binding's APPARMOR_RE (a parity test), so keep them
# identical and free of chars that would need escaping in a JS regex literal (e.g. `/`).
_APPARMOR_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,127}$")


def _validate_apparmor(name: str) -> str:
    """Validate an AppArmor profile name for ``--apparmor`` before it reaches the argv."""
    if not isinstance(name, str) or not _APPARMOR_RE.fullmatch(name):
        raise SandboxError(
            f"invalid AppArmor profile {name!r}: expected a loaded profile name like 'docker-default' "
            "or 'unconfined' (letters, digits and ._-, not starting with a dash)"
        )
    return name


# Signal-derived exit codes (128 + signum) we classify.
_EXIT_SIGKILL = 137  # 128 + 9  - SIGKILL: timeout backstop or OOM (indistinguishable without cgroup)
_EXIT_SIGSYS = 159  # 128 + 31 - SIGSYS: a seccomp-denied syscall = a blocked escape attempt
# The fatal signals that mean THE CODE went wrong, not that the sandbox acted. NAMED, not "everything
# else": an unknown signal stays an honest `killed` rather than being quietly called a crash. SIGKILL and
# SIGTERM are absent on purpose - those are the kill and the reap, decided by their own branches - and
# SIGSYS is absent because it is kern's seccomp filter, which IS the sandbox acting.
_CRASH_SIGNALS = frozenset({signal.SIGILL, signal.SIGABRT, signal.SIGBUS, signal.SIGFPE, signal.SIGSEGV})
_EXIT_SIGTERM = 143  # 128 + 15 - SIGTERM: kern's --timeout backstop reaping the box (SIGTERM→SIGKILL)


# ---- labels, listing, metrics and directory watches -------------------------------------------------
#
# A label is METADATA on every box a sandbox starts (`kern box --label k=v`), which is how a caller
# finds its sandboxes again (`Sandbox.list(labels=...)`) and how `kern ps --filter label=k=v` shows
# them. It is not posture: it is left out of the resident fingerprint, so two processes that meet on
# one `persist` sandbox with different labels still meet.
#
# ⚠️ A LABEL IS VISIBLE TO LOCAL USERS: it is in the box's command line and in `kern ps`. A secret
# belongs in `env=`, which travels in a private file.
_LABEL_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
_LABEL_MAX = 64
_LABEL_VALUE_MAX = 1024
#: Label keys kern and this binding use for themselves (`kern.sbx.cfg`, the resident fingerprint).
_RESERVED_LABEL_PREFIX = "kern."
#: The box-name prefixes the SDKs use: `pysbx-` (Python and kern-mcp, one box per call, a Kernel, a
#: prewarmed box), `jssbx-` (Node), `kern-sbx-` (a `persist` sandbox's resident box). The same table
#: `kern sandbox ls` classifies by.
_SANDBOX_BOX_PREFIXES = ("pysbx-", "jssbx-", "kern-sbx-")


def _validate_labels(labels: object) -> "list[str]":
    """The ``--label`` arguments for ``labels``, or a refusal naming the entry that cannot be one."""
    if labels is None:
        return []
    if not isinstance(labels, Mapping):
        raise SandboxError("labels must be a mapping of str to str, e.g. {'run': 'r-42'}")
    if len(labels) > _LABEL_MAX:
        raise SandboxError(f"labels: at most {_LABEL_MAX} entries, got {len(labels)}")
    out: "list[str]" = []
    for k, v in labels.items():
        if not isinstance(k, str) or not _LABEL_KEY.match(k):
            raise SandboxError(
                f"label key {k!r}: letters, digits and . _ / - only, starting with a letter or digit, "
                f"at most 128 characters"
            )
        if k.startswith(_RESERVED_LABEL_PREFIX):
            raise SandboxError(f"label key {k!r}: keys starting with 'kern.' are kern's own")
        if not isinstance(v, str):
            raise SandboxError(f"label {k!r}: the value must be a str, got {type(v).__name__}")
        if len(v) > _LABEL_VALUE_MAX or any(c in v for c in "\n\r\0"):
            raise SandboxError(
                f"label {k!r}: the value must be one line of at most {_LABEL_VALUE_MAX} characters"
            )
        out += ["--label", f"{k}={v}"]
    return out


@dataclass(frozen=True)
class SandboxInfo:
    """A running sandbox box, as :meth:`Sandbox.list` reports it."""

    #: The kern box name (`kern ps`, `kern logs`, `kern stop` take it).
    box: str
    #: The sandbox's ``name=`` for a ``persist=True`` sandbox, ``None`` for a box of one call.
    name: "str | None"
    #: ``"persist"`` for a resident box, ``"call"`` for a box serving a call, a Kernel or a prewarm.
    kind: str
    #: The caller's labels (kern's own ``kern.*`` keys are left out).
    labels: "dict[str, str]"
    #: The box's supervisor pid.
    pid: int
    #: When the box started, Unix seconds.
    started: int


@dataclass(frozen=True)
class SandboxMetrics:
    """A sandbox's resource use at one moment. Box fields are ``None`` when no box is running (a
    one-shot sandbox between calls, an expired resident box) or when the host does not account them
    (no delegated cgroup)."""

    #: CPU time the box has used, in seconds.
    cpu_seconds: "float | None"
    #: CPU use over the sampling interval, percent of ONE core (two busy cores read 200).
    cpu_percent: "float | None"
    memory_bytes: "int | None"
    #: The memory cap the kernel enforces on the box, ``None`` when nothing does.
    memory_limit_bytes: "int | None"
    #: Tasks (processes and threads) in the box.
    pids: "int | None"
    pids_limit: "int | None"
    #: What the workspace occupies on disk.
    disk_bytes: int
    #: When the box's deadline ends it, Unix seconds; ``None`` for no deadline or no box.
    ends_at: "int | None"
    #: WHY the box fields are ``None``, in words a UI can show; ``None`` when they are all measured.
    #: A one-shot sandbox has no box between calls, a resident box may not be running, and a host
    #: without a delegated cgroup (an unprivileged container, for one) does not account a box at all.
    #: Reported from the field: in such a container CPU, memory and tasks came back ``None`` with
    #: nothing saying why.
    unavailable: "str | None" = None


def _inspect_box(kern: str, box: str) -> "dict | None":
    """`kern inspect <box> --json`, or None when the box is not running or the answer is unreadable."""
    try:
        out = subprocess.run(  # noqa: S603 - argv list, no shell
            [kern, "inspect", box, "--json"], capture_output=True, text=True, timeout=20
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    try:
        doc = json.loads(out.stdout)
    except ValueError:
        return None
    if not isinstance(doc, dict) or doc.get("status") not in ("running", "paused"):
        return None
    return doc


def _int_or_none(v: object) -> "int | None":
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _box_metrics(kern: str, box: "str | None", interval_s: float, disk_bytes: int) -> SandboxMetrics:
    """Metrics of ``box`` read twice ``interval_s`` apart for the CPU rate (once when 0), or the
    workspace alone when there is no box or it is not running."""
    if interval_s < 0:
        raise SandboxError("interval_s must be zero or positive")
    first = _inspect_box(kern, box) if box else None
    if first is None:
        why = (
            "no box between calls: a one-shot sandbox runs one per call (persist=True keeps one)"
            if not box
            else "the resident box is not running"
        )
        return SandboxMetrics(None, None, None, None, None, None, disk_bytes, None, unavailable=why)
    doc = first
    rate: "float | None" = None
    if interval_s > 0:
        t0 = time.monotonic()
        time.sleep(interval_s)
        second = _inspect_box(kern, box) if box else None
        elapsed = time.monotonic() - t0
        if second is not None:
            a, b = _int_or_none(first.get("cpu_usec")), _int_or_none(second.get("cpu_usec"))
            if a is not None and b is not None and elapsed > 0:
                rate = max(0.0, (b - a) / 1e6 / elapsed * 100.0)
            doc = second
    usec = _int_or_none(doc.get("cpu_usec"))
    enforced = _int_or_none(doc.get("memory_max_enforced"))
    unaccounted = usec is None and _int_or_none(doc.get("mem_bytes")) is None and _int_or_none(doc.get("tasks")) is None
    return SandboxMetrics(
        cpu_seconds=None if usec is None else usec / 1e6,
        cpu_percent=rate,
        memory_bytes=_int_or_none(doc.get("mem_bytes")),
        memory_limit_bytes=enforced,
        pids=_int_or_none(doc.get("tasks")),
        pids_limit=_int_or_none(doc.get("pids_max")),
        disk_bytes=disk_bytes,
        ends_at=_int_or_none(doc.get("ends_at")),
        unavailable=(
            "this host does not account the box's CPU, memory and tasks (no delegated cgroup, as "
            "in an unprivileged container); `kern doctor` says what is missing"
            if unaccounted
            else None
        ),
    )


def _host_of(kern: str, box: str, port: int, published: "Sequence[int] | None") -> str:
    """The loopback address kern serves ``port`` of ``box`` on (`kern port`)."""
    if isinstance(port, bool) or not isinstance(port, int) or port not in (published or ()):
        raise SandboxError(
            f"get_host: port {port!r} is not published; list it in Sandbox(ports=[...])"
        )
    try:
        out = subprocess.run(  # noqa: S603 - argv list, no shell
            [kern, "port", box, str(port)], capture_output=True, text=True, timeout=20
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise SandboxError(f"get_host: could not run kern port: {e}") from e
    for line in out.stdout.splitlines():
        line = line.strip()
        if line.startswith("127.0.0.1:"):
            return line
    raise SandboxError(
        f"get_host: kern publishes no loopback address for port {port} of {box}: "
        f"{(out.stderr or out.stdout).strip()[:200]}"
    )


#: The box the current thread's call ran in, set by the paths that start or enter one (`_spawn`, a
#: prewarmed box) and read by the call that records the transcript: thread-local, so concurrent calls
#: on one Sandbox from different threads never trade names.
_CALL_BOX = threading.local()


def _record_transcript(kern: str, box: str, language: str, code: str, result: "ExecutionResult") -> None:
    """Hand one call's code and output to ``kern sandbox record``, from a thread of its own so the call
    returns as fast as before. NOT a daemon thread: a script that makes one call and exits still gets
    it recorded. Any failure (a kern without ``record``, a full disk) is dropped: a call's result
    never depends on its transcript."""
    code_b = code.encode("utf-8", "surrogateescape")
    out_b = (result.stdout or "").encode("utf-8", "surrogateescape")
    err_b = (result.stderr or "").encode("utf-8", "surrogateescape")
    frame = f"v1 {len(code_b)} {len(out_b)} {len(err_b)}\n".encode() + code_b + out_b + err_b
    argv = [kern, "sandbox", "record", box, "--exit", str(int(result.exit_code)), "--language", language]

    def send() -> None:
        with contextlib.suppress(OSError, subprocess.SubprocessError, ValueError):
            subprocess.run(  # noqa: S603 - argv list, no shell
                argv, input=frame, capture_output=True, timeout=15
            )

    threading.Thread(target=send, name="kern-sandbox-transcript", daemon=False).start()


class Pty:
    """An interactive terminal in a sandbox, from :meth:`Sandbox.pty`. Output arrives as raw bytes
    (escape sequences included) to ``on_data``, from one background thread, in order; ``send_input``
    is the keyboard (``b"\\x03"`` is Ctrl-C), ``resize`` the window. ``wait`` returns the exit code;
    leaving the ``with`` block or ``kill`` ends it.

    THE TERMINAL IS A REAL ONE ON BOTH SIDES. This process holds a pseudo-terminal pair and hands kern
    its slave as ``kern box -it``/``kern exec -it`` would get a terminal, and kern gives the box a pty
    of its own. A resize sets this pair's size and sends kern ``SIGWINCH``, which kern copies into the
    box: the same path a terminal emulator's resize takes."""

    def __init__(self, argv: "list[str]", env: "dict[str, str]", cols: int, rows: int,
                 on_data: "Callable[[bytes], None]") -> None:
        import fcntl
        import pty as _pty
        import termios

        self._fcntl, self._termios = fcntl, termios
        self._on_data = on_data
        master, slave = _pty.openpty()
        try:
            self._set_size(slave, cols, rows)
            self._proc = subprocess.Popen(  # noqa: S603 - argv list, no shell
                argv, stdin=slave, stdout=slave, stderr=slave, env=env,
                start_new_session=True, close_fds=True,
            )
        except BaseException:
            os.close(master)
            os.close(slave)
            raise
        os.close(slave)
        self._master = master
        self._lock = threading.Lock()
        self._reader = threading.Thread(target=self._pump, name="kern-sandbox-pty", daemon=True)
        self._reader.start()

    def __enter__(self) -> "Pty":
        return self

    def __exit__(self, *exc: object) -> None:
        self.kill()

    def _set_size(self, fd: int, cols: int, rows: int) -> None:
        for v, what in ((cols, "cols"), (rows, "rows")):
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 1000:
                raise SandboxError(f"pty: {what} must be a whole number from 1 to 1000, got {v!r}")
        self._fcntl.ioctl(fd, self._termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def _pump(self) -> None:
        while True:
            try:
                chunk = os.read(self._master, 65536)
            except OSError:
                return  # EIO: every holder of the slave is gone
            if not chunk:
                return
            try:
                self._on_data(chunk)
            except Exception as e:  # noqa: BLE001 - a callback's error must not stop the output
                warnings.warn(f"pty: on_data raised {type(e).__name__}: {e}", stacklevel=1)

    def send_input(self, data: "bytes | str") -> None:
        """Type ``data`` into the terminal (a ``str`` is sent as UTF-8)."""
        raw = data.encode() if isinstance(data, str) else bytes(data)
        with self._lock:
            if self._master < 0:
                raise SandboxError("pty: the terminal is closed")
            view = memoryview(raw)
            while view:
                n = os.write(self._master, view)
                view = view[n:]

    def resize(self, cols: int, rows: int) -> None:
        """Set the terminal's size; the program in the box sees it (``SIGWINCH``, ``stty size``)."""
        with self._lock:
            if self._master < 0:
                raise SandboxError("pty: the terminal is closed")
            self._set_size(self._master, cols, rows)
        if self._proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(self._proc.pid, signal.SIGWINCH)

    @property
    def exit_code(self) -> "int | None":
        """The exit code once the program ended, ``None`` while it runs."""
        return self._proc.poll()

    def wait(self, timeout_s: "float | None" = None) -> int:
        """Wait for the program to end and return its exit code (``SandboxError`` on timeout)."""
        try:
            rc = self._proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired as e:
            raise SandboxError(f"pty: still running after {timeout_s} s") from e
        self._reader.join(timeout=2)
        self._close()
        return rc

    def kill(self) -> None:
        """End the terminal's program (and the box of a one-shot sandbox). Idempotent."""
        if self._proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    self._proc.kill()
                self._proc.wait()
        self._reader.join(timeout=2)
        self._close()

    def _close(self) -> None:
        with self._lock:
            if self._master >= 0:
                with contextlib.suppress(OSError):
                    os.close(self._master)
                self._master = -1


@dataclass(frozen=True)
class WatchEvent:
    """One change in a watched workspace directory.

    ``type`` is ``"create"``, ``"write"`` (a file closed after writing), ``"remove"``, ``"rename"``
    (``path`` is the new name, ``old_path`` the old one), ``"chmod"`` (mode, owner or times), or
    ``"overflow"`` (the kernel dropped events: re-read the directory). A move into the watched tree
    arrives as ``"create"`` and a move out of it as ``"remove"``."""

    type: str
    #: Workspace-relative path.
    path: str
    is_dir: bool
    old_path: "str | None" = None


# inotify(7), from <sys/inotify.h>; stable kernel ABI.
_IN_MODIFY = 0x00000002
_IN_ATTRIB = 0x00000004
_IN_CLOSE_WRITE = 0x00000008
_IN_MOVED_FROM = 0x00000040
_IN_MOVED_TO = 0x00000080
_IN_CREATE = 0x00000100
_IN_DELETE = 0x00000200
_IN_DELETE_SELF = 0x00000400
_IN_MOVE_SELF = 0x00000800
_IN_Q_OVERFLOW = 0x00004000
_IN_IGNORED = 0x00008000
_IN_ONLYDIR = 0x01000000
_IN_ISDIR = 0x40000000
_IN_NONBLOCK = os.O_NONBLOCK
_IN_CLOEXEC = os.O_CLOEXEC
_WATCH_MASK = (
    _IN_ATTRIB | _IN_CLOSE_WRITE | _IN_MOVED_FROM | _IN_MOVED_TO | _IN_CREATE | _IN_DELETE
    | _IN_DELETE_SELF | _IN_MOVE_SELF | _IN_ONLYDIR
)
_EVENT_HEADER = struct.Struct("iIII")
#: At most this many directories are watched by one `watch_dir`, so a box that creates a million
#: directories cannot make the host spend a million kernel watches; past it, `"overflow"` is reported.
_WATCH_MAX_DIRS = 8192


def _libc_inotify() -> "object":
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    libc.inotify_init1.argtypes = [ctypes.c_int]
    libc.inotify_init1.restype = ctypes.c_int
    libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    libc.inotify_add_watch.restype = ctypes.c_int
    libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.inotify_rm_watch.restype = ctypes.c_int
    return libc


class DirWatch:
    """A running :meth:`Sandbox.watch_dir`. ``stop()`` (or leaving the ``with`` block) ends it; the
    callback is called from one background thread, in event order, never concurrently with itself.

    NEVER THROUGH A SYMLINK. The workspace is box-controlled, so every directory is opened one
    component at a time with ``O_NOFOLLOW`` from the workspace root and watched through that
    descriptor: a directory the box swaps for a link to a host path is not followed onto the host."""

    def __init__(self, sbx: "Sandbox", rel: str, on_event: "Callable[[WatchEvent], None]",
                 recursive: bool) -> None:
        import ctypes

        self._ctypes = ctypes
        self._sbx = sbx
        self._on_event = on_event
        self._recursive = recursive
        self._libc = _libc_inotify()
        fd = self._libc.inotify_init1(_IN_NONBLOCK | _IN_CLOEXEC)
        if fd < 0:
            e = ctypes.get_errno()
            raise SandboxError(f"watch_dir: inotify_init1 failed: {os.strerror(e)}")
        self._fd = fd
        self._wake_r, self._wake_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self._dirs: "dict[int, str]" = {}
        self._full = False
        self._stopped = threading.Event()
        try:
            self._add_tree(rel)
        except BaseException:
            self._close_fds()
            raise
        if not self._dirs:
            self._close_fds()
            raise SandboxError(f"watch_dir: {rel or '.'!r} is not a directory in the workspace")
        self._thread = threading.Thread(target=self._run, name="kern-sandbox-watch", daemon=True)
        self._thread.start()

    def __enter__(self) -> "DirWatch":
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def stop(self) -> None:
        """End the watch and wait for its thread. Idempotent."""
        if self._stopped.is_set():
            return
        self._stopped.set()
        with contextlib.suppress(OSError):
            os.write(self._wake_w, b"x")
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=5)
        self._close_fds()

    def _close_fds(self) -> None:
        for name in ("_fd", "_wake_r", "_wake_w"):
            fd = getattr(self, name, -1)
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
                setattr(self, name, -1)

    def _watch_one(self, rel: str) -> bool:
        """Watch the directory ``rel`` names, reached without following a symlink. False when it is
        not a directory there (or vanished), or the directory budget is spent."""
        if len(self._dirs) >= _WATCH_MAX_DIRS:
            self._full = True
            return False
        parts = [p for p in rel.split("/") if p] if rel else []
        root = self._sbx._ws_fd()
        try:
            try:
                dfd = self._sbx._descend_dirs(root, parts, create=False)
            except (OSError, SandboxError):
                return False
            try:
                wd = self._libc.inotify_add_watch(
                    self._fd, f"/proc/self/fd/{dfd}".encode(), _WATCH_MASK
                )
            finally:
                if dfd != root:
                    os.close(dfd)
        finally:
            os.close(root)
        if wd < 0:
            return False
        self._dirs[wd] = rel
        return True

    def _add_tree(self, rel: str, found: "list[WatchEvent] | None" = None) -> None:
        """Watch ``rel`` and, when recursive, every directory under it, walked without following a
        symlink (an entry is descended into only when ``lstat`` says directory).

        ``found`` collects a ``"create"`` for every entry already inside: a directory that appears
        while being watched is watched only after it exists, and what the box put in it before that
        moment would otherwise never be reported (MEASURED: ``makedirs("d/e")`` then a write in it
        reported ``d`` and nothing under it). The initial tree passes none: it is the starting state."""
        stack = [rel]
        while stack:
            cur = stack.pop()
            if not self._watch_one(cur) or not self._recursive:
                continue
            try:
                full = self._sbx._ws_path(cur) if cur else self._sbx._ws
                with os.scandir(full) as it:
                    for entry in it:
                        child = f"{cur}/{entry.name}" if cur else entry.name
                        is_dir = entry.is_dir(follow_symlinks=False)
                        if found is not None:
                            found.append(WatchEvent("create", child, is_dir))
                        if is_dir:
                            stack.append(child)
            except (OSError, SandboxError):
                continue

    def _emit(self, ev: WatchEvent) -> None:
        if ev.type != "overflow" and self._sbx._is_ours(ev.path):
            return
        try:
            self._on_event(ev)
        except Exception as e:  # noqa: BLE001 - a callback's error must not end the watch
            warnings.warn(f"watch_dir: the callback raised {type(e).__name__}: {e}", stacklevel=1)

    def _run(self) -> None:
        buf_size = 64 * 1024
        while not self._stopped.is_set():
            try:
                ready, _, _ = select.select([self._fd, self._wake_r], [], [])
            except (OSError, ValueError):
                return
            if self._wake_r in ready or self._stopped.is_set():
                return
            try:
                data = os.read(self._fd, buf_size)
            except BlockingIOError:
                continue
            except OSError:
                return
            self._dispatch(data)
            if self._full:
                self._full = False
                self._emit(WatchEvent("overflow", "", False))

    def _dispatch(self, data: bytes) -> None:
        moved_from: "dict[int, tuple[str, bool]]" = {}
        off = 0
        out: "list[WatchEvent]" = []
        while off + _EVENT_HEADER.size <= len(data):
            wd, mask, cookie, length = _EVENT_HEADER.unpack_from(data, off)
            off += _EVENT_HEADER.size
            raw = data[off:off + length]
            off += length
            name = raw.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
            if mask & _IN_Q_OVERFLOW:
                out.append(WatchEvent("overflow", "", False))
                continue
            base = self._dirs.get(wd)
            if mask & _IN_IGNORED:
                self._dirs.pop(wd, None)
                continue
            if base is None:
                continue
            is_dir = bool(mask & _IN_ISDIR)
            path = f"{base}/{name}" if base and name else (name or base)
            if mask & (_IN_DELETE_SELF | _IN_MOVE_SELF):
                if not name and base == "" and not self._dirs:
                    self._stopped.set()
                continue
            if mask & _IN_CREATE:
                out.append(WatchEvent("create", path, is_dir))
                if is_dir and self._recursive:
                    self._add_tree(path, out)
            elif mask & _IN_CLOSE_WRITE:
                out.append(WatchEvent("write", path, False))
            elif mask & _IN_DELETE:
                out.append(WatchEvent("remove", path, is_dir))
            elif mask & _IN_ATTRIB:
                out.append(WatchEvent("chmod", path, is_dir))
            elif mask & _IN_MOVED_FROM:
                moved_from[cookie] = (path, is_dir)
                out.append(WatchEvent("remove", path, is_dir))
            elif mask & _IN_MOVED_TO:
                old = moved_from.pop(cookie, None)
                if old is not None:
                    # A move inside the watched tree: the "remove" emitted for its first half becomes
                    # the rename it was.
                    out = [e for e in out if not (e.type == "remove" and e.path == old[0])]
                    out.append(WatchEvent("rename", path, is_dir, old_path=old[0]))
                else:
                    out.append(WatchEvent("create", path, is_dir))
                if is_dir and self._recursive:
                    self._add_tree(path, out)
        for ev in out:
            self._emit(ev)


@dataclass
class Sandbox:
    """A configured kernel sandbox. FILE state persists across ``run_code``/``run`` in a workspace on
    disk; each call runs in a FRESH ephemeral box. Safe by default; every relaxing arg says so.

    Args:
        image: OCI image the box runs from. Default: a small Python image.
        setup: a shell command run ONCE at ``__enter__`` in a NETWORK-ENABLED setup box (e.g.
            ``"pip install pandas"``). This is the ONLY moment the network is on; every ``run_code`` is
            network-off. Deps installed to ``<workspace>/.deps`` and put on ``PYTHONPATH``.
        workspace: host directory to use as the persistent workspace. ``None`` (default) → a temp dir
            created on ``__enter__`` and DELETED on ``__exit__`` (session-ephemeral). A given path is
            validated like a mount, is NOT deleted on exit, and its contents persist across sessions.
        memory_mb: RAM cap in MiB (kern ``--memory``). Default 512. ``None`` passes no ``--memory``
            flag at all.

            ⚠️ A ``memory.high`` ABOVE THE BOX TURNS AN OOM INTO A STALL, and kern reports it. The
            cap is enforced (the box's own ``memory.max`` carries it, and
            ``memory.swap.max`` is 0, so swap cannot defeat it), and the kernel declares the OOM
            fast: one cell, a 400 MiB allocation under a 128 MiB cap, was killed in **127 ms** on a
            WSL2 kernel 6.18, **645 ms** on a kernel 6.8 server and **0.06 s** on a Jetson Orin
            (kernel 5.15-tegra). That Jetson first measured **317 s**, and the cause was not its
            kernel: its ``kern.slice`` carried ``MemoryHigh=80M`` from an old
            ``systemctl --user set-property``. Above a ``memory.high`` the kernel THROTTLES instead
            of killing, so the box sat in uninterruptible sleep (``mem_cgroup_handle_over_high``) at
            ~90 MiB, and every box under that slice stalled past 80 MiB in total, whatever its own
            cap. Lifting it, the same cell took 0.06 s.

            THE CONSEQUENCE: ``timeout_s`` defaults to 30, so under such a limit the CELL deadline
            fires first and you get a ``timeout`` fault, not an ``oom`` one; with ``persist=True``
            the box dies later, so a LATER call is the one that finds it gone and triggers the
            recreation (with its warning). Verified under that limit with ``timeout_s=900``: exit
            137 at 317 s, the in-box state gone, exactly one recreation warning. kern reports such a
            limit when it starts a box under one: a ``kern: note:`` line in ``result.stderr`` (kept
            out of ``code_stderr``, like every kern diagnostic) naming the cgroup and the command that
            lifts it; ``kern doctor`` and ``kern inspect`` show it too. kern does not change it.
        cpus: CPU cap in cores; ``None`` = uncapped (kern ``--cpus``).
        pids: task/fork-bomb ceiling (kern ``--pids-limit``). Default 256.
        timeout_s: MANDATORY per-call wall-clock limit. The BINDING owns this deadline (it kills the
            box), so a ``timeout`` fault is a known fact, never guessed. Default 30.
        network: **RELAXES ISOLATION.** ``True`` shares the host network for every ``run_code`` (kern
            ``--net``). Default ``False``. There is no per-call network override - network is a
            session-level, explicit choice.
        egress_allow: restrict ``run_code``/``run`` to an ALLOWLIST instead of all-or-nothing,
            e.g. ``["pypi.org", "files.pythonhosted.org"]``. The box runs in an isolated network
            namespace and reaches the internet only through kern's filtering proxy, which permits just
            these destinations (an agent can fetch from the index you allow but cannot exfiltrate
            elsewhere): hostnames and their subdomains, addresses and ranges (``"10.1.2.0/24"``, which
            may be private), or ``"*"`` for any public host. ``egress_deny`` removes destinations from
            it. Mutually exclusive with ``network=True``. The ``setup=`` box keeps full network to
            install deps; the allowlist governs the untrusted run phase.
        mounts: extra host paths to bind, ``{host_src: box_target}`` (or ``{src: (target, "ro")}``).
            Sensitive sources are refused. The workspace is mounted automatically; this is for extras.
        tmpfs: fresh in-box scratch filesystems, ``{"/path": "64m"}`` or ``["/path"]`` (kern
            ``--tmpfs``). **A 64 MiB tmpfs is mounted at ``/tmp`` by default.** The box root is
            read-only, so without it ``open("/tmp/x", "w")`` fails and ``tempfile`` falls back to the
            current directory, quietly writing temp files into your persistent workspace. Pass
            ``{"/tmp": "512m"}`` to resize it (**the unit is required**: a bare ``"64"`` is 64 BYTES to
            kern and ``"0"`` is UNLIMITED, so both are refused), ``tmpfs={}`` for none, or bind your own directory at
            ``/tmp`` via ``mounts`` and the default steps aside. The bytes are charged to the box's own
            memory cgroup, so a runaway writer is OOM-killed instead of filling the host disk.

            **Scratch does not survive a command, EXCEPT in a kernel().** Each ``run_code``/``run`` is
            a fresh box, so the tmpfs is fresh too, while the workspace persists. A ``kernel()`` is one
            long-lived box, so the opposite holds there: its ``/tmp`` persists across cells and the
            size is CUMULATIVE. Measured, writing 10 MiB per step under the 64 MiB default: ten
            ``run_code`` calls all succeed and each sees an empty ``/tmp``, while the same ten cells in
            a kernel fail from the seventh with ``OSError: [Errno 28] No space left on device``. That is a trade, not a free win: a
            read-only ``/tmp`` used to fail LOUDLY at the moment of the mistake, and a tool that
            writes state to the workspace and a lock or pidfile to ``/tmp`` now writes both, and the
            second call finds workspace state pointing at a ``/tmp`` path that is gone. Put anything
            another call has to find in the workspace. The
            EFFECTIVE ceiling is therefore ``min(size, memory_mb)``, and ``df`` inside the box does
            not know that: it reports the tmpfs size, so a ``"1t"`` scratch shows 1.0T free and the
            first write past the cap is an OOM, not ``ENOSPC``. The ``oom`` fault names the scratch.
        env: extra environment variables for the workload.
        max_output_bytes: cap on captured stdout/stderr EACH; a flooding box can't OOM the host.
        enforce_limits: ``True`` (default) hard-enforces caps via a systemd scope (~6 ms start);
            ``False`` skips it for a ~3 ms start (best-effort caps).
        cap_drop: Linux capabilities dropped from every box, as kern's ``--cap-drop`` takes them.
            Default ``("ALL",)``. kern already drops 27 capabilities (every one outside Docker's default set) unconditionally; this
            drops the remainder, which were otherwise held over the box's own user namespace. It is
            defence in depth, not the boundary itself, and it changes one behaviour: a workload that
            binds a port below 1024 INSIDE the box needs ``CAP_NET_BIND_SERVICE``. Pass
            ``cap_drop=()`` for the pre-0.1.14 behaviour, or a narrower set.
        user: the account of the IMAGE every box runs as, ``"<user>[:<group>]"``, each a name or a
            number: ``"node"``, ``"1000"``, ``"1000:1000"``. ``None`` (default) runs as the image's own
            ``USER``, box root when it declares none. A non-root user is a uid of kern's subordinate
            range on disk, so the workspace is shared with it through a POSIX ACL (see
            :attr:`user`): the workspace filesystem must support ACLs, and the host needs a range in
            ``/etc/subuid``.
    """

    image: str = _DEFAULT_IMAGE
    setup: str | None = None
    workspace: str | None = None
    #: Refuse to start a call once the workspace holds more than this many bytes. ``None`` (default)
    #: is off and costs nothing: the walk below only runs when a cap is set.
    #:
    #: ⛔ A COOPERATIVE CAP, NOT A BOUNDARY, and the difference is the whole contract. The workspace
    #: is a host directory bind-mounted at ``/workspace``, so the box writes to the real filesystem
    #: and nothing in the kernel is holding it back. kern's other limits ARE boundaries, measured to
    #: the byte: memory to the megabyte, pids at 251 of 256, ``/tmp`` full at exactly 64 MiB. This one
    #: cannot be, from here: a kernel-enforced quota needs a disk-backed ``vdisk`` (``mkfs.ext4``,
    #: which needs root) and the SDK is rootless by construction, while a size-capped ``tmpfs`` would
    #: be enforced and would NOT survive between calls, which is the one thing a workspace must do.
    #:
    #: So what it bounds is DAMAGE ACROSS CALLS, not within one: a single call can blow past it and
    #: the next one is refused. Said plainly because a cap that sounds like a boundary and is not is
    #: worse than no cap at all - it is the same honesty kern applies to its vGPU VRAM governor.
    workspace_max_bytes: int | None = None
    #: A STABLE IDENTITY for this sandbox, used only with ``persist=True``. Two processes that name
    #: the same sandbox meet the same resident box.
    name: str | None = None
    #: Keep ONE resident box alive and run every call inside it with ``kern exec``, instead of
    #: starting a throwaway box per call. Survives ``__exit__``: that is the point, and it is why
    #: :meth:`destroy` exists. Requires ``name``.
    #:
    #: ⭐ WHAT IT BUYS, measured on this tree: ``kern exec`` into a resident box is **2 ms** against
    #: **6 ms** for a fresh box, and whatever the previous call left in the box (``/tmp``, an
    #: installed package, a background process) is still there for the next one - across PROCESSES,
    #: not just across calls. ``workspace=`` already carried FILES between sessions; this carries the
    #: box.
    #:
    #: ⛔ WHAT IT COSTS, stated because it is the opposite of what the one-shot path promises, and
    #: MEASURED rather than assumed - the first version of this comment claimed more than was true.
    #: A resident box is NOT a fresh box:
    #:
    #: * ``/tmp`` ACCUMULATES instead of starting empty. Verified: a file written by one call is
    #:   still there for the next.
    #: * The network posture is whatever the box was CREATED with, not what this call asks for. That
    #:   is why it is part of the adoption fingerprint.
    #: * The PID namespace is SHARED across calls (pids increment, 2 then 3 then 4, and PID 1 is the
    #:   box's own init), so a call can see that earlier calls happened.
    #:
    #: ⛔ THE VERDICT NEEDS kern 0.30.1 OR NEWER. ``oom`` is read from the bytes kern writes where the
    #: workload cannot reach them, and ``kern exec`` writes them since 0.30.1: the command ran, whether
    #: the OOM killer took it with its box, and the signal that ended it. Measured with 0.30.1, a cell
    #: that overruns its cap comes back ``oom``, a ``kern stop`` during a cell ``killed``, and the cell's
    #: own ``sys.exit(137)`` an exit with no fault. Against an older kern on PATH only the 137 arrives,
    #: so the first and the last both read ``killed``; it is not guessed into ``oom`` from "137 and a
    #: cap was set", which would be an inference presented as a measurement. The Linux wheels carry
    #: 0.30.1.
    #:
    #: What does NOT leak, measured and contrary to what this comment first said: a process a previous
    #: call left running. ``kern exec`` reaps its descendants when it returns, including one detached
    #: with ``start_new_session=True``, so each call still gets a clean process table. That is why the
    #: resident box runs ``--init``: without a reaping PID 1 those corpses stayed as zombies.
    #:
    #: 📌 WHAT ADOPTION KEYS ON, AND THE TWO THINGS IT DELIBERATELY DOES NOT. A box is adopted when
    #: its fingerprint matches: the argv, the ``KERN_*`` environment kern builds the box from, and
    #: what a ``vcpu:``/``vgpio:``/``vdisk:`` token resolves to in your ``kern.toml``. That is the
    #: ISOLATION posture, which is what a caller is promised. Two things it does not key on, both
    #: decisions rather than gaps:
    #:
    #: * **The bytes behind a floating image tag.** ``image="python:3.12-slim"`` is hashed as that
    #:   string, not as the digest it currently resolves to, so a box built before an ordinary
    #:   re-pull of the same tag is still adopted. Keying on the digest would refuse resumption after
    #:   every security update of the base image, and the isolation is identical either way. ⭐ If
    #:   resume must mean the same image bytes, PIN IT: ``image="python@sha256:..."`` is a valid
    #:   reference, it goes into the argv, and it therefore goes into the fingerprint (verified: three
    #:   distinct hashes for a tag and two different digests).
    #: * **The body of an AppArmor profile.** ``apparmor="name"`` hashes the NAME; replacing the
    #:   policy loaded under that name on the host changes enforcement without moving the
    #:   fingerprint. That is host administration, in the same class as replacing the kernel under a
    #:   running box, and not something this binding can observe portably.
    persist: bool = False
    #: How long the resident box lives with nothing asking for it. It is kern's own ``--timeout`` on
    #: that box, so the box ends by itself if the owning process dies: a resident sandbox cannot leak
    #: for longer than this, which is the property that makes `persist` safe to default to on in an
    #: agent loop. The next call after expiry recreates it.
    persist_ttl_s: int = 3600
    memory_mb: int | None = 512
    cpus: float | None = None
    pids: int | None = 256
    timeout_s: int = 30
    network: bool = False
    egress_allow: Sequence[str] | None = None
    mounts: Mapping[str, "str | tuple[str, str]"] | None = None
    # `None` means the binding's default (a 64 MiB tmpfs at /tmp, see `_DEFAULT_TMPFS`); an empty
    # mapping or sequence means none at all. The two are distinct on purpose: "I did not say" and "I
    # said no" are different answers, and only the second should leave a box without a writable /tmp.
    tmpfs: "Mapping[str, str | None] | Sequence[str] | None" = None
    profiles: Sequence[str] | None = None
    env: Mapping[str, str] | None = None
    max_output_bytes: int = 64 * 1024 * 1024
    enforce_limits: bool = True
    # `--require-limits`: refuse to start unless the memory/pids caps are ACTUALLY enforced (read back
    # from the cgroup), rather than running best-effort uncapped. The fail-closed OOM / fork-bomb backstop
    # for a host that may not delegate cgroup v2. Distinct from `enforce_limits`, which only picks the
    # systemd-scope vs best-effort cap PATH; this makes an unenforceable cap fatal.
    require_limits: bool = False
    # `--security-profile "untrusted"`: an opt-in hardening BUNDLE (seccomp allowlist + cap-drop ALL +
    # read-only root) for code nobody has read, applied as a base. Only "untrusted" is defined today. The
    # root goes read-only but a bound `mounts` path (and run_code's own workspace) stays writable, so it
    # composes with this SDK. `None` (default) leaves the box on kern's normal posture.
    security_profile: str | None = None
    # `--apparmor "<profile>"`: enter a pre-loaded AppArmor profile on the box's exec (Docker's
    # `--security-opt apparmor=`), a kernel-enforced LSM layer over namespaces + seccomp. The profile
    # must be loaded on the host (root, once, `apparmor_parser -r`); kern fails the box CLOSED if it is
    # not loaded. `None` (default) applies no profile. Validated at construction so it can't smuggle a flag.
    apparmor: str | None = None
    # Capabilities dropped from every box this sandbox starts, as kern's own `--cap-drop` takes them.
    # The default drops the lot: kern already drops 27 capabilities (every one outside Docker's default set) unconditionally, but the
    # rest were still held over the box's own user namespace, and this is the one code path whose whole
    # purpose is running code nobody has read. It is defence in depth rather than the boundary itself
    # (those capabilities are namespaced, and the always-on seccomp filter refuses the escape syscalls
    # they would unlock either way), and it is measured to cost nothing: `python3 -c` and
    # `pip install --target` behave identically with and without it.
    #
    # It is NOT free of behaviour change, which is why it is a field and not a constant: a workload
    # that binds a port below 1024 INSIDE the box's own network namespace needs CAP_NET_BIND_SERVICE
    # and will get PermissionError. Pass `cap_drop=()` to keep the previous behaviour, or drop a
    # narrower set, e.g. `cap_drop=("SYS_ADMIN", "NET_RAW")`.
    cap_drop: Sequence[str] = ("ALL",)
    deps_readonly: bool = True  # mount setup= deps read-only for run_code (block cross-run poisoning)
    # pyc_cache=True compiles this image's standard library ONCE, in a background box, and mounts the
    # result READ-ONLY into every later box (see `_PYC_MOUNT`). It changes no observable behaviour: the
    # bytecode is the image's own stdlib compiled by the image's own interpreter, and CPython validates
    # each file against its source before using it. Set False to keep boxes compiling from source.
    pyc_cache: bool = True
    # track_files=True populates result.files by walking the workspace before AND after each call, which
    # is O(workspace file count): a long session that accumulates thousands of files makes every run_code
    # slower. Set False (result.files always []) when you don't need the per-call file diff - O(1) then.
    track_files: bool = True
    # gpus="2" / "all" / "device=0" / "device=0,1": hand the box NVIDIA cards, in kern's and docker's
    # shared grammar (a bare number is HOW MANY, device=N names WHICH). The spec travels to
    # `kern box --gpus` as written: parsing it here would be a second grammar to disagree with the
    # first, and a disagreement would show up as a box holding a card the caller did not ask for.
    #
    # EVERY BOX THIS SESSION STARTS GETS THEM, including the setup box that installs deps. That is
    # deliberate: a `setup="pip install torch"` whose wheel picks its build from the visible card is
    # the common case, and a setup box without the GPU would resolve a different wheel than the one
    # the run boxes then need.
    #
    # None (the default) passes no flag at all, which is not the same as passing zero: `--gpus 0` is
    # refused by kern because docker reads it as "no gpus" and this project's examples read it as
    # "card 0", and a binding that turned a default into that argument would make the refusal
    # arrive for a caller who wrote nothing.
    gpus: "str | None" = None
    # live output callbacks: called with each raw chunk (bytes) as it arrives, in a reader thread. The
    # full capped output is still captured in the result, so you can stream AND read result.stdout.
    on_stdout: "Callable[[bytes], None] | None" = None
    on_stderr: "Callable[[bytes], None] | None" = None
    # prewarm=N keeps N boxes started in advance, each holding a booted interpreter that has run nothing.
    # A python `run_code` then claims one instead of starting its own, which takes the ~15 ms of box start
    # + interpreter boot OFF the call and leaves a marginal cost near zero. Each prewarmed box serves
    # exactly one cell and is destroyed, so "a fresh box per call" is unchanged - see :class:`_WarmBox`.
    #
    # Default 0, because it is a RESOURCE decision the caller owns: N warm boxes hold N booted
    # interpreters (tens of MB of RSS) and N kern supervisors for the life of the session, whether or not
    # a call ever arrives. 1 is the right number for an interactive agent (calls are separated by model
    # thinking time, so the pool always refills between them); raise it only for bursts.
    prewarm: int = 0
    #: The account of the image every box runs as: ``kern box --user``, and ``kern exec -u`` for a
    #: ``persist=True`` call. ``None`` keeps the image's own ``USER``.
    #:
    #: ⭐ WHAT A NON-ROOT USER COSTS, MEASURED. It is a uid of kern's subordinate range on disk (``node``,
    #: 1000 in the box, is 100999 on a host whose range starts at 100000), so it could neither enter the
    #: 0700 workspace nor leave files there this process could read. At ``__enter__`` one box starts as
    #: that user to learn its host uid, and the workspace gets a POSIX ACL naming it, plus a DEFAULT ACL
    #: naming both uids, so whatever either side creates stays reachable by the other. A caller-given
    #: ``workspace=`` gets the same entry on what is already in it, and keeps it. MEASURED on an
    #: i7-14700KF against box root: ``__enter__`` 5.3 ms instead of 0.5 (the box and the ACL), and every
    #: call +1.1 ms (14.9 instead of 13.8), the uid range's two setuid helpers on each box.
    #:
    #: ⛔ WHAT AN ACL CANNOT DO is outrank a mode the box user sets on purpose: a file it creates 0600 or a
    #: directory 0700 (``tempfile.mkstemp``, ``mkdtemp``) narrows the mask to itself. ``read_file``,
    #: ``write_file``, ``list_files``, ``result.files``, ``workspace_max_bytes``, ``snapshot``,
    #: ``restore`` and the cleanup at exit then fall back to a short-lived box of the same image running
    #: as THAT USER, the owner of what it closed, with the session's own ``cap_drop``: it reaches those
    #: files without changing them, and nothing the account could not reach itself. It costs a box
    #: start, and only on a path the host was refused; the image needs a shell and the usual tools
    #: (``_HELPER_TOOLS``).
    #:
    #: Also ``KERN_MCP_USER`` for ``kern-mcp``.
    #:
    #: LAST AMONG THE FIELDS, after ``prewarm``: the dataclass takes positional arguments, and a field
    #: added in the middle would have moved every one after it.
    user: str | None = None
    #: Labels on every box this sandbox starts, ``{"key": "value"}`` (``kern box --label``):
    #: :meth:`list` finds sandboxes by them and ``kern ps --filter label=key=value`` shows them. Not
    #: posture: two processes meeting on one ``persist`` sandbox may carry different labels. Keys are
    #: letters, digits and ``. _ / -`` (``kern.`` is reserved); a value is one line. ⚠️ Visible to local
    #: users (process list, ``kern ps``): a secret belongs in ``env=``.
    labels: "Mapping[str, str] | None" = None
    #: Destinations refused even when ``egress_allow`` covers them (deny wins): hostnames (and their
    #: subdomains), addresses and ranges (``"10.0.0.0/8"``). Alone, it means every public host but
    #: these. ``egress_allow`` takes the same forms, a written range may be private, and ``"*"`` is
    #: any public host. Loopback, link-local (cloud metadata) and multicast are never reachable.
    #: Needs kern 0.52 or newer (``--egress-deny``).
    egress_deny: "Sequence[str] | None" = None
    #: Keys the code in the box uses and never holds: each entry is kern's
    #: ``host=H,header=N,env=VAR|file=PATH[,scheme=Bearer]``. kern's egress proxy adds the header to
    #: the box's plain ``http://`` requests to H and sends them on as ``https://``; ``env=`` is read
    #: from THIS process's environment, so the key stays with the caller. H joins the allowlist.
    #: Point the client in the box at ``http://H/...`` (e.g. ``OPENAI_BASE_URL``). Needs kern with
    #: ``--egress-secret``.
    egress_secrets: "Sequence[str] | None" = None
    #: Box ports published on THIS host's loopback, for the resident box of a ``persist=True``
    #: sandbox and for every :meth:`kernel` box: ``ports=[8000]``, then :meth:`get_host` (or
    #: ``Kernel.get_host``) answers ``"127.0.0.1:<port kern picked>"``. Never on another address. A
    #: one-shot call's box lives for that call only and publishes nothing. Part of the posture.
    ports: "Sequence[int] | None" = None
    #: A ``persist=True`` sandbox's resident box runs this shell command in the background when it is
    #: created (a server, a watcher); its output goes to the box's log (``kern logs <box>``). The box
    #: outlives it. Part of the posture.
    start_cmd: "str | None" = None
    #: Readiness of a ``persist=True`` sandbox: this shell command is run in the resident box until
    #: it exits 0, every time the box is created or adopted, before any call; ``ready_timeout_s``
    #: bounds the wait and a box that never gets ready is a ``SandboxError`` naming its last output.
    ready_cmd: "str | None" = None
    ready_timeout_s: float = 60
    #: Hand each call's code and output to kern (``kern sandbox show``), kept where kern keeps the
    #: sandbox history (in memory by default, mode 0600) and bounded there. ``False`` keeps none for
    #: this sandbox; ``[kern] sandbox_transcripts = false`` keeps none for every one.
    transcripts: bool = True

    _kern: str = field(default="", repr=False)
    _port_args: list = field(default_factory=list, init=False, repr=False)
    # Set by `fork` on a copy whose workspace `fork` created for a one-shot sandbox: the copy owns it
    # and removes it at exit, as it would a temporary workspace of its own.
    _fork_owned: bool = field(default=False, init=False, repr=False)
    _egress_deny: list = field(default_factory=list, init=False, repr=False)
    _egress_secrets: list = field(default_factory=list, init=False, repr=False)
    _label_args: list = field(default_factory=list, init=False, repr=False)
    _mount_args: list = field(default_factory=list, init=False, repr=False)
    _tmpfs_args: list = field(default_factory=list, init=False, repr=False)
    _tmpfs_default: bool = field(default=True, init=False, repr=False)
    _profile_args: list = field(default_factory=list, init=False, repr=False)
    _egress_allow: list = field(default_factory=list, init=False, repr=False)
    _cap_drop_args: list = field(default_factory=list, init=False, repr=False)
    _single_uid: bool = field(default=False, init=False, repr=False)
    # The spec the boxes run as when it is NOT box root (`user=` or the image's own `USER`), and the host
    # uid that account writes as, learned at `__enter__`. `None` for box root, which is free.
    _as_user: "str | None" = field(default=None, init=False, repr=False)
    _user_host_uid: "int | None" = field(default=None, init=False, repr=False)
    _ws: str = field(default="", init=False, repr=False)
    # Where the per-box `--env-file`s live: a private directory OUTSIDE the workspace (see `_env_path`).
    _env_dir: str = field(default="", init=False, repr=False)
    _own_ws: bool = field(default=False, init=False, repr=False)  # we created it → we delete it
    # The cache directory to mount: "" means this session compiles from source. Set at `__enter__` when
    # a cache is already there, and by `_pyc_adopt_if_ready` on the first call after this session's own
    # build publishes one.
    _pyc_dir: str = field(default="", init=False, repr=False)
    # The destination a build was started for at `__enter__`, until it is adopted or refused. Empty
    # whenever there is nothing to wait for, which is what keeps the check on the call path free.
    _pyc_pending: str = field(default="", init=False, repr=False)
    _entered: bool = field(default=False, init=False, repr=False)
    _pool: object = field(default=None, init=False, repr=False)
    # The workspace files this binding put there itself, by exact name. See `_claim`.
    _ours: set = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.timeout_s is None or self.timeout_s <= 0:
            raise SandboxError("timeout_s must be a positive number of seconds")
        self._label_args = _validate_labels(self.labels)
        if self.max_output_bytes <= 0:
            raise SandboxError("max_output_bytes must be positive")
        # SHAPE GUARDS FIRST, BEFORE ANYTHING CONSUMES THESE ARGUMENTS, and the position is the whole
        # of it. `setup` and `cap_drop` already refused the wrong shape by name; `mounts` did not, and
        # a list or a string produced a raw `AttributeError: 'list' object has no attribute 'items'`
        # out of the middle of this class, naming neither the argument nor the shape it wanted. An
        # it was found by sweeping the constructor one argument at a time.
        #
        # The first attempt at this fix put the check 80 lines lower, next to the other guards, where
        # `self.mounts.items()` had already run and raised: a guard AFTER the use is not a guard, and
        # only the test caught it.
        #
        # ⛔ `tmpfs` IS DELIBERATELY NOT HERE, and that is the second thing the tests caught. It
        # already has a RICHER validator of its own that names the mistake it sees: an int, a bool, a
        # bare string and a list each get their own sentence, down to
        # `Did you mean tmpfs={'/tmp': '256m'}`. A generic "must be a dict" placed here ran FIRST and
        # replaced all of them with something worse. A guard is only an improvement where there is no
        # better one already; nine tests said so.
        # The IMAGE, first of all: `None` is the default (as `null` is in Node), and anything that is
        # not a non-empty string is refused by name. `None` died as `TypeError: expected str, bytes or
        # os.PathLike object, not NoneType` out of `subprocess`, and `""` first built a bytecode cache
        # for an empty reference (with a warning about it) and then failed to start.
        if self.image is None:
            self.image = _DEFAULT_IMAGE
        if not isinstance(self.image, str) or not self.image.strip():
            _what = "an empty string" if isinstance(self.image, str) else type(self.image).__name__
            raise SandboxError(
                f"image must be an image reference string such as {_DEFAULT_IMAGE!r}, not {_what}; "
                "leave it out (or pass None) for the default"
            )
        for _name, _value in (
            ("mounts", self.mounts),
            ("env", self.env),
        ):
            if _value is not None and not hasattr(_value, "items"):
                _example = {"KEY": "value"} if _name == "env" else {"/host/path": "/in/box"}
                raise SandboxError(
                    f"{_name} must be a dict, not {type(_value).__name__}: write "
                    f"{_name}={_example!r}"
                )
        # A CALLBACK THAT IS NOT CALLABLE is never called and says nothing, so the caller sees a
        # sandbox that simply produces no output and has nothing to debug. Refused by name instead.
        for _name, _cb in (("on_stdout", self.on_stdout), ("on_stderr", self.on_stderr)):
            if _cb is not None and not callable(_cb):
                raise SandboxError(
                    f"{_name} must be callable (it is handed one line at a time), "
                    f"not {type(_cb).__name__}"
                )
        self._mount_args = []
        bound_targets = set()
        if self.mounts:
            for source, spec in self.mounts.items():
                if isinstance(spec, tuple):
                    target, mode = spec
                    if mode not in ("ro", "rw"):
                        raise MountRefused(f"mount mode must be 'ro' or 'rw', got {mode!r}")
                    ro = mode == "ro"
                else:
                    target, ro = spec, False
                real, tgt = _validate_mount(source, target)
                norm = "/" + "/".join(c for c in tgt.split("/") if c and c != ".")
                # TWO SOURCES ON ONE TARGET: kern refuses the box ("duplicate mount point"), and the
                # caller got that back as a `startup_failed` result. Said here, as the other mount
                # mistakes are, before anything starts.
                if norm in bound_targets:
                    raise MountRefused(f"two mounts name the same target {norm!r}; keep one")
                self._mount_args += _mount_args(real, tgt, ro)
                bound_targets.add(norm)
        # A caller who binds their own directory at /tmp gets it: the default tmpfs would be mounted
        # over their bind, so the files they passed would be invisible to the code they are running.
        # An explicit `tmpfs=` wins too - both are the caller saying what /tmp is.
        self._tmpfs_args = []
        self._tmpfs_default = self.tmpfs is None
        for target, size in _tmpfs_items(self.tmpfs):
            norm_target = "/" + "/".join(c for c in str(target).split("/") if c and c != ".")
            if self._tmpfs_default:
                # OUR default steps aside wherever the caller has already said something about this
                # area. A bind at the same target, because mounting over it would hide their files.
                # A `security_profile`, because that is a HARDENING BUNDLE: 0.1.35 gave `untrusted` a
                # read-only /tmp, and a default added by a different layer must not quietly widen a
                # posture in a patch release. An explicit `tmpfs=` is the caller's own decision.
                if norm_target in bound_targets or self.security_profile is not None:
                    continue
            else:
                # A tmpfs that COVERS a bind. Equality was the first version of this check and it is
                # only half the shape: mounts stack, the tmpfs goes on top, and "on top" reaches every
                # path underneath it. Measured, both directions:
                #
                #   -v HOST:/tmp      + --tmpfs /tmp       -> /tmp is EMPTY, the bind is invisible
                #   -v HOST:/tmp/sub  + --tmpfs /tmp       -> same, reached through NESTING
                #   -v HOST:/tmp      + --tmpfs /tmp/sub   -> the bind's files are THERE, /tmp/sub is
                #                                             writable scratch inside it
                #
                # So the rule is asymmetric, and refusing both directions would refuse the third line,
                # which is a legal configuration someone would reasonably want: a persistent /tmp with
                # a bounded subtree. Refuse only when the tmpfs is the ancestor, because that is the
                # one where the caller's files exist and cannot be reached.
                swallowed = [b for b in bound_targets
                             if b == norm_target or b.startswith(norm_target.rstrip("/") + "/")]
                if swallowed:
                    raise MountRefused(
                        f"tmpfs {norm_target!r} would cover the mounts bind at "
                        f"{', '.join(sorted(swallowed))}. Mounts STACK: kern puts the tmpfs on top "
                        f"whatever order the arguments arrive in, so those files stay on the host and "
                        f"are invisible in the box. Keep the bind (for host files) or the tmpfs (for "
                        f"ephemeral scratch) at that path, not both. A tmpfs BELOW a bind is fine: "
                        f"mounts={{host: '/tmp'}} with tmpfs={{'/tmp/scratch': '8m'}} works."
                    )
            # Validate FIRST: `_tmpfs_size_vs_cap` parses the size, and parsing an unvalidated one
            # raised a ValueError out of the constructor instead of a named MountRefused. Same class
            # as the wrong-type hole, one layer down.
            norm, valid_size = _validate_tmpfs(target, size)
            resolved = _tmpfs_size_vs_cap(norm, valid_size, self.memory_mb, self._tmpfs_default)
            self._tmpfs_args += ["--tmpfs", norm if resolved is None else f"{norm}:{resolved}"]
        self._profile_args = [_validate_profile(p) for p in (self.profiles or [])]
        if isinstance(self.egress_allow, str) or isinstance(self.egress_deny, str):
            raise SandboxError(
                "egress_allow / egress_deny take a list of entries, e.g. ['pypi.org'], not one str"
            )
        self._egress_allow = [
            _validate_egress_entry(d, allow=True) for d in (self.egress_allow or [])
        ]
        self._egress_deny = [
            _validate_egress_entry(d, allow=False) for d in (self.egress_deny or [])
        ]
        # A deny list alone is "any public host but these", as kern reads `--egress-deny` alone.
        if self._egress_deny and not self._egress_allow:
            self._egress_allow = ["*"]
        # The rules as kern parses them: kern names a malformed one with the forms it takes. This
        # layer refuses only what would not reach kern as one argument.
        if isinstance(self.egress_secrets, str):
            raise SandboxError(
                "egress_secrets takes a list of rules, e.g. "
                "['host=api.openai.com,header=Authorization,env=OPENAI_API_KEY,scheme=Bearer']"
            )
        self._egress_secrets = []
        for rule in self.egress_secrets or []:
            if not isinstance(rule, str) or not rule or rule != rule.strip() or "\n" in rule:
                raise SandboxError(
                    f"invalid egress_secrets rule {rule!r}: one non-empty string with no space or "
                    "line break around it"
                )
            self._egress_secrets.append(rule)
        self._port_args = []
        if self.ports is not None:
            if isinstance(self.ports, (str, bytes)) or not isinstance(self.ports, Sequence):
                raise SandboxError("ports takes a list of box ports, e.g. [8000]")
            seen = set()
            for port in self.ports:
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    raise SandboxError(f"ports: {port!r} is not a port number (1-65535)")
                if port in seen:
                    raise SandboxError(f"ports: {port} is listed twice")
                seen.add(port)
                self._port_args += ["-p", f"127.0.0.1::{port}"]
            if len(seen) > 64:
                raise SandboxError("ports: at most 64 ports")
        for fname in ("start_cmd", "ready_cmd"):
            v = getattr(self, fname)
            if v is None:
                continue
            if not isinstance(v, str) or not v.strip() or "\0" in v:
                raise SandboxError(f"{fname} must be a non-empty shell command (str, no NUL)")
            if not self.persist:
                raise SandboxError(
                    f"{fname} needs persist=True: it belongs to the resident box, which outlives "
                    f"each call; a one-shot sandbox starts a fresh box for every call"
                )
        if (
            isinstance(self.ready_timeout_s, bool)
            or not isinstance(self.ready_timeout_s, (int, float))
            or self.ready_timeout_s <= 0
        ):
            raise SandboxError("ready_timeout_s must be a positive number of seconds")
        if self.apparmor is not None:
            _validate_apparmor(self.apparmor)
        # A str is a Sequence[str], so `cap_drop="ALL"` would iterate into ['A','L','L'] and produce
        # three bogus flags instead of one. Refuse it by name rather than silently doing the wrong
        # thing, and say what to write.
        if isinstance(self.cap_drop, str):
            raise SandboxError(
                f"cap_drop must be a sequence of names, not a bare string: write "
                f"cap_drop=({self.cap_drop!r},) for one, or cap_drop=() to drop none"
            )
        self._cap_drop_args = []
        for cap in self.cap_drop or ():
            self._cap_drop_args += ["--cap-drop", _validate_cap(cap)]
        # SKIP THE UID RANGE EXACTLY WHEN THE CAPABILITY IT SERVES IS BEING DROPPED ANYWAY, which is
        # the default and costs a quarter of a cold box.
        #
        # `kern box --image` maps a sub-uid RANGE by default, which exists so an image that degrades
        # privilege in its entrypoint (postgres, nginx, apt's `_apt`) works. Mapping it forks two
        # SETUID HELPERS, `newuidmap` and `newgidmap`. MEASURED on this tree: `parent:idmap` is 22 us
        # with a single-uid map and ~1048 us with the range, and the whole box goes from 3234 to 4298
        # us on this class's own argv - a paired, core-pinned difference of 1083 us (25%), interval
        # [-1184, -952].
        #
        # IT BUYS THIS SANDBOX NOTHING when `ALL` is dropped, and that is measured rather than argued:
        # `os.setuid(1000)` inside a cell is refused EITHER WAY under `--cap-drop ALL` (EPERM with the
        # range, EINVAL without). Without `--cap-drop ALL` the range DOES work, which is why this is
        # conditional and not unconditional - `cap_drop=()` is a documented choice and it keeps both
        # the capability and the range.
        #
        # CHECKED, not assumed, for the two things a range could serve besides privilege drop:
        # `pip install --target` with network on installs the same three files either way, and an
        # image whose files are not root-owned (`postgres:16-alpine`, `node:20-slim`) reads the same.
        # A non-root `user=` (or image `USER`) is the exception, and kern makes it so itself: a box
        # that drops to a non-root uid needs that uid mapped, and kern maps the range for it whatever
        # this flag says (measured: `--user 1000 --no-uid-range` runs with `1 100000 65536`). So
        # `_base_argv` leaves the flag out for such a session rather than asking for what kern will not
        # do.
        #
        # ONE MORE REASON IT IS THE RIGHT DEFAULT HERE: this class's own contract, stated at the top of
        # the module, is that "single-uid maps box-root to the host user, so files the box creates are
        # host-owned". The range never broke that (uid 0 still maps to the caller), but the flag is
        # what the sentence describes.
        self._single_uid = any(
            c.upper().removeprefix("CAP_") == "ALL" for c in (self.cap_drop or ())
        )
        # SAME GUARD AS `cap_drop` ABOVE, for the same reason: the wrong shape is the natural guess.
        # `setup=` is ONE SHELL COMMAND, and a list of package names is what a reader writes first
        # (measured on myself: `setup=["imageio-ffmpeg"]` surfaced as `AttributeError: 'list' object has
        # no attribute 'strip'` from inside `_run_setup`, an internal error where a sentence belongs).
        if self.user is not None:
            _validate_user(self.user)
        if self.setup is not None and not isinstance(self.setup, str):
            raise SandboxError(
                f"setup must be a shell command STRING, not {type(self.setup).__name__}: write "
                'setup="pip install pandas matplotlib" for packages, or any one line the setup box '
                "should run (it runs once, with the network on)"
            )
        if (self._egress_allow or self._egress_secrets) and self.network:
            raise SandboxError(
                "egress_allow / egress_secrets and network=True are mutually exclusive: they give a "
                "restricted allowlist for run_code, network=True gives the full host network"
            )
        self._kern = _find_kern()
        self._resident: str | None = None  # name of the adopted resident box (`persist=True`)
        self._resident_calls = 0  # calls served by the current resident box
        self._kern_version = _verify_is_kern(self._kern)

    # -- lifecycle -----------------------------------------------------------------------------------

    # ---- resident box (`persist=True`) -------------------------------------------------------
    #
    # THE WHOLE FEATURE IS THREE DECISIONS, and each of them is a place this could lie to the caller.

    #: Prefix for the resident box's name. Namespaced so a resident sandbox cannot be confused with,
    #: or collide with, a box the user started by hand. kern is rootless and its registry lives in the
    #: caller's own runtime directory, so the name space is already per-user: this prefix separates
    #: KINDS of box, not users.
    _RESIDENT_PREFIX = "kern-sbx-"
    #: The label the configuration fingerprint is stamped into.
    _CFG_LABEL = "kern.sbx.cfg"
    # The box name the `--show-config` probe uses. A FIXED placeholder, because kern refuses an
    # empty name ("invalid box name: box name is empty", measured) and a per-call name would put
    # itself in the output and make every fingerprint unique.
    _FINGERPRINT_PROBE = "kern-fingerprint-probe"

    def _resident_name(self) -> str:
        return f"{self._RESIDENT_PREFIX}{self.name}"

    def _resident_fingerprint(self) -> str:
        """The posture a resident box BAKES IN, taken from the argv that would create it.

        ADOPTION IS THE DANGEROUS HALF OF THIS FEATURE. A caller who asks for `memory_mb=256` and is
        silently handed a box someone else created with 512 has been told a limit is in force that is
        not. So the posture is hashed at creation, stamped into a label, and compared on adoption; a
        mismatch is refused with both values named rather than resolved by guessing.

        ⭐ TAKEN FROM `_base_argv` AND NOT RE-LISTED HERE. A hand-written list of the fields that
        matter is a second spelling of the posture, and the two drift the first time a flag is added:
        the new flag changes what the box IS and does not change the fingerprint, so a box built
        before it is adopted by a Sandbox that asks for it. Hashing the argv itself cannot drift,
        because the argv is what creates the box.

        The box NAME is stripped before hashing - it is the identity, not the posture, and leaving it
        in would make every fingerprint unique and every adoption a mismatch.

        🚨 AND THE CONTROLS THAT NEVER REACH argv ARE ADDED EXPLICITLY, which is not a contradiction
        of the paragraph above. "Take it from the argv" answers the drift problem for everything that
        IS a flag. `enforce_limits` is not a flag: it is `KERN_NO_SCOPE=1` in the ENVIRONMENT of the
        spawn, so it changed whether the caps are kernel-enforced while leaving the argv byte for
        byte identical.

        MEASURED before this line existed: `Sandbox(memory_mb=128, enforce_limits=True)` and
        `Sandbox(memory_mb=128, enforce_limits=False)` produced the SAME fingerprint
        `cf96122e2a64e200`, while the control (128 against 256 MiB) correctly differed. So a box
        created without scope enforcement could be adopted by a Sandbox asking for enforcement, and
        the caller would be told hard limits were in force over a box that has them best-effort -
        exactly the failure the first paragraph is about, through the one door the argv does not see.

        The rule this encodes: anything that changes what the box IS belongs in this hash, and
        whether it arrives as a flag or as an environment variable is an implementation detail of
        how it is delivered.
        """
        return hashlib.sha256(
            self._posture_material(
                network=self.network, timeout_s=int(self.persist_ttl_s), resident=True
            ).encode()
        ).hexdigest()[:16]

    def _posture_material(self, *, network: bool, timeout_s: int, resident: bool = False) -> str:
        """EVERYTHING THAT DETERMINES WHAT A BOX IS, as one string, spelled ONCE.

        🚨 THIS FUNCTION EXISTS BECAUSE THE SAME HOLE WAS FOUND TWICE. First the resident
        fingerprint was found to omit the `KERN_*` environment, then to omit what a
        `vcpu:`/`vgpio:` token RESOLVES to. Both were fixed in `_resident_fingerprint` - and the
        prewarm pool's key, which is the same question asked by a different mechanism, was left with
        the second hole. MEASURED: with `profiles=["vcpu:agent"]` and the definition changed from
        `cpus=1, memory="128M"` to `cpus=4, memory="4G"`, the pool key was the SAME
        `1d5657772d173be5` both times while the resident fingerprint correctly differed. A pool is
        adoption under another name: it hands a call a box that was built earlier.
        """
        argv = self._base_argv("", network=network, timeout_s=timeout_s, dry=True, resident=resident)
        # Spelled as a pseudo-flag so it reads like the rest of the material being hashed, and so a
        # future out-of-argv control is added in the same obvious way.
        argv = argv + [f"--enforce-limits={int(bool(self.enforce_limits))}"]
        # What the resident box starts and what makes it ready are what it IS, though neither is a
        # kern flag: a box started for one server is not the box another Sandbox asks for.
        if resident:
            argv = argv + [f"--start-cmd={self.start_cmd or ''}", f"--ready-cmd={self.ready_cmd or ''}"]
        # 🚨 AND EVERY `KERN_*` IN THE ENVIRONMENT, because kern reads its own environment when it
        # BUILDS the box, which is the same hole `enforce_limits` was and one variable wider.
        #
        # `kern box` resolves `KERN_SECCOMP` (explicit > profile > default, `start.rs`) to pick the
        # seccomp filter, and `KERN_ALLOW_UNCAPPED`, `KERN_LANDLOCK_REQUIRED`, `KERN_DIRECT_CAPS` and
        # `KERN_CONFIG` all change what the box IS - none of them appears in the argv. MEASURED: with
        # `KERN_SECCOMP` unset, `=allowlist` and `=denylist`, and with each of the other three set,
        # the fingerprint was the SAME `93c05ae6e931af44` six times over. So process A could create a
        # box under one filter and process B, same Sandbox fields and a different `KERN_SECCOMP`,
        # would adopt it and be told its own posture was in force. The dangerous direction is B
        # asking for the STRONGER filter and getting A's weaker one.
        #
        # ⭐ THE PREWARM POOL ALREADY DOES EXACTLY THIS, 2500 lines below, with the same reasoning
        # written out and its own measurement ("the key did not move and the stale box was handed
        # over"). The resident path simply did not follow it. Folding EVERY `KERN_*` rather than the
        # handful nameable today is deliberate and is that comment's point: the failure mode is a
        # variable nobody thought to list.
        #
        # ⛔ `KERN_BIN` IS THE ONE EXCLUSION, and it is not a hand-wave: it selects which binary to
        # run, and that binary's resolved path is ALREADY argv[0] of the material above (verified:
        # `_base_argv(...)[0]` is `self._kern`). Hashing the variable too would refuse adoption
        # between two processes that found the SAME binary by different means - one with `KERN_BIN`
        # exported, one through `PATH` - which breaks resumption for no gain in what is represented.
        env = sorted(
            (k, v) for k, v in os.environ.items() if k.startswith("KERN_") and k != "KERN_BIN"
        )
        material = "\x00".join(argv) + "\x00\x00" + "\x00".join(f"{k}={v}" for k, v in env)
        # 🚨 AND WHAT A `vcpu:`/`vgpio:`/`vdisk:` TOKEN RESOLVES TO, which is the fourth link in this
        # same chain and the one with the most at stake.
        #
        # A profile is a positional token (`vcpu:agent`) that `kern box` resolves against the user's
        # `kern.toml`. The TOKEN is in the argv above and therefore in this hash; the DEFINITION is
        # not. MEASURED: with one `kern.toml` saying `cpus = 1, memory = "128M"` and then
        # `cpus = 4, memory = "4G"` for the same `vcpu:agent`, the fingerprint was the same
        # `f673cbb7d56739f9` both times. So a box created when the profile meant 128 MiB is adopted
        # by a Sandbox whose config now says 4 GiB, and the caller is told its own limits are in
        # force. ⛔ `vgpio:` profiles are the only way to give a box a hardware device, so the same
        # collision spans a DEVICE GRANT, not just a number.
        #
        # ⭐ ASKED OF kern, NOT RE-DERIVED. Re-reading `kern.toml` here would be a second opinion
        # about kern's own config resolution (`KERN_CONFIG` > `--config` > `$XDG_CONFIG_HOME` >
        # `~/.config`, plus `extends`), and two opinions drift. `--show-config` is kern printing the
        # RESOLVED box configuration and exiting, which is the same material the box would be built
        # from. Verified: deterministic across three runs, it moves when the definition moves, it
        # creates NO box, and it exits non-zero on a token that does not resolve.
        #
        # THE SPAWN IS ONLY PAID WHEN A PROFILE IS ASKED FOR. With no profiles the argv and the
        # `KERN_*` environment already determine the posture, so the default path keeps costing one
        # file read and no process.
        #
        # ⛔ FAIL CLOSED. If the probe cannot answer, this raises instead of falling back to the
        # argv-only hash: a silent fallback would reopen exactly this hole, and a profile that does
        # not resolve here is a profile `kern box` would refuse too.
        if self._profile_args:
            # A MINIMAL ARGV, NOT THE BOX'S OWN. The dry argv exists to be HASHED and is not
            # executable - it carries an empty mount source (`-v ':/workspace'`), which kern
            # correctly refuses. And the full real argv is not wanted either: the only thing this
            # probe has to answer is what the profile TOKENS resolve to, and everything else about
            # the posture is already in the material above. So: the image, the tokens, nothing else.
            # Measured: 2 ms, no pull, and it does not even require the image to exist.
            probe = (
                [self._kern, "box", self._FINGERPRINT_PROBE, "--image", self.image, "--show-config"]
                + self._profile_args
                + ["--", "/bin/true"]
            )
            try:
                shown = subprocess.run(  # noqa: S603 - argv list, no shell
                    probe, capture_output=True, text=True, timeout=60
                )
            except (OSError, subprocess.SubprocessError) as e:
                raise SandboxError(
                    f"could not resolve the resource profiles {list(self.profiles or [])} to compare "
                    f"the resident sandbox posture: {e}. A profile's definition is part of what the "
                    f"box IS, so adopting one without knowing it would report limits that may not be "
                    f"the ones in force"
                ) from e
            if shown.returncode != 0:
                raise SandboxError(
                    f"the resource profiles {list(self.profiles or [])} do not resolve, so the "
                    f"resident sandbox posture cannot be compared: "
                    f"{(shown.stderr or shown.stdout or '').strip()[:300]}"
                )
            # ⛔ A kern TOO OLD TO DESCRIBE A GRANT IS REFUSED, not hashed around.
            #
            # The device and disk lines are new in `--show-config`: before them it printed what a
            # `vcpu:` profile yields and NOTHING a `vgpio:` or `vdisk:` profile yields, so two
            # different device grants under one token produced one fingerprint (measured: one serial
            # port and two gave byte-identical output). That fix lives in kern, which means this
            # binding is only protected when paired with a kern that has it - and the published wheel
            # of this SDK has shipped with an older one. Hashing that kern's output would compute a
            # posture that silently omits the grant. So with a `vgpio:`/`vdisk:` token and no
            # `devices:` line, the posture cannot be known, and this says so. `vcpu:` alone is not
            # refused: memory and cpus have always been printed.
            grants = any(t.split(":", 1)[0] in ("vgpio", "vdisk") for t in self._profile_args)
            if grants and not any(
                line.startswith("devices:") for line in shown.stdout.splitlines()
            ):
                raise SandboxError(
                    f"{self._kern_version or self._kern!s} cannot describe what a vgpio:/vdisk: "
                    f"profile grants (its --show-config prints no `devices:` line), so a box built "
                    f"earlier cannot be matched to this posture and is not reused. Upgrade kern to a "
                    f"version that prints the granted devices"
                )
            material += "\x00\x00" + shown.stdout
        return material

    def _resident_lookup(self) -> "dict | None":
        """The running resident box for this name, or None. Never raises: a registry that cannot be
        read is the same answer as no box, and both lead to creating one."""
        try:
            out = subprocess.run(  # noqa: S603 - argv list, no shell
                [self._kern, "ps", "--filter", f"name={self._resident_name()}", "--json"],
                capture_output=True, text=True, timeout=20,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if out.returncode != 0 or not out.stdout.strip():
            return None
        try:
            data = json.loads(out.stdout)
        except ValueError:
            return None
        rows = data if isinstance(data, list) else [data]
        for row in rows:
            if isinstance(row, dict) and row.get("name") == self._resident_name():
                return row if row.get("status") == "running" else None
        return None

    def _resident_ensure(self) -> str:
        """Adopt the resident box or create it, wait for ``ready_cmd`` when one is set, and return
        its name."""
        box = self._resident_ensure_box()
        if self.ready_cmd:
            self._wait_ready(box)
        return box

    def _wait_ready(self, box: str) -> None:
        """Run ``ready_cmd`` in ``box`` until it exits 0 or ``ready_timeout_s`` passes."""
        deadline = time.monotonic() + float(self.ready_timeout_s)
        argv = [self._kern, "exec", box, "-w", _WORKSPACE]
        if self._as_user is not None:
            argv += ["-u", self._as_user]
        argv += ["--", "sh", "-c", str(self.ready_cmd)]
        last = ""
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                r = subprocess.run(  # noqa: S603 - argv list, no shell
                    argv, capture_output=True, text=True, timeout=max(1.0, min(left, 30.0))
                )
            except subprocess.TimeoutExpired:
                last = "ready_cmd did not finish"
                continue
            except OSError as e:
                raise SandboxError(f"ready_cmd: could not run kern: {e}") from e
            if r.returncode == 0:
                return
            last = (r.stderr or r.stdout or f"exit {r.returncode}").strip()[-300:]
            time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
        raise SandboxError(
            f"the resident sandbox {self.name!r} was not ready within {self.ready_timeout_s} s: "
            f"ready_cmd {self.ready_cmd!r} never exited 0 (last: {last!r}); start_cmd's output is in "
            f"`kern logs {box}`"
        )

    def get_host(self, port: int) -> str:
        """``"127.0.0.1:<host port>"`` serving ``port`` of this ``persist=True`` sandbox's resident
        box (``ports=[...]`` publishes it on this host's loopback only). The box is created when it
        is not running."""
        if not self.persist:
            raise SandboxError(
                "get_host() needs persist=True (or a Kernel: Kernel.get_host): a one-shot call's box "
                "is gone when the call returns"
            )
        self._require_entered()
        return _host_of(self._kern, self._resident_ensure(), port, self.ports)

    def _resident_ensure_box(self) -> str:
        """Adopt the resident box or create it, and return its name.

        THE RACE IS REAL AND IS HANDLED BY LOSING GRACEFULLY. Two processes naming the same sandbox
        can reach the create at the same moment; kern refuses a duplicate name, so the loser does not
        retry-and-hope - it looks the box up again and adopts what the winner made, verified by the
        same fingerprint, so losing the race cannot smuggle in a different posture.
        """
        want = self._resident_fingerprint()
        found = self._resident_lookup()
        if found is not None:
            have = (found.get("labels") or {}).get(self._CFG_LABEL)
            if have != want:
                raise SandboxError(
                    f"a resident sandbox named {self.name!r} is already running with a DIFFERENT "
                    f"posture (its fingerprint is {have!r}, this Sandbox asks for {want!r}), so "
                    f"adopting it would report limits that are not the ones in force. Use another "
                    f"name, or stop it: kern stop {self._resident_name()}"
                )
            return self._resident_name()
        # THE SAME ARGV THE ONE-SHOT PATH USES, so the resident box carries the identical mounts,
        # caps, tmpfs and environment - plus `-d` to detach, the fingerprint label, and a PID 1 that
        # does nothing. `sleep` for exactly the TTL: the box must OUTLIVE the command that created it
        # and every workload arrives later through `exec`, so a PID 1 that did anything else would be
        # a second thing to reason about.
        # `resident=True`: NO BYTECODE-CACHE MOUNT, whenever the box is made. `__enter__` creates it
        # before the cache is decided and a recreation happens after, so the two used to differ: the
        # fingerprint taken in the same process after `__enter__` carried the mount and the box's
        # label did not (MEASURED: computed `c5d08fb98ac817ad`, on the box `8911bb358ced7572`, on
        # 0.2.53), a box recreated mid-session carried it and another process could no longer adopt
        # it, and `set_timeout` refused the box it had just made. One shape for every creator.
        argv = self._base_argv(
            self._resident_name(),
            network=self.network,
            timeout_s=int(self.persist_ttl_s),
            resident=True,
        )
        # `--init` AND NOT A BARE `sleep` AS PID 1, and the difference is measured. A resident box
        # outlives many calls, and a call that detaches a process (`start_new_session=True`) leaves it
        # to be reparented to PID 1 when the exec returns. `sleep` never calls `wait()`, so every one
        # of those became a ZOMBIE: observed as `3 [sleep]` in the box's own `ps`, accumulating one
        # entry per detached process until `pids.max` refused the next fork. kern ships a reaping init
        # for exactly this, and a resident box is the first thing in this binding that needs one.
        # PID 1 SLEEPS FOR GOOD AND kern's `--timeout` IS THE ONLY DEADLINE. It slept for exactly the
        # TTL, which made the box's life a second deadline nothing could move: `set_timeout` extends
        # kern's (`kern update --timeout`) and the box would still have ended when `sleep` did.
        # 2147483647 s and not `infinity`, which BusyBox's `sleep` does not take.
        argv += ["-d", "--init", "--label", f"{self._CFG_LABEL}={want}", "--"]
        if self.start_cmd:
            # The command as the shell's `$1`, never spliced into the script: no quoting to get wrong.
            argv += ["sh", "-c", 'sh -c "$1" & exec sleep 2147483647', "kern-start", self.start_cmd]
        else:
            argv += ["sleep", "2147483647"]
        # 🚨 THE ENVIRONMENT IS BUILT, NOT INHERITED, because `enforce_limits` lives in it.
        #
        # This call used to be a plain `subprocess.run(argv, ...)` with no `env=`, so the box took
        # whatever `KERN_NO_SCOPE` happened to be in the ambient environment of whichever process
        # created it. Two consequences, both silent: `enforce_limits=False` did NOT reach the box
        # (only `_spawn`'s children got it, which on the resident path are `kern exec` calls and not
        # the box's own cgroup placement), and a process that merely HAD `KERN_NO_SCOPE=1` exported
        # created an unenforced box for a Sandbox that had asked for enforcement.
        #
        # `_spawn` already builds its child environment from this same field, 100 lines below; this
        # makes the creation agree with the calls instead of agreeing with the shell.
        create_env = dict(os.environ)
        if self.enforce_limits:
            # An inherited `KERN_NO_SCOPE=1` would otherwise override an explicit request for
            # enforcement, which is the dangerous direction: the caller asked for the stronger thing.
            create_env.pop("KERN_NO_SCOPE", None)
        else:
            create_env["KERN_NO_SCOPE"] = "1"
        try:
            made = subprocess.run(  # noqa: S603 - argv list, no shell
                argv, capture_output=True, text=True, timeout=180, env=create_env
            )
        except (OSError, subprocess.SubprocessError) as e:
            raise SandboxError(f"could not start the resident sandbox {self.name!r}: {e}") from e
        if made.returncode != 0:
            again = self._resident_lookup()
            if again is not None and (again.get("labels") or {}).get(self._CFG_LABEL) == want:
                return self._resident_name()
            raise SandboxError(
                f"could not start the resident sandbox {self.name!r}: "
                f"{(made.stderr or made.stdout or '').strip()[:400]}"
            )
        return self._resident_name()

    def set_timeout(self, timeout_s: int) -> None:
        """End this ``persist=True`` sandbox's resident box ``timeout_s`` seconds from NOW, longer or
        shorter than it had; ``0`` removes the deadline (the box then lives until :meth:`destroy`).
        The box is created first when it is not running. A one-shot sandbox has no box between calls
        (each call is bounded by ``timeout_s``), so this is refused there. Needs kern 0.51.4 or newer
        (``kern update --timeout``)."""
        if not self.persist:
            raise SandboxError(
                "set_timeout() moves the deadline of a persist=True sandbox's resident box; a "
                "one-shot sandbox starts a fresh box per call, bounded by its timeout_s"
            )
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s < 0:
            raise SandboxError("set_timeout: timeout_s must be a whole number of seconds, 0 or more")
        self._require_entered()
        box = self._resident_ensure()
        try:
            out = subprocess.run(  # noqa: S603 - argv list, no shell
                [self._kern, "update", "--timeout", str(timeout_s), box],
                capture_output=True, text=True, timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as e:
            raise SandboxError(f"set_timeout: could not run kern: {e}") from e
        if out.returncode != 0:
            said = (out.stderr or out.stdout or "").strip()
            if "unknown flag" in said or "--timeout" in said and "expects" not in said:
                raise SandboxError(
                    f"set_timeout needs kern 0.51.4 or newer (`kern update --timeout`); "
                    f"{self._kern_version or self._kern} said: {said[:300]}"
                )
            raise SandboxError(f"set_timeout: {said[:400]}")

    def get_metrics(self, *, interval_s: float = 0.2) -> SandboxMetrics:
        """CPU, memory, tasks and workspace disk now. The CPU rate is measured over ``interval_s``
        (the call takes that long; ``0`` skips the rate). Box fields are ``None`` for a one-shot
        sandbox, which has no box between calls, and for a resident box that is not running: the
        resident box is NOT created to be measured."""
        self._require_entered()
        disk = _workspace_usage(self._ws, blind=[])
        box = None
        if self.persist and self._resident_lookup() is not None:
            box = self._resident_name()
        return _box_metrics(self._kern, box, interval_s, disk)

    def watch_dir(
        self,
        path: str = "",
        on_event: "Callable[[WatchEvent], None] | None" = None,
        *,
        recursive: bool = True,
    ) -> DirWatch:
        """Watch a workspace directory (``""``: the whole workspace) and call ``on_event`` with each
        :class:`WatchEvent`, from a background thread, until ``stop()``. The workspace is a host
        directory, so this is inotify on the host: changes made by the box, by this process and by
        anyone else are all reported. Directories created later are watched too when ``recursive``.

        A directory created and filled faster than its watch is added can miss its first entries
        (inotify cannot watch what it has not seen yet); ``"overflow"`` says the kernel dropped
        events, or the budget of watched directories is spent, and the directory should be re-read."""
        self._require_entered()
        if on_event is None or not callable(on_event):
            raise SandboxError("watch_dir needs on_event, a callable taking a WatchEvent")
        rel = os.path.relpath(self._ws_path(path), self._ws) if path else ""
        return DirWatch(self, "" if rel == "." else rel.replace(os.sep, "/"), on_event, recursive)

    def pty(
        self,
        command: "Sequence[str] | None" = None,
        *,
        on_data: "Callable[[bytes], None]",
        cols: int = 80,
        rows: int = 24,
        timeout_s: "int | None" = None,
    ) -> Pty:
        """An interactive terminal running ``command`` (default: ``bash`` when the image has it,
        else ``sh``). A ``persist=True`` sandbox opens it in the resident box (``kern exec -it``), a
        one-shot sandbox in a fresh box of its own (``kern box -it``) with the session's posture, and
        that box is bounded by ``timeout_s`` (default: the sandbox's)."""
        self._require_entered()
        if on_data is None or not callable(on_data):
            raise SandboxError("pty needs on_data, a callable taking bytes")
        if command is None:
            cmd = ["sh", "-c", "command -v bash >/dev/null 2>&1 && exec bash -i || exec sh -i"]
        else:
            if isinstance(command, (str, bytes)) or not all(isinstance(c, str) for c in command):
                raise SandboxError('pty: command is an argv list, e.g. ["python3"]')
            cmd = list(command)
            if not cmd:
                raise SandboxError("pty: command is empty")
        child_env = dict(os.environ)
        if not self.enforce_limits:
            child_env["KERN_NO_SCOPE"] = "1"
        child_env.setdefault("TERM", "xterm-256color")
        if self.persist:
            box = self._resident_ensure()
            argv = [self._kern, "exec", box, "-it", "-w", _WORKSPACE]
            if self._as_user is not None:
                argv += ["-u", self._as_user]
            argv += ["--"] + cmd
        else:
            limit = int(timeout_s) if timeout_s is not None else int(self.timeout_s)
            if limit <= 0:
                raise SandboxError("pty: timeout_s must be positive")
            argv = self._base_argv(
                _unique_name(), network=self.network, timeout_s=limit
            ) + ["-it", "--"] + cmd
        return Pty(argv, child_env, cols, rows, on_data)

    def fork(self, n: int = 1) -> "list[Sandbox]":
        """``n`` copies of this sandbox: the same configuration, each with a workspace of its own
        holding a copy of this one's files (``.deps`` included, so ``setup`` is not run again).

        WHAT IS COPIED IS WHAT :meth:`snapshot` ARCHIVES: regular files and directories. A symlink,
        FIFO, device or socket is left out and named in a warning. The box root is read-only, so the
        workspace IS a sandbox's persistent state; ``/tmp`` (a tmpfs), processes and memory are not
        copied.

        The copies are returned NOT entered: use each in a ``with`` block. A one-shot sandbox's copy
        owns its workspace and removes it at exit; a ``persist=True`` copy gets a name of its own
        (``<name>-fork<i>-<id>``) and keeps its workspace (``copy.workspace``), as ``persist`` does."""
        self._require_entered()
        if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= 64:
            raise SandboxError("fork: n must be a whole number from 1 to 64")
        scratch = tempfile.mkdtemp(prefix="kern-fork-", dir=_host_tmp())
        os.chmod(scratch, 0o700)
        made_dirs: "list[str]" = []
        try:
            snap = os.path.join(scratch, "workspace.tar.gz")
            self.snapshot(snap)
            copies: "list[Sandbox]" = []
            for i in range(n):
                ws = os.path.realpath(tempfile.mkdtemp(prefix="kern-ws-fork-", dir=_host_tmp()))
                os.chmod(ws, 0o700)
                made_dirs.append(ws)
                # THE ONE RESTORE, through a throwaway session on the copy's workspace with this
                # sandbox's account and image: symlinks never followed, a non-root user's ACLs set.
                seeder = _dc_replace(
                    self, workspace=ws, persist=False, name=None, setup=None, prewarm=0,
                    start_cmd=None, ready_cmd=None, ports=None,
                )
                with seeder:
                    seeder.restore(snap)
                name = None
                if self.persist:
                    name = f"{self.name}-fork{i + 1}-{uuid.uuid4().hex[:6]}"
                copy = _dc_replace(self, workspace=ws, name=name, setup=None)
                copy._fork_owned = not self.persist
                copies.append(copy)
            return copies
        except BaseException:
            for d in made_dirs:
                shutil.rmtree(d, ignore_errors=True)
            raise
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def destroy(self) -> None:
        """Stop the resident box. The ONLY way a `persist=True` sandbox goes away before its TTL.

        Deliberately not `__exit__`: a sandbox that disappeared when the `with` block ended would be
        the one-shot behaviour under a different name, and nothing would be resumable. Idempotent and
        quiet: stopping a box that is already gone is the state the caller asked for.
        """
        if not self.name:
            return
        try:
            # `rm -f`: stopped AND removed, so no `ps -a` row outlives a destroyed sandbox.
            subprocess.run(  # noqa: S603 - argv list, no shell
                [self._kern, "rm", "-f", self._resident_name()],
                capture_output=True, text=True, timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        self._resident = None

    def __enter__(self) -> "Sandbox":
        if self.workspace is None:
            self._ws = os.path.realpath(tempfile.mkdtemp(prefix="kern-ws-", dir=_host_tmp()))
            self._own_ws = True
        else:
            # A caller-supplied workspace is host input → validate it like a mount source, and DON'T
            # delete it on exit (its contents persist across sessions - documented).
            #
            # THE LEXICAL HALF RUNS BEFORE THE MKDIR, the existence half after. The mkdir is here so a
            # fresh persistent path works on the first run, and it used to come first, which meant
            # `workspace="~/.aws/ws"` CREATED a directory under a credential directory and only then
            # refused to mount it. Nothing the lexical half asks needs the directory to be there.
            _validate_mount_lexical(self.workspace, _WORKSPACE)
            # A WORKSPACE THAT IS A FILE is the one case `exist_ok=True` does not cover: `mkdir`
            # raises `FileExistsError: [Errno 17] File exists: '/etc/hostname'` straight out of
            # pathlib, which names the path but not the ARGUMENT, and reads like kern tried to
            # overwrite something. Found by the same constructor sweep that found the `mounts` guard,
            # and it is the same defect: an OS error escaping where a sentence belongs.
            if os.path.exists(self.workspace) and not os.path.isdir(self.workspace):
                raise SandboxError(
                    f"workspace must be a directory, and {self.workspace!r} is a file. The "
                    f"workspace is the box's persistent state and is created if it does not exist; "
                    f"pass a directory path, or None for a temporary one"
                )
            Path(self.workspace).mkdir(parents=True, exist_ok=True)
            _validate_mount(self.workspace, _WORKSPACE)
            self._ws = os.path.realpath(self.workspace)
            self._own_ws = self._fork_owned
        self._entered = True
        # THE PERSIST GUARDS FIRE BEFORE ANY WORK, so a combination that cannot be resumed is refused
        # before a setup spends two minutes on a pip install.
        if self.persist:
            if not self.name:
                raise SandboxError(
                    "persist=True needs a name: it is the identity two processes meet on. "
                    "Sandbox(name='my-agent', persist=True)"
                )
            if self.workspace is None:
                # A TEMPORARY WORKSPACE WOULD MAKE THIS HALF-PERSISTENT, and silently so: the box
                # would be adopted while its FILES started empty in a fresh directory every process,
                # and the fingerprint (which contains the workspace path, because the mount is part
                # of the posture) would never match twice, so no adoption could ever succeed. Refuse
                # the combination instead of shipping a feature that only looks like it works.
                raise SandboxError(
                    "persist=True needs an explicit workspace=: the resident box is adopted by "
                    "posture, and a temporary workspace is a different path in every process, so "
                    "nothing would ever be resumed. Sandbox(name=..., persist=True, workspace='...')"
                )
        # THE IMAGE BEFORE ANY BOX: the setup box, the resident box, the bytecode build and the warm pool
        # all start one, and each used to pull inside its own deadline. After the refusals above, so a
        # wrong configuration is not reported only after a download.
        # THE ENV FILES' OWN DIRECTORY, and from here on a failure undoes everything this method made:
        # `__exit__` is idempotent, and without this a failed pull left a temporary workspace behind.
        try:
            self._env_dir = _private_env_dir(self._ws)
        except SandboxError:
            self.__exit__()
            raise
        except OSError as e:
            self.__exit__()
            raise SandboxError(f"cannot create a private directory for env files: {e}") from e
        try:
            self._enter_after_env_dir()
        except BaseException:
            self.__exit__()
            raise
        return self

    def _enter_after_env_dir(self) -> None:
        """The rest of `__enter__`, run under its undo-on-failure guard."""
        _fetch_image(self._kern, self.image)
        # THE IDENTITY BEFORE THE SETUP, because the setup box runs as it too: deps installed as root
        # into `.deps` would be readable by a non-root user only by accident of their modes. Undone on
        # the way out like a failed setup, for the same reason.
        try:
            self._resolve_identity()
        except BaseException:
            self.__exit__()
            raise
        if self.setup:
            # A setup that fails raises out of `__enter__`, so the `with` body is never entered and
            # `__exit__` never runs: the workspace this method just created would outlive the session
            # that owned it, and a setup is exactly the step that fails (a pip install against a slow
            # index, an image without the interpreter). Undo our own half-built state on the way out,
            # and only ours: a caller-supplied `workspace=` is theirs and predates this call.
            try:
                self._run_setup(self.setup)
            except BaseException:
                self.__exit__()
                raise
        # 🚨 THE RESIDENT BOX IS CREATED AFTER THE SETUP, AND THAT ORDER IS THE FIX.
        #
        # It used to be created first, on the stated reasoning that "a `setup=` on a persistent
        # sandbox has to install into the box every later call will use, not into a throwaway one".
        # The premise was wrong and the consequence was two defects:
        #
        #   * `_run_setup` calls `_spawn`, which routes EVERY call into the resident box once one
        #     exists. The setup box's defining property is that it is the ONE moment the network is
        #     on - and a resident box is created with a run_code posture, which is network-OFF.
        #     `kern exec` cannot add a network to a box that is already running, so `network=True`
        #     was silently dropped. MEASURED from inside a resident box: a connection to pypi.org
        #     fails with `gaierror`, which means `setup="pip install X"` could not work at all.
        #   * `_base_argv` mounts `<workspace>/.deps` READ-ONLY for every non-setup box, but only
        #     `if os.path.isdir(deps)`. At that point the setup had not run, so `.deps` did not
        #     exist, so the resident box was created WITHOUT that mount - and `kern exec` does not
        #     re-apply mounts, so `.deps` stayed writable for the whole life of the box.
        #     `deps_readonly` defaults to True and is documented as the defence against cross-run
        #     dependency poisoning: it was off while the field said it was on.
        #
        # ⭐ The premise was wrong because the setup does NOT install into its own box: it installs
        # into `<workspace>/.deps`, which is a HOST directory bind-mounted into every later box. A
        # throwaway setup box therefore leaves its deps exactly where the resident box will find
        # them. What it cannot leave behind is state inside the box's own filesystem (an `apt-get`),
        # and that was never promised - the one-shot path has always thrown that away too.
        #
        # So: setup first, in its own network-on box, then the resident box - which now sees `.deps`
        # on disk and carries the read-only mount in the posture its fingerprint is taken from.
        if self.persist:
            self._resident = self._resident_ensure()
        # THE BYTECODE CACHE IS DECIDED HERE, once, before the pool is filled and after the setup ran.
        # Present -> every box this session starts mounts it; absent -> this session compiles from
        # source and a background box builds the cache for the NEXT one. It is never adopted mid-session
        # for the reason the paragraph below gives about `.deps`.
        #
        # SKIPPED WHEN A SETUP INSTALLED DEPS, and this is a regression that was reasoned about rather
        # than discovered in the field: `PYTHONPYCACHEPREFIX` redirects EVERY bytecode lookup, including
        # `<workspace>/.deps`, whose `__pycache__` the setup box fills on purpose (see `_run_setup`,
        # which measures +40 ms per call without it). Pointing the prefix at a read-only mount would
        # make that precompile unreachable and hand back the 40 ms on every call of the session. The
        # stdlib win is not worth a deps loss, and the two cannot share one prefix: deps are per
        # session, the cache is per image, and mixing them would leak one session's bytecode into
        # another's.
        if self.pyc_cache and not os.path.isdir(os.path.join(self._ws, _DEPS_DIR)):
            dest = _pyc_dir_for(self.image)
            # THROUGH THE SAME VALIDATOR AS EVERY OTHER MOUNT. This path is derived from
            # `$XDG_CACHE_HOME`, so a caller whose cache home sits under a credential directory would
            # otherwise have kern mount a subdirectory of it into every box, and into the build box
            # WRITABLE - the one class of mount this package refuses with no opt-out. It only ever
            # exposes a directory we created, so the exposure is narrow; the rule is not. A refusal
            # disables the cache for the session rather than raising: bytecode is an optimisation, and
            # a caller cannot be made to fail over where their cache lives.
            try:
                _validate_mount_lexical(dest, _PYC_MOUNT)
            except MountRefused:
                dest = ""  # refused: no mount, and no build to produce one either
            if dest and not _pyc_path_has_no_symlink(dest):
                dest = ""  # a link anywhere on the path: the lexical check cannot see through it
            # `_pyc_has_content`, not `isdir`: an empty directory here is a cache that was swept
            # out from under a mount and recreated by kern, and adopting it silences the feature
            # for good. Refusing it sends this session down the `elif` and rebuilds the tree.
            if dest and _pyc_has_content(dest) and _pyc_source_matches(dest, self.image):
                self._pyc_dir = dest
                # A tree built before it was 0755 (see `_pyc_build`) is opened up for a non-root user
                # here, once; a box-root session reads it either way.
                if self._shared:
                    try:
                        if os.stat(dest).st_mode & 0o005 != 0o005:
                            os.chmod(dest, 0o755)
                    except OSError:
                        pass
                # Records the ADOPTION for the sweep's least-recently-used order. Best effort: a cache
                # on a read-only filesystem is still perfectly usable, it just cannot be aged.
                try:
                    os.utime(dest, None)
                except OSError:
                    pass
                # The bound has to hold for processes that never build, which is most of them once the
                # cache is warm. One scan per process, off the critical path, AFTER the `utime` above so
                # the cache being adopted is the newest thing the sweep can see.
                _pyc_start_sweep(os.path.dirname(dest))
            elif dest:
                _pyc_start_build(self._kern, self.image, dest, float(max(self.timeout_s, 300)))
                # Remembered so the first call AFTER the build publishes can adopt it. Without this the
                # session that paid for the build was the one session that never used it.
                self._pyc_pending = dest
        # AFTER the setup, deliberately. `_base_argv` adds the `.deps` read-only remount only once that
        # directory exists, so a pool filled before the setup ran would hold boxes whose argv no longer
        # matches the one `run_code` builds - every claim would miss, and the prewarming would be pure
        # cost. Filling here means the first box is already warm by the time the caller's first cell
        # arrives, which is the whole point.
        if self.prewarm > 0:
            pool = _WarmPool(self, self.prewarm)
            self._pool = pool
            pool.refill(network=self.network, deadline=self._eff_timeout(None))

    def __exit__(self, *exc: object) -> None:
        # Boxes first: they are live processes holding the workspace we are about to delete, and a box
        # still writing into a directory being removed is how a teardown turns into a stale mount.
        pool, self._pool = self._pool, None
        if pool is not None:
            pool.close()  # type: ignore[attr-defined]
        if self._own_ws and self._ws:
            shutil.rmtree(self._ws, ignore_errors=True)
            # WHAT `rmtree` COULD NOT REMOVE is what a non-root box user closed to us: a directory it
            # created 0755 (every tarball's) cannot be emptied by anyone but its owner. MEASURED before
            # this: an `npm install` left `node_modules` behind on every session. The helper, as that
            # user, opens up and removes its own; the workspace itself is ours and goes last.
            if self._shared and os.path.lexists(self._ws):
                try:
                    self._ws_helper(_HELPER_CLEAN, write=True)
                except SandboxError:
                    pass  # best effort at teardown; the rmtree below reports nothing either way
                shutil.rmtree(self._ws, ignore_errors=True)
        # After the boxes: a box still starting reads its env file. Only ever our own `mkdtemp`.
        env_dir, self._env_dir = self._env_dir, ""
        if env_dir and os.path.basename(env_dir).startswith(_ENV_DIR_PREFIX):
            shutil.rmtree(env_dir, ignore_errors=True)
        self._entered = False

    # -- `user=`: who the boxes run as, and keeping the workspace shared with them --------------------

    def _resolve_identity(self) -> None:
        """Decide the account the boxes run as and, when it is not box root, share the workspace with it.

        Box root costs nothing here and does nothing: the spec is `user=`, else the image's `USER`, and
        no spec or a root one returns before any box starts. Otherwise one box starts AS THAT USER to
        learn the host uid it writes as. Asking kern's own box answers for every mapping kern might
        choose (a range that starts elsewhere, a host with several), where computing it from
        `/etc/subuid` here would be a second implementation of kern's mapping, free to disagree with
        the first."""
        spec = self.user if self.user is not None else _image_user(self.image)
        # THE IMAGE'S OWN `USER` GOES THROUGH THE SAME CHECK AS `user=`, which it did not: `user=` is
        # validated in `__post_init__` and the image half reached the argv unexamined, so an image
        # declaring `USER --privileged` or a 300-character name put that value after `--user`. kern's
        # parser takes the next token as the value whatever it looks like, so this was not an argv
        # injection - but `_USER_SPEC_RE`'s own comment promises "the value can never read as a flag
        # on the argv it lands on", and that promise has to hold for both halves or it is not one.
        # An image whose spec is refused is named as the refusal, with `user=` as the way past it.
        if spec is not None and self.user is None:
            try:
                _validate_user(spec)
            except SandboxError as e:
                raise SandboxError(
                    f"the image {self.image!r} declares USER {spec!r}, which is not a shape kern can "
                    f"be given: {e}. Pass user='<account>' to say which account to run as"
                ) from e
        if _is_root_user(spec):
            return
        # A RESIDENT BOX IS ENTERED WITH `kern exec`, which is box root unless told otherwise, and only a
        # kern with `kern exec -u` can be told. Asked here, once, because the alternative is every call
        # of the session failing as `exec: unknown flag`, which names neither the flag nor the reason.
        if self.persist:
            try:
                said = subprocess.run(  # noqa: S603 - argv list, no shell
                    [self._kern, "exec", "--help"], capture_output=True, text=True, timeout=30,
                    stdin=subprocess.DEVNULL,
                ).stdout
            except (OSError, subprocess.SubprocessError):
                said = ""
            if "-u <user>" not in said:
                raise SandboxError(
                    f"persist=True as user {spec!r} needs a kern whose `kern exec` takes `-u <user>`, "
                    f"and {self._kern} ({self._kern_version}) does not: its calls would run as box root "
                    f"in a box whose own process runs as {spec!r}. Update kern, or drop persist=True"
                )
        self._as_user = spec
        host_uid = self._probe_host_uid(spec)
        own = os.getuid()
        # THE PROBED UID DECIDES ROOT-NESS, NOT THE SPELLING. `_is_root_user` reads the text, and an
        # image can name box root anything: `USER N0tR00t` with `N0tR00t:x:0:0:` in its own
        # /etc/passwd is uid 0 in the box, which on kern's map is THIS process's uid on the host. The
        # helper box is deliberately the box ACCOUNT and not root of the range (see `_helper_argv`),
        # and without this the account could be root of the range under another name. Returning here
        # is the same thing a `user='root'` session does: no ACL, no helper, nothing shared, because
        # the account already writes as this process.
        if host_uid == own:
            return  # the account writes as this process: the workspace is already shared
        self._user_host_uid = host_uid
        try:
            if self._own_ws:
                _acl_grant(self._ws, host_uid, own)
            else:
                foreign, example = _acl_grant_tree(self._ws, host_uid, own)
                # A TREE THIS SESSION DOES NOT OWN IS CHANGED, AND THAT IS SAID. The grant walks the
                # whole `workspace=` the caller gave and adds an entry to every file and a DEFAULT
                # ACL to every directory, which nothing here removes: `close()` only clears a
                # workspace this session created. So everything the operator creates in that tree
                # afterwards inherits the grant, and group/other stay empty for those new files.
                # It is how a non-root account reaches the workspace at all (see the module docs),
                # and the default `user=None` reaches it too on any image that declares a non-root
                # USER - which is most hardened images - so an operator can get here without having
                # typed `user=`. One line, with the command that undoes it.
                warnings.warn(
                    f"user={spec!r}: added a POSIX ACL for host uid {host_uid} to every file and "
                    f"directory under {self._ws}, and a default ACL on the directories, so the "
                    f"account can reach what it creates there. It is NOT removed when this session "
                    f"closes (this workspace is yours, not the session's): "
                    f"`setfacl -R -x u:{host_uid} -k {self._ws}` undoes it",
                    RuntimeWarning,
                    stacklevel=3,
                )
                if foreign:
                    # PRIVATE ON PURPOSE, and said here because the box would only say EACCES. What a
                    # box account creates inherits a default ACL with empty group and other entries:
                    # under a default ACL the box's umask no longer applies, and `other` readable
                    # would publish a `umask 077` workload's files.
                    warnings.warn(
                        f"the workspace holds {foreign} entr{'y' if foreign == 1 else 'ies'} (e.g. "
                        f"{example!r}) created by a different box account than user={spec!r}, host uid "
                        f"{host_uid}: they are reachable by that account and by this process, not by "
                        f"{spec!r}. Read them with read_file and write them back, or keep one user= per "
                        f"workspace",
                        RuntimeWarning,
                        stacklevel=3,
                    )
        except OSError as e:
            if e.errno in (errno.EOPNOTSUPP, errno.ENOTSUP):
                raise SandboxError(
                    f"user={spec!r} needs POSIX ACLs on the workspace filesystem, and {self._ws} has "
                    f"none: the account is host uid {host_uid} on disk, and an ACL is how it and this "
                    f"process both reach the files. Put the workspace on a filesystem with ACLs "
                    f"(ext4, xfs, btrfs, tmpfs), or run as box root (user=None on an image with no "
                    f"USER, or user='root')"
                ) from e
            raise SandboxError(f"user={spec!r}: sharing the workspace {self._ws} failed: {e}") from e

    def _probe_host_uid(self, spec: str) -> int:
        """The host uid a box of this image running as ``spec`` writes files as.

        The probe writes into a directory of its own, 0777 so the account can, inside a 0700 one of
        ours so nothing else on the host can reach it; the bind mount is how the box gets past the
        parent. The same identity flags as every other box, so it answers for the uid they will have.
        """
        d = tempfile.mkdtemp(prefix="kern-uid-", dir=_host_tmp())
        drop = os.path.join(d, "p")
        try:
            os.mkdir(drop)
            os.chmod(drop, 0o777)
            # `--entrypoint ""` for the reason `_helper_argv` states: the image's ENTRYPOINT would
            # otherwise run first and decide whether this probe writes its file at all.
            argv = [self._kern, "box", _unique_name(), "--image", self.image, "--ro",
                    *_SANDBOX_POSTURE, "--entrypoint", "", *_mount_args(drop, "/kern-uid", False),
                    *self._cap_drop_args, "--timeout", "60"]
            if self.user is not None:
                argv += ["--user", self.user]
            argv += ["--", "sh", "-c", ": > /kern-uid/o"]
            try:
                r = subprocess.run(  # noqa: S603 - argv list, no shell on this side
                    argv, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
                )
            except subprocess.TimeoutExpired as e:
                raise SandboxError(f"user={spec!r}: the box that runs as it did not finish in 120 s") from e
            except (OSError, subprocess.SubprocessError) as e:
                raise SandboxError(f"user={spec!r}: the box that runs as it did not start: {e}") from e
            try:
                st = os.lstat(os.path.join(drop, "o"))
            except FileNotFoundError:
                st = None
            if r.returncode != 0 or st is None:
                # QUOTED, like every other box-produced line this package prints: the stream can
                # carry escapes and a forged verdict, and this message reaches an agent loop.
                said = _quote_untrusted((r.stderr or r.stdout)[-600:])
                raise SandboxError(
                    f"user={spec!r}: a box of {self.image!r} could not run as that account "
                    f"(exit {r.returncode}): {said or 'no output'}"
                )
            return st.st_uid
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def _helper_argv(self, script: str, args: "tuple[str, ...]", write: bool, timeout_s: int) -> "list[str]":
        """The helper box: the session's image and its OWN identity, ``--user`` and ``cap_drop``.

        AS THE BOX USER, NOT AS ROOT OF THE RANGE, and that choice is the boundary. The helper reaches
        what the host was refused because the account OWNS what it closed (its 0600, its 0700, its
        tarball's 0755), not because it can override anything. Root of the range could, and a
        later pass showed what that buys a box: its scripts check a path and then open it, so
        a box racing them could have root read a root-only file of the image and hand it to the
        caller. As the account, a race reaches only what the account reaches already. No network, the
        workspace read-only unless ``write``, and only the scripts of this module: never code from the
        session.

        ``--entrypoint ""`` BECAUSE THE SENTENCE ABOVE WAS FALSE WITHOUT IT. kern prepends the
        image's ENTRYPOINT to whatever follows ``--`` (``resolve_image_command``), so the helper ran
        ``ENTRYPOINT sh -c SCRIPT ...`` and the image chose what came out: these results are not
        display, they are PARSED - ``_helper_read`` returns the stream as the file's bytes,
        ``_parse_helper_list`` reads stat records out of it, ``_snapshot_blind`` reads a tar out of
        it. An entrypoint that writes one line to stdout prepended that line to every ``read_file``;
        one that rejects an unknown first argument (``kc.sh`` in keycloak, which kern's own code
        records) failed every helper call with a sentence about missing tools. Cleared, the script is
        the only thing that runs."""
        if self._as_user is None:
            raise SandboxError("the workspace helper is for a non-root session only")
        return [self._kern, "box", _unique_name(), "--image", self.image, "--ro",
                *_SANDBOX_POSTURE, "--entrypoint", "", "--user", self._as_user, *self._cap_drop_args,
                *_mount_args(self._ws, "/w", not write), "--pids-limit", "64",
                "--timeout", str(timeout_s), "--", "sh", "-c", script, "sh", *args]

    def _helper_failed(self, code: int, said: bytes) -> "SandboxError":
        # `_quote_untrusted`, NOT a bare decode: a name inside a directory the box closed to the host
        # appears verbatim in `du`/`find`/`stat` diagnostics, and busybox - which `_HELPER_TOOLS`
        # names as supported - does not quote its own. An audit put a forged `[sandbox: oom]` line
        # and a screen-clearing escape through this message.
        text = _quote_untrusted(said[-400:])
        return SandboxError(
            f"the workspace helper box could not run in {self.image!r} (exit {code}): "
            f"{text or 'no output'}. {_HELPER_TOOLS}"
        )

    def _ws_helper(
        self, script: str, *args: str, write: bool = False, data: "bytes | None" = None,
        timeout_s: int = 120,
    ) -> "subprocess.CompletedProcess[bytes]":
        """Run ``sh -c script sh ARGS...`` in the helper box (see `_helper_argv`), the workspace at
        ``/w``, for what this process was REFUSED: a file or directory a non-root box user created with
        a mode that leaves the host uid out. Raises :class:`SandboxError` when the box itself fails;
        the script's own exit code is the caller's to read."""
        argv = self._helper_argv(script, args, write, timeout_s)
        try:
            r = subprocess.run(  # noqa: S603 - argv list; the script is a constant of this module
                argv, input=data if data is not None else b"", capture_output=True,
                timeout=timeout_s + 30,
            )
        except (OSError, subprocess.SubprocessError) as e:
            raise SandboxError(f"the workspace helper box did not run: {e}") from e
        if r.returncode in (125, 126, 127) and not r.stdout:
            raise self._helper_failed(r.returncode, r.stderr)
        return r

    def _require_entered(self) -> None:
        if not self._entered:
            raise SandboxError("use the Sandbox as a context manager: `with Sandbox() as s: ...`")

    @property
    def _shared(self) -> bool:
        """The workspace is shared with a non-root box user through an ACL (see `user`): the one
        condition every fallback to the helper box answers to."""
        return self._user_host_uid is not None

    # -- the box invocation --------------------------------------------------------------------------

    def _base_argv(
        self,
        name: str,
        *,
        network: bool,
        timeout_s: int,
        is_setup: bool = False,
        dry: bool = False,
        resident: bool = False,
        publish: bool = False,
    ) -> list[str]:
        """Build the `kern box` argv for one call. NOT a pure function: it also WRITES the private
        `--env-file` this box will read, so it must be called once per box that is actually started.

        ``dry=True`` suppresses that write and substitutes a fixed placeholder for the env-file path,
        which is what the prewarm pool needs: it compares postures, and a comparison that created a file
        named after a box that will never exist would both litter the workspace and collide with itself.
        A dry argv is for COMPARING, never for running."""
        if not dry:
            # IDENTITY IS RE-ASSERTED PER BOX, not once per Sandbox, and a later pass is the
            # reason. He overwrote the verified binary IN PLACE with `/bin/true` while a Sandbox was
            # open: the next call correctly refused to report an empty run as a success, and the message
            # it refused with quoted the version from the FIRST verification - so it stated that a file
            # which now prints `true (GNU coreutils) 9.4` had "reported 'kern v0.9.32-48-gb578943'", and
            # then offered two explanations, neither of them the truth. The verdict was right and the
            # sentence was false, which is this project's most expensive class of defect.
            #
            # Re-verifying here rather than repairing that sentence, because the sentence was only the
            # symptom: the binary about to run was no longer the binary that was checked. The memo is
            # keyed on `(realpath, dev, ino, size, mtime_ns)`, so an unchanged file costs one `os.stat`
            # and a dict lookup: MEASURED at 10.1 us over 20000 calls, against a box that costs ~4 ms,
            # so 0.25%. A file that HAS changed pays one `--version` (0.44 ms) and is refused by name if
            # it is no longer kern.
            self._kern_version = _verify_is_kern(self._kern)
        argv = [self._kern, "box", name, "--image", self.image, "--ro", *_SANDBOX_POSTURE,
                *_mount_args(self._ws, _WORKSPACE, False),
                "--workdir", _WORKSPACE]
        # deps_readonly: mount <workspace>/.deps read-only OVER the writable workspace for run_code boxes
        # (not the setup box, which must populate it). Closes the cross-run dep-poisoning window within a
        # session for tighter (still semi-trusted) workloads. Default ON (`deps_readonly: bool = True`),
        # so this applies unless a caller asks for writable deps. This comment said "Default off -
        # deps writable" while the field said `True`: a reader auditing the defence would have
        # concluded it was opt-in when it is the default, which is the direction that matters.
        if self.deps_readonly and not is_setup:
            deps = os.path.join(self._ws, _DEPS_DIR)
            if os.path.isdir(deps):
                argv += _mount_args(deps, f"{_WORKSPACE}/{_DEPS_DIR}", True)
        # The image's precompiled stdlib, read-only. Not on the setup box: that one installs deps and
        # then compiles them into `.deps/__pycache__`, which the prefix would redirect into a mount it
        # cannot write. `__enter__` already excluded a session that has deps at all.
        if self._pyc_dir and not is_setup and not resident:
            # CHECKED AGAIN HERE, not only at adoption: the sweep in another process can discard
            # this tree between the two, and `--mount` refuses a source that is not there. Dropping
            # the mount for this one call degrades to compiling from source, which is what the
            # missing directory produced before, instead of failing the caller.
            if _pyc_has_content(self._pyc_dir):
                argv += _mount_args(self._pyc_dir, _PYC_MOUNT, True)
        # kern's own --timeout is a tight BACKSTOP just beyond our deadline: it is the RELIABLE killer of
        # the in-PID-namespace box (a CPU-bound box survives a SIGKILL of kern's parent process, but not
        # kern's own timeout teardown). OUR proc.wait deadline is the authority that LABELS a `timeout`
        # fault; kern's backstop guarantees the box is actually gone a few seconds later.
        argv += self._cap_drop_args
        if self.user is not None:
            argv += ["--user", self.user]
        if self._single_uid and self._as_user is None:
            argv.append("--no-uid-range")
        argv += ["--timeout", str(int(timeout_s) + 5)]
        if self.memory_mb is not None:
            argv += ["--memory", f"{self.memory_mb}m"]
        if self.cpus is not None:
            argv += ["--cpus", str(self.cpus)]
        if self.pids is not None:
            argv += ["--pids-limit", str(self.pids)]
        if self.require_limits:
            argv.append("--require-limits")
        if self.security_profile is not None:
            argv += ["--security-profile", self.security_profile]
        if self.apparmor is not None:
            argv += ["--apparmor", self.apparmor]
        # THE SPEC UNTOUCHED, so kern parses the caller's words with the code that parses the
        # command line's. A spec kern refuses is reported by kern, naming the flag and the forms
        # it takes, which is a better message than any this layer could invent for a grammar it
        # does not own.
        if self.gpus is not None:
            argv += ["--gpus", str(self.gpus)]
        # Network mode for THIS box. egress_allow (a domain allowlist via an isolated netns + kern's
        # filtering proxy) governs the untrusted run_code/run boxes; the setup box keeps the full network
        # it needs to install deps. egress_allow and network are mutually exclusive (checked at construct).
        if (self._egress_allow or self._egress_secrets) and not is_setup:
            if self._egress_allow:
                argv += ["--egress-allow", ",".join(self._egress_allow)]
            if self._egress_deny:
                argv += ["--egress-deny", ",".join(self._egress_deny)]
            for rule in self._egress_secrets:
                argv += ["--egress-secret", rule]
        elif network:
            argv += ["--net"]
        # Resource profiles (vcpu:/vgpio:/vdisk:NAME) are positional tokens `kern box` resolves against the
        # user's kern.toml. Validated at construction, so nothing here can be a smuggled flag.
        argv += self._profile_args
        argv += self._mount_args
        # Scratch for THIS box. The DEFAULT tmpfs is deliberately skipped on the setup box, for the same
        # reason the egress allowlist is: setup is the install phase, and an install needs unbounded
        # scratch. `pip install pandas` puts its build tree in TMPDIR, so a 64 MiB /tmp turns a working
        # install into `OSError [Errno 28] No space left on device` (measured, and it is why this
        # condition exists). With no tmpfs, setup's temp falls back to the workspace on the host disk,
        # which is exactly where a large, short-lived build tree belongs. An EXPLICIT `tmpfs=` is the
        # caller's decision and applies to every box, setup included.
        if not (is_setup and self._tmpfs_default):
            argv += self._tmpfs_args
        merged_env = dict(self.env or {})
        # Deps installed by `setup` live in <workspace>/.deps - put them on PYTHONPATH for run_code.
        merged_env.setdefault("PYTHONPATH", f"{_WORKSPACE}/{_DEPS_DIR}")
        # `setdefault`, so a caller who sets `PYTHONPYCACHEPREFIX` in `env=` keeps their own: this is an
        # optimisation and must never overrule an explicit choice. Set only when the mount above exists,
        # or the interpreter would look for bytecode in a directory that is not there.
        if self._pyc_dir and not is_setup and not resident:
            merged_env.setdefault("PYTHONPYCACHEPREFIX", _PYC_MOUNT)
        # Pass the workload env via a private --env-file, NOT `--env K=V` on argv: an argv value is
        # visible in `ps` / /proc/<pid>/cmdline to any local user for the box's lifetime, and this
        # component's whole point is running untrusted code beside sensitive data (a credential in
        # `env=` would leak). The file lives in our own 0700 mkdtemp workspace, written 0600, so it is
        # not readable by other users; kern reads it before the box's env is set up. (Hacker-mode audit.)
        # `_ws` is set by `__enter__`; before that it is "". The public API is gated by
        # `_require_entered`, but the unit tests call `_base_argv` directly to inspect the argv, and
        # with an empty workspace `os.path.join` yielded a RELATIVE path: the env file was written into
        # the current directory. It has been landing in the repository for as long as those tests have
        # existed, hidden by a `.kern-env` line in `.gitignore` that stopped matching when the name
        # became per-call. No workspace means nowhere to put it, so there is nothing to write.
        if merged_env and dry:
            # The path is per-box by construction, so it can never be part of a posture comparison; a
            # constant stands in for it. The env CONTENT is still compared, because a session that changes
            # `env=` must invalidate warm boxes: it is folded in here rather than left out.
            argv += ["--env-file", "\0".join(f"{k}={v}" for k, v in sorted(merged_env.items()))]
        elif merged_env and not self._env_dir and self._ws:
            # ENTERED, AND THE ENV DIRECTORY IS GONE: a call racing `__exit__`, which removes it before
            # the session is marked closed. Running the box anyway would drop `env=` and `PYTHONPATH`
            # without a word, so the call is refused. An UNENTERED sandbox (no workspace either) is the
            # argv-inspection case above and stays silent.
            raise SandboxError(
                "this sandbox is closing: its private env directory is gone, so the box would run "
                "without env= and PYTHONPATH. Make the call inside the `with` block."
            )
        elif merged_env and self._env_dir:
            env_path = self._env_path(name)
            # SECURITY: the box has rw access to the workspace and could plant `.kern-env` as a symlink
            # to a host file (e.g. ~/.ssh/authorized_keys); a follow-through open would O_TRUNC-clobber
            # it. Unlink any existing entry (removing a planted symlink), then create fresh with
            # O_EXCL|O_NOFOLLOW so we never write through a symlink. Fails closed on a concurrent re-plant.
            try:
                os.unlink(env_path)
            except FileNotFoundError:
                pass
            fd = os.open(
                env_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
            try:
                # K=V lines; values are single-line by construction (a NUL is rejected in _spawn, and a
                # newline in a value would split the record - reject it here so it can't smuggle a var).
                lines = []
                for k, v in merged_env.items():
                    if "\n" in k or "\n" in v or "\0" in k or "\0" in v:
                        raise SandboxError(f"env var {k!r} must not contain a newline or NUL")
                    lines.append(f"{k}={v}\n")
                os.write(fd, "".join(lines).encode())
            finally:
                os.close(fd)
            argv += ["--env-file", env_path]
        # Ports on the boxes that outlive a call (the resident box, a Kernel), loopback only, and in
        # the dry argv too: what a box publishes is part of what it is.
        if resident or publish:
            argv += self._port_args
        # Labels on the box that RUNS, never in a dry argv: they are metadata, not posture, so they
        # stay out of the resident fingerprint and the prewarm key.
        if not dry:
            argv += self._label_args
        return argv

    def _scratch_note(self) -> str:
        """The clause an OOM message owes when this box has scratch mounted.

        A tmpfs is charged to the box's memory cgroup and its pages are NOT reclaimable: measured,
        56 MiB written to /tmp and then 90 MiB allocated under `memory_mb=128` is an OOM, while the
        SAME 56 MiB written to the workspace and synced leaves the allocation room, because file-backed
        pages can be written back and dropped. So a file left in scratch is a hard subtraction from the
        budget, and an OOM message that names only "memory cap" sends the reader to look at their
        allocation. This states the mechanism, and does NOT claim scratch caused this particular kill:
        that is not knowable from here."""
        ours = ", ".join(a for a in self._tmpfs_args if a != "--tmpfs")
        # `/dev/shm` is named even when we mounted nothing, and it is named SECOND, because the first
        # version of this note pointed only at our own scratch: writing 200 MiB to /dev/shm under
        # `memory_mb=128` OOMs the box, and the message said `/tmp:64m`, which is the wrong place.
        # The fix for a misattributing message had misattributed, and for the reason it exists to
        # prevent: it named what the author had in mind rather than what the kernel acted on.
        #
        # It lists CANDIDATES rather than naming the one that took the budget, and that is a measured
        # limit rather than laziness. The evidence is destroyed by the kill: read post mortem, the
        # box's own cgroup reports `shmem=978944 anon=0` after 200 MiB went through /dev/shm, because
        # the mount died with the box and the pages went with it. `memory.events` still says
        # `oom_kill 3 oom_group_kill 1`, which confirms the kill and attributes nothing. Naming one
        # path would mean sampling `memory.stat` while the box is alive, on every run, for a message
        # that is only ever read after a failure.
        return (
            ". NOTE: memory-backed filesystems in this box are charged to that same cap, and their "
            "pages are freed only by DELETING the files: "
            + (f"the scratch this SDK mounted ({ours}), and " if ours else "")
            + "/dev/shm, which every kern box has as a tmpfs with NO size limit (its apparent size is "
            "half the HOST's RAM) and which no option here can bound. Check both before the workload"
        )

    def _pyc_adopt_if_ready(self) -> None:
        """Adopt the bytecode cache THIS session's own build produced, on the first call after it lands.

        WHY THIS EXISTS. Adoption used to happen only in `__enter__`, which made the session that paid
        for the build the one session that never used it. Measured on a held-open Sandbox: `_pyc_dir`
        stayed empty for the whole life of the session, seconds after the tree was published with 1097
        files, and every call kept compiling from source. A one-shot `run_code` was unaffected because
        each call is its own session (measured: the 5th call, 2.3 s in, was the first to drop from 70 ms
        to 21). A held-open Sandbox is the agent loop, which is the shape this package is for.

        WHY THE FREEZE WAS NOT WORTH ITS PRICE. It was defending the prewarm pool: `_base_argv` is what
        `_WarmPool._key` compares postures with, so an argv that changes mid-session invalidates every
        box already warm. That cost is real and it is ALREADY absorbed - `claim` kills the boxes whose
        key no longer matches and `_start_one` rebuilds the key from the live argv, which is the very
        machinery `_key` documents for a `.deps` remount appearing mid-session. So the price is one
        claim that misses, once, not a session that never gets the cache.

        BOTH GUARDS RUN AGAIN. The directory did not exist at `__enter__`, so the state the symlink walk
        reads is new. The lexical check is re-run with it rather than trusted from then, so the refusal
        does not depend on reasoning about which of the two could have changed in between.

        Called on the CALLER's thread, before the pool is asked for a box, so the claim that follows
        already compares against the new posture. `kernel()` is deliberately not covered: its box is
        started once and lives on, and a warm interpreter compiles the stdlib once anyway.
        """
        dest = self._pyc_pending
        # Empty means NOT READY, so the pending destination is kept: either the build has not
        # published yet, or what is there is the husk kern recreates under a swept mount, and the
        # next session's `__enter__` is what rebuilds that.
        if not dest or not _pyc_has_content(dest):
            return
        # Cleared FIRST and unconditionally: a refusal below must not leave this session re-checking a
        # path it has already rejected on every call it makes.
        self._pyc_pending = ""
        # The deps guard again, for the same reason as the two below: `__enter__` asked this question
        # before the build existed, and a prefix pointed at a read-only mount would make the setup box's
        # own precompile unreachable and hand back the 40 ms per call it exists to remove.
        if os.path.isdir(os.path.join(self._ws, _DEPS_DIR)):
            return
        try:
            _validate_mount_lexical(dest, _PYC_MOUNT)
        except MountRefused:
            return
        if not _pyc_path_has_no_symlink(dest):
            return
        self._pyc_dir = dest
        try:
            os.utime(dest, None)  # best effort, as at `__enter__`: it only orders the sweep
        except OSError:
            pass
        _pyc_start_sweep(os.path.dirname(dest))

    def _spawn(
        self,
        command: Sequence[str],
        *,
        network: bool,
        timeout_s: int,
        is_setup: bool = False,
        on_stdout: object = _UNSET,
        on_stderr: object = _UNSET,
        _resident_retry: bool = True,
    ) -> ExecutionResult:
        self._pyc_adopt_if_ready()  # one attribute read once there is nothing left to wait for
        cb_out = self.on_stdout if on_stdout is _UNSET else on_stdout
        cb_err = self.on_stderr if on_stderr is _UNSET else on_stderr
        for part in command:
            if "\0" in part:
                raise SandboxError("command/code must not contain a NUL byte")
        # THE WORKSPACE CAP, CHECKED BEFORE THE WORK AND NOT AFTER IT. A call that has already run
        # cannot be un-run, and its output is what the caller needs most when something went wrong, so
        # refusing afterwards would destroy the evidence to enforce a limit the write had already
        # passed. Checking first bounds the damage ACROSS calls, which is the only thing a cooperative
        # cap can bound, and it is the shape the field report asked for: "a job can fill your disk".
        #
        # COSTS NOTHING WHEN UNSET, which is the default: the walk is inside the `is not None`. With a
        # cap it is one `scandir` pass per call, the same order as the `track_files` snapshot the line
        # below already pays when tracking is on - and the MCP server, the one caller that runs this
        # hottest, turns tracking off and sets no cap.
        # The pre-call walk is also the poller's SAMPLE ZERO: it is the only measurement taken before
        # the box can write anything, so timing it costs nothing and lets the first in-call interval be
        # scaled to the real headroom instead of starting from a guess about the workspace's size.
        cap_used0: "int | None" = None
        cap_cost0 = 0.0
        cap_seed: "list" = []
        if self.workspace_max_bytes is not None and self._ws:
            blind: list[str] = []
            regranted: list[str] = []
            cap_t0 = time.monotonic()
            try:
                used = _workspace_usage(
                    self._ws, blind if self._shared else None, regranted, cap_seed
                )
            except SandboxError as e:
                # A SESSION WITH NO BOX USER TO ASK. There is no helper box to size what this process
                # cannot read (the helper runs AS the box user, and here that user is this process),
                # so the only honest answers are "refuse" and "admit the call on a number that is
                # short by whatever is hidden". The cap says which one it is.
                raise SandboxError(
                    f"workspace_max_bytes cannot be measured, so this call was refused before "
                    f"running: {e}"
                ) from e
            finally:
                _warn_regranted(regranted)
            if blind:
                # WHAT THE BOX USER CLOSED TO US IS MEASURED BY THE BOX USER, in the unit `du` and the
                # walk share (allocated blocks). Counting it as zero would let a non-root session park a
                # cap's worth of bytes where the walk does not look, so a `du` that fails REFUSES the
                # call: a cap that cannot be measured is not met.
                r = self._ws_helper(_HELPER_DU, *[_helper_subtree(os.path.relpath(d, self._ws)) for d in blind])
                if r.returncode != 0:
                    said = r.stderr.decode(errors="replace").strip()[-400:]
                    raise SandboxError(
                        f"workspace_max_bytes cannot be measured, so this call was refused before "
                        f"running: the box user could not size {len(blind)} directory(ies) closed to "
                        f"this process ({said or f'exit {r.returncode}'})"
                    )
                for line in r.stdout.decode(errors="replace").splitlines():
                    head = line.split("\t", 1)[0].strip()
                    if head.isdigit():
                        used += int(head) * 1024
            cap_used0, cap_cost0 = used, time.monotonic() - cap_t0
            if used > self.workspace_max_bytes:
                raise SandboxError(
                    f"workspace holds {used} bytes, over the {self.workspace_max_bytes}-byte "
                    f"workspace_max_bytes, so this call was refused before running. The box writes "
                    f"to a host directory ({self._ws}), so this is a cooperative cap and not a "
                    f"kernel boundary: it bounds what accumulates ACROSS calls, and one call can "
                    f"still exceed it. Delete what the session no longer needs, raise the cap, or "
                    f"give the Sandbox a workspace on a filesystem you are willing to fill"
                )
        before = self._snapshot() if self.track_files else None  # skip the O(N) walk when not tracked
        name = _unique_name()
        _CALL_BOX.name = name
        # The env file is named after THIS box, and removed in the `finally` below. It used to be one
        # fixed `.kern-env` per workspace, which two concurrent calls on the same Sandbox raced for:
        # both `unlink`ed it, both re-created it with `O_EXCL`, and the loser got a bare
        # `FileExistsError` out of `run_code`. Measured at 40 threads: 11 of 40 calls failed that way.
        # The `O_EXCL|O_NOFOLLOW` create is a security property (it refuses to write through a symlink
        # the box may have planted) and is kept exactly as it was; only the NAME becomes per-call, so
        # two calls no longer contend for one path. It is also cleaned up now: with a persistent
        # `workspace=`, the old fixed file was left behind after every session.
        # `and not is_setup`: A SETUP NEVER RUNS IN THE RESIDENT BOX, even if one already exists.
        #
        # `__enter__` now creates the resident box after the setup, so in the normal path there is no
        # resident box to route into. This is the belt: the setup box is defined by three properties -
        # it is separate, its network is ON, and it dies at the end - and `kern exec` into a running
        # box can provide none of them. Routing a setup there dropped `network=True` in silence, and
        # a `pip install` setup then failed with a DNS error the caller could not connect to a cause.
        # Any future call with `is_setup=True` gets its own box, which is the only shape that works.
        if self._resident is not None and not is_setup:
            # INTO THE RESIDENT BOX, which is the whole point of `persist=True`. `exec` and not `box`:
            # measured on this tree, 2 ms against 6 ms, and the box's own state (its `/tmp`, an
            # installed package, a process a previous call left running) is still there.
            #
            # `-w` puts the call in the same working directory a fresh box starts in, so code that
            # writes a relative path lands in the workspace exactly as it does on the one-shot path.
            # `timeout_s` is NOT passed to kern here: the resident box carries its own TTL, and the
            # binding's deadline (the one that produces the `timeout` fault) is enforced around this
            # process, as it already is for every other call.
            # THE BOX CAN BE GONE, AND IT IS NOT AN EXOTIC CASE. `memory.oom.group=1` means an OOM
            # takes the WHOLE cgroup, so a cell that overruns its memory cap destroys the resident box
            # rather than just its own process - MEASURED: `bytearray(400<<20)` under `memory_mb=128`
            # left `kern ps` empty and the NEXT call came back `startup_failed`, with the sandbox
            # silently unusable from then on. The TTL expiring does the same thing on a longer clock.
            # An earlier version of this comment claimed the TTL case was "covered by the recreate
            # path"; there was no recreate path, which is why there is one now.
            #
            # CHECKED BY TRYING, NOT BY ASKING. A `kern ps` before every call would cost a second
            # process spawn on the hot path and buy nothing in the common case, where the box is
            # there: it would trade the 2 ms this feature exists for. So the exec runs, and only a
            # failure that says the box is missing triggers one recreate and one retry.
            self._resident_calls += 1
            _CALL_BOX.name = self._resident
            # `-u`: `kern exec` enters as box root whatever the box runs as, so a call on a non-root
            # session names the account, or it would run as root where the one-shot path does not.
            argv = [self._kern, "exec", self._resident, "-w", _WORKSPACE]
            if self._as_user is not None:
                argv += ["-u", self._as_user]
            argv += ["--"] + list(command)
        else:
            argv = self._base_argv(name, network=network, timeout_s=timeout_s, is_setup=is_setup) + ["--"] + list(command)
        child_env = dict(os.environ)
        if not self.enforce_limits:
            child_env["KERN_NO_SCOPE"] = "1"
        started = time.monotonic()
        # An UNFORGEABLE "box started" channel: kern writes one byte to KERN_STARTED_FD's write end iff
        # its sandbox setup SUCCEEDED and the command ran. The workload never holds this fd, so it can
        # neither forge nor suppress the signal - unlike kern's stderr, which it can. A new kern makes
        # this the authority for `startup_failed`; an OLD kern never writes it, so the read below sees EOF
        # and the stderr heuristic stands (backward compatible).
        started_r, started_w = os.pipe()
        child_env["KERN_STARTED_FD"] = str(started_w)
        # A SECOND, LIVE channel, because the first one is post-mortem. kern writes KERN_STARTED_FD at the
        # box's TEARDOWN, so when OUR deadline fires we kill kern before that write and learn nothing: a
        # workload that was slow and a kern whose SETUP blocked are the same overrun. KERN_ALIVE_FD is the
        # box's readiness pipe: EOF when the workload `execvp`s (the box child marks it FD_CLOEXEC), one
        # byte when setup or exec failed, and NEITHER while kern is still building the box. That third
        # state is the one nothing could observe, and it is what separates a `timeout` from a box that
        # never started. MEASURED as the class behind a FIFO volume source: 404 seconds inside
        # `wait_for_partner`, reported as `timeout`, which is the class an agent retries forever.
        alive_r, alive_w = os.pipe()
        child_env["KERN_ALIVE_FD"] = str(alive_w)
        box_started = False
        cap_signal = 0  # 2nd started byte: 0 undetermined/old-kern, 1 memory cap enforced, 2 not enforced
        oom_signal = None  # 3rd started byte: 1 = OOM-killed, 0 = not, None = this kern does not say
        # None = never asked (we did not time out); otherwise one of the three `_ALIVE_*` states.
        alive_state: "str | None" = None
        # None = this kern does not report it. 0 = the workload exited on its own; otherwise the signal
        # number that terminated it.
        workload_signal: "int | None" = None
        try:
            try:
                # start_new_session so the box + kern share a process group we can signal as a unit.
                proc = subprocess.Popen(  # noqa: S603 - argv list, no shell
                    # `stdin=DEVNULL`, and leaving it out was worse than the hang it caused. Without
                    # it the box INHERITS this process's stdin, so a cell calling `input()` reads from
                    # whatever the caller's stdin happens to be. Under `kern-mcp` that descriptor is
                    # the JSON-RPC transport itself: the cell would take bytes off the stream the
                    # server is framing, so an untrusted box could desynchronise the session and read
                    # client-sent content meant for another tool call. The reported symptom was only
                    # the benign half - no data available, so the read blocks until the deadline
                    # (measured: 15 s to the timeout), while the kernel path has always been correct
                    # because its driver rebinds user stdin to an empty stream (`io.StringIO("")`).
                    # DEVNULL rather than a PIPE we close: one descriptor, EOF on the first read, and
                    # no pipe left for a later refactor to forget. Nothing is lost - no public entry
                    # point (`run_code`, `_spawn`) takes stdin, so no caller can feed a box today.
                    argv, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env,
                    start_new_session=True, pass_fds=(started_w, alive_w),
                )
            except FileNotFoundError as e:
                raise SandboxError(f"could not execute kern: {e}") from e
            except OSError as e:
                # E2BIG (argv too long) and other spawn-time OS errors → a clean typed error, not a raw
                # OSError leaking out of the binding. (run_code already routes large code via a file.)
                raise SandboxError(f"could not spawn the box: {e}") from e
            finally:
                os.close(started_w)  # the parent never writes; closing lets the read side see EOF
                os.close(alive_w)  # same reason: with our copy open, EOF could never arrive
            out = _CappedReader(proc.stdout, self.max_output_bytes, cb_out)
            err = _CappedReader(proc.stderr, self.max_output_bytes, cb_err)
            out.start()
            err.start()
            # OUR deadline - the authority for a `timeout` fault. Blocking on a pidfd rather than
            # polling: `Popen.wait(timeout=)` would sleep past the box's exit by 3.2 ms on every
            # call (see _wait_for_exit). The teardown stays HERE, on this thread, where the child is
            # still an unreaped zombie and its pid therefore cannot have been recycled under us.
            # THE CAP, ENFORCED WHILE THE CALL RUNS AND NOT ONLY BETWEEN CALLS. The check above bounds
            # what ACCUMULATES across calls, which is all a cooperative cap can do from outside; it does
            # not bound ONE call, and it was measured not bounding one: a cell wrote 8,115 MB in ten
            # seconds against a 50 MiB cap and was admitted, because the next check is the next call.
            # This poller closes that, with three properties that matter more than the feature:
            #
            #   * IT COSTS NOTHING WHEN UNSET, which is the default and is the MCP server's shape: with
            #     no cap there is no tick, and `_wait_for_exit` makes the single `poll` it always made.
            #   * IT IS SELF-LIMITING. The walk is O(files), so the next interval is ten times the last
            #     measurement's duration (floor `_CAP_POLL_S`): on a workspace with many files the
            #     poller backs off instead of competing with the workload for the disk.
            #   * IT NEVER KILLS ON "I DON'T KNOW". A measurement that cannot be taken (a directory the
            #     box closed that is not ours to repair, so there is no helper to ask mid-call) keeps the
            #     wait going; the pre-call check still refuses the NEXT call. The bound it buys is
            #     therefore for every session the host can read, which is every session without `user=`.
            #
            # OVERSHOOT IS REAL AND BOUNDED BY THE INTERVAL: at the ~810 MB/s measured on this host a
            # one-second floor can let ~800 MB past the cap before the box is stopped. That is the trade
            # against walking the workspace continuously, and it is three orders off the 8 GB it replaces.
            cap_overrun: "int | None" = None
            cap_limit = self.workspace_max_bytes

            # The previous sample, so the poller can see the RATE the box is writing at. It starts at
            # the pre-call walk, which is the one measurement taken before the box existed.
            cap_prev = (time.monotonic(), cap_used0)
            # WHAT THE LAST FULL WALK SAW, and the one file worth re-checking without repeating it.
            #
            # ⛔ MEASURING COSTS O(FILES), AND THAT WAS THE REAL BOUND ON THE OVERSHOOT. An outside
            # a later pass falsified the claim that the cap bounds it, and instrumenting the poller showed
            # why: on a 10,000-file workspace the walk costs 15 ms, so the FIRST in-call interval was
            # `10 x cost` = 155 ms, and there was exactly ONE look during the call - it arrived at
            # 188 ms having already measured 847 MiB against a 50 MiB headroom, 17x past. No policy
            # over the WAITING fixes that, because the cost of looking is what sets it.
            #
            # So the tree is walked on the self-limited cadence and, in between, ONE `stat` re-checks
            # the biggest file: a box filling a disk is writing to a file, and that file growing is
            # what the cheap probe sees. MEASURED: 15 ms for the walk against 5.6 us for the stat.
            #
            # A NEW file is invisible to the probe until the next full walk, which is the backstop and
            # is no weaker than what was there before.
            cap_total, cap_cost = cap_used0, cap_cost0
            # SEEDED FROM THE PRE-CALL WALK, which already looked at every file. Without it the probe
            # has nothing to re-check until the first in-call walk, and that walk is the one that
            # arrives too late: instrumented, there was exactly ONE look per call, at 191 ms, having
            # already measured 20x the headroom.
            cap_watch: "list[tuple[str, int]]" = list(cap_seed[0]) if cap_seed else []
            cap_dirs: "dict[str, tuple[int, int, int]]" = (
                dict(cap_seed[1]) if len(cap_seed) > 1 else {}
            )
            cap_next_full = time.monotonic() + max(_CAP_POLL_MIN_S, cap_cost0 * _CAP_COST_MULT)

            def _cap_tick() -> "float | None":
                # No `cap_limit is None` test: the tick is only installed when it is set, and
                # `_wait_for_exit` only consults a tick it was given.
                nonlocal cap_overrun, cap_prev, cap_total, cap_cost, cap_watch, cap_next_full
                nonlocal cap_dirs
                t0 = time.monotonic()
                est = None
                if t0 < cap_next_full:
                    # A NEW FILE IS THE SHAPE A RUNAWAY ACTUALLY HAS - it creates one and fills it -
                    # and watching the biggest EXISTING file cannot see it. A directory's mtime moves
                    # when an entry is created or removed and not when one is written, so one `stat`
                    # per DIRECTORY says "something arrived" for the price of 1 syscall on a flat
                    # workspace instead of 10,000. MEASURED: 12 us against a 3.62 ms walk, 314x.
                    fresh = False
                    for d, sig in cap_dirs.items():
                        try:
                            dst = os.stat(d)
                            if (dst.st_mtime_ns, dst.st_size, dst.st_nlink) != sig:
                                fresh = True
                                break
                        except OSError:
                            fresh = True  # gone or closed: the walk decides
                            break
                    if not fresh and cap_watch:
                        delta = 0
                        for path_w, was in cap_watch:
                            try:
                                now_b = os.stat(path_w, follow_symlinks=False)
                            except OSError:
                                delta = None  # one is gone: the walk decides, not an estimate
                                break
                            delta += getattr(now_b, "st_blocks", 0) * 512 - was
                        if delta is not None:
                            est = cap_total + delta
                # ⛔ THE PROBE TRIGGERS, THE WALK DECIDES. The estimate carries a total that is as old
                # as the last walk, so a box that DELETED a large file and kept writing would look
                # over the cap while being under it - and a false `workspace_full` on a healthy box is
                # worse than a late one. So "the probe says we may be over" only buys an immediate
                # full walk, never a kill.
                if est is None or est > cap_limit or t0 >= cap_next_full:
                    top: "list" = []
                    try:
                        used = _workspace_usage(self._ws, None, None, top)
                    except (SandboxError, OSError):
                        # CANNOT MEASURE RIGHT NOW: keep waiting, never kill on unknown - and pay
                        # for the attempt at the same tenth-of-the-call rate a successful one does.
                        # Re-arming at the flat floor is the one path with no backoff at all, and on
                        # a `user=` session the failure is permanent (the box account owns a directory
                        # the repair refuses by design, and there is no helper to ask mid-call), so it
                        # is a full useless walk every second for the rest of the call - measured at a
                        # 40% duty cycle on a 500k-file workspace. The cap stays alive, which stopping
                        # would give up.
                        return max(_CAP_POLL_S, (time.monotonic() - t0) * 10.0)
                    now = time.monotonic()
                    cap_total, cap_cost = used, now - t0
                    cap_watch = list(top[0]) if top else []
                    cap_dirs = dict(top[1]) if len(top) > 1 else {}
                    cap_next_full = now + max(_CAP_POLL_MIN_S, cap_cost * _CAP_COST_MULT)
                else:
                    used, now = est, time.monotonic()
                if used > cap_limit:
                    cap_overrun = used
                    return None
                prev_t, prev_used = cap_prev
                rate = (used - prev_used) / (now - prev_t) if now > prev_t else 0.0
                cap_prev = (now, used)
                # ⛔ PLANNED AGAINST THE PROBE'S COST, NEVER THE WALK'S, because the next thing this
                # tick does is a probe. Passing the walk's cost here is what made the self-limit the
                # bound: after a 15 ms walk the next look was 150 ms away, so the walk's own cost
                # decided how far past the cap a box could get. The self-limit still exists and still
                # bounds what the WALKS cost - it lives in `cap_next_full` alone now.
                return _cap_next_delay(cap_limit - used, rate, 0.0, cap_limit)

            # THE FIRST INTERVAL IS THE PROBE'S, NOT THE WALK'S. Planning it against the pre-call
            # walk's cost put the self-limit in charge of the first look - `10 x 16 ms` = 160 ms - and
            # that single number WAS the whole overshoot: instrumenting the poller showed exactly one
            # look per call, arriving at 191 ms having already measured 20x the headroom. The next
            # thing the tick does is one `stat`, so it is planned against a stat's cost and the
            # headroom arithmetic decides. With no rate measured yet the policy assumes a disk faster
            # than any here, which fails SAFE: it looks too early rather than too late.
            cap_tick = (
                _cap_next_delay(cap_limit - cap_used0, 0.0, 0.0, cap_limit)
                if (cap_limit is not None and self._ws and cap_used0 is not None)
                else None
            )
            we_timed_out = not _wait_for_exit(proc, timeout_s, cap_tick, _cap_tick)
            if we_timed_out:
                # BEFORE THE KILL, and that ordering IS the measurement. Our teardown kills kern, every
                # copy of the alive fd closes with it, and the read end then shows EOF whatever the box was
                # doing - so asking afterwards always answers "it started". Asked here, while kern is
                # still alive, the pipe separates the two overruns.
                alive_state = _alive_state(alive_r)
                self._teardown(proc, name, child_env)
            # Join readers, but BOUNDED: a CPU-bound box can survive our signals and hold the pipe open
            # until kern's own --timeout backstop reaps it a few seconds later; never hang the caller on it.
            join_deadline = 8.0 if we_timed_out else None
            out.join(join_deadline)
            err.join(join_deadline)
            # Reap the process so returncode is populated and no zombie lingers (bounded - the backstop
            # has reaped the box by now in the timeout case). On the normal path _wait_for_exit above
            # has already reaped, and this returns immediately on the returncode check.
            _wait_for_exit(proc, 8.0)
            # kern has exited, so its write end is closed. Byte 0 = the box started (setup succeeded,
            # command ran); EOF (empty) = it never started, or an old kern that does not signal. Byte 1
            # (a NEWER kern only) = the memory-cap enforcement signal; absent (EOF) = undetermined.
            # Byte 2 (a NEWER kern still) = the OOM OUTCOME: 1 iff the kernel's OOM killer fired against
            # this box's OWN cgroup. Enforcement is not an outcome, which is the distinction the whole
            # `oom` vs `killed` split rests on, and this byte is the only place the answer arrives where
            # the workload cannot write it.
            # Byte 3 (a NEWER kern still) = the SIGNAL that terminated the workload, or 0 if it exited
            # on its own. `None` here means the byte did not arrive at all, which is a DIFFERENT thing
            # from a zero: an older kern, or a kern our own teardown killed before it could write.
            try:
                sig = os.read(started_r, 4)
            except OSError:
                sig = b""
            box_started, cap_signal, oom_signal, workload_signal = _parse_started_bytes(sig)
        finally:
            # Every exit path, including the two SandboxErrors above: kern has read the file by the time
            # it exits, and leaving it behind would accrete one per call in a persistent workspace.
            if self._env_dir:
                try:
                    os.unlink(self._env_path(name))
                except OSError:
                    pass
            for fd in (started_r, alive_r):
                try:
                    os.close(fd)
                except OSError:
                    pass
        wall_ms = int((time.monotonic() - started) * 1000)
        stdout = out.buf.decode("utf-8", "replace")
        stderr = err.buf.decode("utf-8", "replace")
        rc = proc.returncode if proc.returncode is not None else -1
        # SIGNAL DEATHS ARE REPORTED AS 128+N, NOT AS -N.
        #
        # `subprocess` gives `-9` for a process killed by SIGKILL; the Node binding gives 137
        # for the same event, because that is what a shell, kern's own CLI and docker report.
        # Two bindings describing one event with two numbers is a contract defect: an external
        # pass ran the same timeout through both and got `-9` here and `137` there, so a
        # caller branching on `exit_code == 137` saw the timeout in Node and missed it here.
        #
        # 137 agrees with everything else a reader compares against, so Python is the one that
        # moves. `fault` was already correct on both sides and is what code should branch on;
        # this aligns the number for code that does not.
        if rc < 0:
            rc = 128 + (-rc)
        # THE OVERRIDE IS HERE AND NOT IN `_classify`, deliberately. That function is a pure function
        # of the signals kern sends, it is byte-identical in the two bindings, and a value it already
        # returns changing meaning is a BREAKING change for anyone branching on `fault.type`. The cap
        # kill is new information this call site owns - it is the thing that stopped the box - so it
        # replaces the classification afterwards instead of being threaded through it. The teardown
        # above is the timeout's own, which is why `_classify` would otherwise say `timeout` here: true
        # of how the box died, wrong about why.
        fault = self._classify(
            rc, stderr, we_timed_out, timeout_s, cap_signal, oom_signal, alive_state, workload_signal,
            box_started,
        )
        if cap_overrun is not None:  # only ever assigned past the limit, so the limit was set
            fault = SandboxFault(
                "workspace_full",
                f"the workspace reached {cap_overrun} bytes, over the {cap_limit}-byte "
                f"workspace_max_bytes, so the box was stopped mid-call. The cap is measured while "
                f"the call runs, so it bounds ONE call and not only what accumulates across them. "
                f"HOW FAR PAST IT A BOX GETS depends on what the workspace costs to MEASURE: the "
                f"interval between two looks is scaled to the headroom, and can never be shorter "
                f"than one walk of the tree - measured on a fast disk, a workspace of a few files "
                f"is crossed by ~1.2x and one of 50,000 files by ~10x. The box writes to a host "
                f"directory ({self._ws}), so this is still not a kernel boundary: put the workspace "
                f"on a filesystem whose size you chose and the kernel answers ENOSPC instead",
            )
        # IDENTIFYING ITSELF IS NOT BEHAVING, and this is the layer that says so. `_verify_is_kern`
        # refuses a binary that does not answer `kern <version>`; a stub that DOES answer it and then
        # exits 0 got through, and the call came back `success=True, exit_code=0, fault=None` with an
        # empty stdout - the original defect, one layer down. MEASURED with a two-line shell script.
        #
        # The invariant that closes it: a kern that ran a box WRITES the started byte, and has done so
        # since v0.9.2 (`f5494ab`). So `exit 0` with no byte, no stdout and no stderr is not a box that
        # ran silently: it is nothing having happened at all.
        #
        # A FAULT AND NOT A RAISE, deliberately. On a host where that byte somehow did not arrive, a
        # raise would break a legitimate silent command; a fault leaves the caller a result to read and
        # still refuses to call it a success. All four conditions are required for the same reason: any
        # output, any non-zero code, or the byte itself is evidence that something ran.
        # 🚨 NOT ON THE RESIDENT PATH, because there the invariant above does not hold.
        #
        # The stated premise is "a kern that ran a box WRITES the started byte". That is true of
        # `kern box`, which STARTS one. A `persist=True` call is `kern exec`, which joins a box that
        # is already running and therefore starts nothing and writes no byte - so `box_started` is
        # False on every resident call and carries no information at all.
        #
        # MEASURED, with the one-shot path as the control: on `persist=True`, `run_code("x = 1")` and
        # `run_code("pass")` came back `exit_code=0, success=False, fault=startup_failed` while
        # `run_code("print('ciao')")` came back clean; the same silent cells on the one-shot path are
        # `success=True, fault=None`. So the single most ordinary call an agent makes - a cell that
        # computes and prints nothing - was reported as a sandbox that never started. All four
        # conditions were required and all four were met, by a call that had run perfectly.
        #
        # THE ANTI-STUB PROTECTION IS NOT LOST, which is why this is a narrowing and not a removal.
        # A fake binary cannot reach here under `persist=True`: `_resident_ensure` had to start the
        # box first and confirm it by looking it up in the registry and matching its posture label,
        # which a stub that merely prints a version cannot produce. The guard keeps its full force on
        # the path it was written for, where there IS a box start to account for.
        if (
            fault is None
            and rc == 0
            and self._resident is None
            and not box_started
            and not stdout.strip()
            and not stderr.strip()
        ):
            fault = SandboxFault(
                "startup_failed",
                f"'{self._kern}' reported '{self._kern_version}' but never signalled that a box "
                f"started, and produced no output: the code did not run. kern has written that signal "
                f"since v0.9.2, so this is either a binary older than that or one that only looks like "
                f"kern. Refusing to report an empty run as a success",
            )
        exec_fail = _exec_failure_binary(stderr)
        if exec_fail is not None and rc != 0:
            # BEFORE the suppression below, which would erase it: the box started, so that branch
            # would read kern's own marker as a workload forgery.
            #
            # The REASON is carried through rather than assumed. The first version said "does not
            # exist in the box" for every case, and exit 126 (EACCES: the file is there and is not
            # executable) and a script whose interpreter line names a missing binary both got a
            # message blaming the image for a file that exists. That is the same defect this fault
            # was added to remove: a message that sends the reader to the wrong place.
            what, reason = exec_fail
            if "No such file or directory" in reason:
                detail = (
                    f"No such file or directory. The image {self.image!r} does not provide it, or its "
                    f"interpreter line names something the image lacks."
                    # The one case where the remedy is not "a different image": every image has a POSIX
                    # shell, so a caller who asked for bash and does not need bash has a one-word fix.
                    + (" This image has no bash; use language='sh' if the script is POSIX."
                       if what == "bash" else "")
                    # NODE HAS NO IN-IMAGE FALLBACK, so the remedy is the image, and it is NAMED. The
                    # message used to stop at "the image does not provide it", which states the fact
                    # and leaves the reader to guess the fix: a field report listed `language='node'`
                    # as offered-but-unusable for exactly that reason. `language` is the caller's
                    # declared intent, so the suggestion can be specific without inventing anything.
                    # "No image kern defaults to carries node" was true until kern-mcp's default image
                    # carried node (0.2.45), so the remedy is stated without the claim.
                    + (f" Name an image that carries node, e.g."
                       f" Sandbox(image='node:22-slim')."
                       if what == "node" else "")
                )
            elif "Permission denied" in reason:
                detail = "Permission denied: it is present in the box but not executable there."
            else:
                detail = reason or "the box could not execute it"
            fault = SandboxFault("exec_failed", f"{what!r} could not be started in the box: {detail}")
        elif fault is not None and fault.type == "startup_failed" and (box_started or stdout.strip()):
            # kern signalled the box STARTED, so a `startup_failed` here can only be the stderr heuristic
            # matching a marker the WORKLOAD wrote (the code-based faults are decided before it). The box
            # demonstrably ran: this is the workload's own non-zero exit - reclassify to a normal result.
            #
            # STDOUT IS THE SECOND WITNESS, and it is here because the first one can be absent. MEASURED
            # with a KERN_BIN wrapper that closes `KERN_STARTED_FD` before exec'ing the real kern: the box
            # ran, printed, exited 1 with `error: forged` on stderr, and came back `startup_failed` - a
            # box that had demonstrably run, reported as one that never started. The same hole is open on
            # any kern too old to write the byte, and on one our own teardown kills before it can.
            # A box that never started cannot print: every genuine startup failure measured here
            # (`image=""`, a registry miss, a bad tag, a missing profile) returns stdout EMPTY, so
            # non-empty stdout is proof the workload ran. It is only ever read in this direction - as
            # evidence FOR a box having run, never against - so a silent workload loses nothing.
            fault = None
        # A box that FAILED TO START ran no user code, so raise rather than return a hollow
        # ExecutionResult (empty stdout). Gated on `rc == 125` (kern's Docker-convention box-not-started
        # code) AND the startup_failed classification (which requires kern's own stderr marker): this
        # confident pair is what tells a genuine box-not-started apart from a workload that itself exited
        # 125 (that has no kern marker -> fault is None -> a normal result). An older kern that exits 127
        # keeps the old behavior (returned as a data fault, not raised). Runtime events where the code DID
        # run (timeout, OOM-kill, blocked escape) stay as DATA on `.fault`, unchanged.
        # A RESIDENT CALL THAT NEVER RAN. `kern exec` refuses BEFORE entering the box when it cannot put
        # the command under the box's caps - MEASURED from an ssh session, whose `session-N.scope` belongs
        # to root: exit 126, kern's explanation on stderr, and this came back `fault=None`, so an agent
        # read "your code exited 126" instead of "the sandbox refused". From v0.30.2 `kern exec` writes the
        # started bytes only for a command that ran (see `_kern_exec_reports_its_start`), so no bytes and
        # a non-zero exit is a call that never started. With an older kern this cannot be told from the
        # code's own exit 126 without trusting stderr, which the code writes too, so it is left alone.
        # A box that is GONE is excluded: it has its own repair just below.
        if (
            self._resident is not None
            and fault is None
            and not box_started
            and rc != 0
            and _RESIDENT_GONE not in stderr
            and _kern_exec_reports_its_start(self._kern_version)
        ):
            fault = SandboxFault(
                "startup_failed",
                "the call never ran: `kern exec` refused to enter the resident box, so the code did not "
                f"start. kern said: {stderr.strip()[:1200] or f'exit {rc}, nothing on stderr'}",
            )
        if rc == 125 and fault is not None and fault.type == "startup_failed":
            raise SandboxError(fault.message or "the box failed to start")
        # A MOUNT KERN REFUSED IS A `MountRefused`, as one this package refuses is. The package's own
        # list follows the environment; kern's follows its `kern.toml` too, so a data dir or an image
        # cache moved there was refused by kern and came back as a `startup_failed` result. MEASURED
        # in Grok's round 15 (case c1). Only when the box never started, so the words are kern's.
        if (
            fault is not None
            and fault.type == "startup_failed"
            and not box_started
            and _KERN_STATE_REFUSAL in stderr
        ):
            raise MountRefused(_startup_failure_message(stderr))
        # THE RESIDENT BOX IS GONE: recreate it once and run the call again, so a sandbox does not
        # become permanently unusable because one cell overran its memory cap. `oom.group=1` makes an
        # OOM take the whole box, and the TTL ends it on a longer clock; both land here identically.
        # ONE retry, never a loop: if the box dies again immediately the cause is not transient, and
        # retrying forever would hide it behind a hang instead of reporting it.
        if (
            _resident_retry
            and self._resident is not None
            and not is_setup
            and _RESIDENT_GONE in stderr
        ):
            lost = self._resident_calls
            self._resident = self._resident_ensure()
            self._resident_calls = 0
            # SAID OUT LOUD, because the repair is not free and the caller cannot see it. The box is
            # new: its `/tmp` is empty again and anything a previous call installed into it is gone.
            # Only the WORKSPACE survived, because that is a host directory. Repairing this silently
            # would hand back a sandbox that looks continuous and is not, which is a worse failure
            # than the one being repaired - the caller would debug missing state instead of a dead box.
            warnings.warn(
                f"the resident sandbox {self.name!r} had died (an OOM takes the whole box, and the "
                f"TTL ends it) after serving {lost} call(s); it was recreated and this call re-run. "
                f"Its in-box state is gone - /tmp is empty and anything installed into the box is "
                f"not there. Files under the workspace are unaffected.",
                RuntimeWarning,
                stacklevel=2,
            )
            return self._spawn(
                command,
                network=network,
                timeout_s=timeout_s,
                is_setup=is_setup,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
                _resident_retry=False,
            )
        files = self._diff(before) if before is not None else []
        return ExecutionResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=rc,
            duration_ms=wall_ms,
            fault=fault,
            files=files,
            truncated=out.truncated or err.truncated,
        )

    def _teardown(self, proc: "subprocess.Popen", name: str, child_env: dict) -> None:
        """Best-effort tear down a timed-out box. Defense in depth, because a CPU-bound box in its own
        PID namespace survives a plain SIGKILL of kern's parent process: (1) `kern stop` - the intended
        teardown (cgroup-kill); (2) SIGKILL the whole process group; (3) SIGKILL the parent. kern's own
        --timeout backstop guarantees the box is gone shortly regardless. We never block here."""

        # `rm -f`, not `stop`: it stops the box the same way, and takes away the exit record a stop
        # writes, which `kern ps -a` listed for an hour after every timed-out call (MEASURED: a
        # `pysbx-...  Exited (137)` row per timeout, where a call that ended by itself leaves none).
        try:
            subprocess.run(
                [self._kern, "rm", "-f", name], env=child_env, capture_output=True, timeout=5
            )
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
        try:
            proc.kill()
        except OSError:
            pass

    def _classify(
        self,
        rc: int,
        stderr: str,
        we_timed_out: bool,
        timeout_s: "int | float | None" = None,
        cap_signal: int = 0,
        oom_signal: "int | None" = None,
        alive_state: "str | None" = None,
        workload_signal: "int | None" = None,
        kern_wrote_payload: bool = False,
    ) -> SandboxFault | None:
        # ORDER IS A SECURITY PROPERTY. The classes that are DETERMINISTIC by exit code are decided
        # FIRST, BEFORE we ever look at stderr - because stderr is a channel the workload controls, and
        # `startup_failed` is recognised by a pattern on it. If we checked the stderr marker first, a
        # workload could print "error: sandbox:" and exit with SIGSYS and we'd mislabel a blocked escape
        # as a mere startup failure - hiding a security event behind a benign one. So: our-deadline →
        # SIGSYS → SIGKILL, all by exit code, THEN the stderr-marker heuristic as the LAST resort.
        # (Same discipline as the tar vetter: never make a security decision by parsing an
        # adversary-influenceable channel.)
        if we_timed_out:
            # OUR deadline fired and we killed the box - a known fact, never guessed.
            limit = self.timeout_s if timeout_s is None else timeout_s
            # AND THE DEADLINE ALONE DOES NOT SAY WHOSE FAULT IT WAS. `reached_workload is False` is
            # kern's own answer, read off the readiness pipe while kern was still alive: the box was
            # still being BUILT, so the code never ran and calling this a `timeout` would tell the caller
            # their workload was slow. That class was measured with a FIFO volume source (404 seconds in
            # `wait_for_partner`), and the shapes behind it - an `lstat` on a dead NFS mount, a FUSE whose
            # daemon is gone - are not FIFOs and cannot be refused by type.
            #
            # Every other state keeps the old verdict: `_ALIVE_PAST_SETUP` because the code really did
            # run, and `_ALIVE_UNKNOWN` (an older kern, a failed poll) because absence of evidence is
            # not evidence. This reports `startup_failed` only on kern's own positive answer.
            if alive_state == _ALIVE_IN_SETUP:
                return SandboxFault(
                    "startup_failed",
                    f"the box never started: kern was still setting it up when the {limit}s deadline "
                    "fired, so the code never ran. Two shapes of cause, and they want opposite remedies. "
                    "PERMANENT: a host path that blocks - a bind source on a dead NFS, a FUSE mount whose "
                    "daemon is gone - where the remedy is that path and a longer timeout changes nothing. "
                    "TRANSIENT: the image had to be read cold, which is what the FIRST call on a machine "
                    "that just booted does (a warm box of this shape costs about 15 ms, and a 114 MB image "
                    "read off a busy disk does not), where a longer timeout is exactly the remedy. Run it "
                    "again: if the second call is fast, it was the cold read",
                )
            return SandboxFault("timeout", f"exceeded the {limit}s time limit (killed by the binding)")
        # THE EXIT CODE IS THE RIGHT THING TO PROPAGATE AND THE WRONG THING TO CLASSIFY FROM, which is
        # what `_killed_by` exists for: kern reports `128 + N` as its own status, so a workload the kernel
        # killed and one that called `exit(137)` are the same number. MEASURED: a cell doing
        # `sys.exit(137)` was reported `fault = killed` with a message about an external kill that never
        # happened, and `sys.exit(159)` was reported `escape_blocked`, a security event a cell could
        # fabricate in one line. kern's 4th started-byte carries the signal, so the three signal-derived
        # classes below ask for it. `None` (an older kern, or a kern our teardown killed before it could
        # write) keeps the old exit-code reading: absence of evidence is not evidence.
        def _killed_by(sig: int) -> bool:
            return workload_signal is None or workload_signal == sig

        if rc == _EXIT_SIGSYS and _killed_by(signal.SIGSYS):
            # A seccomp-denied syscall. Decided by exit code plus kern's signal byte, so neither stderr
            # content nor a chosen exit code can mask it or fake it.
            return SandboxFault("escape_blocked", "a syscall was blocked by the seccomp filter (SIGSYS)")
        if (rc == _EXIT_SIGKILL and _killed_by(signal.SIGKILL)) or rc == -signal.SIGKILL:
            # SIGKILL not from our deadline: exit 137 (128+9), or subprocess's -9 if kern itself was
            # signalled. `oom` is claimed only on kern's own OBSERVATION of the kernel's counter for this
            # box's cgroup, from the UNFORGEABLE byte first and its stderr sentence second.
            #
            # THE BYTE IS THE AUTHORITY, THE SENTENCE IS FOR AN OLDER KERN. The 3rd byte of
            # KERN_STARTED_FD is written to a pipe the workload never holds, so it cannot be forged or
            # suppressed; the sentence goes to the stream the workload also writes, so a cell could print
            # it and relabel its own `killed` as `oom`. A kern that predates the byte still reports the
            # OOM in text, so the fallback is what keeps a mixed pair (new SDK, old binary) correct
            # instead of quietly downgrading every real OOM to `killed`.
            #
            # WHAT THIS REPLACED, because the replaced version read as sound: a SIGKILL of a
            # memory-capped box was called the cgroup OOM-killer, which is what a breached
            # `memory.max` does (kern sets `memory.oom.group=1`, so the whole box goes at once).
            # MEASURED: `kern stop` during a cell returns 137, so it came back `oom`, and an agent
            # branching on the fault would retry with MORE MEMORY a kill that had nothing to do with
            # memory. A confident wrong answer is worse than an unclassified one.
            #
            # The first repair kept the inference for `cap_signal == 0` ("an older kern that cannot
            # tell"), which changed nothing: MEASURED, the byte is 0 on this host for every run, so
            # that branch still covered every case. Hence no inference at all. kern has printed the
            # OOM sentence since 2026-09-04; against a kern older than that a real OOM now reads
            # `killed`, wrong in the direction that costs nothing - the agent does not retry memory.
            if _oom_verdict(oom_signal, stderr, kern_wrote_payload=kern_wrote_payload):
                return SandboxFault("oom", "the box exceeded its memory cap and was OOM-killed (SIGKILL)"
                                    + self._scratch_note())
            # `cap_signal` (kern's UNFORGEABLE enforcement byte: 1 = the cap was enforced, 2 =
            # requested but NOT enforced here, 0 = undetermined) no longer decides the TYPE, and a 2
            # still earns its own sentence: that the cap never bound is the one thing the caller
            # cannot discover for itself, and it explains why no OOM was reported against it.
            if cap_signal == 2:
                return SandboxFault(
                    "killed",
                    "the box was SIGKILLed, and its memory cap was not enforced here (no cgroup "
                    "delegation), so no memory limit was in force to attribute it to",
                )
            if self.memory_mb is not None:
                return SandboxFault(
                    "killed",
                    "the box was SIGKILLed and the kernel reported no OOM against its memory cap: "
                    "this is an external kill (`kern stop`, a signal, or the host's own OOM killer), "
                    "not the box exceeding its own memory",
                )
            return SandboxFault("killed", "the box was killed (SIGKILL); no memory cap was set to attribute it to OOM")
        if (rc == _EXIT_SIGTERM and _killed_by(signal.SIGTERM)) or rc == -signal.SIGTERM:
            # SIGTERM without our deadline firing = kern's OWN --timeout backstop reaped the box (it
            # SIGTERMs, then SIGKILLs after a grace). The box exceeded its time limit; label it timeout,
            # noting the backstop caught it rather than our own wait.
            return SandboxFault("timeout", "the box exceeded its time limit (reaped by kern's timeout backstop)")
        # Box-not-started: a non-zero exit whose stderr carries kern's OWN setup-diagnostic markers
        # (printed by the PARENT before the box runs). kern's box-not-started paths BOTH exit 125 (see
        # `box_start_exit_code`) AND print a `kern:` marker, so `rc == 125 && marker` is the reliable
        # signal - and the marker is REQUIRED so a workload that merely exits 125 ITSELF (the code ran and
        # chose 125) is NOT mislabeled as a startup failure. Heuristic because stderr is workload-
        # influenceable, but it can only ever mislabel an ordinary non-zero user exit, never mask an
        # escape/timeout/kill (those were decided above by exit code). `_spawn` RAISES only on the 125
        # case (the caller then knows the code never ran); an older kern that exits 127 with a marker
        # still classifies startup_failed but is returned as DATA, not raised.
        if rc != 0 and _looks_like_startup_failure(stderr):
            return SandboxFault("startup_failed", _startup_failure_message(stderr))
        # exit 139 (SIGSEGV) and any other non-zero exit are the USER's code failing - a normal Result.
        return None

    # -- workspace file I/O (host-direct; single-uid → box files are host-owned) ---------------------

    def _env_path(self, name: str) -> str:
        """Host path of the private ``--env-file`` for the box called ``name``.

        NOT IN THE WORKSPACE, which is where it was, and where four things followed from that. Every box
        mounts the workspace, so a concurrent call's box could read another call's ``env=`` values while
        that call ran. A process killed mid-call left the file behind, and `snapshot` then archived it,
        values included, for wherever the archive went. A box could plant a symlink at the name, which
        the write had to defend against with an unlink and ``O_EXCL``. And `list_files` had to be taught
        not to show it, by a reserved name a box could also use to hide a file. kern reads the file on
        the HOST, so none of that was needed: it lives in this session's own 0700 directory, which no box
        mounts, and goes with the session."""
        return os.path.join(self._env_dir, f"{_ENV_FILE}{_ENV_SEP}{name}")

    def _claim(self, name: str) -> str:
        """Record ``name`` as a file this BINDING put in the workspace, and return it.

        Hiding our scratch by the SHAPE of its name was an invitation with the instructions printed on
        it: the workspace is writable by the box, so anything that writes `/workspace/.cell-deadbeef.py`
        buys invisibility from ``list_files``/``snapshot``/``files``, which is exactly the listing a
        caller would audit. Provenance cannot be imitated: membership is by exact name, the set is only
        ever added to here, and every name in it was generated by this process.

        The failure mode of the strict version is the honest one. A scratch file orphaned by a killed
        process REAPPEARS as user state in a reused `workspace=`, which is visible and true, rather than
        staying hidden forever because its name still fits a pattern.
        """
        self._ours.add(name)
        return name

    def _release(self, *names: str) -> None:
        """Stop claiming ``names``. Call AFTER unlinking, never before: in the window between, a
        concurrent call's `_walk` would report a file that is still on disk as freshly created."""
        self._ours.difference_update(names)

    def _is_ours(self, rel: str) -> bool:
        """Is ``rel`` a file THIS SESSION is writing, rather than user state?

        Only the names claimed by calls in flight. A LISTING IS THE OPERATOR'S VIEW AND MUST BE
        COMPLETE: this predicate used to include `_LEGACY_ENV_FILE` as well, and that made it a
        hiding primitive, because every shape in that pattern is one a cell can create
        (`.kern-env`, `.kern-env.pysbx-<any 12 hex>`, `.kern-env.kern-sbx-<191 free characters>`).
        A box that named a file to match it was absent from `list_files`, from `result.files` and
        from `snapshot` - the three channels that answer "what did this cell leave behind".

        The reason the pattern existed is still served, and only where it belongs: `snapshot` skips
        those names itself (see `_snapshot_add`), because an env file a killed process left holds
        `env=` values and an ARCHIVE is a thing that travels. Skipping it there loses nothing a box
        wanted hidden; hiding it from a listing lost the operator's own answer.

        The BARE `_ENV_FILE` stays, as one exact name: a workspace written by an older version has
        one and it is ours even though this process did not create it. One fixed name a box could
        also write is a different thing from a family with 191 free characters in it."""
        return rel in self._ours or rel == _ENV_FILE

    def _ws_path(self, rel: str) -> str:
        """Resolve a workspace-relative path for host-side I/O, refusing any escape out of the workspace.

        Containment is checked on the requested path LEXICALLY (normalize `..`/`.`), NOT by resolving
        symlinks in it - a symlink the box created can point at a box-absolute target like
        `/workspace/x` that doesn't exist on the host, and `realpath`-ing it would both false-positive
        (a legitimate INTERNAL symlink) and, worse, could be steered to follow a link out of the tree.
        So: lexically contain the requested name here, then open the final component with O_NOFOLLOW
        (in read/write) so a symlinked LAST component can't redirect the host I/O outside the workspace.
        """
        base = self._ws  # canonical since enter - no per-walk re-resolution
        # A NUL BYTE IS REFUSED HERE, or it is refused by `os.open` as a bare `ValueError` that the
        # caller sees as `internal error: ValueError` with no path in it. Found through the MCP server,
        # where that string is what a MODEL reads: every other bad path on this route answers with a
        # sentence naming the path and the reason, and this one read as a broken tool. NUL is also the
        # terminator every path API below Python uses, so a name carrying one cannot mean what it says.
        if "\x00" in rel:
            raise SandboxError(
                f"path contains a NUL byte: {rel!r}. A NUL terminates a path for every API below this "
                "one, so the name cannot mean what it appears to say"
            )
        # AN ABSOLUTE PATH IS NOT A WORKSPACE PATH, and that is checked HERE rather than left to
        # `os.path.join`, which happens to drop `base` when the second argument is absolute. Node's
        # `path.join` does the OPPOSITE (it keeps the base), so the same three lines refused here and
        # silently resolved `<workspace>/etc/passwd` there: MEASURED, `readFile("/etc/passwd")` returned a
        # decoy the box had planted at that relative path, and `writeFile` wrote into it. The boundary held
        # either way; the ANSWER was a different file's contents than the one asked for. A caller who
        # passes a host path is asking for a host file, and the honest answer is a refusal.
        if os.path.isabs(rel):
            raise SandboxError(
                f"path escapes the workspace: {rel!r} is absolute, and these calls take a path RELATIVE "
                "to the workspace. Nothing outside it is readable or writable through them, and an "
                "absolute path is NOT reinterpreted as a workspace one"
            )
        # Lexical containment: join + normpath collapses `..`, then require it stays under base.
        full = os.path.normpath(os.path.join(base, rel))
        if full != base and not full.startswith(base + os.sep):
            raise SandboxError(f"path escapes the workspace: {rel!r}")
        return full

    def _ensure_parent_dirs(self, full: str) -> None:
        """Create the parent dirs of ``full`` under the workspace WITHOUT following a symlink in any
        intermediate component (``mkdir(parents=True)`` follows them, so a box that plants
        ``a -> /etc`` could steer ``write_file("a/b.txt")`` outside the workspace even though the final
        component is opened ``O_NOFOLLOW``). One component at a time BY DESCRIPTOR: see
        `_descend_dirs`."""
        parts = [p for p in os.path.relpath(os.path.dirname(full), self._ws).split(os.sep) if p and p != "."]
        if not parts:
            return  # parent is the workspace root itself
        root = self._ws_fd()
        try:
            fd = self._descend_dirs(root, parts, create=True)
            if fd != root:
                os.close(fd)
        finally:
            os.close(root)

    def write_file(self, path: str, data: bytes | str) -> None:
        """Write ``data`` to ``path`` (workspace-relative) - host-direct, so the box sees it next run.
        The final component is opened O_NOFOLLOW: a symlink the box planted there can't redirect the
        write outside the workspace (it fails instead)."""
        self._require_entered()
        full = self._ws_path(path)
        payload = data.encode() if isinstance(data, str) else data
        # 0o664 ON A SHARED WORKSPACE, because the mode's group bits ARE the ACL mask: 0o644 would cap the
        # box user's entry at read, and a file the caller wrote for the box to edit would be read-only to
        # it. Nobody else gains anything: the inherited group and other entries are empty.
        mode = 0o664 if self._shared else 0o644
        try:
            self._ensure_parent_dirs(full)  # symlink-safe descent, NOT mkdir(parents) which follows symlinks
            # openat descent re-checks every component O_NOFOLLOW, closing the create->open TOCTOU too
            fd = self._open_nofollow(full, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        except PermissionError as e:
            if not self._shared:
                raise _path_refusal("write", path, e, full, writing=True) from e
            closed = e
        except OSError as e:
            raise _path_refusal("write", path, e, full, writing=True) from e
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
            return
        try:
            self._helper_write(path, full, payload)
        except SandboxError as e:
            raise e from closed

    def _helper_write(self, path: str, full: str, payload: bytes) -> None:
        """``write_file`` into a directory the box user closed to this process (a tarball's 0755),
        written by the box user, its owner."""
        r = self._ws_helper(_HELPER_WRITE, *self._helper_parts(full), write=True, data=payload)
        if r.returncode != 0:
            raise self._helper_refusal("write", path, r)

    def _open_nofollow(self, full: str, flags: int, mode: int = 0o644) -> int:
        """Open ``full`` (already lexically contained) descending from the workspace base ONE component at
        a time, each with ``O_NOFOLLOW`` via ``openat``, so a symlink the box planted in ANY component -
        not just the last - can't redirect host I/O outside the workspace. This also closes the TOCTOU a
        plain lstat-then-open would leave. Returns an fd (caller owns it).

        TWO MORE PROPERTIES, HERE RATHER THAN AT EACH CALL SITE, because the next caller added would
        not remember them:

        ``O_NONBLOCK`` - opening a FIFO returns a descriptor instead of WAITING FOR A WRITER. Measured
        before this flag: a box that runs ``mkfifo out.png`` makes ``read_file("out.png")`` hang with
        no timeout and no way to interrupt it, so the box decides how long the host's call takes. On
        the write side it is worse: opening a FIFO for writing blocks until a reader appears, and with
        the flag it fails outright (ENXIO). ``O_NOFOLLOW`` does not touch either case, because a FIFO
        is not a symlink.

        ``fstat`` - and the flag ALONE would be worse than the hang. A non-blocking read of a
        writer-less FIFO returns zero bytes, so ``read_file`` would answer ``b""`` and the caller
        would read an empty file where the box had planted a pipe: a stall turned into a silent lie.
        So the OPEN DESCRIPTOR (not a path, which can be swapped after the check) has to be a regular
        file, or a directory when that is what was asked for."""
        base = self._ws
        rel = os.path.relpath(full, base)
        parts = [p for p in rel.split(os.sep) if p and p != "."]
        if not parts:
            raise SandboxError("refusing to open the workspace root as a file")
        cloexec = getattr(os, "O_CLOEXEC", 0)
        nonblock = getattr(os, "O_NONBLOCK", 0)
        base_fd = self._ws_fd()  # `base` IS `self._ws`, and the root needs the same repair
        try:
            # ONE DESCENT SPELLING, and the difference was visible from outside. This loop used to be
            # its own, so a directory SYMLINK in the middle of a READ surfaced as a bare
            # `[Errno 20] Not a directory` while the identical shape on the write path said "path
            # escapes the workspace via a symlinked directory": same refusal, and only one of them
            # named the mechanism. `_descend_dirs` is that spelling, with the `O_NOFOLLOW` descent
            # this docstring describes.
            dir_fd = self._descend_dirs(base_fd, parts[:-1], create=False)
            try:
                fd = os.open(
                    parts[-1], flags | os.O_NOFOLLOW | cloexec | nonblock, mode, dir_fd=dir_fd
                )
            finally:
                if dir_fd != base_fd:
                    os.close(dir_fd)
        finally:
            os.close(base_fd)
        wanted_dir = bool(flags & getattr(os, "O_DIRECTORY", 0))
        try:
            mode_bits = os.fstat(fd).st_mode
            ok = stat.S_ISDIR(mode_bits) if wanted_dir else stat.S_ISREG(mode_bits)
        except OSError:
            os.close(fd)
            raise
        if not ok:
            os.close(fd)
            kind = "directory" if wanted_dir else "regular file"
            raise SandboxError(
                f"refusing to open {os.path.basename(full)!r}: not a {kind} (a FIFO, device or "
                f"socket planted in the workspace can stall or fake this operation)"
            )
        return fd

    def read_file(self, path: str, *, max_bytes: "int | None" = None) -> bytes:
        """Read ``path`` (workspace-relative) from the workspace - host-direct. Every path component is
        opened O_NOFOLLOW (via ``openat`` descent), so a symlink the box planted in the final OR an
        intermediate component can't redirect the read outside the workspace.

        ``max_bytes`` is a **REFUSAL threshold, not a partial read**. A file larger than it raises
        ``SandboxError``; it never returns the first ``max_bytes`` bytes. That is the safer default for
        a boundary (a silent truncation is how a caller ends up parsing half a file), and it is not what
        the name suggests, so it is spelled out here and in the error: a caller who asked for 16 bytes to
        sniff a magic number and wrapped the call in ``try`` turned every image in their project into
        "not an image", in silence. For a sniff, read the head yourself with a bounded ``os.read`` on a
        descriptor you opened, or read the file and slice it."""
        self._require_entered()
        full = self._ws_path(path)
        closed: "PermissionError | None" = None
        try:
            fd = self._open_nofollow(full, os.O_RDONLY)
        except PermissionError as e:
            if not self._shared:
                raise _path_refusal("read", path, e, full, writing=False) from e
            closed = e
        except OSError as e:
            raise _path_refusal("read", path, e, full, writing=False) from e
        if closed is not None:
            # A FILE THE BOX USER CLOSED TO US (0600, or inside its 0700): the helper reads it as its owner.
            data = self._helper_read(path, full, max_bytes)
        else:
            with os.fdopen(fd, "rb") as f:
                # one past the cap so we can tell "exactly at" from "over"
                data = f.read() if max_bytes is None else f.read(max_bytes + 1)
        if max_bytes is not None and len(data) > max_bytes:
            raise SandboxError(
                f"{path!r} is larger than max_bytes={max_bytes}, so the read was REFUSED. "
                f"max_bytes is a ceiling on what may be read at all, not a request for the "
                f"first {max_bytes} bytes: nothing was returned. Raise it, or drop it and "
                f"slice the result."
            )
        return data

    def _helper_parts(self, full: str) -> "list[str]":
        """The workspace-relative COMPONENTS of an already-contained ``full``, as the helper scripts take
        them."""
        return [c for c in os.path.relpath(full, self._ws).split(os.sep) if c and c != "."]

    def _helper_refusal(self, verb: str, path: str, r: "subprocess.CompletedProcess[bytes]") -> "SandboxError":
        """The refusal a helper script's exit code stands for, in the words the host path uses."""
        if r.returncode == 40:
            # `writing=False` is not a guess: this builds an ELOOP refusal, and only the EACCES arm
            # reads the flag.
            return _path_refusal(
                verb, path, OSError(errno.ELOOP, os.strerror(errno.ELOOP)), writing=False
            )
        if r.returncode == 41:
            return SandboxError(
                f"refusing to {verb} {path!r}: not a regular file (a FIFO, device or socket planted in "
                f"the workspace can stall or fake this operation)"
            )
        if r.returncode == 42:
            # The scripts' own code for "a directory this needed could not be made" (`mkdir` or
            # `mktemp` refused): named, where it fell through to "exit 42" and the raw stderr.
            said = r.stderr.decode(errors="replace").strip()[-400:]
            return SandboxError(
                f"cannot {verb} {path!r}: the box user could not create a directory it needs"
                + (f" ({said})" if said else "")
            )
        if r.returncode == 43:
            return SandboxError(f"cannot {verb} {path!r}: not a directory")
        said = r.stderr.decode(errors="replace").strip()[-400:]
        return SandboxError(f"cannot {verb} {path!r} (exit {r.returncode}): {said or 'no output'}")

    def _helper_read(self, path: str, full: str, max_bytes: "int | None") -> bytes:
        """``read_file`` for a file the box user closed to this process, read by the box user, its owner."""
        limit = "" if max_bytes is None else str(max_bytes + 1)
        r = self._ws_helper(_HELPER_READ, limit, *self._helper_parts(full))
        if r.returncode != 0:
            raise self._helper_refusal("read", path, r)
        return r.stdout

    def list_files(self, subdir: str = "") -> list[FileInfo]:
        """List files under the workspace (excluding the ``.deps`` install dir). A ``subdir`` is validated
        with the same O_NOFOLLOW descent as read_file: a box that plants ``peek -> /tmp`` can't make
        ``list_files("peek")`` enumerate a host directory's filenames (an info leak that ``os.walk``'s
        followlinks=False does NOT stop, since it still follows the ROOT of the walk)."""
        self._require_entered()
        if subdir:
            root = self._ws_path(subdir)
            try:  # opens the final as a DIRECTORY, O_NOFOLLOW at every level: a symlinked component fails
                fd = self._open_nofollow(root, os.O_RDONLY | os.O_DIRECTORY)
                os.close(fd)
            except PermissionError as e:
                if not self._shared:
                    # `root` is in scope and passing it costs nothing: the open is `O_DIRECTORY`, so a
                    # mode-0 FILE here answers ENOTDIR and never reaches the EACCES arm, and the
                    # `access(2)` test refuses to name a directory as a file. Uniform, so no reader has
                    # to work out which call sites can be asked and which cannot.
                    raise _path_refusal("list", subdir, e, root, writing=False) from e
                # The same check, by the box user: a directory, no symlink on the way.
                r = self._ws_helper(_HELPER_ISDIR, *self._helper_parts(root))
                if r.returncode != 0:
                    raise self._helper_refusal("list", subdir, r) from e
            except OSError as e:
                raise _path_refusal("list", subdir, e, root, writing=False) from e
        else:
            root = self._ws  # _ws is canonical (set at enter)
        return [FileInfo(path=p, size=s, change="created") for p, (_, s) in self._walk(root).items()]

    # -- workspace snapshot (a cheap FILESYSTEM checkpoint; NOT a memory snapshot) --------------------

    def snapshot(self, dest: str) -> None:
        """Write a gzip tar of the whole workspace to ``dest`` on the host, a portable filesystem
        checkpoint. Pair with :meth:`restore` (or seed a new ``Sandbox(workspace=...)``) to resume the
        FILE state later or elsewhere. This is NOT a memory snapshot: processes are ephemeral, only the
        on-disk workspace is captured. The private host-side env file is never included."""
        self._require_entered()
        import tarfile

        # USTAR_FORMAT (not the Python PAX default): PAX writes an 'x' extended header before each member
        # that the deliberately-strict Node reader rejects, so PAX would break cross-binding interop. USTAR
        # is the plain format the Node binding also writes, keeping a snapshot readable by both (and by
        # `tar`). The trade is a 100-byte name limit, matching Node, and second-resolution mtimes.
        # compresslevel=1: a checkpoint is local and often large or already-compressed; level 1 is several
        # times faster than the default 9 with a negligible ratio penalty. Speed over ratio here.
        #
        # BY DESCRIPTOR, from the workspace's own fd down, and never `tf.add(path)`. A box running beside
        # this call (another thread's cell) can turn a directory into a symlink between a check and the
        # open that follows it; resolved by path, the next open would archive a HOST file the link
        # names, and the snapshot would carry it out to wherever it is restored. Each entry is reached
        # with `O_NOFOLLOW` relative to the descriptor of the directory it was listed from.
        # A `dest` INSIDE THE WORKSPACE is opened by descriptor, like every other write there: by path,
        # a symlink the box planted at that name (or at a directory on the way) sent the archive onto
        # whatever host file it named. Outside the workspace the path is the caller's own.
        out_fd = self._open_in_workspace(dest, write=True)
        out = os.fdopen(out_fd, "wb") if out_fd is not None else None
        root_fd = self._ws_fd()
        try:
            with tarfile.open(None if out is not None else dest, "w:gz", fileobj=out, compresslevel=1,
                              format=tarfile.USTAR_FORMAT) as tf:
                blind: list[str] = []
                # THE ARCHIVE IS NOT PART OF WHAT IT ARCHIVES. `dest` inside the workspace is an
                # ordinary thing to ask for (`snapshot(f"{ws}/ckpt.tar.gz")`), and `tarfile.add`
                # skipped its own file for this reason: without it the member holds the half-written
                # gzip of the snapshot so far, whose size depends on when the walk reached it.
                # Compared by identity (device and inode), not by name, so a link to it is caught too.
                try:
                    st_dest = os.fstat(out.fileno()) if out is not None else os.stat(dest)
                    dest_id = st_dest.st_ino, st_dest.st_dev
                except OSError:
                    dest_id = None
                entries = sorted(os.listdir(root_fd))
                # THE RECORD FIRST, before any workspace entry, because first is how `restore` tells it
                # from a user file that happens to share its name (see `_SNAPSHOT_RECORD`).
                import io as _io
                import json as _json

                record = _json.dumps({
                    _SNAPSHOT_RECORD_KEY: 1,
                    "image": self.image,
                    "machine": _host_machine(),
                    "deps": _DEPS_DIR in entries,
                }).encode()
                info = tarfile.TarInfo(_SNAPSHOT_RECORD)
                info.size = len(record)
                info.mtime = int(time.time())
                info.mode = 0o644
                tf.addfile(info, _io.BytesIO(record))
                left_out: "list[str]" = []
                regranted: "list[str]" = []
                for entry in entries:
                    if entry in self._ours:
                        continue  # a name a call in flight claimed: ours, not user state
                    self._snapshot_add(
                        tf, root_fd, entry, entry, blind, dest_id, left_out, regranted
                    )
                _warn_regranted(regranted)
                if blind:
                    self._snapshot_blind(tf, blind, left_out)
        finally:
            os.close(root_fd)
            if out is not None:
                out.close()
        # SAID, BECAUSE THE ARCHIVE IS NOT THE WHOLE TREE. See `_snapshot_add`: what `restore` cannot
        # write is not put in an archive for it to refuse.
        if left_out:
            shown = ", ".join(repr(x) for x in left_out[:5]) + (", ..." if len(left_out) > 5 else "")
            warnings.warn(
                f"snapshot: {len(left_out)} entr{'y' if len(left_out) == 1 else 'ies'} not archived, "
                f"because restore writes only regular files and directories (a symlink, FIFO, device "
                f"or socket in the archive would make the whole snapshot unrestorable): {shown}",
                RuntimeWarning,
                stacklevel=2,
            )

    def _snapshot_add(
        self,
        tf: "object",
        dir_fd: int,
        name: str,
        rel: str,
        blind: "list[str]",
        dest_id: "tuple[int, int] | None" = None,
        left_out: "list[str] | None" = None,
        regranted: "list[str] | None" = None,
    ) -> None:
        """Archive ``name`` (listed from ``dir_fd``) as ``rel``, and what is under it.

        ONLY WHAT `restore` WRITES: regular files and directories. A symlink, FIFO, device or socket is
        named in ``left_out`` instead of archived, and a second name of a hard-linked file is archived
        as a REGULAR file with its own copy of the data. MEASURED on 0.2.45: a workspace holding one
        symlink gave a snapshot that `restore` then refused whole ("unsafe member type in snapshot"),
        and a hard link did the same through its link member - an archive that cannot be restored,
        made without a word. The refusal is right for an archive from outside; this side stops
        producing what it refuses.

        The members ``tf.add`` produced, from descriptors: a regular file through ``gettarinfo`` on the
        open file (so a second hard link is still a link member), everything else from its ``lstat``
        and, for a symlink, ``readlink`` relative to ``dir_fd``. A DIRECTORY closed to this process is
        reopened once its owner bits are put back, which is every directory of a session without
        ``user=``; one that is NOT ours goes to ``blind`` on a shared workspace, for the helper, and on
        any other it is the error it always was. A mode-0 FILE is left exactly as the box wrote it (the
        mode can be the data), so it still takes that last path.

        ``dest_id`` is the archive's own (inode, device), skipped wherever it is met.

        WHAT COUNTS AS CHURN IS NAMED, AND NOTHING ELSE IS SWALLOWED. An entry that went away or was
        swapped for something that is not what the lstat said is ordinary in a workspace a box is
        writing to, and is skipped. Running out of descriptors, out of memory, or a read error off the
        disk is RAISED, because a snapshot that is quietly missing files is one a caller restores
        believing it whole - `tarfile.add` raised these too."""
        def set_aside(e: OSError) -> None:
            """What this process cannot read. On a shared workspace the helper box takes it whole; with
            no box user to ask it is RAISED, because a snapshot quietly missing files is one a caller
            restores believing it whole - but NAMED, never as a bare `PermissionError`. Two shapes reach
            here now that a directory of ours is repaired and retried: one that is NOT ours, and a box
            that re-closes a directory inside the retry window (or leaves a mode-0 FILE, whose mode is
            left exactly as it wrote it, because the mode can be the data). An errno with no subject is
            what the caller used to get for all of them."""
            if not self._shared:
                raise SandboxError(
                    f"snapshot: cannot read {rel!r}, so the archive would be short. "
                    f"{_CLOSED_PATH_CAUSES} - here, while this walk ran: {e}"
                ) from e
            blind.append(rel)

        def churn(e: OSError) -> bool:
            """Whether `e` means "not that any more", the one class a live workspace produces."""
            return e.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENXIO)

        cloexec = os.O_CLOEXEC | os.O_NOFOLLOW
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return  # gone between the listing and the lstat: ordinary in a live workspace
        except PermissionError as e:
            # The SEARCH bit is missing on the PARENT, not on this entry, and the parent is ours.
            if not _regrant_own_dir(dir_fd, self._ws):
                set_aside(e)
                return
            if regranted is not None:
                regranted.append(rel)
            try:
                st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            except OSError as e2:
                set_aside(e2)
                return
        if stat.S_ISREG(st.st_mode):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | cloexec, dir_fd=dir_fd)
            except PermissionError as e:
                set_aside(e)
                return
            except OSError as e:
                if churn(e):
                    return  # swapped for a link or removed since the lstat: nothing is archived
                raise
            with os.fdopen(fd, "rb") as f:
                fst = os.fstat(fd)
                if dest_id is not None and (fst.st_ino, fst.st_dev) == dest_id:
                    return  # the archive being written
                if "/" not in rel and _LEGACY_ENV_FILE.fullmatch(rel):
                    return  # an older version's env file, `env=` values in it: a FILE only, see _is_ours
                if stat.S_ISREG(fst.st_mode):
                    info = _anonymise_member(tf.gettarinfo(arcname=rel, fileobj=f))  # type: ignore[attr-defined]
                    if info.islnk():
                        # A second name of an inode already archived: its own copy, so the member is
                        # one `restore` writes rather than a link member it refuses.
                        import tarfile

                        info.type, info.linkname, info.size = tarfile.REGTYPE, "", fst.st_size
                    tf.addfile(info, f)  # type: ignore[attr-defined]
            return
        if stat.S_ISDIR(st.st_mode):
            try:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | cloexec, dir_fd=dir_fd)
            except PermissionError as e:
                fd = -1
                if _regrant_dir_at(name, dir_fd, inside=self._ws):
                    if regranted is not None:
                        regranted.append(rel)
                    try:
                        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | cloexec, dir_fd=dir_fd)
                    except OSError:
                        fd = -1
                if fd < 0:
                    set_aside(e)
                    return
            except OSError as e:
                if churn(e):
                    return  # swapped for a link or removed since the lstat
                raise
            try:
                tf.addfile(_dir_tarinfo(tf, rel, os.fstat(fd)))  # type: ignore[attr-defined]
                try:
                    names = sorted(os.listdir(fd))
                except PermissionError as e:
                    if not _regrant_own_dir(fd, self._ws):
                        # its header is in; the helper's copy repeats it with the contents
                        set_aside(e)
                        return
                    if regranted is not None:
                        regranted.append(rel)
                    try:
                        names = sorted(os.listdir(fd))
                    except OSError as e2:
                        set_aside(e2)
                        return
                except OSError as e:
                    if not churn(e):
                        raise
                    return
                for child in names:
                    self._snapshot_add(
                        tf, fd, child, f"{rel}/{child}", blind, dest_id, left_out, regranted
                    )
            finally:
                os.close(fd)
            return
        # A symlink, FIFO, device or socket: not a member `restore` writes, so not a member.
        if left_out is not None:
            left_out.append(rel)

    def _snapshot_blind(self, tf: "object", blind: "list[str]", left_out: "list[str] | None" = None) -> None:
        """Add the subtrees in ``blind`` as the box user reads them: one ``tar`` in the helper box,
        STREAMED into this archive member by member (re-emitted as the USTAR the Node reader takes)
        rather than held whole in memory, whose size the box would otherwise decide. The same rule as
        `_snapshot_add`: regular files and directories only, the rest named in ``left_out``. A hard
        link from the helper's tar is named there too, because its data is in an earlier member of a
        stream that cannot be read back."""
        import tarfile

        argv = self._helper_argv(_HELPER_TAR, tuple(_helper_subtree(b) for b in blind), False, 600)
        with tempfile.TemporaryFile() as err:
            try:
                proc = subprocess.Popen(  # noqa: S603 - argv list; the script is a constant of this module
                    argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                )
            except OSError as e:
                raise SandboxError(f"the workspace helper box did not run: {e}") from e
            failure: "BaseException | None" = None
            try:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as src:
                    for m in src:
                        name = m.name[2:] if m.name.startswith("./") else m.name
                        if not name or name == ".":
                            continue
                        if not (m.isreg() or m.isdir()):
                            if left_out is not None:
                                left_out.append(name)
                            continue
                        # THE NAME GOES THROUGH THE SAME CHOKEPOINT `restore` USES, because this one
                        # comes from a `tar` in the IMAGE (see `_helper_argv`) and the host half of
                        # `snapshot` goes to some length to emit only confined members. A member
                        # named `../../../.ssh/authorized_keys` or `/etc/passwd` would be written
                        # into an archive this package documents as a safe checkpoint; our own
                        # `restore` refuses it, and so do GNU tar and bsdtar, but a third extractor
                        # is not ours to assume. Refused by name, and named in the warning, which is
                        # what `left_out` is for.
                        try:
                            self._ws_path(name)
                        except SandboxError:
                            if left_out is not None:
                                left_out.append(name)
                            continue
                        m.name = name
                        m.uid = m.gid = 0
                        m.uname = m.gname = ""
                        tf.addfile(m, src.extractfile(m) if m.isreg() else None)  # type: ignore[attr-defined]
            except (tarfile.TarError, OSError) as e:
                failure = e
            finally:
                # WAITED FIRST, KILLED ONLY IF IT WILL NOT GO. `tarfile` in `r|` mode stops at the
                # end-of-archive marker and does not wait for the writer, so the box's `tar` is
                # usually still tearing its box down when the loop above ends. Killing it there made
                # `snapshot()` FAIL FOR EVERY non-root `user=` session with anything the host cannot
                # read: measured 9 times out of 9 (a 0700 directory, a 0600 file, and both), each
                # one reported as "the box user could not read ... exit -9" about a stream that had
                # been read in full. The grace is short because the work is already done: what is
                # left is the box's own teardown.
                #
                # A kill that does happen is not reported as the box user's failure either, see the
                # `killed` flag below: the archive is complete, and the exit code of a box we shot
                # says nothing about whether it could read.
                killed = False
                try:
                    code = proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    killed = True
                    code = proc.wait()
                finally:
                    if proc.stdout is not None:
                        proc.stdout.close()
            err.seek(0)
            said = err.read()
        if code in (125, 126, 127):
            raise self._helper_failed(code, said)
        # WHOSE FAILURE IT WAS, SAID AS IT WAS. `failure` covers both sides of this pipe: the box
        # user's tar on the read side, and THIS process writing the archive on the other (ENOSPC on
        # `dest`, an EIO). Reporting a full disk here as "the box user could not read" sends the
        # reader into the box after a fault that is on the host.
        if failure is not None and code == 0:
            raise SandboxError(f"snapshot: writing the archive failed: {failure}") from failure
        if failure is None and killed:
            # THE ARCHIVE IS COMPLETE AND WE SHOT THE HELPER, which is a fact about the teardown and
            # not about the box user. Said as a warning rather than raised, so a snapshot that is
            # whole is not thrown away.
            warnings.warn(
                f"snapshot: the helper box that read {blind} had to be killed after 30 s of "
                f"teardown; the archive itself is complete",
                RuntimeWarning,
                stacklevel=3,
            )
            return
        if failure is not None or code != 0:
            text = _quote_untrusted(said[-400:])
            raise SandboxError(f"snapshot: the box user could not read {blind}: {failure or text or f'exit {code}'}")

    def restore(self, src: str) -> None:
        """Extract a snapshot tar (from :meth:`snapshot`) into the workspace, SAFELY. Every member is
        vetted first: absolute paths, ``..`` escapes, and non-regular/non-directory members (symlinks,
        devices, fifos, hardlinks) are refused, and each resolved path must stay under the workspace, so
        a hostile tar can never write outside it. Colliding files are overwritten."""
        self._require_entered()
        import tarfile

        base = os.path.realpath(self._ws)
        origin_note: "str | None" = None
        # A `src` INSIDE THE WORKSPACE is opened by descriptor too: by path, a symlink the box planted
        # there made this read a HOST archive and restore it where the box can read it.
        in_fd = self._open_in_workspace(src, write=False)
        src_obj = os.fdopen(in_fd, "rb") if in_fd is not None else None
        with src_obj if src_obj is not None else contextlib.nullcontext(), \
                tarfile.open(None if src_obj is not None else src, "r:*", fileobj=src_obj) as tf:
            members = tf.getmembers()
            # The provenance record, if this archive carries one: see `_snapshot_record`. It is read
            # here and never written into the workspace; anything that is not exactly the record is an
            # ordinary member and goes through the vetting below like any other.
            if (members and members[0].name == _SNAPSHOT_RECORD
                    and members[0].type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and members[0].size <= _SNAPSHOT_RECORD_MAX):
                try:
                    fh = tf.extractfile(members[0])
                    record = _snapshot_record(fh.read(_SNAPSHOT_RECORD_MAX + 1) if fh is not None else b"")
                except (OSError, tarfile.TarError):
                    record = None
                if record is not None:
                    members = members[1:]
                    has_deps = any(
                        m.name == _DEPS_DIR or m.name.startswith(_DEPS_DIR + "/") for m in members
                    )
                    origin_note = _snapshot_origin_note(record, self.image, _host_machine(), has_deps)
            for m in members:
                # THE SAME RULE THE HOST-SIDE FILE CALLS USE, not a second copy of it. This loop used to
                # test `m.name.startswith("/")` and `".." in m.name.split("/")` itself, which is the
                # lexical half of `_ws_path` written in a second dialect: the day a rule is added to the
                # chokepoint (the absolute-path refusal was one, on 2026-09-13), a tar would be the one
                # input that arrives from outside this process and does not get it.
                try:
                    self._ws_path(m.name)
                except SandboxError as e:
                    raise SandboxError(f"unsafe path in snapshot: {m.name!r} ({e})") from e
                if not (m.isreg() or m.isdir()):
                    raise SandboxError(f"unsafe member type in snapshot (only files/dirs): {m.name!r}")
                resolved = os.path.realpath(os.path.join(base, m.name))
                if resolved != base and not resolved.startswith(base + os.sep):
                    raise SandboxError(f"snapshot member escapes the workspace: {m.name!r}")
            # Members vetted (regular files and directories, no escape), then written BY DESCRIPTOR,
            # not with `extractall`: it opens every member by path, and a box running beside this call
            # could turn a member's parent into a symlink between the vetting above and the write, which
            # would put the member on a HOST path. `_restore_host` applies `filter="data"`'s rules itself,
            # on every Python version.
            try:
                self._restore_host(tf, members)
            except PermissionError:
                if not self._shared:
                    raise
                # A DIRECTORY THE BOX USER CLOSED TO US is in the way: the helper, as that user,
                # extracts the same vetted members with the same rules applied, and `-o` so no ownership
                # is taken from the archive.
                self._restore_by_helper(tf, members)
        if self._shared:
            # WHAT WAS RESTORED WITH THE ARCHIVE'S MODES gets the box user's entry back: the WHOLE
            # tree, by descriptor, for the same reason the extract is.
            try:
                _acl_grant_tree(base, self._user_host_uid, os.getuid())
            except OSError as e:
                raise SandboxError(f"restore: sharing the restored files with the box user failed: {e}") from e
        # SAID AFTER THE RESTORE SUCCEEDED, and not raised: a pure-Python package in `.deps` runs on any
        # image, so a refusal would block a restore that works. What the reader needs is to have been
        # told, before the first `import` fails somewhere else.
        if origin_note is not None:
            warnings.warn(origin_note, RuntimeWarning, stacklevel=2)

    def _restore_host(self, tf: "object", members: "list") -> None:
        """Write vetted ``members`` (regular files and directories only) under the workspace, every
        path reached by descriptor from the workspace's own (see `_descend_dirs`), with the rules of
        ``tarfile``'s ``filter="data"``, tightened in one place: a file keeps ``mode & 0o700`` (owner
        bits only, because a mode out of an archive carries the source workspace's ACL mask in its
        group bits and the ACL itself does not travel), loses its execute bits when its
        owner had none, and is always readable and writable by its owner; a directory's mode is not
        taken from the archive; mtimes are; ownership never is. Directories get their mtime last,
        deepest first, so writing into one does not undo it. A colliding file is overwritten."""
        root = self._ws_fd()
        dirs: "list[tuple[list[str], float]]" = []
        try:
            for m in members:
                parts = [p for p in m.name.split("/") if p and p != "."]
                if not parts:
                    continue
                fd = self._descend_dirs(root, parts[:-1], create=True)
                try:
                    if m.isdir():
                        try:
                            os.mkdir(parts[-1], dir_fd=fd)
                        except FileExistsError:
                            pass
                        os.close(self._descend_dirs(fd, parts[-1:], create=False))  # a real directory
                        dirs.append((parts, m.mtime))
                        continue
                    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                    try:
                        out = os.open(parts[-1], flags, 0o600, dir_fd=fd)
                    except PermissionError as e:
                        # ⛔ RE-RAISED ONLY WHERE SOMETHING UPSTREAM ACTS ON IT. The caller catches
                        # `PermissionError` to route a SHARED session to the helper box, which extracts
                        # the same vetted members as the box user, so that path must still see the raw
                        # error. With no box user to ask there is nothing upstream to do with it and
                        # `raise` handed the caller a bare `[Errno 13] Permission denied` with no
                        # subject at all - worse than the wrong-subject message found
                        # on `read_file`, because there was no message. The full path is passed, so a
                        # target file the archive is overwriting that the box left at mode 0 is named as
                        # a FILE rather than as "a directory on that path".
                        if self._shared:
                            raise
                        raise _path_refusal(
                            "restore", m.name, e, os.path.join(self._ws, *parts), writing=True
                        ) from e
                    except OSError as e:
                        raise _path_refusal(
                            "restore", m.name, e, os.path.join(self._ws, *parts), writing=True
                        ) from e
                    try:
                        if not stat.S_ISREG(os.fstat(out).st_mode):
                            raise SandboxError(f"refusing to restore {m.name!r}: not a regular file in the workspace")
                        data = tf.extractfile(m)  # type: ignore[attr-defined]
                        while data is not None:
                            chunk = data.read(1 << 20)
                            if not chunk:
                                break
                            # EVERY BYTE, OR AN ERROR. `os.write` is one `write(2)` and may write
                            # fewer bytes than it was given (a filling disk is where this shows), and
                            # the loop above would then read the NEXT chunk and leave the file
                            # silently short - with `restore` reporting success. The buffered file
                            # object this replaced looped for the same reason.
                            view = memoryview(chunk)
                            while view:
                                view = view[os.write(out, view):]
                        # OWNER BITS ONLY. The mode in the archive is the mode the file had, and on
                        # a workspace shared with a box account that mode carries the ACL's mask in
                        # its group bits: granting the account rewrites `mask::`, which IS the group
                        # mode, so a 0600 file reads 0660 while the ACL keeps `group::---`. The ACL
                        # does not travel in a tar, so restoring that mode turned the mask back into
                        # REAL group access - measured end to end, 0600 in, 0640 out, `group::r--`
                        # on the restored copy. The session re-grants what the box needs through the
                        # ACL, so the restore does not need to carry group or other bits at all.
                        mode = m.mode & 0o700
                        if not mode & 0o100:
                            mode &= ~0o111
                        # BEST EFFORT, AS `extractall` AT ERRORLEVEL 1 WAS. The bytes are the
                        # restore; a mode or an mtime this process may not set on a file it did not
                        # create (an existing target owned by the box user) is not a reason to fail a
                        # call that has already written every member before it.
                        #
                        # `ValueError`/`OverflowError` BESIDE `OSError`, because `tarfile` reads a GNU
                        # base-256 mtime as an arbitrary-precision int: a member carrying `1 << 70`
                        # made `os.utime` raise `OverflowError` (measured), which is not an `OSError`,
                        # so it escaped this handler and left `restore` half-done with an exception
                        # the caller reads as internal.
                        try:
                            os.fchmod(out, mode | 0o600)
                            os.utime(out, (m.mtime, m.mtime))
                        except (OSError, ValueError, OverflowError):
                            pass
                    finally:
                        os.close(out)
                finally:
                    if fd != root:
                        os.close(fd)
            for parts, mtime in sorted(dirs, key=lambda d: -len(d[0])):
                # Same best effort, same reason: `extractall` ignored a failure here, and a directory
                # a concurrent box removed between the write and this pass is not a failed restore.
                try:
                    fd = self._descend_dirs(root, parts, create=False)
                except (OSError, SandboxError):
                    continue
                try:
                    os.utime(fd, (mtime, mtime))
                except (OSError, ValueError, OverflowError):
                    pass  # a crafted mtime: see the member loop above
                finally:
                    os.close(fd)
        finally:
            os.close(root)

    def _open_in_workspace(self, path: str, *, write: bool) -> "int | None":
        """A descriptor on ``path`` if it lies inside the workspace, opened through `_descend_dirs` and
        ``O_NOFOLLOW`` so no symlink the box planted on the way is followed; None when it lies outside,
        where the path is the caller's own and is opened by it as before.

        Inside is decided twice: on the path as written, and on its parent's real location, so a
        caller's own link INTO the workspace is not a way round it. A path that is inside and cannot
        be opened that way is refused with the reason, not opened another way."""
        ws = self._ws.rstrip(os.sep)
        lexical = os.path.abspath(path)
        if lexical.startswith(ws + os.sep):
            rel = os.path.relpath(lexical, ws)
        else:
            try:
                parent = os.path.realpath(os.path.dirname(lexical))
            except OSError:
                return None
            if parent != ws and not parent.startswith(ws + os.sep):
                return None
            rel = os.path.relpath(os.path.join(parent, os.path.basename(lexical)), ws)
        verb = "snapshot to" if write else "restore from"
        self._ws_path(rel)  # the lexical refusals every host-side workspace path gets
        parts = [p for p in rel.split(os.sep) if p and p != "."]
        if not parts:
            raise SandboxError(f"cannot {verb} the workspace directory itself")
        root = self._ws_fd()
        try:
            parent_fd = self._descend_dirs(root, parts[:-1], create=False)
            try:
                flags = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                flags |= (os.O_WRONLY | os.O_CREAT | os.O_TRUNC) if write else os.O_RDONLY
                try:
                    fd = os.open(parts[-1], flags, 0o644, dir_fd=parent_fd)
                except OSError as e:
                    # `writing=write` and not a test on `verb`: the verb here is "snapshot to" or
                    # "restore from", and the fact is the flag three lines up.
                    raise _path_refusal(verb, rel, e, os.path.join(ws, rel), writing=write) from e
            finally:
                if parent_fd != root:
                    os.close(parent_fd)
        finally:
            os.close(root)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise SandboxError(f"cannot {verb} {rel!r}: not a regular file in the workspace")
        if not write:
            os.set_blocking(fd, True)
        return fd

    def _ws_fd(self) -> int:
        """A descriptor on the workspace ROOT, with the same repair every directory under it gets.

        THE PLACE A HOSTILE CELL REACHES FIRST, and the one the first version of this repair missed:
        `os.chmod("/workspace", 0)` is the same primitive as closing a subdirectory, and it came out of
        here as a bare `PermissionError` - because the descent that repairs is HANDED this descriptor
        and never opens it, so `_descend_dirs(base_fd, [])` returns it untouched and the refusal has
        already happened. Found by an adversarial pass of the first fix, reproduced in both bindings.

        Six callers open the root (the diff walk, the snapshot, the one descent, read and write,
        restore, ensure-parents) and they all come through here. `self._ws` is canonical, resolved at
        enter, so pinning its final component `O_NOFOLLOW` names the workspace and nothing else.
        """
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        try:
            return os.open(self._ws, flags)
        except OSError as e:
            if e.errno not in _DENIED_ERRNOS or not _regrant_dir_at(self._ws):
                raise
            _warn_regranted([self._ws])
            try:
                return os.open(self._ws, flags)
            except OSError as e2:
                raise SandboxError(
                    f"the workspace root {self._ws!r} is closed to this process and reopening it after "
                    f"restoring its owner bits still failed, so nothing here can read it: {e2}"
                ) from e2

    def _descend_dirs(self, base_fd: int, parts: "list[str]", *, create: bool) -> int:
        """The directory ``parts`` names under ``base_fd``, opened one component at a time with
        ``O_NOFOLLOW`` relative to the previous one, and created when ``create`` and missing. Returns a
        descriptor the caller closes (``base_fd`` itself for no parts). A symlink or a non-directory on
        the way is refused BY NAME, which is why both the read and the write path descend through here.
        EACCES is raised as it is, for the caller to answer: `_walk` puts the owner bits back and
        descends again, and a shared workspace falls back to the helper box.

        THE ONE DESCENT for everything the host creates in the workspace. It replaces an `lstat` and a
        `mkdir` by path, between which a box running beside the call could swap the component for a
        symlink: the `mkdir` then made a directory wherever the link pointed."""
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        cur = base_fd
        # ONE LINE FOR THE WHOLE DESCENT, not one per component. A box can plant a chain thousands of
        # levels deep and close every one of them, and a warning per level would make the warning
        # itself the denial of service this repair exists to prevent.
        regranted: "list[str]" = []
        try:
            for part in parts:
                try:
                    try:
                        nxt = os.open(part, flags, dir_fd=cur)
                    except FileNotFoundError:
                        if not create:
                            raise
                        try:
                            os.mkdir(part, dir_fd=cur)
                        except FileExistsError:
                            pass  # made by someone else in between: open whatever is there, by the same rules
                        nxt = os.open(part, flags, dir_fd=cur)
                except OSError as e:
                    # THE PARENT, NOT THE MISSING CHILD. With `create` the refusal can come from the
                    # `mkdir`, and then the directory to repair is `cur`: pinning `part` fails with
                    # ENOENT because it does not exist yet, so the first version of this repaired
                    # nothing and `write_file("d/sub/x")` under a closed `d` refused anyway.
                    if e.errno in _DENIED_ERRNOS and (
                        _regrant_dir_at(part, cur, inside=self._ws)
                        or _regrant_own_dir(cur, self._ws)
                    ):
                        # OURS, AND CLOSED TO US FROM INSIDE THE BOX. This is THE descent for every read,
                        # write and listing the host does in the workspace, so one `chmod 0` on a
                        # component used to end all three. The bits are back: open it once more, and only
                        # once, because `_regrant_dir_at` answers True only when the mode actually changed.
                        reopened = -1
                        try:
                            reopened = os.open(part, flags, dir_fd=cur)
                        except OSError:
                            reopened = -1
                        if reopened >= 0:
                            regranted.append(part)
                            if cur != base_fd:
                                os.close(cur)
                            cur = reopened
                            continue
                    # WHICH OF THE TWO IT IS, ASKED RATHER THAN ASSUMED. `O_DIRECTORY|O_NOFOLLOW` on a
                    # symlink answers ENOTDIR on current kernels, not ELOOP (`do_open` checks for a
                    # directory before `may_open` gets to the link), so a symlinked component took the
                    # "not a directory" sentence and the reader lost the one fact that matters: something
                    # in the path points out of the workspace. Both errnos are mapped by LOOKING, with an
                    # `lstat` through the descriptor that was being descended - not by the path, which is
                    # what the refusal is about.
                    # Taken BEFORE the descriptor is closed, because it is the thing being asked about.
                    looked = None
                    if e.errno in (errno.ELOOP, errno.ENOTDIR):
                        try:
                            looked = os.lstat(part, dir_fd=cur)
                        except OSError:
                            looked = None
                    if cur != base_fd:
                        os.close(cur)
                    if e.errno == errno.ELOOP or (looked is not None and stat.S_ISLNK(looked.st_mode)):
                        raise SandboxError(f"path escapes the workspace via a symlinked directory: {part!r}") from e
                    if e.errno == errno.ENOTDIR:
                        raise SandboxError(f"workspace path component is not a directory: {part!r}") from e
                    raise
                if cur != base_fd:
                    os.close(cur)
                cur = nxt
        finally:
            _warn_regranted(regranted)
        return cur

    def _restore_by_helper(self, tf: "object", members: "list") -> None:
        """`_restore_host` through the helper box: the vetted members re-packed with the same mode rules
        into a temporary file (not memory: the archive can be as large as the caller made it), then
        `tar -x -o` as the box user."""
        import tarfile

        with tempfile.TemporaryFile() as packed:
            with tarfile.open(fileobj=packed, mode="w:", format=tarfile.USTAR_FORMAT) as out:
                for m in members:
                    if m.isreg():
                        # OWNER BITS ONLY, the same rule as `_restore_host`: a mode out of a tar
                        # carries the ACL mask of the workspace it came from in its group bits, and
                        # the ACL does not travel. See the note there.
                        mode = m.mode & 0o700
                        m.mode = (mode & ~0o111 if not mode & 0o100 else mode) | 0o600
                    else:
                        m.mode = 0o755
                    out.addfile(m, tf.extractfile(m) if m.isreg() else None)  # type: ignore[attr-defined]
            packed.seek(0)
            argv = self._helper_argv(_HELPER_UNTAR, (), True, 600)
            try:
                r = subprocess.run(argv, stdin=packed, capture_output=True, timeout=630)  # noqa: S603
            except (OSError, subprocess.SubprocessError) as e:
                raise SandboxError(f"the workspace helper box did not run: {e}") from e
        if r.returncode in (125, 126, 127):
            raise self._helper_failed(r.returncode, r.stderr)
        if r.returncode != 0:
            said = r.stderr.decode(errors="replace").strip()[-400:]
            raise SandboxError(f"restore: the box user could not extract: {said}")

    # -- setup (the only network window) -------------------------------------------------------------

    def _run_setup(self, cmd: str) -> None:
        # DECISION (later pass-ratified C): the network is ON only here, in a SEPARATE setup box that
        # dies at the end. It installs into <workspace>/.deps; every run_code box is network-off.
        install = f"pip install --target {_WORKSPACE}/{_DEPS_DIR} --no-cache-dir --disable-pip-version-check"
        # If the caller gave a bare `pip install X`, route it to the deps dir; else run as-is (net-on).
        shell_cmd = cmd
        if cmd.strip().startswith("pip install "):
            shell_cmd = install + " " + cmd.strip()[len("pip install ") :]
        r = self._spawn(["sh", "-c", shell_cmd], network=True, timeout_s=max(self.timeout_s, 120), is_setup=True)
        if not r.success:
            raise SandboxError(f"setup failed (exit {r.exit_code}): {(r.stderr or r.stdout).strip()[:400]}")
        # PRECOMPILE HERE, because this is the last moment `.deps` is writable.
        #
        # `deps_readonly` defaults to True, so every run_code box mounts `.deps` read-only and CPython
        # cannot write a `__pycache__` into it. It tolerates that silently and recompiles on every
        # import instead, which is correct and is not free. Measured on `requests`, seven calls each:
        #
        #   setup leaves .pyc behind (pip's default)        250 ms/call writable, 252 read-only
        #   setup leaves none (`pip install --no-compile`)  250 ms/call writable, 290 read-only
        #
        # so the read-only default would cost +40 ms on EVERY call of a session whose setup did not
        # compile, for as long as that session lives. One `compileall` in this box removes it: the same
        # case comes back to 250. It is a no-op when the bytecode is already there, which is pip's
        # default, and a full session measured 1976 ms with it against 2018 without, the same number
        # twice.
        #
        # `|| true` because bytecode is an optimisation: a file that will not compile must not fail an
        # install that succeeded. The user's command runs first and separately, so it keeps the exit code.
        if self.deps_readonly and os.path.isdir(os.path.join(self._ws, _DEPS_DIR)):
            self._spawn(["sh", "-c", f"python3 -m compileall -q {_WORKSPACE}/{_DEPS_DIR} || true"],
                        network=False, timeout_s=max(self.timeout_s, 120), is_setup=True)

    # -- files diff (created/modified; excludes .deps) -----------------------------------------------

    def _snapshot(self) -> dict[str, tuple[int, int]]:
        return self._walk(self._ws)  # _ws is canonical (set at enter)

    def _walk(self, root: str) -> dict[str, tuple[int, int]]:
        """Map WORKSPACE-relative path -> (mtime_ns, size), skipping .deps, our own files, and symlinks.
        `root` is where to walk (the workspace, or a subdir for `list_files(subdir)`); paths are ALWAYS
        made relative to the workspace root so `list_files("sub")` returns `sub/a.txt`, composable with
        `read_file` (that was a regression when `root` doubled as the base). One lstat per entry: S_ISREG
        excludes non-regular files AND symlinks in a single syscall (a symlink's lstat mode is never
        S_ISREG) - no extra isfile()/islink() stats.

        BY DESCRIPTOR, from the workspace's own fd down: each directory is opened `O_NOFOLLOW` relative
        to the one it was listed from, and listed through that descriptor. `os.walk` re-resolved every
        path, so a box running beside this call could turn a directory into a symlink after it was
        listed and have the next listing read a HOST directory, whose names and sizes then came back
        in `result.files`.

        A DIRECTORY THIS PROCESS CANNOT READ is collected, not skipped: with a non-root `user=` the box
        user can close one to us (`mkdtemp`'s 0700), and its files would be missing from `result.files`
        and `list_files` with nothing to say so. One helper box lists every such subtree.

        ONE DESCRIPTOR PER DEPTH LEVEL, not one per entry. The first version of this opened every
        subdirectory as it listed the parent and held them all until each was visited, so the count
        grew with the WIDTH of the tree: a `node_modules` of some 1500 packages needs 1500 descriptors
        at once, and the usual soft limit is 1024. Past it the opens fail, and with the resource errors
        swallowed as churn those subtrees were missing from `result.files` and `list_files` with
        nothing said - the exact silence this function exists to remove. A name is pushed and opened
        when it is POPPED, so only the ancestors of the current directory are held.

        AND A RESOURCE ERROR IS NOT CHURN. Only the errors that mean "it is not there any more, or it
        is not a directory" are ignored (`ENOENT`, `ENOTDIR`, `ELOOP`); running out of descriptors,
        out of memory or off a failing disk is raised, because a listing that silently loses a subtree
        is worse than one that says it could not be made."""
        out: dict[str, tuple[int, int]] = {}
        # A DENIAL IS NOT GATED ON `user=` ANY MORE. It used to be: the recovery below (a helper box
        # over the blind subtree) only answers for a SHARED workspace, so every other session let the
        # EACCES fall through to `raise` - and a box could end a session with one `chmod`. Now the
        # mode is put back when the directory is ours, which is every non-`user=` session, and the
        # helper box stays the fallback for the directories that are not.
        blind: list[str] = []
        regranted: list[str] = []
        top = os.path.relpath(root, os.path.realpath(self._ws))
        top = "" if top == "." else top
        # The workspace root itself: gone means nothing to walk, which is what `os.walk` of a missing
        # root yielded. Anything else (no descriptors, no memory) is this caller's to see.
        try:
            base_fd = self._ws_fd()
        except OSError as e:
            if e.errno in _WALK_GONE:
                return out
            raise
        # Two kinds of frame, so the descriptors held are exactly the current directory's ANCESTORS:
        #   (rel, parent_fd) - a directory to open relative to its parent and list
        #   (None, fd)       - close `fd`, pushed under a directory's children so it runs after the
        #                      last of them (the stack is LIFO)
        stack: "list[tuple[str | None, int]]" = [(top, -1)]
        try:
            while stack:
                rel_dir, parent_fd = stack.pop()
                if rel_dir is None:
                    os.close(parent_fd)
                    continue
                if parent_fd < 0:  # the root of this walk
                    try:
                        fd = self._descend_dirs(
                            base_fd, top.split(os.sep) if top else [], create=False
                        )
                    except PermissionError:
                        # Before this a non-shared session `continue`d here and lost the WHOLE walk in
                        # silence, which is the same defect one step quieter. ⛔ And it does NOT retry
                        # the repair: `_descend_dirs` now repairs and reopens each component itself, so
                        # a refusal that still arrives here is one the repair already failed on - not
                        # ours, or re-closed inside the window - and trying again would be the only
                        # site in this file with two attempts where the rule is exactly one.
                        blind.append(top)
                        continue
                    except (OSError, SandboxError):
                        continue  # nothing there to walk
                else:
                    name = rel_dir.rsplit("/", 1)[-1]
                    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                    try:
                        fd = os.open(name, flags, dir_fd=parent_fd)
                    except OSError as e:
                        if e.errno not in _DENIED_ERRNOS:
                            if e.errno in _WALK_GONE:
                                continue
                            raise
                        fd = -1
                        if _regrant_dir_at(name, parent_fd, inside=self._ws):
                            regranted.append(rel_dir)
                            try:
                                fd = os.open(name, flags, dir_fd=parent_fd)
                            except OSError:
                                fd = -1
                        if fd < 0:
                            blind.append(rel_dir)
                            continue
                keep_open = False
                try:
                    entries = None
                    gone = False
                    for attempt in (0, 1):
                        try:
                            with os.scandir(fd) as it:
                                entries = list(it)
                            break
                        except OSError as e:
                            if e.errno not in _DENIED_ERRNOS:
                                if e.errno not in _WALK_GONE:
                                    raise
                                gone = True
                                break
                            # ONE retry, and only once the mode has changed: this cannot loop.
                            if attempt or not _regrant_own_dir(fd, self._ws):
                                break
                            regranted.append(rel_dir)
                    if entries is None:
                        if not gone:
                            blind.append(rel_dir)  # it opened, and listing it is still refused
                        continue
                    subdirs: "list[str]" = []
                    for entry in entries:
                        rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError as e:
                            if e.errno not in _DENIED_ERRNOS:
                                continue
                            if not _regrant_own_dir(fd, self._ws):
                                blind.append(rel_dir)  # listable, not searchable: ask for it whole
                                break
                            regranted.append(rel_dir)
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                blind.append(rel_dir)
                                break
                        if stat.S_ISDIR(st.st_mode):
                            if entry.name == _DEPS_DIR:
                                continue  # exclude deps from the diff, at any depth
                            subdirs.append(rel)
                        elif stat.S_ISREG(st.st_mode) and not self._is_ours(rel):
                            out[rel] = (st.st_mtime_ns, st.st_size)
                    if subdirs and fd != base_fd:
                        # Children in listing order (as `os.walk` descended), and the close marker
                        # under them: this descriptor is what they are opened relative to.
                        stack.append((None, fd))
                        keep_open = True
                    if subdirs:
                        stack.extend((r, fd) for r in reversed(subdirs))
                finally:
                    if not keep_open and fd != base_fd:
                        os.close(fd)
        finally:
            # Whatever is still pending when an error leaves the loop: the close markers hold the
            # open descriptors, the directory frames hold copies of their parents' (already closed by
            # their own marker, or closed here once).
            for rel_dir, fd in stack:
                if rel_dir is None and fd != base_fd:
                    os.close(fd)
            os.close(base_fd)
        _warn_regranted(regranted)
        if blind and not self._shared:
            # NO HELPER EXISTS FOR THIS SESSION SHAPE, so asking for one spends a box start to get
            # back "the workspace helper is for a non-root session only" - a sentence that blames the
            # helper for what is really "the repair did not work here". Said plainly instead.
            warnings.warn(
                f"result.files / list_files may be missing entries: {blind} is closed to this process "
                f"and its owner bits could not be restored (not ours, or no /proc), and a session "
                f"without `user=` has no box account to read it for us",
                RuntimeWarning,
                stacklevel=3,
            )
            return out
        if blind:
            # ONE helper box for every blind subtree of this walk. Its mtimes are whole seconds, which
            # is all `stat -c %Y` prints; a file is always seen through the same path while its
            # directory keeps its mode, so a before/after pair compares like with like.
            # SAID, NOT RAISED, AND THAT INCLUDES THE HELPER NOT RUNNING AT ALL. The returncode
            # branch below was written for "the box user could not list it"; `_ws_helper` ALSO raises
            # - no kern binary, the argument list too long for the kernel with many blind subtrees,
            # the helper box timing out, `find` missing from the image - and that exception came out
            # of `_diff`, discarding the stdout and stderr of a call that had already run. A listing
            # may be incomplete; it may not destroy the result it describes.
            try:
                r = self._ws_helper(_HELPER_LIST, *[_helper_subtree(b) for b in blind])
            except (SandboxError, OSError) as e:
                warnings.warn(
                    f"result.files / list_files may be missing entries: the helper that lists "
                    f"{blind} did not run ({e})",
                    RuntimeWarning,
                    stacklevel=3,
                )
                return out
            if r.returncode != 0:
                said = r.stderr.decode(errors="replace").strip()[-400:]
                warnings.warn(
                    f"result.files / list_files may be missing entries: the box user could not list "
                    f"{blind} ({said or f'exit {r.returncode}'})",
                    RuntimeWarning,
                    stacklevel=3,
                )
            for rel, mode, size, mtime in _parse_helper_list(r.stdout):
                if not stat.S_ISREG(mode) or _under_deps(rel) or self._is_ours(rel):
                    continue
                out[rel] = (mtime * 1_000_000_000, size)
        return out

    def _diff(self, before: dict[str, tuple[int, int]]) -> list[FileInfo]:
        """What the USER's code created or changed, with our own scratch kept out of it.

        `_walk` already skips what we hold, but that check races the walk itself: it `lstat`s a file
        and only then asks whether the name is ours, and another call on this Sandbox can release in
        between, so a file that WAS ours reads as user state. The window is microseconds and does not
        open at all until the thread count is high (measured clean at 16, leaking at 64), which is the
        kind of race a small concurrency test certifies as absent.

        Re-checked here, where both directions close, because our two invariants are ordered: a name is
        CLAIMED BEFORE the file is written, and UNLINKED BEFORE it is released.

          * claimed at report time  -> ours, still in flight. Excluded.
          * gone at report time     -> unlinked, so it was ours (a user file the workload created is
            still there; that is what makes it worth reporting). Excluded.
          * present and unclaimed   -> the workload's. Reported.

        `lexists`, not `exists`: the box can leave a dangling symlink, and that is its file, not a
        missing one.
        """
        after = self._snapshot()
        files: list[FileInfo] = []
        for rel, (mtime, size) in after.items():
            if rel not in before:
                files.append(FileInfo(path=rel, size=size, change="created"))
            elif before[rel] != (mtime, size):
                files.append(FileInfo(path=rel, size=size, change="modified"))
        return [
            fi
            for fi in files
            if not self._is_ours(fi.path) and self._still_there(os.path.join(self._ws, fi.path))
        ]

    def _still_there(self, full: str) -> bool:
        """`lexists`, except that on a shared workspace a path this process may not even `lstat` is
        THERE: it is in a directory the box user closed to us, which is how `_walk` came to ask the
        helper about it. `lexists` answers False for that, and the file vanished from the diff."""
        try:
            os.lstat(full)
        except PermissionError:
            return self._shared
        except OSError:
            return False
        return True

    # -- the two ways to run code --------------------------------------------------------------------

    # Above this size, pass code via a file in the workspace instead of `-c <code>` on the argv, so a
    # large agent-generated script can't blow ARG_MAX (~2 MB) with a raw OSError. Well under the limit.
    _INLINE_CODE_MAX = 128 * 1024

    # runner binary, inline-eval flag, and cell-file extension per language (node evals with -e, not -c).
    #
    # `bash` runs BASH. It used to run `sh`, and on a Debian image that is `dash`, with bash sitting
    # right there in the image unused. What a caller got was a shell chosen for them, failing on the
    # syntax the name promised: `[[ 1 == 1 ]]` -> `sh: 1: [[: not found`, arrays and process
    # substitution -> `Syntax error: "(" unexpected`, `set -o pipefail` -> `Illegal option`. That is
    # worse than the missing-interpreter case, because nothing was missing: the right binary was
    # present and the wrong one was picked. An LLM writing a shell command writes bash by reflex.
    #
    # `sh` is the honest name for the old behaviour and is now reachable: it is the POSIX shell, it is
    # in EVERY image (alpine has no bash at all), and it is what to ask for when portability matters.
    # An image without bash now answers `exec_failed` naming it, which is the same mechanism that
    # already covers `node`, and the message points at `language="sh"`.
    _LANGS = {
        "python": ("python3", "-c", "py"),
        "bash": ("bash", "-c", "sh"),
        "sh": ("sh", "-c", "sh"),
        "node": ("node", "-e", "js"),
    }

    def _eff_timeout(self, timeout_s: "int | float | None") -> "int | float":
        """Resolve a per-call ``timeout_s`` override against the constructor default. ``None`` inherits
        the session's ``timeout_s``; any override must be a positive number of seconds."""
        if timeout_s is None:
            return self.timeout_s
        if not isinstance(timeout_s, (int, float)) or isinstance(timeout_s, bool) or timeout_s <= 0:
            raise SandboxError("timeout_s must be a positive number of seconds")
        return timeout_s

    def run_code(
        self,
        code: str,
        *,
        language: Literal["python", "bash", "sh", "node"] = "python",
        timeout_s: "int | float | None" = None,
        on_stdout: object = _UNSET,
        on_stderr: object = _UNSET,
    ) -> ExecutionResult:
        """Run a snippet of ``code`` on the workspace in a fresh, network-off box. File state written to
        the workspace persists to the next call; in-memory state does NOT (fresh process each time).
        ``language`` is ``"python"`` (default), ``"bash"``, ``"sh"`` or ``"node"``, and **the image must
        provide the interpreter**: ``"bash"`` runs bash, not the POSIX shell, so an image without it
        (alpine) answers an ``exec_failed`` fault naming it. Ask for ``"sh"`` where portability matters,
        and for ``"bash"`` where the code uses ``[[ ]]``, arrays or ``pipefail``. Large code is written to a workspace file and executed from there (transparent to
        the caller), so an arbitrarily large script works instead of hitting the argv length limit.

        ``timeout_s``, ``on_stdout`` and ``on_stderr`` override the session defaults for THIS call only:
        ``timeout_s=None`` inherits the constructor's deadline, a number sets a per-call one; the stream
        callbacks default to the session's, an explicit ``None`` disables them for this call."""
        self._require_entered()
        spec = self._LANGS.get(language)
        if spec is None:
            raise SandboxError(
                f"unsupported language {language!r} (v1: 'python' | 'bash' | 'sh' | 'node')"
            )
        runner, inline_flag, ext = spec
        # REFUSED HERE, BECAUSE THE ANSWER IS ALREADY KNOWN. `_DEFAULT_IMAGE` is a fact this file
        # holds, not a guess about someone's image: MEASURED on python:3.12-slim, three of the four
        # languages this API advertises run there (python, sh, and bash 5.2) and node does not. So a
        # caller who leaves the image alone and asks for node is told at the moment of the choice,
        # with the remedy, instead of paying a box start (16 ms, measured) to be told the same thing
        # by a fault. A field report listed this as "offered but absent", and being offered was the
        # whole complaint: the API names four languages and the default image runs three.
        #
        # ⛔ ONLY for the default image. For an image the caller NAMED, kern does not know what is in
        # it, and refusing on a guess would be the invented measurement this codebase refuses
        # everywhere else - that case still goes to the box and comes back as `exec_failed`, which
        # now names the remedy too.
        #
        # An ERROR and not a fault: nothing ran, so there is no run to report on, and this is the
        # same shape as the unsupported-language raise a few lines above.
        #
        # The second half of the condition is `_DEFAULT_IMAGE_HAS_NODE`, not a repetition of the
        # image name: the reason for this refusal is what the image CONTAINS. When the default
        # becomes an image that ships node, flipping that flag retires this refusal in one place,
        # instead of leaving it to refuse a path that has started working.
        if language == "node" and self.image == _DEFAULT_IMAGE and not _DEFAULT_IMAGE_HAS_NODE:
            raise SandboxError(
                f"language='node' needs an image that provides node, and this Sandbox is on the "
                f"default {_DEFAULT_IMAGE!r}, which does not (it provides python, sh and bash). "
                f"Name one that does, e.g. Sandbox(image='node:22-slim'), or run the code with "
                f"language='python'."
            )
        eff = self._eff_timeout(timeout_s)
        _CALL_BOX.name = None
        if language == "python":
            return self._transcribe(
                language,
                code,
                self._run_python_cell(code, timeout_s=eff, on_stdout=on_stdout, on_stderr=on_stderr),
            )
        cell = ""
        if len(code.encode()) > self._INLINE_CODE_MAX:
            # Write to a per-call cell file in the workspace and run it by path (no argv-size limit).
            cell = self._claim(f".cell-{uuid.uuid4().hex[:8]}.{ext}")
            self.write_file(cell, code)
            command: list[str] = [runner, f"{_WORKSPACE}/{cell}"]
        else:
            command = [runner, inline_flag, code]
        try:
            return self._transcribe(
                language,
                code,
                self._spawn(
                    command, network=self.network, timeout_s=eff, on_stdout=on_stdout, on_stderr=on_stderr
                ),
            )
        finally:
            # The Python path has always deleted its scratch; this one never did, so every oversized
            # bash/node cell left its own source sitting in the workspace for the rest of the session.
            # `_spawn` has returned by here, so the box that was reading it is gone.
            if cell:
                try:
                    os.unlink(os.path.join(self._ws, cell))
                except OSError:
                    pass
                self._release(cell)

    def _run_python_cell(
        self,
        code: str,
        *,
        timeout_s: "int | float | None" = None,
        on_stdout: object = _UNSET,
        on_stderr: object = _UNSET,
    ) -> ExecutionResult:
        """Run Python through the cell runner so a trailing expression, ``display()`` calls and matplotlib
        figures are captured as rich mime-typed ``result.results`` (Jupyter/E2B-style). stdout/stderr/exit
        are identical to a plain run; result capture is best-effort and never alters them. The cell,
        runner and results files are internal and are removed and hidden from ``result.files``."""
        eff = self._eff_timeout(timeout_s)
        # Prewarmed fast path, taken ONLY where it is observationally identical to the cold one below.
        # The streaming callback is the gate that is easy to get wrong: a prewarmed box answers with one
        # length-prefixed frame after the cell has finished, so there is no chunk to hand a callback as it
        # arrives. Calling it once at the end would look like streaming without being it, so a streaming
        # call takes the cold path and streams for real. A NUL in the code is refused by `_spawn` below,
        # and refusing it there keeps ONE place that decides what a rejected cell looks like.
        # BEFORE the claim, not after: the claim compares the posture the next box would have, so a cache
        # adopted here is already in the key and the boxes warmed without it are retired as stale.
        self._pyc_adopt_if_ready()
        pool = self._pool
        streaming = (self.on_stdout if on_stdout is _UNSET else on_stdout) is not None or (
            self.on_stderr if on_stderr is _UNSET else on_stderr
        ) is not None
        if pool is not None and not streaming and "\0" not in code:
            warm = pool.claim(network=self.network, deadline=eff)  # type: ignore[attr-defined]
            if warm is not None:
                before = self._snapshot() if self.track_files else None
                return warm.run_cell(code, deadline=eff, before=before)
        uid = uuid.uuid4().hex[:8]
        # `.res-` is written by the BOX, not by us, so it has to be claimed here too or it surfaces
        # as a user file the moment the cell creates it.
        cell, resf, runf = (self._claim(f".cell-{uid}.py"), self._claim(f".res-{uid}.json"),
                            self._claim(f".run-{uid}.py"))
        self.write_file(cell, code)
        shim = _PY_RUNNER.replace("__KERN_CELL__", f"{_WORKSPACE}/{cell}").replace(
            "__KERN_RES__", f"{_WORKSPACE}/{resf}"
        )
        self.write_file(runf, shim)
        try:
            result = self._spawn(
                # `-u`: UNBUFFERED, and it is the difference between knowing where a killed cell got
                # to and not knowing. CPython block-buffers stdout when it is a pipe, which it always
                # is here, so a cell that prints and is then SIGKILLed (OOM, timeout) loses whatever
                # sits in that buffer: the caller gets `(no output)` and cannot tell "printed nothing"
                # from "printed, and the kill discarded it". MEASURED on this tree before the flag,
                # python:3.10-alpine, memory_mb=128: `print('X'); bytearray(400<<20)` returned
                # fault=oom, exit=137 and an EMPTY stdout, while the same cell with an explicit
                # flush=True returned 'X'. Making the interpreter unbuffered removes the failure
                # instead of reporting it, and costs one write syscall per print on a path whose
                # floor is already a box start.
                ["python3", "-u", f"{_WORKSPACE}/{runf}"],
                network=self.network,
                timeout_s=eff,
                on_stdout=on_stdout,
                on_stderr=on_stderr,
            )
            try:
                parsed = json.loads(self.read_file(resf, max_bytes=_RESULTS_MAX))
                if isinstance(parsed, list):
                    result.results = [Result(data=r) for r in parsed if isinstance(r, dict)]
            except Exception:
                pass  # missing / too-large / unreadable / bad JSON: results empty, run otherwise intact
            return result
        finally:
            # Unconditional, and this is the load-bearing part. A timeout comes back as a fault rather
            # than an exception, so the happy path hid the hole: it opens when `_spawn` RAISES (an
            # interrupt, a kern that dies mid-call), and then the three names stay claimed for the life
            # of the session. Claimed means hidden, so from that moment a user file with one of those
            # names is invisible in `list_files`/`snapshot`/`files` FOREVER. Measured before this
            # `finally` existed: 10 injected deaths left 30 names claimed and 20 files on disk, and a
            # user file written under a leaked name did not appear in the listing.
            #
            # Unlink FIRST, release AFTER: in the window between, a concurrent call's `_walk` would
            # report a file that is still on disk as freshly created user state.
            for name in (cell, resf, runf):
                try:
                    os.unlink(os.path.join(self._ws, name))
                except OSError:
                    pass
            self._release(cell, resf, runf)

    def _transcribe(self, language: str, code: str, result: "ExecutionResult") -> "ExecutionResult":
        """Record ``result``'s call when transcripts are on and its box is known; return ``result``."""
        box = getattr(_CALL_BOX, "name", None)
        _CALL_BOX.name = None
        if self.transcripts and box:
            _record_transcript(self._kern, box, language, code, result)
        return result

    def run(
        self,
        command: Sequence[str],
        *,
        timeout_s: "int | float | None" = None,
        on_stdout: object = _UNSET,
        on_stderr: object = _UNSET,
    ) -> ExecutionResult:
        """Run an arbitrary ``command`` (an argv LIST, never a shell string) in a fresh box. ``timeout_s``,
        ``on_stdout`` and ``on_stderr`` override the session defaults for this call only (see ``run_code``)."""
        self._require_entered()
        if isinstance(command, str):
            raise SandboxError('run() takes an argv LIST, not a string. Use run(["sh","-c","..."]).')
        if not command:
            raise SandboxError("run() needs a non-empty command")
        _CALL_BOX.name = None
        result = self._spawn(
            command,
            network=self.network,
            timeout_s=self._eff_timeout(timeout_s),
            on_stdout=on_stdout,
            on_stderr=on_stderr,
        )
        import shlex

        return self._transcribe("command", shlex.join(list(command)), result)

    def kernel(self, *, timeout_s: "int | float | None" = None) -> "Kernel":
        """Open a persistent, WARM Python interpreter in a long-lived box (warm-start). Returns a
        :class:`Kernel` context manager whose ``run_code`` executes cells in ONE resident process, so
        in-memory state PERSISTS across cells (a REPL/notebook) and the per-cell cost drops from a full
        interpreter boot (~10 ms) to sub-millisecond::

            with Sandbox() as sbx, sbx.kernel() as k:
                k.run_code("import numpy as np; a = np.arange(1_000_000)")
                k.run_code("a.sum()").results[0].text   # 'a' is still here; ~sub-ms per cell

        Trade-off vs ``run_code``: cells in a kernel share process state and a single box, so it is
        call-fast but not call-isolated (still network-off and resource-capped like any box; a fresh
        session/kernel is clean). A per-cell ``timeout_s`` tears the kernel down, because a running cell
        cannot be interrupted without killing the interpreter."""
        self._require_entered()
        return Kernel(self, self._eff_timeout(timeout_s))

    @classmethod
    def list(cls, labels: "Mapping[str, str] | None" = None) -> "list[SandboxInfo]":  # noqa: A003
        """The sandbox boxes running now (this user's, every process's), optionally only those
        carrying every ``labels`` entry. A ``persist`` sandbox shows as its resident box (``name`` set);
        a one-shot sandbox only while a call, a Kernel or a prewarmed box of it is running."""
        want = dict(labels or {})
        for k, v in want.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise SandboxError("list(labels=...) takes a mapping of str to str")
        kern = _find_kern()
        try:
            out = subprocess.run(  # noqa: S603 - argv list, no shell
                [kern, "ps", "--json"], capture_output=True, text=True, timeout=30
            )
        except (OSError, subprocess.SubprocessError) as e:
            raise SandboxError(f"list: could not run kern ps: {e}") from e
        if out.returncode != 0:
            raise SandboxError(f"list: kern ps failed: {(out.stderr or out.stdout).strip()[:300]}")
        try:
            rows = json.loads(out.stdout or "[]")
        except ValueError as e:
            raise SandboxError(f"list: kern ps --json did not answer JSON: {e}") from e
        found: "list[SandboxInfo]" = []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict) or row.get("status") not in ("running", "paused"):
                continue
            box = row.get("name")
            if not isinstance(box, str) or not box.startswith(_SANDBOX_BOX_PREFIXES):
                continue
            raw = row.get("labels") if isinstance(row.get("labels"), dict) else {}
            mine = {
                str(k): str(v) for k, v in raw.items() if not str(k).startswith(_RESERVED_LABEL_PREFIX)
            }
            if any(mine.get(k) != v for k, v in want.items()):
                continue
            resident = box.startswith(cls._RESIDENT_PREFIX)
            found.append(SandboxInfo(
                box=box,
                name=box[len(cls._RESIDENT_PREFIX):] if resident else None,
                kind="persist" if resident else "call",
                labels=mine,
                pid=_int_or_none(row.get("pid")) or 0,
                started=_int_or_none(row.get("started")) or 0,
            ))
        return found


# Sentinel: the box declared (or streamed) a reply frame larger than the cap. The box is UNTRUSTED and
# controls the length prefix + body, so an uncapped reader would let it stream a multi-GB frame and OOM
# the HOST (the box's own memory cap bounds what it BUILDS, not what the host ACCEPTS). run_code maps this
# to a fault and tears the kernel down. Mirrors the one-shot path's _RESULTS_MAX guard.
_KERNEL_OVERSIZE: object = object()
# Sentinel: the cell's deadline passed before the frame that ends it arrived.
_CELL_TIMEOUT: object = object()
# What a box that the BINDING kills reports as its exit status: SIGKILL, in the shell's 128 + signal
# convention the one-shot path already speaks. A resident kernel used to report -1 for a timeout, on the
# stated ground that its interpreter survives the deadline. MEASURED, it does not: the timeout tears the
# box down and the next call answers "kernel is dead: a prior cell ended it (timeout)". The box died the
# way a one-shot box does, so it says what a one-shot box says.
_KILLED_BY_BINDING_RC = 128 + 9


def _reply_frame_cap(out_cap: int) -> int:
    """The largest frame the host accepts from a driver: both streams, the results, and room for JSON.
    Streamed output frames are far smaller; this bounds the reply that ends a cell."""
    return 2 * int(out_cap) + _RESULTS_MAX + 65536


class _CellOutput:
    """The output a driver streamed for ONE cell, kept up to ``cap`` characters per stream.

    The frames are written inside the box, so their count and size are the workload's choice: past the cap
    nothing more is stored, the cut is recorded, and the frames are still read so the pipe never fills."""

    __slots__ = ("_cap", "_parts", "_n", "truncated")

    def __init__(self, cap: int) -> None:
        self._cap = max(0, int(cap))
        self._parts: "dict[str, list[str]]" = {"o": [], "e": []}
        self._n = {"o": 0, "e": 0}
        self.truncated = False

    def add(self, obj: dict) -> None:
        for key in ("o", "e"):
            if key not in obj:
                continue
            text = obj[key] if isinstance(obj[key], str) else str(obj[key])
            room = self._cap - self._n[key]
            if len(text) > room:
                text = text[: max(room, 0)]
                self.truncated = True
            if text:
                self._parts[key].append(text)
                self._n[key] += len(text)

    @property
    def stdout(self) -> str:
        return "".join(self._parts["o"])

    @property
    def stderr(self) -> str:
        return "".join(self._parts["e"])


# How a driver writes an output frame: `json.dumps({"o": ...})`. Matched on the prefix so the frame that
# ENDS a cell, which can carry a large figure, is decoded once and not twice.
_STREAM_FRAME_PREFIXES = (b'{"o": ', b'{"e": ')


def _next_reply(q: "queue.Queue", deadline_at: float, out: _CellOutput) -> object:
    """Wait for the frame that ends a cell, folding every output frame before it into ``out``.

    Returns the reply's bytes, ``None`` (the box died), ``_KERNEL_OVERSIZE`` or ``_CELL_TIMEOUT``. Output
    that arrived before a death or a timeout stays in ``out``: that is the point of streaming it."""
    while True:
        left = deadline_at - time.monotonic()
        if left <= 0:
            return _CELL_TIMEOUT
        try:
            frame = q.get(timeout=left)
        except queue.Empty:
            return _CELL_TIMEOUT
        if not isinstance(frame, bytes):
            return frame
        if frame.startswith(_STREAM_FRAME_PREFIXES):
            try:
                obj = json.loads(frame.decode("utf-8", "replace"))
            except Exception:
                return frame
            if isinstance(obj, dict) and len(obj) == 1:
                out.add(obj)
                continue
        return frame


class _FrameReader(threading.Thread):
    """Read length-prefixed reply frames (`<n>\\n` + n bytes) from the kernel box stdout and hand each
    complete frame to a queue. A dedicated thread with blocking reads avoids the select()+buffered-IO
    race (data buffered in the BufferedReader is invisible to select on the fd). A short/closed pipe
    enqueues ``None`` so a waiting ``run_code`` learns the box died; a frame past ``cap`` enqueues
    ``_KERNEL_OVERSIZE`` so an untrusted box cannot OOM the host with a huge reply."""

    def __init__(self, out, q: "queue.Queue", cap: int) -> None:
        super().__init__(daemon=True)
        self._out = out
        self._q = q
        self._cap = cap

    def run(self) -> None:
        try:
            while True:
                # readline(cap+32): bound the header scan too, so a box that streams bytes with NO newline
                # can't grow the line buffer unboundedly. A header longer than that fails the int() below.
                line = self._out.readline(self._cap + 32)
                if not line:
                    self._q.put(None)
                    return
                try:
                    n = int(line.strip())
                except ValueError:
                    self._q.put(None)
                    return
                if n < 0 or n > self._cap:
                    self._q.put(_KERNEL_OVERSIZE)
                    return
                buf = bytearray()  # amortized O(1) append: b"" += chunk would be O(n^2) on a big reply
                while len(buf) < n:
                    chunk = self._out.read(n - len(buf))
                    if not chunk:
                        self._q.put(None)
                        return
                    buf += chunk
                self._q.put(bytes(buf))
        except Exception:
            self._q.put(None)


class Kernel:
    """A warm, persistent Python interpreter living in one long-lived box (see :meth:`Sandbox.kernel`).
    Opened as a context manager; ``run_code`` sends a cell over a length-prefixed pipe to the resident
    driver and returns an :class:`ExecutionResult` with captured stdout/stderr, exit code and rich
    ``results``. In-memory state persists across cells; the box stays network-off and resource-capped.
    Closing the context (or a per-cell timeout) tears the box down."""

    # kern's own --timeout reliably kills the in-PID-namespace box; a kernel is long-lived, so give it a
    # large backstop and let __exit__/timeout own the real lifetime.
    _BACKSTOP_S = 24 * 3600

    def __init__(self, sandbox: "Sandbox", timeout_s: int) -> None:
        self._sbx = sandbox
        self._timeout = timeout_s
        self._proc: "subprocess.Popen | None" = None
        self._name = ""
        self._driver = ""
        self._q: "queue.Queue" = queue.Queue()
        self._err: "_CappedReader | None" = None
        self._dead = False
        # WHY THE CAUSE IS KEPT. Every death funnels through `_teardown_result`, which KNOWS what ended
        # the kernel, and the next cell then raised "a prior cell timed out, or the box exited" - two
        # guesses where the answer was in hand (MEASURED: a cell that blew the memory cap produced
        # `fault.type == "oom"`, and the very next cell blamed a timeout). Same class as the diagnosis
        # that declares one of two causes: if it is known, name it.
        self._death: "str | None" = None
        # Read end of kern's KERN_STARTED_FD channel. For a RESIDENT box kern writes it only at box
        # teardown (the box exits), i.e. when a cell kills the kernel - so it is read ONCE, bounded, on
        # death (see `_read_cap_signal`), never while the box is live (that would block).
        self._started_r = -1
        # THE THREAD THAT WILL START THE BOX, kept so a death can be ATTRIBUTED rather than guessed.
        #
        # kern arms `PR_SET_PDEATHSIG(SIGKILL)` on a foreground box so a hard-killed launcher leaves no
        # orphan, and on Linux that signal fires when the creating THREAD dies, not when the process does.
        # So a kernel started inside a short-lived thread is SIGKILLed the moment that thread returns, and
        # the next cell sees an external kill it cannot explain. MEASURED here: a cell run after the
        # spawning thread exited came back `fault = killed` with a message naming three causes, none of
        # them the real one. Before the OOM work of 2026-09-12 the same death was labelled `oom`.
        #
        # Recording the thread makes the diagnosis an OBSERVATION: if it is no longer alive when the box
        # dies, that IS the cause. The one-shot path needs none of this, because a call cannot outlive the
        # thread that is blocked inside it.
        self._spawn_thread = threading.current_thread()

    def __enter__(self) -> "Kernel":
        sbx = self._sbx
        sbx._require_entered()
        uid = uuid.uuid4().hex[:8]
        self._driver = sbx._claim(f".kernel-{uid}.py")
        # The caller's output budget, the one the prewarmed box gets, and no results budget (the frame
        # cap bounds a reply). The output budget used to be a fixed 64 MiB while the host refused any
        # reply over `max_output_bytes`, so under kern-mcp (1 MiB) a cell printing 100 MB was not cut:
        # it KILLED the kernel and its in-memory state with it. Output is streamed now and cut at the
        # same budget on both sides.
        sbx.write_file(self._driver, _kernel_driver(sbx.max_output_bytes, 0))
        self._name = _unique_name()
        argv = sbx._base_argv(
            self._name, network=sbx.network, timeout_s=self._BACKSTOP_S, publish=True
        ) + [
            "--",
            "python3",
            f"{_WORKSPACE}/{self._driver}",
        ]
        child_env = dict(os.environ)
        if not sbx.enforce_limits:
            child_env["KERN_NO_SCOPE"] = "1"
        # Same unforgeable channel as the one-shot path; here it carries the memory-cap enforcement byte
        # we consume only on kernel death (`_read_cap_signal`). The workload never holds the write end.
        started_r, started_w = os.pipe()
        child_env["KERN_STARTED_FD"] = str(started_w)
        try:
            self._proc = subprocess.Popen(  # noqa: S603 - argv list, no shell
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=child_env,
                start_new_session=True,
                pass_fds=(started_w,),
            )
        finally:
            os.close(started_w)  # the parent never writes; the box holds the only write end now
        self._started_r = started_r
        _FrameReader(self._proc.stdout, self._q, _reply_frame_cap(sbx.max_output_bytes)).start()
        # Drain stderr so the box never blocks on a full stderr pipe; the control protocol is on stdout,
        # so stderr only carries kern setup errors / stray driver noise.
        self._err = _CappedReader(self._proc.stderr, sbx.max_output_bytes)
        self._err.start()
        return self

    def get_host(self, port: int) -> str:
        """``"127.0.0.1:<host port>"`` serving ``port`` of this kernel's box (``Sandbox(ports=[...])``)."""
        return _host_of(self._sbx._kern, getattr(self, "_name", ""), port, self._sbx.ports)

    def get_metrics(self, *, interval_s: float = 0.2) -> SandboxMetrics:
        """This kernel's box: CPU (rate over ``interval_s``), memory, tasks, and the workspace disk."""
        sbx = self._sbx
        disk = _workspace_usage(sbx._ws, blind=[])
        return _box_metrics(sbx._kern, getattr(self, "_name", None), interval_s, disk)

    def run_code(self, code: str, *, timeout_s: "int | float | None" = None) -> ExecutionResult:
        """Execute ``code`` in the warm interpreter; in-memory state persists from the previous cell. A
        trailing bare expression, ``display()`` calls and matplotlib figures are captured into
        ``results`` (like the one-shot ``run_code``). ``timeout_s`` overrides the kernel's deadline for
        this cell; exceeding it tears the kernel down and returns a ``timeout`` fault."""
        if self._proc is None:
            raise SandboxError("kernel not started (use `with sbx.kernel() as k:`)")
        if self._dead:
            why = f"a prior cell ended it ({self._death})" if self._death else "it was closed"
            raise SandboxError(
                f"kernel is dead: {why}. Files written to the workspace are still there; names and "
                "imports from the earlier cells are gone. Open a new one with `sbx.kernel()`"
            )
        if "\0" in code:
            raise SandboxError("code must not contain a NUL byte")
        eff = self._sbx._eff_timeout(timeout_s) if timeout_s is not None else self._timeout
        started = time.monotonic()
        payload = code.encode("utf-8")
        out = _CellOutput(self._sbx.max_output_bytes)
        try:
            self._proc.stdin.write(str(len(payload)).encode() + b"\n")
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError):
            return self._death_result(started, out)
        reply = _next_reply(self._q, started + eff, out)
        if reply is _CELL_TIMEOUT:
            return self._teardown_result(
                "timeout", f"cell exceeded {eff}s", started, _KILLED_BY_BINDING_RC, out
            )
        if reply is _KERNEL_OVERSIZE:
            return self._teardown_result(
                "killed",
                f"the kernel sent a frame larger than the {_reply_frame_cap(self._sbx.max_output_bytes)}"
                "-byte cap",
                started, _KILLED_BY_BINDING_RC, out,
            )
        if reply is None:
            return self._death_result(started, out)
        result = self._result_from_reply(reply, started, out)
        if self._sbx.transcripts and getattr(self, "_name", None):
            _record_transcript(self._sbx._kern, self._name, "python", code, result)
        return result

    def _death_result(self, started: float, out: "_CellOutput") -> ExecutionResult:
        """The box went away mid-cell: classify why from what kern wrote, keeping what the cell printed."""
        err = bytes(self._err.buf).decode("utf-8", "replace") if self._err else ""
        wrote, cap_sig, oom_sig, wl_sig = self._read_cap_signal()
        fault, default, rc = self._kernel_death_fault(
            err, cap_sig, oom_sig, wl_sig, wrote, exit_status=self._exit_status()
        )
        if fault is None and wl_sig == 0:
            # The cell ended the interpreter itself (`os._exit(N)`): its exit code, its own output, and
            # no sentence from us in its stderr.
            return self._teardown_result(
                None, "", started, rc, out, death=f"the cell ended the interpreter with exit status {rc}"
            )
        return self._teardown_result(fault, err.strip() or default, started, rc, out)

    def _exit_status(self) -> "int | None":
        """The box process's own exit code once it has gone, or ``None`` while it is still there."""
        p = self._proc
        if p is None:
            return None
        try:
            rc = p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            return None
        return rc if isinstance(rc, int) and rc >= 0 else None

    @property
    def ended(self) -> bool:
        """True once this kernel's interpreter is gone, whatever ended it: a fault, a cell that exited
        the interpreter, or ``__exit__``. Its in-memory state went with it."""
        return self._dead

    def _read_cap_signal(self) -> "tuple[bool, int, int | None, int | None]":
        """kern's teardown bytes for the resident box, read ONCE on kernel death. See
        :func:`_read_teardown_bytes`, which is the one reader of that wire format: kern writes it only at
        the box's teardown (a resident box exits when a cell kills it), so this is called from the death
        paths above and never while the box is live."""
        return _read_teardown_bytes(self._started_r)

    def _kernel_death_fault(
        self, err: str, cap_signal: int = 0, oom_signal: "int | None" = None,
        workload_signal: "int | None" = None, kern_wrote_payload: bool = False,
        exit_status: "int | None" = None,
    ) -> "tuple[str | None, str, int]":
        """Why the resident kernel box died mid-cell, as ``(fault type or None, message, exit code)``.

        The ``run_code`` counterpart of the one-shot :meth:`_classify`: a kernel death has no per-cell exit
        status of its own, so the whole verdict is made here from what kern wrote.

        THE EXIT CODE COMES FROM THE FOURTH BYTE, so the two paths report one event the same way. It used
        to be a flat ``-1`` here while the one-shot path reported 137 for a kill, 159 for a blocked escape
        and 139 for a segfault. `128 + signal` is the shell's convention and the one `_classify` already
        speaks; ``-1`` remains for the cases where no signal is known (an older kern, or a box that exited
        on its own).

        ORDER, and it was measured wrong before: the OOM is asked about FIRST, because kern's sentence is
        `kern:`-prefixed and so was also matching the box-did-not-start heuristic below. A real OOM on a
        resident kernel therefore came back as ``startup_failed``, which :meth:`_teardown_result` RAISES -
        so the flagship path could not produce an ``oom`` fault at all, while an external ``kern stop``
        DID produce one from the ``memory_mb`` inference. Two defects pointing opposite ways.

        ``oom_signal`` is kern's UNFORGEABLE OOM-outcome byte (3rd of KERN_STARTED_FD, 1 = the kernel's
        OOM killer fired against this box's own cgroup) and is the authority; the stderr sentence is the
        fallback for a kern that predates the byte. ``cap_signal`` is the enforcement byte (0 = old kern /
        undetermined, 1 = cap enforced, 2 = requested but NOT enforced): it does NOT decide the type - a
        SIGKILL on a capped box is not evidence of an OOM, whatever the byte says - but a 2 still earns a
        sentence, because "your cap was not in force here" is the one thing the caller cannot find out for
        itself."""
        rc = 128 + int(workload_signal) if workload_signal not in (None, 0) else -1
        if _oom_verdict(oom_signal, err, kern_wrote_payload=kern_wrote_payload):
            return "oom", "the kernel box exceeded its memory cap and was OOM-killed", rc
        # A BLOCKED ESCAPE, BEFORE ANY STDERR HEURISTIC, and this path could not say it at all. MEASURED
        # through the MCP server, which is the path a Cursor or Claude Desktop user actually runs:
        # `ctypes.CDLL(None).mount(...)` in a cell came back `fault=killed`, with a message naming "an
        # external kill (`kern stop`, a signal, or the host running out of memory)". kern's seccomp filter
        # had killed the box for attempting a blocked syscall, and the caller was told somebody stopped
        # it. The one-shot path has always answered this from the exit code (159); a resident kernel has
        # no per-cell exit code, so it needs the fourth byte, which was arriving here unused.
        #
        # BEFORE `_looks_like_startup_failure` for the same reason the one-shot path decides SIGSYS before
        # reading stderr at all: that heuristic matches a pattern the workload can print, so checking it
        # first would let a cell hide a blocked escape behind "the box failed to start".
        #
        # A cell cannot forge it: the signal must have killed the box's PID 1, and the kernel does not
        # deliver an unhandled fatal signal to a pidns init from inside. Measured, a cell calling
        # `os.kill(os.getpid(), SIGSYS)` here exits 0 with no fault.
        if workload_signal == signal.SIGSYS:
            return (
                "escape_blocked",
                "the kernel box was killed by SIGSYS: kern's seccomp filter refused a syscall the code "
                "attempted, which is a blocked escape and not a kill from outside",
                rc,
            )
        # A CRASH IS NOT A SANDBOX FAULT, and this path called it `killed` with that same false sentence
        # about an external kill. MEASURED: `ctypes.string_at(0)` segfaults the interpreter, which IS the
        # box's PID 1, so the box dies - and the one-shot path reports the identical event as
        # `fault=None, exit_code=139`, because the code crashed and the sandbox did nothing. Two paths
        # disagreeing about one event is the defect, and the disagreement costs a loop: an agent reading
        # `killed` retries the sandbox instead of fixing a null dereference. The lost session state is
        # already reported, by the NEXT call raising "kernel is dead".
        if workload_signal in _CRASH_SIGNALS:
            return (
                None,
                f"the code crashed: the cell died on signal {int(workload_signal)} "
                f"({signal.Signals(workload_signal).name}), which took the kernel box with it because the "
                f"interpreter is its PID 1. The sandbox did not act; the next call reopens a kernel",
                rc,
            )
        # AND THE BYTE DECIDES WHETHER THE TEXT IS BELIEVED. kern writes the teardown payload only for a
        # box that existed, so `kern_wrote_payload` is positive proof that this kernel STARTED and a
        # `startup_failed` here could only be a cell printing kern's prefix at column 0 and dying of
        # something else. The one-shot path gets this from `_run_one`, which drops the verdict when the
        # start byte is set; this path had no such guard, so the widened predicate gets it here.
        if not kern_wrote_payload and _looks_like_startup_failure(err):
            return "startup_failed", "the kernel box failed to start", rc
        # NOBODY KILLED IT, AND THAT IS A FACT, SO IT IS DECIDED BEFORE THE INFERENCES BELOW. This test
        # used to sit AFTER the `memory_mb` block, which made it unreachable for every caller that sets a
        # memory cap - including `kern-mcp`, which always does. MEASURED through that server: a cell
        # calling `os._exit(0)`, a deliberate and clean termination, was reported as
        # `killed: an external kill (kern stop, a signal, or the host running out of memory)`, so an
        # agent was told the host had run out of memory when its own code had asked to exit. The
        # ordering was the whole defect: `workload_signal == 0` is kern's fourth byte saying NO SIGNAL
        # ENDED THIS BOX, which is exact, while the branch that preempted it is an inference from the
        # presence of a cap. Same discipline the SIGSYS test above already follows, and for the same
        # stated reason: name the cause that can be named before reaching for the vague ones.
        #
        # AND BEFORE THE THREAD AND CAP BRANCHES TOO, which it was not: on a host without cgroup
        # delegation kern writes `cap_signal == 2`, and that branch answered first, so `os._exit(3)`
        # in a kernel was `killed` with exit -1 and kern's unrelated cgroup warning as its message
        # (reported 6 of 6 on WSL2; Node already decided this first, so the two bindings disagreed).
        if workload_signal == 0:
            if exit_status is not None:
                # NO SIGNAL AND A REAL EXIT STATUS: the cell ended the interpreter itself, `os._exit(N)`
                # being the ordinary way (a `sys.exit` is caught by the driver and never gets here). That is
                # the code's own exit, which the one-shot path reports as `exit_code=N` and no fault; this
                # path called it `killed`, so the same cell was an exit cold and a kill here.
                return None, "", exit_status
            return (
                "killed",
                "the kernel box exited on its own (no signal killed it), so its interpreter is gone: a "
                "crash inside the box, or something in the box ending PID 1",
                rc,
            )
        # THE ONE CAUSE THIS PATH CAN NAME EXACTLY, before the honest-but-vague ones below. kern arms
        # PDEATHSIG on a foreground box, that signal fires on the death of the creating THREAD on Linux,
        # and a kernel started inside a short-lived thread is therefore SIGKILLed when that thread
        # returns. If the thread is gone, this is not one of three possible external kills: it is that
        # one, and the remedy is a thread that outlives the box rather than a retry.
        if not self._spawn_thread.is_alive():
            return (
                "killed",
                "the kernel box was killed because the thread that started it has exited: kern arms "
                "PR_SET_PDEATHSIG on the box, and on Linux that signal fires when the CREATING THREAD "
                "dies, not when the process does. Start the kernel from the main thread, or from a "
                "thread that lives at least as long as the session",
                rc,
            )
        if cap_signal == 2:
            return (
                "killed",
                "the kernel box was killed, and its memory cap was not enforced here (no cgroup "
                "delegation), so no memory limit was in force to attribute it to",
                rc,
            )
        if self._sbx.memory_mb is not None:
            # A BINARY THAT DOES NOT REPORT THE SIGNAL CANNOT HAVE THIS SENTENCE PUT IN ITS MOUTH.
            # MEASURED on the released 0.9.32, which is what `install.sh` serves today: it writes two of
            # the four teardown bytes, so `workload_signal` is None, and a cell that SEGFAULTED and a cell
            # whose syscall the seccomp filter refused both landed here and were told "an external kill",
            # which is false for both. The verdict cannot improve without the byte; the sentence can say
            # so, which is the difference between a bound and a lie. Same discipline as the `oom` verdict:
            # a right verdict with a false sentence is a defect.
            if kern_wrote_payload and workload_signal is None:
                return (
                    "killed",
                    "the kernel box was killed and the kernel reported no OOM against its memory cap. "
                    "THIS kern does not report which signal ended the box (it writes 2 of the 4 teardown "
                    "bytes), so an external kill, a crash in your own code and a syscall the sandbox "
                    "refused are indistinguishable from here: a newer kern separates them, and until "
                    "then read the box's stderr before concluding it was killed from outside",
                    rc,
                )
            return (
                "killed",
                "the kernel box was killed and the kernel reported no OOM against its memory cap: an "
                "external kill (`kern stop`, a signal, or the host running out of memory), not the box "
                "exceeding its own memory",
                rc,
            )
        # `workload_signal is None` only: this kern does not report the byte, so the old vague wording
        # stands rather than a claim it cannot support. The `== 0` case is decided above, before the
        # memory-cap inference that used to shadow it.
        return "killed", "the kernel box exited", rc

    def _result_from_reply(
        self, reply: bytes, started: float, out: "_CellOutput | None" = None
    ) -> ExecutionResult:
        """Turn one kernel reply into an :class:`ExecutionResult`.

        Extracted so the UNTRUSTED-INPUT boundary is one named place that can be driven directly by a
        test: `reply` is JSON written INSIDE the box, by the same code the sandbox exists to contain.
        Every field is therefore attacker-chosen, and the question for each is what a missing or
        wrong-typed value must mean.
        """
        dur = int((time.monotonic() - started) * 1000)
        try:
            obj = json.loads(reply.decode("utf-8", "replace"))
        except Exception:
            return self._teardown_result("killed", "the kernel sent a malformed reply", started, _KILLED_BY_BINDING_RC, out)
        if not isinstance(obj, dict):
            return self._teardown_result("killed", "the kernel sent a non-object reply", started, _KILLED_BY_BINDING_RC, out)
        # `rc` is the ONE field whose absence cannot be defaulted. `success` is
        # `exit_code == 0 and fault is None`, so coercing a missing or non-integer `rc` to 0 - which is
        # what this did - reported a SUCCESSFUL run. Since the JSON comes from the box, a cell could
        # declare its own failed run successful by omitting the field or sending a string. An unusable
        # status is not a status: it is a protocol violation by the in-box runner, which always emits
        # `"rc"`, and it is handled like the malformed replies above.
        #
        # `bool` is excluded explicitly: in Python it subclasses `int`, so a JSON `true` would
        # otherwise be accepted and become exit code 1.
        rc = obj.get("rc")
        if isinstance(rc, bool) or not isinstance(rc, int):
            return self._teardown_result(
                "killed", "the kernel reply carried no usable exit code", started, _KILLED_BY_BINDING_RC, out
            )
        # The REMAINING fields are informational, so a wrong type degrades to an empty value rather
        # than failing the call: coerced so a caller doing `r.stdout.strip()` cannot be crashed by a
        # box that sent a number.
        results = [Result(data=d) for d in obj.get("results", []) if isinstance(d, dict)]
        streamed_o = out.stdout if out is not None else ""
        streamed_e = out.stderr if out is not None else ""
        return ExecutionResult(
            stdout=streamed_o + str(obj.get("stdout", "")),
            stderr=streamed_e + str(obj.get("stderr", "")),
            exit_code=rc,
            duration_ms=dur,
            fault=None,
            files=[],
            # The driver's own cut and the host's: a cell over its budget is told so, as on the cold path.
            truncated=bool(obj.get("trunc") is True) or (out is not None and out.truncated),
            results=results,
        )

    def _teardown_result(
        self, kind: "str | None", msg: str, started: float, exit_code: int = -1,
        out: "_CellOutput | None" = None, death: "str | None" = None,
    ) -> ExecutionResult:
        self._death = death or (kind if kind is not None else "the code crashed")
        self._kill()
        streamed_o = out.stdout if out is not None else ""
        streamed_e = out.stderr if out is not None else ""
        cut = out is not None and out.truncated
        # Same rule as the one-shot path: a box that never STARTED (the kernel failed to boot) raises,
        # it does not return a hollow result. timeout/killed stay as data.
        if kind == "startup_failed":
            raise SandboxError(msg or "the box failed to start")
        # `kind is None` is a real answer here, not a missing one: the code CRASHED and the sandbox did
        # not act, which is what the one-shot path reports for the same event. The message still travels,
        # on stderr, because "your cell segfaulted and took the kernel with it" is worth saying even
        # though it is not a fault.
        if kind is None:
            sep = "\n" if streamed_e and msg and not streamed_e.endswith("\n") else ""
            return ExecutionResult(
                stdout=streamed_o,
                stderr=streamed_e + sep + msg,
                exit_code=exit_code,
                duration_ms=int((time.monotonic() - started) * 1000),
                fault=None,
                files=[],
                truncated=cut,
                results=[],
            )
        # WHAT THE CELL PRINTED BEFORE IT DIED, which is the one thing a caller needs to know where it got
        # to. It used to be "" on every fault here, because the output travelled in the reply that a
        # killed cell never sends.
        return ExecutionResult(
            stdout=streamed_o,
            stderr=streamed_e,
            exit_code=exit_code,
            duration_ms=int((time.monotonic() - started) * 1000),
            fault=SandboxFault(type=kind, message=msg),  # type: ignore[arg-type]
            files=[],
            truncated=cut,
            results=[],
        )

    def _kill(self) -> None:
        self._dead = True
        if self._proc is not None:
            # `kern stop` cgroup-kills the box by name: a CPU-bound cell in its own PID namespace can
            # outlive a plain SIGKILL of kern's supervisor until the (24 h) --timeout backstop, so stop it
            # explicitly first, then SIGKILL the process group. Same discipline as the one-shot _teardown.
            if self._name:
                try:
                    subprocess.run(  # noqa: S603 - argv list, no shell
                        [self._sbx._kern, "rm", "-f", self._name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                    )
                except Exception:
                    pass
            try:
                os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
            except (ProcessLookupError, OSError):
                pass
            try:
                # Blocking on a pidfd, so a box that dies at once is reaped at once instead of on
                # the backoff's next wake-up. A kill path must never raise: swallow everything.
                _wait_for_exit(self._proc, 5)
            except Exception:
                pass

    def __exit__(self, *exc: object) -> None:
        proc = self._proc
        if proc is not None and not self._dead:
            # Graceful: closing stdin makes the driver's _read() return None, so the box exits cleanly.
            try:
                proc.stdin.close()
            except Exception:
                pass
            # Same contract as before: exited in time → done; timed out OR the wait failed → kill.
            try:
                exited = _wait_for_exit(proc, 3)
            except Exception:
                exited = False
            if not exited:
                self._kill()
        elif proc is not None:
            self._kill()
        if self._started_r >= 0:
            try:
                os.close(self._started_r)  # read once on death; closed here on every context exit
            except OSError:
                pass
            self._started_r = -1
        try:
            os.unlink(os.path.join(self._sbx._ws, self._driver))
            self._sbx._release(self._driver)
        except OSError:
            pass


# How long a prewarmed box may sit unclaimed before it is stale. It bounds the ORPHAN window: every warm
# box carries kern's own `--timeout` set to this plus the session deadline it was started for, so a host
# process that dies without running `__exit__` leaves boxes that expire by themselves instead of living
# to a 24 h backstop. The pool refills continuously, so a box is normally claimed within seconds; this is
# the failure bound, not the working lifetime.
_PREWARM_TTL_S = 300

# How long a prewarmed box gets to reach its prompt before the pool gives up on it. Generous on purpose:
# it covers a first-run image pull and an aarch64 board, where a box start is worth several x86 ones. It
# is a background thread's deadline, never a caller's, so a large value costs nothing on any hot path.
_PREWARM_READY_S = 120.0

# Every live prewarmed box in this process, so an interpreter exit that skips `Sandbox.__exit__` (an
# unhandled exception, `sys.exit` inside the `with`) still tears the boxes down. `atexit` is best-effort by
# nature - a SIGKILL runs nothing - which is exactly why the TTL above exists as the mechanical backstop.
_LIVE_WARM: "set[_WarmBox]" = set()
_LIVE_WARM_LOCK = threading.Lock()


def _kill_live_warm_boxes() -> None:
    with _LIVE_WARM_LOCK:
        boxes = list(_LIVE_WARM)
    for b in boxes:
        try:
            b.kill()
        except Exception:
            pass


atexit.register(_kill_live_warm_boxes)


class _WarmBox:
    """One box that is already started and already holds a booted CPython which has run NO user code.

    A cold ``run_code`` pays two costs on the CALLER's clock: starting the box (~4 ms) and booting the
    interpreter inside it (~11 ms). Neither depends on the cell, so neither has to happen while the caller
    waits. This starts them in advance and then serves EXACTLY ONE cell before the box is destroyed.

    The guarantee ``run_code`` documents is therefore unchanged. A cell still gets a private box that has
    executed nothing else, and a virgin interpreter whose only prior action was importing this driver -
    which is precisely what a cold cell gets after its own boot finishes. The one-cell rule is enforced by
    construction: the pool pops a box out of its list before handing it over and never puts one back, and
    :meth:`run_cell` refuses a second call.

    **One observable DOES differ, stated because "identical" was too broad a word for it.** The
    interpreter is older than the call. A cell that reads its own start time out of ``/proc/self/stat``
    sees ~0 s cold and up to ``_PREWARM_TTL_S`` warm (measured: 0.0 s against 3.1 s). Nothing the SDK
    reports changes, and no boundary moves - the box's mounts, capabilities, network posture, memory
    cgroup and one-cell lifetime are the same either way - but code that times itself from process start,
    or asserts it is the first thing its interpreter ever did, can tell. That is why the claim in the
    tests is the specific one: same stdout, exit status, results, file diff, truncation, faults and
    posture, not "indistinguishable".
    """

    __slots__ = (
        "_sbx", "_proc", "_name", "_q", "_err", "_started_r", "key", "_budget", "_born", "_spent",
        "_sweeper", "_rc",
    )

    def __init__(
        self, sbx: "Sandbox", key: str, budget: int, sweeper: "Callable[[_WarmBox], None] | None" = None
    ) -> None:
        self._sbx = sbx
        self.key = key
        self._budget = budget
        self._sweeper = sweeper
        self._proc: "subprocess.Popen | None" = None
        self._name = ""
        self._q: "queue.Queue" = queue.Queue()
        self._err: "_CappedReader | None" = None
        self._started_r = -1
        self._born = time.monotonic()
        self._spent = False
        # The box process's real wait status, captured at the kill. Kept as a field because `sweep()`
        # drops `_proc` on the WORKER thread while the caller is still assembling its result, so reading
        # the status off the Popen object at that point is a race.
        self._rc: "int | None" = None

    # -- lifecycle -----------------------------------------------------------------------------------

    def start(self) -> bool:
        """Bring the box up. Returns False on any failure: a pool that cannot prewarm must degrade to the
        cold path silently, never raise into a caller who did not ask for prewarming."""
        sbx = self._sbx
        self._name = _unique_name()
        # The driver goes in ARGV, not into a workspace file. A pooled box is started BEFORE the cell that
        # will use it, so a driver FILE would sit in the box-writable workspace across the whole inter-call
        # gap, and any cell could rewrite it to hijack the next prewarmed box. In argv the source is fixed
        # at exec time and never exists as a path the sandbox can reach. (`-S`: skip site, like Kernel.)
        driver = _kernel_driver(sbx.max_output_bytes, _RESULTS_MAX, hello=True)
        argv = sbx._base_argv(
            self._name, network=sbx.network, timeout_s=_PREWARM_TTL_S + self._budget
        ) + ["--", "python3", "-c", driver]
        child_env = dict(os.environ)
        if not sbx.enforce_limits:
            child_env["KERN_NO_SCOPE"] = "1"
        started_r, started_w = os.pipe()
        child_env["KERN_STARTED_FD"] = str(started_w)
        try:
            try:
                self._proc = subprocess.Popen(  # noqa: S603 - argv list, no shell
                    argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=child_env,
                    start_new_session=True,
                    pass_fds=(started_w,),
                )
            finally:
                os.close(started_w)
        except Exception:
            try:
                os.close(started_r)
            except OSError:
                pass
            return False
        self._started_r = started_r
        # The frame cap has to admit a reply the driver considers legal, or a cell that legitimately
        # truncates at `max_output_bytes` would come back as an oversize FAULT instead. Two capped streams
        # plus the results budget plus JSON overhead is the largest well-formed reply, so that is the cap.
        frame_cap = 2 * self._sbx.max_output_bytes + _RESULTS_MAX + 65536
        _FrameReader(self._proc.stdout, self._q, frame_cap).start()
        self._err = _CappedReader(self._proc.stderr, self._sbx.max_output_bytes)
        self._err.start()
        with _LIVE_WARM_LOCK:
            _LIVE_WARM.add(self)
        return True

    def wait_ready(self, timeout_s: float) -> bool:
        """Block until the driver says it is at the prompt. This is what makes the box PREWARMED rather
        than merely SPAWNED: without it the pool publishes boxes that are still building, and the caller
        pays the rest of the start itself.

        A box that fails to signal in time is not usable and is not kept: the pool must not hold a slot
        for something that never came up, or one bad start would suppress prewarming for the session."""
        try:
            frame = self._q.get(timeout=timeout_s)
        except queue.Empty:
            return False
        if not isinstance(frame, bytes):
            return False  # the box died, or the driver's first frame was already oversize
        try:
            obj = json.loads(frame.decode("utf-8", "replace"))
        except Exception:
            return False
        return isinstance(obj, dict) and obj.get("hello") == 1

    def usable_for(self, key: str, deadline: int) -> bool:
        """Whether this box may serve a call. Every term is a correctness gate, not an optimization:

        - ``key``: the EXACT argv the call would otherwise produce. This is what stops a box prewarmed
          with one posture from serving a call that asked for another - most importantly a network-on box
          answering a network-off call, which would be a real breach rather than a slow path.
        - ``deadline``: kern's timeout on this box was fixed at start. A cell allowed to run longer than
          the box's remaining budget could be killed by that backstop mid-run and reported as ``killed``,
          so a call with a longer deadline takes the cold path instead.
        - age: past the TTL the box is close enough to its own backstop that the same race opens.
        """
        return (
            not self._spent
            and self._proc is not None
            and self.key == key
            and deadline <= self._budget
            and (time.monotonic() - self._born) < _PREWARM_TTL_S
        )

    # -- the one cell --------------------------------------------------------------------------------

    def run_cell(self, code: str, *, deadline: int, before: "dict[str, tuple[int, int]] | None") -> ExecutionResult:
        """Run ``code`` in this box, then destroy it. Callable once; a second call raises rather than
        quietly reusing a box that has already executed user code."""
        if self._spent:
            raise SandboxError("a prewarmed box serves exactly one cell")
        self._spent = True
        _CALL_BOX.name = self._name
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise SandboxError("prewarmed box was never started")
        started = time.monotonic()
        payload = code.encode("utf-8")
        out = _CellOutput(self._sbx.max_output_bytes)
        try:
            proc.stdin.write(str(len(payload)).encode() + b"\n")
            proc.stdin.write(payload)
            proc.stdin.flush()
        except (BrokenPipeError, OSError):
            return self._fault_result("died", started, before, out=out)
        reply = _next_reply(self._q, started + deadline, out)
        if reply is _CELL_TIMEOUT:
            return self._fault_result("timeout", started, before, f"code exceeded {deadline}s", out=out)
        # Every branch below that rejects the reply produces the same shape, so it is written once. The
        # repetition was five copies of an eight-line call differing only in a string, which is the
        # form where one copy quietly drifts from the others.
        def rejected(message: str, *, truncated: bool = False) -> ExecutionResult:
            return self._result(
                out.stdout, out.stderr, self._exit_code(), started, before,
                truncated=truncated or out.truncated,
                fault=SandboxFault(type="killed", message=message),
            )

        if reply is _KERNEL_OVERSIZE:
            self.retire()
            return rejected(
                f"the box sent a reply larger than the {self._sbx.max_output_bytes}-byte output cap "
                "allows even after truncation",
                truncated=True,
            )
        if reply is None:
            return self._fault_result("died", started, before, out=out)
        self.retire()
        try:
            obj = json.loads(bytes(reply).decode("utf-8", "replace"))  # type: ignore[arg-type]
        except Exception:
            obj = None
        if not isinstance(obj, dict):
            return rejected("the box sent a malformed reply")
        # Same rule as `Kernel._result_from_reply`: `rc` is the one field whose absence cannot be
        # defaulted, because defaulting it to 0 would let a cell declare its own failed run successful.
        rc = obj.get("rc")
        if isinstance(rc, bool) or not isinstance(rc, int):
            return rejected("the box reply carried no usable exit code")
        results = [Result(data=d) for d in obj.get("results", []) if isinstance(d, dict)]
        return self._result(
            out.stdout + str(obj.get("stdout", "")),
            out.stderr + str(obj.get("stderr", "")),
            rc,
            started,
            before,
            truncated=bool(obj.get("trunc", False)) or out.truncated,
            results=results,
        )

    def _fault_result(
        self,
        kind: str,
        started: float,
        before: "dict[str, tuple[int, int]] | None",
        msg: str = "",
        *,
        out: "_CellOutput | None" = None,
    ) -> ExecutionResult:
        """A box that died or overran. The stderr text and kern's unforgeable cap byte are read BEFORE the
        kill, then classified exactly as the persistent kernel's death path does, so a prewarmed OOM is
        reported as ``oom`` and not as a bare ``killed``. What the cell streamed before it went is kept:
        the cold path returns it too, and a fast path that dropped it would be a different contract."""
        out = out if out is not None else _CellOutput(0)
        err = bytes(self._err.buf).decode("utf-8", "replace") if self._err else ""
        if kind == "timeout":
            self.retire()
            return self._result(
                out.stdout, out.stderr, self._exit_code(), started, before, truncated=out.truncated,
                fault=SandboxFault(type="timeout", message=msg or "the code exceeded its deadline"),
            )
        kern_wrote, cap_signal, oom_signal, workload_signal = self._read_cap_signal()
        self.retire()
        # Same order, and for the same measured reason, as `_kernel_death_fault`: kern's OOM sentence
        # carries the `kern:` prefix that `_looks_like_startup_failure` matches on, so asking about the
        # start SECOND is what keeps a pool box's OOM from being raised as a box that never came up. The
        # unforgeable byte is preferred over the sentence here too.
        if _oom_verdict(oom_signal, err, kern_wrote_payload=kern_wrote):
            fault, default = "oom", "the box exceeded its memory cap and was OOM-killed"
        elif not kern_wrote and _looks_like_startup_failure(err):
            # `not kern_wrote` for the reason `_kernel_death_fault` states: the payload exists only for a
            # box that existed, so with it set this RAISE would be a cell's own line deciding that the
            # box never came up.
            raise SandboxError(err.strip() or "the box failed to start")
        elif kern_wrote and workload_signal == 0:
            # NO SIGNAL: the cell ended the interpreter itself (`os._exit(N)`). The cold path reports that
            # as `exit_code=N` and no fault, and this path said `killed`, so one cell was two outcomes
            # depending on which box served it. MEASURED both ways before this branch: exit 0 cold,
            # `killed` warm.
            return self._result(
                out.stdout, out.stderr, self._exit_code(), started, before, truncated=out.truncated
            )
        elif cap_signal == 2:
            fault, default = (
                "killed",
                "the box was killed, and its memory cap was not enforced here (no cgroup delegation), "
                "so no memory limit was in force to attribute it to",
            )
        elif self._sbx.memory_mb is not None:
            fault, default = (
                "killed",
                "the box was killed and the kernel reported no OOM against its memory cap: an external "
                "kill (`kern stop`, a signal, or the host running out of memory), not the box exceeding "
                "its own memory",
            )
        else:
            fault, default = "killed", "the box exited before the code finished"
        return self._result(
            out.stdout, out.stderr, self._exit_code(), started, before, truncated=out.truncated,
            fault=SandboxFault(type=fault, message=err.strip() or default),  # type: ignore[arg-type]
        )

    def _read_cap_signal(self) -> "tuple[bool, int, int | None, int | None]":
        """kern's teardown bytes, read once on death: whether it wrote them, cap enforcement, the OOM
        outcome and the workload's signal (0 = it exited on its own). The read is shared: see
        :func:`_read_teardown_bytes` for why there is exactly one."""
        return _read_teardown_bytes(self._started_r)

    def _result(
        self,
        stdout: str,
        stderr: str,
        exit_code: int,
        started: float,
        before: "dict[str, tuple[int, int]] | None",
        *,
        truncated: bool = False,
        fault: "SandboxFault | None" = None,
        results: "list[Result] | None" = None,
    ) -> ExecutionResult:
        """Assemble the result with the SAME shape the cold path returns, including the workspace diff.
        `files` is computed here rather than left empty because a fast path that silently stopped
        reporting created files would be a behaviour change disguised as a speed-up."""
        return ExecutionResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            duration_ms=int((time.monotonic() - started) * 1000),
            fault=fault,
            files=self._sbx._diff(before) if before is not None else [],
            truncated=truncated,
            results=results or [],
        )

    def stop_processes(self) -> None:
        """End the box's workload NOW. Fast, idempotent, never raises.

        SIGKILLing the supervisor's process group is enough to end everything inside the box: kern arms
        ``PR_SET_PDEATHSIG(SIGKILL)`` on a foreground box, so the supervisor's death takes box PID 1, and
        PID 1 leaving its PID namespace takes every other process in it.

        MEASURED rather than reasoned: a cell that leaves a background process appending to the workspace
        stops at the exact byte it had reached (134 bytes, still 134 a second later) while the identical
        cell with no kill runs on (131 to 458 over the same second). That positive control is what lets a
        caller diff the workspace the moment this returns - the guarantee the cold path gets by waiting
        for the whole box to exit."""
        with _LIVE_WARM_LOCK:
            _LIVE_WARM.discard(self)
        self._spent = True
        proc = self._proc
        if proc is None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, OSError):
            pass
        try:
            _wait_for_exit(proc, 5)
        except Exception:
            pass  # the process is already signalled; a failed WAIT must not turn a kill into a raise
        if isinstance(proc.returncode, int):
            self._rc = proc.returncode

    def _exit_code(self) -> int:
        """The exit status a FAULT reports. The cold path hands back the box process's real wait status -
        a SIGKILLed box is ``-9`` - so a constant here would make one failure look like two different
        ones depending on which path served it. That is the divergence prewarming must not introduce, and
        the parity suite caught it: cold timeouts reported ``-9`` while warm ones reported ``-1``."""
        rc = self._rc if isinstance(self._rc, int) else -1
        # 128 + N for a signal death, the same shape the cold path now reports. The parity suite
        # caught this twice: cold `-9` against warm `-1`, and then cold `137` against warm `-9`
        # when only the cold path was converted. That is why the conversion is in both places.
        return 128 + (-rc) if rc < 0 else rc

    def sweep(self) -> None:
        """The bookkeeping after the workload is dead: our pipes, the started-fd and the private env
        file. Idempotent, never raises.

        **It deliberately does NOT run `kern stop`, because it is not needed.** `stop_processes` ends
        every process in the box, and kern's registry entry then clears **by itself** within ~300 ms. An
        earlier note here claimed `killpg` alone left the box in `kern ps` "4 runs out of 6", which was
        the instrument and not the system: that check ran immediately after the kill, inside the reaping
        window. Sampling at t+0, t+0.3, t+1 and t+3 shows at most one PRESENT reading at t+0 and none
        after, and a CPU-bound background writer inside the box stops at the byte it had reached.

        A second reason was written here and was WRONG, so it is recorded rather than deleted: that
        `kern stop` does not return once the supervisor is dead. It does, in 2 to 5 ms. The multi-second
        stalls behind that claim were the Node binding's, and they were ours: it called `spawnSync`,
        which blocks the single event loop that Node needs in order to REAP the child just SIGKILLed, so
        the pid was still present from `kern stop`'s point of view and it waited for it, correctly. The
        tell that it was a race and not a hang is that the same call sometimes returned in 5 ms.

        Separating it from :meth:`stop_processes` is still right: the pipes and the env file are not
        needed before the caller's result is correct."""
        proc, self._proc = self._proc, None
        if self._started_r >= 0:
            try:
                os.close(self._started_r)
            except OSError:
                pass
            self._started_r = -1
        if proc is None and not self._name:
            return
        if proc is not None:
            for closer in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if closer is not None:
                        closer.close()
                except Exception:
                    pass  # a pipe whose peer is gone can raise on close; there is nothing to recover
        # The private `--env-file` `_base_argv` wrote for THIS box. `_spawn` removes its own in a
        # `finally`; a prewarmed box has no `_spawn`, so without this every warm box would leave one
        # behind - a file the caller never created, in a workspace they may have asked to persist.
        # `_release` runs after the unlink so `_walk` never reports a file that is still on disk as
        # user state.
        if self._name and self._sbx._env_dir:
            try:
                os.unlink(self._sbx._env_path(self._name))
            except OSError:
                pass
            self._name = ""

    def kill(self) -> None:
        """Destroy the box completely and synchronously. Used from `atexit`, from the pool's close and
        from the start-failure paths, where there is no worker to hand the sweep to."""
        self.stop_processes()
        self.sweep()

    def retire(self) -> None:
        """End the workload on the caller's clock and hand the sweep to the pool's worker. This is the
        hot path: it is what turns a ~16 ms teardown into a ~0.2 ms one without dropping any of it."""
        self.stop_processes()
        sweeper = self._sweeper
        if sweeper is None:
            self.sweep()
            return
        try:
            sweeper(self)
        except Exception:
            self.sweep()  # the pool is gone or refused the order: do it here rather than not at all


class _WarmPool:
    """Keeps up to ``size`` :class:`_WarmBox` instances ready for one :class:`Sandbox`.

    Refilling happens on a daemon thread, so the cost a claim removes from the caller's clock is not
    quietly added back at the end of the call. A claim that finds nothing usable returns ``None`` and the
    caller takes the ordinary cold path: the pool is an accelerator with no authority to change what runs.
    """

    # ONE long-lived worker starts every box, and this is a correctness requirement rather than a
    # tidiness one. A foreground `kern box` arms `PR_SET_PDEATHSIG(SIGKILL)` so a hard-killed launcher
    # takes its box down instead of orphaning it - and on Linux that signal fires when the creating
    # THREAD exits, not when the process does. Starting boxes on throwaway threads therefore killed every
    # box the moment its starter returned (measured: the supervisor reaped with rc=-9 about 80 ms in,
    # exactly as the box reached its prompt). A worker that lives as long as the pool never triggers it,
    # and the guarantee kern is making stays intact: when this process really dies, the worker dies with
    # it and the boxes still go.
    def __init__(self, sbx: "Sandbox", size: int) -> None:
        self._sbx = sbx
        self._size = max(0, int(size))
        self._lock = threading.Lock()
        self._ready: "list[_WarmBox]" = []
        self._starting = 0
        self._closed = False
        # How many boxes this pool has STARTED. Used only to decide whether the final reclaim is
        # worth a subprocess: a pool that never started anything has no scratch to recover.
        self._started_total = 0
        self._orders: "queue.Queue" = queue.Queue()
        self._worker: "threading.Thread | None" = None

    def _key(self, network: bool) -> str:
        """The identity a warm box must match. Built from the REAL argv builder with placeholder values
        for the two fields a warm box legitimately differs in (its unique name, and the kern backstop that
        the TTL governs), so any other option this session adds - a profile, a cap, a deps remount that
        appears mid-session - changes the key automatically instead of needing to be listed here.

        The argv is not the whole posture, which is the second half of this and was a real hole: kern
        reads `KERN_*` variables from ITS OWN environment when it builds the box, so a caller who sets
        `KERN_SECCOMP=denylist` after the pool filled would have been served a box built under the
        previous filter. Measured before it was closed: the key did not move and the stale box was
        handed over. Every `KERN_*` variable is folded in, rather than the handful we can name today,
        because the failure mode is a variable nobody thought to list."""
        # ⭐ ONE SPELLING, SHARED WITH THE RESIDENT FINGERPRINT. This used to build its own string
        # from `_base_argv` plus the `KERN_*` environment, and that is where the resident path TOOK
        # its `KERN_*` fix from - but when the resident path then learned to fold in what a
        # `vcpu:`/`vgpio:` token RESOLVES to, this copy was left behind. MEASURED: with
        # `profiles=["vcpu:agent"]` and the definition changed from `cpus=1, memory="128M"` to
        # `cpus=4, memory="4G"`, this key was the SAME `1d5657772d173be5` both times while the
        # resident fingerprint correctly differed, so the pool would hand over a box built under the
        # old definition. A pool is adoption under another name.
        #
        # ⛔ COMPUTED AT CLAIM TIME AND NOT CACHED, deliberately: the question is "does this warm box
        # match what THIS call would create", and a cached answer would say yes to a box built before
        # a `kern.toml` edit. The cost is one `kern box --show-config` spawn, paid ONLY when a profile
        # is asked for - see the measurement in `_posture_material`.
        return self._sbx._posture_material(network=network, timeout_s=0)

    def claim(self, *, network: bool, deadline: int) -> "_WarmBox | None":
        if self._closed or self._size <= 0:
            return None
        # 🚨 THE POOL STEPS ASIDE WHEN THE POSTURE CANNOT BE KNOWN; it does not fail the call.
        #
        # `_key` raises when a profile's resolution cannot be asked of kern (a probe failure, or a
        # kern too old to print what a `vgpio:` grants). The resident path is right to raise on that
        # - adopting a box whose posture it cannot read is the defect it exists to prevent. The pool
        # is different: it is an OPTIMISATION, and the call it would have served can always start a
        # fresh box, which is built from the live argv and therefore has the right posture by
        # construction. Raising here turned "the pool cannot vouch for a warm box" into "this call
        # fails", which is the wrong failure to choose: no wrong box either way, but only one of the
        # two keeps working. Returning None is the cold path.
        try:
            key = self._key(network)
        except SandboxError:
            return None
        stale: "list[_WarmBox]" = []
        picked: "_WarmBox | None" = None
        with self._lock:
            keep: "list[_WarmBox]" = []
            for b in self._ready:
                if picked is None and b.usable_for(key, deadline):
                    picked = b
                elif (time.monotonic() - b._born) >= _PREWARM_TTL_S or b.key != key:
                    stale.append(b)  # expired, or prewarmed for a posture this session has left behind
                else:
                    keep.append(b)
            self._ready = keep
        for b in stale:  # kill OUTSIDE the lock: `kern stop` is a subprocess, not a memory operation
            b.kill()
        self.refill(network=network, deadline=deadline)
        return picked

    def refill(self, *, network: bool, deadline: int) -> None:
        """Top the pool up in the background. Bounded by ``size`` counting boxes that are ready AND boxes
        currently starting, so a burst of claims cannot spawn an unbounded number of boxes."""
        if self._closed or self._size <= 0:
            return
        with self._lock:
            want = self._size - len(self._ready) - self._starting
            if want <= 0:
                return
            self._starting += want
            # `is_alive()`, not `is None`: the question is whether a worker is RUNNING, and those two
            # answers differ exactly once, in the case that matters. A worker that died leaves a Thread
            # object behind, so `is None` stays false forever, no replacement is ever started, and every
            # later order queues behind nothing. The pool would stop refilling for the rest of the
            # session, silently, with every call falling back to the cold path and no signal that it
            # had. Asking whether it is alive costs nothing and makes that self-healing.
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._serve, daemon=True)
                self._worker.start()
        for _ in range(want):
            self._orders.put(("start", network, deadline))

    def sweep(self, box: "_WarmBox") -> None:
        """Queue a spent box's bookkeeping. Called from `_WarmBox.retire` on the caller's thread, which
        must not wait for a `kern stop`."""
        if self._closed:
            box.sweep()  # no worker will drain the queue any more: do it inline rather than never
            return
        self._orders.put(("sweep", box))

    def _serve(self) -> None:
        """The single starter thread. It outlives every box it creates, which is what keeps kern's
        parent-death signal from firing on a box that is perfectly healthy. It also disposes of spent
        boxes, so a `kern stop` never lands on a caller's clock."""
        while True:
            order = self._orders.get()
            if order is None:  # the close sentinel
                return
            kind = order[0]
            if kind == "sweep":
                try:
                    order[1].sweep()
                except Exception:
                    # A sweep is bookkeeping for a box whose workload is ALREADY dead, so nothing is
                    # leaked by giving up on it; letting it out would kill this thread and stop the
                    # pool refilling for the rest of the session.
                    pass
                continue
            _, network, deadline = order
            try:
                self._start_one(network, deadline)
            except Exception:
                # A start that raises must still release its slot, or the pool would count a box that
                # does not exist forever and stop refilling for the rest of the session.
                with self._lock:
                    self._starting = max(0, self._starting - 1)

    def _start_one(self, network: bool, deadline: int) -> None:
        box = _WarmBox(self._sbx, self._key(network), deadline, sweeper=self.sweep)
        ok = False
        try:
            ok = box.start() and box.wait_ready(_PREWARM_READY_S)
        except Exception:
            ok = False
        with self._lock:
            self._starting -= 1
            if ok:
                self._started_total += 1
            keep = ok and not self._closed
            if keep:
                self._ready.append(box)
        if not keep:
            # Three ways to land here and all of them must destroy the box, not just the first: the
            # start failed, the box came up but never signalled readiness (a started box - killing it
            # is the whole point), or the session closed while it was still building. `kill` is
            # idempotent and safe on a box that never got a process.
            box.kill()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            boxes, self._ready = self._ready, []
            worker = self._worker
            started = self._started_total
        for b in boxes:
            b.kill()
        if worker is not None:
            # Stop the worker only AFTER the boxes are down. It is the thread they are parented to, so
            # letting it exit first would hand their teardown to the parent-death signal - which does
            # work, but leaves `kern stop` unrun and the cgroup kill to a race. Bounded join: a daemon
            # thread must never be able to hold up a caller's `with` block.
            self._orders.put(None)
            worker.join(timeout=5)
        # RECLAIM THE SCRATCH THE KILLS LEFT BEHIND, or a prewarmed session leaks directories into a
        # tmpfs for as long as it runs.
        #
        # MEASURED, and it is the pool that is special rather than kern. A box ends here by SIGKILL of
        # the supervisor's process group, which is what makes `stop_processes` fast and idempotent - and
        # a process killed that way never runs its own teardown, so its scratch directory stays. The
        # cold path does not have this: its box exits normally and removes its own. So prewarming turns
        # what kern treats as the CRASH case into the routine one, and `recover` is the command kern
        # ships for exactly that ("reclaim orphaned scratch of dead boxes"). Measured before the fix:
        # `prewarm=4` plus two calls left SIX directories under `$XDG_RUNTIME_DIR/kern/scratch`, and
        # `kern prune` did not take them - only `gc`/`recover` did - while the same two calls without
        # prewarming left none.
        #
        # ONCE, AT CLOSE, not per box. Reclaiming after every cell would put a subprocess back on the
        # path whose entire purpose is to have none: a prewarmed call is ~0.4 ms here and spawning kern
        # costs several. This bounds the residue to one session instead of forever.
        #
        # It asks KERN rather than deleting paths itself: the scratch layout is kern's, and an SDK that
        # rebuilt `<runtime>/kern/scratch/<name>-<pid>` from its own guesses would be a second copy of
        # a rule only one side owns. Never raises, and bounded: teardown may not fail a caller's `with`
        # block, nor hold it open.
        if started:
            try:
                subprocess.run(  # noqa: S603 - argv list, no shell
                    [self._sbx._kern, "recover"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                )
            except Exception:
                pass


def _unique_name() -> str:
    return "pysbx-" + uuid.uuid4().hex[:12]


_EXEC_FAILED_RE = re.compile(r"^kern: cannot start '([^']+)' in box: ([^\n]*)", re.M)


def _exec_failure_binary(stderr: str) -> "tuple[str, str] | None":
    """The binary kern could not exec, or None.

    A THIRD state, and the reason this exists: kern signals "box started" on its unforgeable fd BEFORE
    it execs the workload, so an `execve` that fails with ENOENT leaves a box that demonstrably started
    and a command that never ran. `_classify` gets that right (kern's own marker is on stderr, so it
    says `startup_failed`) and `_spawn` then ERASES it, because "box started + a kern: marker" is its
    signal that a WORKLOAD forged the marker. For this case that inference is wrong: the workload never
    ran, so it cannot have written anything.

    Matched on kern's own wording rather than on exit 127 alone, because 127 is also what a shell
    returns for `command not found` inside a script the user wrote, which IS the user's failure.

    A workload CAN print this line and exit 127 to be labelled `exec_failed` instead of a plain
    failure. That is accepted: it downgrades nothing security-relevant, because timeout, OOM and
    blocked-escape are decided by EXIT CODE before any stderr is read (see `_classify`).
    """
    m = _EXEC_FAILED_RE.search(stderr)
    return (m.group(1), m.group(2).strip()) if m else None


#: WHY A PATH IN OUR OWN WORKSPACE CAN STILL BE CLOSED TO US, in one spelling for every surface that
#: has to say it. `snapshot` had this right and the single-file refusals did not: it ENUMERATES, and
#: they asserted the first cause as if it were the only one, which named a directory for a mode-0 file
#: and somebody else's account for a file owned by this uid. One constant, so a reader who meets the
#: sentence in a snapshot error and searches for it finds the same words on the read and write paths.
_CLOSED_PATH_CAUSES = (
    "A directory of ours has its owner bits put back and is retried, so this is either not ours (a "
    "`user=` session's box account owns it, and only a helper box running as that account can read "
    "it), or a file the box left at mode 0, or a directory it closed again afterwards"
)

# One row per errno the boundary produces, so the shared prefix is written once and the next one is a
# row rather than a branch.
_PATH_REFUSALS = {
    errno.ELOOP: (
        "a component of that path is a SYMLINK. Host-side reads and writes descend the workspace with "
        "O_NOFOLLOW and never follow one, because a link planted inside the workspace is how a box "
        "reaches a host file it was not given (the kernel reports this as ELOOP). Remove it, or name "
        "the file you meant"
    ),
    errno.ENOTDIR: (
        "a component of that path is not a DIRECTORY - and that includes a SYMLINK where a directory "
        "was expected, which reports this same errno on current kernels: the open is "
        "O_DIRECTORY|O_NOFOLLOW, and the kernel checks for a directory before it would report the "
        "link. So it is either something that is not a directory in the way (a regular file, FIFO, "
        "device, socket) or a link planted inside the workspace that the boundary refused to follow. "
        "`ls -l` on it says which. (A refusal from a path's INTERMEDIATE component distinguishes the "
        "two outright, because the descent there holds the parent descriptor and can look)"
    ),
    errno.ENXIO: (
        "not a regular file: it is a FIFO with no reader. Opening one for writing would block until "
        "the box chose to read, so the open is non-blocking and fails instead"
    ),
}


def _path_refusal(
    verb: str, path: str, e: OSError, full: "str | None" = None, *, writing: bool
) -> "SandboxError":
    """The message for a host-side open that the workspace boundary refused.

    ELOOP here is not a filesystem oddity, it is the boundary doing its job: every component is opened
    O_NOFOLLOW, so a symlink the BOX planted at a path the host is about to read or write fails instead of
    redirecting. Passed through raw it reads `[Errno 40] Too many levels of symbolic link`, which sends a
    reader looking for a broken link chain when what happened is an attempt to reach a host file. Whoever
    reads this (a person, a log, an attacker) should be able to tell the two apart.
    """
    # ASKED RATHER THAN ASSUMED, when the caller can be asked: `O_DIRECTORY|O_NOFOLLOW` on a symlink
    # answers ENOTDIR, so the generic sentence below has to name both possibilities. With the full path
    # in hand the two are distinguishable by LOOKING, which is what `_descend_dirs` does for an
    # intermediate component through its parent descriptor and what the Node binding does here. The
    # `lstat` races a box that is writing, and the only thing at stake is which sentence is printed.
    if full is not None and e.errno == errno.ENOTDIR:
        try:
            looked = os.lstat(full)
        except OSError:
            looked = None
        if looked is not None and stat.S_ISLNK(looked.st_mode):
            return SandboxError(
                f"path escapes the workspace via a symlinked directory: {os.path.basename(full)!r}"
            )
    # EACCES IS NOT IN THE TABLE, because the right sentence depends on whether this was a WRITE. A
    # repaired directory has read and search and NO write, so a refused write is explained by that
    # repair - and a refused read is the opposite case, a directory whose bits could not be restored at
    # all. One sentence for both would be wrong half the time, and the half it got wrong is the one a
    # reader meets first.
    #
    # ⛔ AND IT IS A FACT THE CALLER PASSES, NOT THE VERB PARSED. The first version tested
    # `verb in ("write", "restore")`, which is a membership test on a string built for DISPLAY: the
    # snapshot path's verb is `"snapshot to"` - a write, opened `O_WRONLY|O_CREAT|O_TRUNC` three lines
    # from the call - and it matched neither arm, so a refused write got the READ sentence. A cleanup
    # pass found it in both bindings at once. `writing` is keyword-only and has NO DEFAULT so a new
    # call site cannot forget to decide, which is the part the string could not enforce.
    if e.errno == errno.EACCES:
        # ⛔ THE SUBJECT IS LOOKED AT BEFORE IT IS NAMED, when the caller handed us the full path. Both
        # sentences below are about a DIRECTORY on the path, because that is the shape the repair walk
        # produces - and a mode-0 FILE reaches exactly the same errno. MEASURED 2026-10-16: a file the
        # cell closed with `chmod 0` was refused with "a directory on that path is closed to this
        # process and its owner bits could not be restored - it is not ours (a `user=` session's box
        # account owns it)", on a file owned by uid 1000 reading as uid 1000. Three claims, all false:
        # the subject, the ownership, and the `/proc` hint it ends with. The write arm had the same
        # defect on the same file and was not reported, which is what a shared cause looks like.
        #
        # `snapshot` was already right about this case because it ENUMERATES instead of asserting, so
        # its wording is now one constant both paths read. Here there is more to go on: `lstat` says
        # which of the three it is, and the file's own rule two branches up is that the caller is ASKED
        # rather than assumed when the caller can be asked.
        # ⛔ "IT IS A REGULAR FILE" IS NOT THE QUESTION - "is the FILE what denies us" is. A parent at
        # `0o500` (exactly what the repair leaves) refuses a write while the target file itself is a
        # perfectly writable `0o644`: naming the file there would replace one wrong sentence with
        # another, and this one would quote a mode that contradicts the refusal. So the file is only
        # named when the kernel agrees it is the obstacle, which is one `access(2)` on a path we have
        # already lstat'd as not-a-symlink. It races a box that is writing, and all that is at stake is
        # which sentence gets printed - the same trade the ENOTDIR branch above documents.
        looked_file = None
        if full is not None:
            try:
                st = os.lstat(full)
                if stat.S_ISREG(st.st_mode) and not os.access(
                    full, os.W_OK if writing else os.R_OK
                ):
                    looked_file = st
            except OSError:
                looked_file = None  # it raced us; fall back to the enumeration
        if looked_file is not None:
            mine = looked_file.st_uid == os.getuid()
            why = (
                f"it is a FILE this process cannot "
                f"{'write' if writing else 'read'}, at mode "
                f"{oct(stat.S_IMODE(looked_file.st_mode))} and owned by uid {looked_file.st_uid}"
                f"{' - which is this process' if mine else ''}. kern leaves a mode-0 FILE exactly as "
                f"the box wrote it, because for a file the mode can be the data, and it never re-opens "
                f"what the workload shut: `chmod {'u+w' if writing else 'u+r'}` it "
                # Only when the uid was MEASURED as ours, because on a `user=` session it is the box
                # account's file and a host `chmod` is an EPERM that reads as a second defect.
                f"{'from the host, since it is yours, or ' if mine else ''}from inside the box, or "
                f"name another path"
            )
        elif writing:
            why = (
                "a directory on that path is readable but NOT WRITABLE by this process. That is what a "
                "repair leaves behind: when code in the box closes a workspace directory with "
                "`chmod 0`, kern restores read and search on the ones it owns so the walk can still "
                "report, and deliberately NOT write - the alternative is the host silently re-opening "
                "for writing a directory the workload shut. So the mode you are looking at (`0o500`) "
                "may be kern's and not yours: `chmod u+w` on it from inside the box, or write elsewhere"
            )
        else:
            why = (
                f"a directory on that path is closed to this process and its owner bits could not be "
                f"restored, or there is no `/proc` to reach the pinned descriptor through. "
                f"{_CLOSED_PATH_CAUSES}"
            )
    else:
        why = _PATH_REFUSALS.get(e.errno)
    if why is None:
        return SandboxError(f"cannot {verb} {path!r}: {e}")
    return SandboxError(f"refusing to {verb} {path!r}: {why}")


def _looks_like_startup_failure(stderr: str) -> bool:
    """True iff KERN ITSELF reported an error on this box, rather than the workload failing.

    `_KERN_SPEAKING` at column 0 is the whole test: kern has exactly one error printer and indents every
    continuation line, so a line that starts there is kern's. What it deliberately does NOT try to do is
    decide forgery from the text. A workload can print `error: anything` at column 0, and no list of
    openings ever stopped that; what stops it is the byte kern writes to `KERN_STARTED_FD`, which the
    workload does not hold. Callers pair this predicate with that byte:
    :meth:`Sandbox._run_one` drops a `startup_failed` whenever kern signalled that the box started, and
    the two kernel paths ask the byte first. That is the same discipline as the taxonomy above: the
    unforgeable channel decides, the text only describes.
    """
    # kern's BENIGN lines are subtracted first, and they are the reason this cannot be a bare prefix
    # test: the `--security-profile` banner and `warning:`/`note:` lines carry `kern:` too, so without
    # the skip a workload that merely exits non-zero while one is on stderr (code under
    # `security_profile="untrusted"` that hits a network error) would read as a box that never started.
    #
    # The OOM sentence is skipped for a sharper reason: it is a report about a box that RAN. MEASURED,
    # that is how a real OOM on a resident kernel came back as `startup_failed` and was RAISED instead
    # of returning an `oom` fault.
    for line in stderr.splitlines():
        if line.startswith(_KERN_DIAGNOSTICS) or _kern_reported_oom(line):
            continue
        if line.startswith(_KERN_SPEAKING) or "sandbox setup failed" in line:
            return True
    return False


def _startup_failure_message(stderr: str) -> str:
    """Why the box did not start: kern's stderr with its warning and note lines dropped, capped at 500.

    MEASURED 2026-09-23 with kern inside a container, the shape a Google Colab runtime has: kern wrote a
    `kern: note:` and a ~430-character `kern: warning:` BEFORE `error: sandbox: unprivileged user
    namespaces are unavailable`, which began at character 557. The message used to be the first 500
    characters of stderr, so it showed the warning, which says the box "still runs", and cut the cause
    off. The lines dropped are the ones `code_stderr` drops, by the same prefixes, so the two cannot
    disagree about what counts as a diagnostic. If nothing else is left, the raw stderr still beats an
    empty message.
    """
    kept = "\n".join(l for l in stderr.split("\n") if not l.lstrip().startswith(_KERN_DIAGNOSTICS))
    return (kept.strip() or stderr.strip())[:500]


def run_code(
    code: str, *, language: Literal["python", "bash", "sh", "node"] = "python", **kwargs: object
) -> ExecutionResult:
    """One-shot convenience: run ``code`` in a throwaway session (workspace created and deleted). This is
    literally ``with Sandbox(**kwargs) as s: return s.run_code(code)`` - one tested code path, no state
    persists. For multi-step work (write a file, then read it), use ``Sandbox`` as a context manager."""
    with Sandbox(**kwargs) as s:  # type: ignore[arg-type]
        return s.run_code(code, language=language)


# EVERY BROWSER THIS PROCESS STARTED AND HAS NOT CLOSED, closed when the interpreter exits, as the
# prewarmed boxes above are. MEASURED before: a script that ended without close() left its browser
# running, Chromium and its port with it, and nothing would ever remove it. A browser meant to stay is
# `kern browser` from a shell. This is the orderly exit's, so a profile is written before the
# interpreter is gone; any other end (SIGTERM, SIGKILL, a crash) is kern's ``--close-with`` watcher's.
_LIVE_BROWSERS: "set[Browser]" = set()
_LIVE_BROWSERS_LOCK = threading.Lock()


def _close_live_browsers() -> None:
    """One ``kern browser rm`` for all of them, per kern binary (it stops first those that write a
    profile, so Chromium writes its cookies): one process, not one per browser."""
    with _LIVE_BROWSERS_LOCK:
        live = list(_LIVE_BROWSERS)
        _LIVE_BROWSERS.clear()
    by_kern: "dict[str, list[str]]" = {}
    for b in live:
        b._closed = True
        if b._watcher is not None:
            try:
                b._watcher.kill()
            except Exception:
                pass
        by_kern.setdefault(b._kern, []).append(b.name)
    for kern, names in by_kern.items():
        try:
            subprocess.run([kern, "browser", "rm", *names],  # noqa: S603 - argv list, no shell
                           capture_output=True, timeout=120, check=False)
        except Exception:
            pass


atexit.register(_close_live_browsers)


class Browser:
    """A browser for AI agents, in a kern container: what :func:`browser` returns.

    ``cdp_url`` is the DevTools endpoint on this host's loopback, for Playwright's
    ``chromium.connect_over_cdp(b.cdp_url)``, Puppeteer's ``connect`` or any CDP client; ``ws_url`` the
    browser's DevTools WebSocket; ``desktop_url`` the visible browser's web page (``desktop=True``),
    its password in it, else ``None``. ``close()`` (or leaving a ``with`` block) removes the box.
    """

    def __init__(self, name: str, cdp_url: str, ws_url: str, desktop_url: "str | None",
                 ready_ms: int, kern: str, desktop_https_url: "str | None" = None,
                 profile: "str | None" = None, desktop_view_url: "str | None" = None,
                 desktop_view_https_url: "str | None" = None,
                 desktop_expires: "int | None" = None, profile_readonly: bool = False) -> None:
        self.name = name
        self.cdp_url = cdp_url
        self.ws_url = ws_url
        self.desktop_url = desktop_url
        #: The desktop at https://6080.NAME.kern.localhost, once `kern proxy trust` turned that on.
        self.desktop_https_url = desktop_https_url
        #: The desktop to watch only (it cannot type or click), and its https name.
        self.desktop_view_url = desktop_view_url
        self.desktop_view_https_url = desktop_view_https_url
        #: When the desktop's links stop working (``desktop_ttl_s``), in seconds since the epoch.
        self.desktop_expires = desktop_expires
        #: The kept profile (cookies, logins) it runs with, if any, and whether it only reads a copy.
        self.profile = profile
        self.profile_readonly = profile_readonly
        self.ready_ms = ready_ms
        self._kern = kern
        self._closed = False
        #: On a Mac, the watcher on this host that removes the browser when this process ends.
        self._watcher: "subprocess.Popen[bytes] | None" = None
        with _LIVE_BROWSERS_LOCK:
            _LIVE_BROWSERS.add(self)

    def copy_out(self, path: str, dest: str) -> None:
        """Copy ``path`` from the browser's box to ``dest`` on this host (``kern cp``), as a file of
        this user's. For a download: Playwright's ``download.path()`` names a path inside the box,
        where the browser wrote it, so ``b.copy_out(download.path(), "report.csv")``; a download
        made by hand on the desktop lands in ``/tmp/Downloads``. Raises :class:`SandboxError`."""
        r = subprocess.run(  # noqa: S603 - argv list, no shell
            [self._kern, "cp", f"{self.name}:{path}", dest], capture_output=True, timeout=120, check=False
        )
        if r.returncode != 0:
            raise SandboxError(
                f"copying {path!r} out of browser {self.name!r} failed: "
                + r.stderr.decode("utf-8", "replace").strip()[:1000]
            )

    def close(self) -> None:
        """End and remove the browser (``kern browser rm``), which stops it first when it writes a
        profile, so Chromium writes its cookies. Idempotent."""
        if self._closed:
            return
        self._closed = True
        with _LIVE_BROWSERS_LOCK:
            _LIVE_BROWSERS.discard(self)
        w = self._watcher
        if w is not None:
            try:
                w.kill()
                w.wait(timeout=5)
            except Exception:
                pass
        subprocess.run(  # noqa: S603 - argv list, no shell
            [self._kern, "browser", "rm", self.name], capture_output=True, timeout=120, check=False
        )

    def __enter__(self) -> "Browser":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"Browser(name={self.name!r}, cdp_url={self.cdp_url!r})"


def browser(
    name: "str | None" = None,
    *,
    url: "str | None" = None,
    desktop: bool = False,
    image: "str | None" = None,
    memory_mb: "int | None" = None,
    pids_limit: "int | None" = None,
    network: bool = True,
    egress_allow: "tuple[str, ...] | list[str]" = (),
    size: "str | None" = None,
    profile: "str | None" = None,
    profile_readonly: bool = False,
    ca: "tuple[str, ...] | list[str]" = (),
    desktop_ttl_s: "int | None" = None,
    timeout_s: int = 300,
) -> Browser:
    """Start a browser for an AI agent: Chromium in a kern container, with its own sandbox on, driven
    over the DevTools protocol on this host's loopback (``kern browser``).

    ``desktop=True`` adds a visible browser on a virtual display, shown at ``desktop_url`` behind a
    password made for the box. ``network=False`` gives it no network; ``egress_allow`` limits it to
    those hosts. ``profile`` keeps cookies and logins across browsers (the volume
    ``kern-browser-profile-NAME``; ``close()`` stops the browser first so they are written);
    ``profile_readonly=True`` starts from a copy of it instead, several at once, nothing written back.
    ``desktop_ttl_s`` ends the desktop's links after that many seconds (the browser keeps running);
    ``desktop_view_url`` is the desktop to watch only. ``ca``
    names PEM files of certificate authorities to trust besides Chromium's own (certificates only).
    ``pids_limit`` caps the box's tasks (threads count; kern's default 8192), and reaching it ends the
    browser, which says so in ``kern logs``. ``timeout_s`` bounds the start, an image pull included.

    >>> with kern_sandbox.browser(url="https://example.com") as b:
    ...     pw_browser = playwright.chromium.connect_over_cdp(b.cdp_url)
    """
    kern = _find_kern()
    box = name or "kbrowser-" + os.urandom(6).hex()
    # REMOVED WHEN THIS PROCESS ENDS, however it ends: kern watches it (``--close-with``). The exit
    # handler below runs at an orderly exit only; MEASURED, a SIGTERM (whose default action runs no
    # Python code) left the browser running, 4 of 4.
    #
    # NOT ON A MAC: there kern runs in a Linux VM, and this process's pid names nothing in it. MEASURED:
    # `--close-with <this pid>` was refused there as "no such process", so every browser() failed. A
    # watcher on THIS host does the same job, started once the browser is up (`_watch_from_here`).
    on_mac = sys.platform == "darwin"
    argv = [kern, "browser", box, "--json"]
    if not on_mac:
        argv += ["--close-with", str(os.getpid())]
    if url:
        argv.append(url)
    if desktop:
        argv.append("--desktop")
    if image:
        argv += ["--image", image]
    if memory_mb is not None:
        argv += ["--memory", f"{int(memory_mb)}m"]
    if pids_limit is not None:
        argv += ["--pids-limit", str(int(pids_limit))]
    if not network:
        argv += ["--network", "none"]
    for host in egress_allow:
        argv += ["--egress-allow", host]
    if size:
        argv += ["--size", size]
    if profile:
        argv += ["--profile", profile]
    if profile_readonly:
        argv.append("--profile-readonly")
    if desktop_ttl_s is not None:
        argv += ["--desktop-ttl", str(int(desktop_ttl_s))]
    for f in ca:
        argv += ["--ca", os.path.abspath(f)]
    try:
        r = subprocess.run(  # noqa: S603 - argv list, no shell
            argv, capture_output=True, timeout=timeout_s, check=False
        )
    except subprocess.TimeoutExpired as e:
        subprocess.run([kern, "rm", "-f", box], capture_output=True, timeout=60, check=False)  # noqa: S603
        raise SandboxError(f"kern browser {box!r} did not start within {timeout_s} s") from e
    out = r.stdout.decode("utf-8", "replace").strip().splitlines()
    if r.returncode != 0 or not out:
        err = r.stderr.decode("utf-8", "replace").strip()
        if "unknown command 'browser'" in err:
            # A kern from before `kern browser` (0.63.0): said as what to do, not as kern's words.
            ver = _verify_is_kern(kern).strip()
            raise SandboxError(
                f"browser() needs kern 0.63.0 or later, and {kern} is {ver or 'older'}: "
                "update it with `kern self-update` (or the install line)"
            )
        raise SandboxError(f"kern browser {box!r} failed (exit {r.returncode}): {err[:2000]}")
    try:
        d = json.loads(out[-1])
    except ValueError as e:
        raise SandboxError(f"kern browser {box!r}: unexpected answer {out[-1][:200]!r}") from e
    b = Browser(d["name"], d["cdp"], d["ws"], d.get("desktop"), int(d.get("ready_ms", 0)), kern,
                d.get("desktop_https"), d.get("profile"), d.get("desktop_view"),
                d.get("desktop_view_https"), d.get("desktop_expires"),
                bool(d.get("profile_readonly", False)))
    if on_mac:
        b._watcher = _watch_from_here(kern, b.name)
    return b


# What `--close-with` does inside kern, done from this host: a shell in a session of its own (so a
# SIGTERM or SIGKILL to this process's group does not reach it) that waits for this process to end and
# then removes the browser. `kill -0` twice a second, as macOS has no pidfd; a pid reused before the
# next check only keeps it waiting. Browser.close() ends it first, so it never removes a later browser
# that took the same name.
_WATCH_SCRIPT = 'while kill -0 "$1" 2>/dev/null; do sleep 0.5; done; exec "$2" browser rm "$3"'


def _watch_from_here(kern: str, name: str) -> "subprocess.Popen[bytes] | None":
    try:
        return subprocess.Popen(  # noqa: S603 - argv list; the script is a constant
            ["/bin/sh", "-c", _WATCH_SCRIPT, "kern-browser-watch", str(os.getpid()), kern, name],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True, close_fds=True,
        )
    except OSError:
        return None
