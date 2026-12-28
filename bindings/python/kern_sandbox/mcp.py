"""kern-mcp: a Model Context Protocol (stdio) server that exposes the kern sandbox as a **local**
code-interpreter tool for Claude Desktop, Cursor, Windsurf, Goose, and any MCP client.

It speaks MCP over stdio (newline-delimited JSON-RPC 2.0) and is **dependency-free**: it imports only
the stdlib and this package. One long-lived `Sandbox` session backs the connection, so FILE state
persists across tool calls (a workspace on disk) while each call runs in a fresh, network-off box.

Run it directly:  ``python -m kern_sandbox.mcp``  (or the ``kern-mcp`` console script).

Claude Desktop / Cursor config (``claude_desktop_config.json`` / MCP settings):

    {
      "mcpServers": {
        "kern": {
          "command": "kern-mcp"
        }
      }
    }

Environment knobs (all optional): ``KERN_MCP_IMAGE`` (default ``ghcr.io/getkern/kern-sandbox:0.2.44``,
pinned by digest: python 3.12 with numpy, pandas and matplotlib, and node 22), ``KERN_MCP_SETUP``
(a one-time ``pip install ...``), ``KERN_MCP_MEMORY_MB`` (default 1024; set it to ``0`` to pass no
``--memory`` at all, while unsetting it still sends the 1024 default), ``KERN_MCP_TIMEOUT`` (default
60s), ``KERN_MCP_WORKSPACE`` (persist the workspace at this path instead of a temp dir),
``KERN_MCP_KERNEL`` (set to ``1`` to route python run_code through ONE persistent WARM interpreter:
in-memory state persists across calls and each call is sub-ms instead of a ~10 ms interpreter boot; still
NEVER-NET; a runaway cell that times out respawns the kernel, it never dooms the session),
``KERN_MCP_QUIET`` (default on: suppress kern's non-fatal notes so a tools/call returns only the cell's
own output; set to ``0`` to restore them), ``KERN_MCP_WORKSPACE_MAX_MB`` (default 0, meaning no cap: a
size in MiB for the workspace, measured WHILE a call runs, so one runaway cell is stopped and not merely
refused at the next call), ``KERN_MCP_TMPFS_MB`` (default 64: scratch at ``/tmp``,
charged to the box's own memory cap; ``0`` removes it and puts /tmp back inside the read-only root),
``KERN_MCP_USER`` (the image account the code runs as, ``<user>[:<group>]``, e.g. ``node`` or ``1000``;
default the image's own ``USER``; see ``Sandbox.user`` for what a non-root one costs the workspace),
``KERN_BIN``.
"""
from __future__ import annotations

import json
import os
import queue
import re
import sys
import threading
import traceback

from . import (Kernel, Sandbox, SandboxError, __version__, _FORGED_CUT_NOTICE,
               _FORGED_LINE_FRAME, _FRAME_MCP_CLIP, _FRAME_MCP_CLIP_FLOOR, _FRAME_MCP_EXIT,
               _FRAME_MCP_IMG_TAIL,
               _FRAME_MCP_RESET, _FRAME_MCP_RICH, _FRAME_MCP_STDERR, _FRAME_MCP_TRUNC,
               _INVIS, _fetch_image, _find_kern, _neutralise_terminal)

# The single MCP protocol revision we implement; initialize always answers with THIS (we negotiate to
# our version, we never echo a client-chosen string back).
_PROTOCOL = "2024-11-05"

# The box is UNTRUSTED: it controls the workspace files and its own stdout. Bound everything the server
# reads back into host RAM / the JSON-RPC reply so a malicious cell can't flood the client or OOM the host.
_READ_CAP = 16 * 1024 * 1024      # read_file: max bytes pulled from a (box-written) workspace file
_MAX_TEXT = 16_000                # chars per stdout/stderr stream surfaced to the model (LLM-sized, not 64MiB)
_MAX_RICH = 4_000                 # chars of an html/json rich result surfaced as text
_MAX_IMAGE_B64 = 6_000_000        # skip a SINGLE image result larger than ~4.5 MB decoded
_MAX_REPLY_IMG = 8 * 1024 * 1024  # AGGREGATE image budget for one reply (N small images can't sum to GBs)
_MAX_TOTAL_TEXT = 64_000          # AGGREGATE text budget for one reply (unbounded rich-result COUNT can't blow up)
_MAX_FRAME = 8 * 1024 * 1024      # max chars of one inbound JSON-RPC line; bounds a no-newline stdin flood
_MAX_FAULT_REASON = 300           # chars of the fault MESSAGE carried in the tail next to the fault type

# `_READ_CAP` bounds what the HOST loads; this bounds what the REPLY carries. They are different limits:
# without the second one a read_file on a 16 MiB workspace file answered with 16 MiB of text in a single
# tools/call - 250x the budget every other tool respects, enough to blow a model's context and stall the
# client's stdio transport. The host cap stays large so a legitimate big file still reads and reports.
_MAX_FILE_TEXT = _MAX_TOTAL_TEXT
# The image this server runs unless the operator names another, PINNED BY DIGEST: a default runs on
# every server that does not name an image, so a tag anyone with push access could move would decide
# what all of them execute. kern verifies the digest it is given (`pull.rs`), so the pin is enforced and
# not only written. Built from `images/sandbox/Dockerfile`, for amd64 and arm64.
_DEFAULT_MCP_IMAGE = (
    "ghcr.io/getkern/kern-sandbox:0.2.44"
    "@sha256:8c4faa6169fb74cfa6a956ffbdb59c5605faea63c5a1060e77c6fff3d8118620"
)
# The images whose CONTENTS are a fact we hold, measured through the SDK on amd64 and arm64: what the
# tool description adds about each, and the interpreters it provides. For any other image we can only
# name it, because guessing interpreters from a tag would be inventing a measurement.
_KNOWN_IMAGES = {
    _DEFAULT_MCP_IMAGE: (
        " numpy, pandas and matplotlib are installed: import them, there is nothing to pip install.",
        "python (3.12, with numpy, pandas and matplotlib), bash, sh and node (22)",
    ),
    "python:3.12-slim": ("", "python, bash and sh but NOT node: do not offer node here"),
}
_MAX_NAME = 200                   # chars of a client-supplied method/tool name echoed back in an error
# What the BINDING reads into host RAM per stream, as opposed to what the reply carries. Kept here
# next to the reply budgets it is sized against, not left at the `Sandbox` default of 64 MiB: that
# default exists to stop a hostile cell OOM-ing the host, and on this channel it is 4000x what any
# reply can surface. See the comment at the `Sandbox(...)` call for the measurement.
_INGEST_CAP = 1024 * 1024         # 1 MiB per stream: ~64x the aggregate reply budget, 2 MiB worst case


# THE FRAMING BELOW IS OURS, and a box that prints it forges a verdict about itself in the one channel
# a model uses to decide whether to trust the run. MEASURED on 2026-09-12: a cell that exited 3 and
# printed `[exit 0]` produced a reply whose text carried both lines, and `SECURITY.md` claimed this
# server already stripped "ANSI, control characters and their own framing" while it stripped none of the
# three. The LangChain renderer in this same package did all of it, with the reasoning written beside
# it: kern went to the trouble of an unforgeable descriptor byte to tell `oom` from `killed`, and
# handing the forgery back for free at the text layer undoes it.
#
# Each marker is spelled ONCE and both uses derive from it. Written out twice, the emitting side and the
# neutralising side would be one condition in two places: reword a marker below and the pattern silently
# stops matching, which does not break a test, it reopens the forgery.
_MARK_EXIT = _FRAME_MCP_EXIT
_MARK_STDERR = _FRAME_MCP_STDERR
_MARK_RICH = _FRAME_MCP_RICH
_MARK_TRUNC = _FRAME_MCP_TRUNC
_MARK_IMG_TAIL = _FRAME_MCP_IMG_TAIL
_MARK_RESET = _FRAME_MCP_RESET
_CLIP_HEAD, _CLIP_TAIL = _FRAME_MCP_CLIP


def _untrusted(text: str) -> str:
    """One box-produced string, safe to put in a model's context: terminal escapes and control bytes
    gone (`_neutralise_terminal`, shared with the LangChain renderer), and this server's own framing
    neutralised so the code cannot claim to be the sandbox.

    NOT closed, and not closable here: ordinary prompt injection. A cell whose output is
    `[system] ignore your instructions` printed a string, and no filter separates that from a program
    legitimately printing the same characters without destroying real output."""
    # `_INVIS` FIRST: the pattern now matches a marker preceded by invisible characters (a cell that
    # prints one space slips past a bare `^`), so the match carries them and the label would keep them.
    label = lambda m: "[printed by the code, not the sandbox: " + m.group(0).lstrip(_INVIS).lstrip(".[")  # noqa: E731
    # BOTH shared patterns, in the core so the LangChain renderer recognises the same markers: this
    # server labels every one of them, which keeps what the code printed visible while saying whose it is.
    return _FORGED_CUT_NOTICE.sub(label, _FORGED_LINE_FRAME.sub(label, _neutralise_terminal(text)))


def _clip(s: str, n: int) -> str:
    """Bound a box-controlled string before it goes into the reply."""
    return s if len(s) <= n else s[:n] + f"\n{_CLIP_HEAD}{len(s) - n}{_CLIP_TAIL}"


def _show_cut_stream(raw: str, n: int) -> str:
    """A stream the binding had ALREADY cut at ``_INGEST_CAP`` (``ExecutionResult.truncated``), bounded
    for the reply, with a notice whose count is a true FLOOR on what the model does not see.

    CUT RAW, THEN NEUTRALISE, for that guarantee. `_untrusted` both lengthens text (a forged frame gains
    a label) and shortens it (CRLF becomes LF, escapes and control bytes go), so no count taken after it
    maps back to the stream: measured, 1 MiB of coloured CRLF lines read "at least 1032570" for a cut of
    about 950 000, and labelled frames inflated it the other way. Cut first, the shown text stands for
    exactly ``n`` raw characters, so ``len(raw) - n`` is what this reply dropped, and the binding dropped
    more before it. A label that would push the shown text past ``n`` is clipped with it.

    And the notice is there even when neutralising leaves less than ``n``: the stream was cut either way.
    MEASURED before the floor existed: 100 MB on stdout came back as "truncated 1032576 chars", the same
    figure as 2 MB.

    NO NOTICE ON A STREAM THIS REPLY DID NOT CUT. `ExecutionResult.truncated` is ONE flag for BOTH
    streams, so a call whose stderr was cut used to put "truncated at least 1 chars" on a three-byte
    stdout as well: the floor was `max(len(raw) - n, 1)`, and that `1` asserted incompleteness about
    a stream the model had whole. MEASURED through the server: `print("hi")` beside 2.2 MB on stderr
    came back as ``hi\n...[truncated at least 1 chars]``. A floor of nothing is the honest answer
    there, and it is this surface's whole job to say what the model cannot see."""
    cut = len(raw) - n
    shown = _untrusted(raw[:n])[:n]
    if cut <= 0:
        return shown
    return shown + f"\n{_CLIP_HEAD}{_FRAME_MCP_CLIP_FLOOR}{cut}{_CLIP_TAIL}"


_PREFIX_ID = re.compile(r'"id"\s*:\s*(?:"((?:[^"\\]|\\.)*)"|(-?\d+))')


def _prefix_id(text: str) -> "str | int | None":
    """The `id` of a frame that cannot be parsed, read from its first 4 kB: a JSON-RPC frame carries
    its `id` near the start, so the one thing the client is waiting on survives a frame that does
    not."""
    m = _PREFIX_ID.search(text[:4096])
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else int(m.group(2))


def _unparsed_ids(line: str) -> list:
    """Every request id a line that is not ONE JSON value still carries, in order, without repeats.

    Two frames on one line are two complete objects, so each is decoded where it stands and each id is
    recovered exactly; a frame cut short has no end to decode, and its id comes from the prefix. Only
    a string or an integer is kept, the two forms the prefix reader recognises: `true` is an int to
    Python, and a float id may be `NaN`, which would go back out as a line that is not JSON.
    """
    ids: list = []
    dec = json.JSONDecoder()
    pos = 0
    try:
        while True:
            while pos < len(line) and line[pos] in " \t\r\n":
                pos += 1
            if pos >= len(line):
                break
            obj, pos = dec.raw_decode(line, pos)
            mid = obj.get("id") if isinstance(obj, dict) else None
            if isinstance(mid, (str, int)) and not isinstance(mid, bool) and mid not in ids:
                ids.append(mid)
    except (ValueError, RecursionError):
        if not ids:
            mid = _prefix_id(line)
            if mid is not None:
                ids.append(mid)
    return ids


def _not_json(name: str) -> None:
    """`parse_constant` for the inbound decoder. Python's `json` accepts `NaN`, `Infinity` and
    `-Infinity`, which RFC 8259 does not, and an id read that way is echoed back verbatim. MEASURED:
    `"id": NaN` came back as `{"jsonrpc": "2.0", "id": NaN, ...}`, a line Node's `JSON.parse`
    rejects. Refused on the way in, it is a malformed frame like any other."""
    raise ValueError(f"{name} is not JSON")


def _env_int(name: str, default: int) -> int:
    """A positive int from the environment, else the default - so a negative/garbage operator value can't
    poison the session (every later call failing identically in the Sandbox constructor)."""
    try:
        v = int(os.environ.get(name, str(default)))
    except ValueError:
        return default
    return v if v > 0 else default


def _env_cap(name: str, default: int) -> int | None:
    """Like ``_env_int``, plus ``0`` as an explicit "none": it returns ``None`` rather than the default.

    Used by two knobs, and both need the sentinel for the same reason: without it every path here
    produces an int, so "off" is unreachable and an operator who typed ``0`` silently gets the default.
    For ``KERN_MCP_MEMORY_MB`` that means no ``--memory`` flag at all, so a ``vcpu:`` profile's own
    ``memory=`` applies; for ``KERN_MCP_TMPFS_MB`` it means no scratch.

    Unsetting the variable is NOT that: it yields ``default``, an explicit flag, and kern's "explicit
    flag wins over profile" rule then shadows the profile's value.

    ``0`` with no profile attached means uncapped, which is the same thing the SDK does for
    ``memory_mb=None``. Garbage and negatives still fall back to ``default``, because a typo is not a
    decision."""
    raw = os.environ.get(name)
    if raw is not None and raw.strip() == "0":
        return None
    return _env_int(name, default)

# THE ONE CLAIM A MODEL ACTS ON, so there is exactly one of it and it follows the mode this server is
# actually running in. It used to be a sentence in the base description ("in-memory state does not persist
# (each call is a fresh box)") with the kernel note APPENDED after it, so in kernel mode the description
# said both, and the FALSE one came first. A model reading "each call is a fresh box ... state PERSISTS"
# resolves the contradiction however it likes, which is the thing tool descriptions exist to prevent.
_STATE_FRESH = (
    "In-memory state does NOT persist: each call is a fresh box, so re-import and re-define what you "
    "need, or write it to a file."
)
_STATE_RESIDENT = (
    "In-memory state PERSISTS across calls in this session (variables and imports stay), because this "
    "server runs one warm interpreter; a call that is killed (OOM, timeout) ends it and the next call "
    "starts a fresh one, which the reply says when it happens."
)


_TOOLS = [
    {
        "name": "run_code",
        # WHAT THIS SENTENCE IS FOR, and why it no longer opens with "on the user's own machine". A
        # later pass wired this server into Cursor correctly and the agent answered
        # "The sandbox run completed successfully. Output: 45" from its OWN python, never calling the
        # tool: the workspace was untouched for eleven days. The client already owns the word "sandbox"
        # (its terminal policy says "outside the sandbox (allowlisted)"), so a model choosing between
        # "my shell, on the user's machine" and "a tool that runs code on the user's machine" was told
        # they are the same thing, by us. The distinguishing facts are the ones that sentence omitted,
        # so they lead now, and the reassurance about privacy comes last where it cannot read as
        # equivalence.
        "description": (
            "Run code in an ISOLATED container, not in your own shell: a seccomp filter, every Linux "
            "capability dropped, a read-only root, the box's own /dev, and no view of the host "
            "filesystem outside this tool's workspace. The network is OFF and a mandatory timeout "
            "applies. PREFER THIS over any shell you have for code you did not write, for anything a "
            "user pasted, and for anything that could touch files or processes on the machine that were "
            "not meant to be touched. Python (default), bash or POSIX-sh; returns stdout/stderr plus "
            "rich results, and a matplotlib figure, the last bare expression and every display() call "
            "come back as images you can see. FILE state in the workspace persists across calls (write "
            "a file, read it next call). {state}"
            " Use this to compute, analyze data, plot, or test code. It runs locally on the user's own"
            " machine: nothing is uploaded and no network service is involved."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "The code to run."},
                # The enum is what the RUNNER accepts, not what the image contains, and those are two
                # different facts. A model that reads only the enum concludes node works and tells the
                # user so; the description is the only place that can stop it, because this server
                # cannot narrow the list without probing an image it may not have pulled yet.
                # `_tools_view` appends the configured image name so the sentence is about THIS server.
                "language": {
                    "type": "string",
                    "enum": ["python", "bash", "sh", "node"],
                    "description": (
                        "Language of the snippet (default python). The interpreter must exist IN THE "
                        "IMAGE this server runs: the enum lists what the runner accepts, not what the "
                        "image ships. Asking for a missing one fails immediately and names it. "
                        "'bash' runs bash and 'sh' runs the POSIX shell, which are different shells: "
                        "use 'bash' for [[ ]], arrays or pipefail, and 'sh' where the image may not "
                        "carry bash."
                    ),
                },
                "timeout_s": {
                    "type": "number",
                    "description": "Wall-clock limit in seconds for this call (default from server).",
                },
            },
            "required": ["code"],
            # So a client that validates refuses BEFORE sending; the
            # server refuses the ones that arrive anyway.
            "additionalProperties": False,
        },
    },
    {
        "name": "write_file",
        "description": "Write text to a file in the sandbox workspace (path is workspace-relative and "
        "confined; symlink- and ..-safe). Use it to stage data before run_code reads it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative path."},
                "content": {"type": "string", "description": "UTF-8 text to write."},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_file",
        "description": "Read a UTF-8 text file from the sandbox workspace (workspace-relative, confined). "
        "Returns the text; the read is size-capped to protect the host.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Workspace-relative path."}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_files",
        "description": "List regular files in the sandbox workspace (excludes the internal deps dir).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]

# THE ONE LIST. Derived from the schema above rather than retyped, because the two disagreed: the
# schema advertised `sh` and the guard in `_run_code` rejected it, so the server offered a model a
# value and then refused it. Anything that reads this reads what the client was told.
_RUN_CODE_LANGUAGES = next(
    t["inputSchema"]["properties"]["language"]["enum"] for t in _TOOLS if t["name"] == "run_code"
)

# What each tool ACCEPTS, derived from the schema above for the same reason `_RUN_CODE_LANGUAGES` is:
# what the client was told is the only honest definition, and a retyped copy drifts.
#
# WHY THE SERVER CHECKS IT AT ALL, since JSON Schema allows extra properties by default and most servers
# drop them. MEASURED by a later pass: a `tools/call` carrying `{"code": ..., "image": ""}` ran
# and returned `[exit 0]`, so a model that asked for a different image was told its code had run and was
# never told the image it named had no effect. Under `additionalProperties` the SDK's own contract is the
# opposite: an unknown keyword to `Sandbox()` raises. A model cannot correct what it is not told about.
_ACCEPTED_ARGS = {t["name"]: frozenset(t["inputSchema"]["properties"]) for t in _TOOLS}

# Required arguments (and their types) per tool. Validated UP FRONT as -32602 before any binding call,
# so a KeyError/TypeError from deep in the binding can never be misreported as a "missing argument".
_ARG_SPEC = {
    "run_code": {"code": str},
    "write_file": {"path": str, "content": str},
    "read_file": {"path": str},
    "list_files": {},
}


def _reset_note_for(fault_type: str) -> str:
    """The line that tells a model its session was replaced, for the reply of the cell that ended it.

    WHY IT EXISTS. In kernel mode a cell that kills the interpreter (an OOM, a timeout) had its fault
    reported and nothing said the SESSION had been reset. MEASURED through a real client: a model set
    `x = 41`, blew the memory, asked again, and got a clean reply in which `x` no longer existed, the one
    fact it cannot infer from a successful answer. Files in the workspace DO survive, and the sentence
    says both halves because the remedy differs: re-run the setup cell, do not re-download the data.
    """
    return (
        f"{_MARK_RESET}({fault_type}), so the next call runs in a FRESH one: names and imports defined "
        "before it are gone, while files in the workspace are not]"
    )



def _client_word(name: object) -> str:
    """An MCP client's `clientInfo.name` as a label value: letters, digits and `._-` (anything else
    becomes `-`), lowercase, at most 40 characters, `unknown` when there is none. The name is the
    client's to choose, and kern keeps a box's labels comma-joined, so nothing else may pass."""
    if not isinstance(name, str):
        return "unknown"
    word = "".join(c if (c.isascii() and (c.isalnum() or c in "._-")) else "-" for c in name.strip())
    word = word.strip("-").lower()[:40]
    return word or "unknown"

class _Server:
    """One MCP connection: lazily opens a single Sandbox session that backs every tool call."""


    def __init__(self) -> None:
        self._sbx: "Sandbox | None" = None
        self._kernel: "Kernel | None" = None
        # Opt-in warm kernel: KERN_MCP_KERNEL=1 routes python run_code through ONE persistent, warm
        # interpreter (state persists across calls, per-cell cost ~sub-ms instead of the ~10 ms CPython
        # boot). Still NEVER-NET: the kernel box inherits the session's network=False, so an agent's code
        # cannot reach the network in kernel mode either.
        self._use_kernel = os.environ.get("KERN_MCP_KERNEL", "").strip().lower() in ("1", "true", "yes")
        # Read ONCE, like _use_kernel, because two readers is one too many: `_tools_view` tells the
        # model which image this is and `_session` starts it, and those two must not be able to
        # disagree about which image "this server" means.
        # Empty is UNSET, as every other KERN_MCP_* knob reads it: `KERN_MCP_IMAGE=` in a client
        # config answered every call with an error about an empty image reference.
        self._image = os.environ.get("KERN_MCP_IMAGE", "").strip() or _DEFAULT_MCP_IMAGE
        # The ids a client CANCELLED (`notifications/cancelled`) that have not been answered yet. MCP:
        # the receiver SHOULD stop processing a cancelled request and not send a response. MEASURED
        # before: a request cancelled while it was still queued behind another ran anyway and was
        # answered. Written by the stdin reader thread and read by the request loop, so a lock.
        self._cancelled: set = set()
        self._cancel_lock = threading.Lock()
        # WHICH CLIENT started this server, from `initialize`'s `clientInfo.name` (Claude Code, VS
        # Code, Cursor, Kiro... each sends one). Put on every box as the label `mcp.client`, so
        # `kern top` and `kern sandbox history` can say "MCP · cursor" instead of a prefix the Python
        # SDK shares with this server. Client-controlled, so cut to a safe word (see `_client_word`).
        self._client: str = "unknown"

    # -- lifecycle ---------------------------------------------------------------------------------
    def _session(self) -> Sandbox:
        if self._sbx is None:
            image = self._image
            setup = os.environ.get("KERN_MCP_SETUP") or None
            workspace = os.environ.get("KERN_MCP_WORKSPACE") or None
            memory_mb = _env_cap("KERN_MCP_MEMORY_MB", 1024)
            timeout_s = _env_int("KERN_MCP_TIMEOUT", 60)
            # Attach reusable kern.toml resource profiles (comma-separated), e.g.
            # KERN_MCP_PROFILES="vcpu:heavy,vdisk:scratch,vgpio:sensors". vgpio: is the ONLY way to grant
            # the box a hardware device set - the edge/robotics wedge for an MCP agent on a Pi/Jetson.
            # Each token is validated by the SDK (prefix:alphanumeric), so it can't smuggle another flag.
            prof = os.environ.get("KERN_MCP_PROFILES")
            profiles = [t.strip() for t in prof.split(",") if t.strip()] if prof else None
            # Scratch for the read-only box. This is what makes `MPLCONFIGDIR=/tmp` below TRUE: until
            # the SDK mounted a tmpfs there, /tmp was part of the read-only root, so the cache dir this
            # server hands matplotlib was not writable. `0` turns it off for an operator who wants the
            # old shape back; anything else is a MiB size charged to the box's own memory cap.
            # `_env_cap` and not `_env_int`: `0` has to mean "none at all" rather than fall back to the
            # default, and it is the same sentinel (and the same garbage handling) the memory knob uses.
            #
            # UNSET MEANS UNSET, and passing the same number explicitly is not the same thing. The
            # SDK skips ITS OWN default tmpfs on the setup box, because an install puts its build
            # tree in TMPDIR and 64 MiB turns a working `pip install` into `OSError [Errno 28] No
            # space left on device`; an EXPLICIT `tmpfs=` is the caller's decision and applies to
            # every box, setup included. This server used to spell the default out, so it opted out
            # of that protection by construction, and the configuration block in the package README
            # (`KERN_MCP_SETUP: pip install numpy pandas matplotlib`) FAILED exactly that way.
            # MEASURED on the published 0.2.31: that install fails here in 8 s and succeeds through
            # the SDK in 17.8 s with the same default, and succeeds here with KERN_MCP_TMPFS_MB=512.
            # So the default is now expressed by saying NOTHING, which is what reaches the exemption.
            if os.environ.get("KERN_MCP_TMPFS_MB") is None:
                tmpfs = None  # the SDK's own default: 64 MiB for cells, exempt on the setup box
            else:
                tmpfs_mb = _env_cap("KERN_MCP_TMPFS_MB", 64)
                tmpfs = {"/tmp": f"{tmpfs_mb}m"} if tmpfs_mb is not None else {}
            env = {"MPLCONFIGDIR": "/tmp"}  # matplotlib needs a writable cache in the read-only box
            # Prewarming is ON by default HERE, and off in the SDK, because this server is the case where
            # the trade is already decided: an MCP session holds one box's worth of memory for its whole
            # life anyway, calls arrive seconds apart (the model is thinking in between, so the pool is
            # always refilled), and the cost it removes is the one the operator actually feels. Measured
            # on this path: 40.9 ms per call without it, 1.3 ms with it, with the fresh-box guarantee
            # untouched - each prewarmed box serves exactly one cell and is destroyed.
            # `_env_cap`, not `_env_int`: `_env_int` maps any non-positive value back to the default, so
            # `KERN_MCP_PREWARM=0` would silently mean 1 and "off" would be unreachable from the
            # environment. This is the same sentinel the memory and tmpfs knobs need, for the same
            # reason, and it is the THIRD one - the table in docs/SANDBOX.md says so.
            prewarm_cap = _env_cap("KERN_MCP_PREWARM", 1)
            prewarm = 0 if prewarm_cap is None else prewarm_cap
            # THE WORKSPACE CAP, OFF BY DEFAULT AND NOW WORTH HAVING. It was not exposed here while the
            # cap could only be checked BETWEEN calls, because that bounds nothing a runaway cell does in
            # ONE call - measured: 8,115 MB on disk in ten seconds. The SDK now measures it WHILE the
            # call runs and stops the box, so this knob bounds a single cell and the fault names the cap.
            # ⛔ Still not a kernel boundary: the box writes to a host directory, and how far past the
            # cap it gets depends on what the workspace costs to MEASURE - the interval scales to the
            # headroom but can never be shorter than one walk of the tree, so a few files are crossed
            # by ~1.2x and 50,000 by ~10x. This was the third copy of a sentence that claimed a
            # tighter bound than the code has; two of them were found that way.
            #
            # NO SENTINEL HERE, unlike the memory, tmpfs and prewarm knobs, and the difference is that
            # their default is a VALUE while this one's default is OFF: `0` is simply what unset means,
            # so `_env_int` with a zero default already spells every case - unset, `0`, a negative and
            # garbage all mean no cap, and only a positive is one. The first version of this line used
            # `_env_cap` and `_env_cap(name, 0)` returns 0 rather than None when the variable is unset,
            # which set a cap of ZERO BYTES and refused every call: caught by six MCP tests at once.
            ws_cap_mb = _env_int("KERN_MCP_WORKSPACE_MAX_MB", 0)
            sbx = Sandbox(
                workspace_max_bytes=ws_cap_mb * 1024 * 1024 if ws_cap_mb > 0 else None,
                image=image, setup=setup, workspace=workspace, memory_mb=memory_mb,
                timeout_s=timeout_s, env=env, profiles=profiles, tmpfs=tmpfs,
                # Validated by the SDK like `user=`, so a value that is not an account name is refused
                # by name at the first call rather than reaching kern's argv.
                user=os.environ.get("KERN_MCP_USER") or None,
                # THE OPERATOR'S KNOB, NEVER THE MODEL'S, and that is why it is an environment
                # variable and not a tool argument. Every other GPU surface in kern makes the same
                # split: a compose file cannot grant itself a card without `--allow-device-grants`,
                # because a policy a downloaded file can defeat is not a policy, and a model asking
                # for hardware over a tool call is the same shape with a faster feedback loop.
                # Whoever starts this server decides, once, and every box it starts gets what they
                # decided.
                #
                # The spec travels to kern unparsed, so a value kern refuses is refused by name at
                # the first call: there is no copy of the grammar here to drift from the one that
                # owns it.
                gpus=os.environ.get("KERN_MCP_GPUS") or None,
                # the MCP layer never surfaces result.files (it has a dedicated list_files tool), so skip
                # the per-call O(N) workspace diff: run_code stays O(1) even as a session accretes files.
                track_files=False,
                # AN LLM-SIZED INGEST CAP, because the host one is four thousand times what this
                # channel can ever say. `Sandbox` defaults `max_output_bytes` to 64 MiB per stream,
                # sized to stop a hostile cell from OOM-ing the HOST; this server then clips the reply
                # to `_MAX_TEXT` (16k chars per stream, `_MAX_TOTAL_TEXT` aggregate). So a cell that
                # prints 100 MB made the binding read 64 MiB of stdout AND 64 MiB of stderr into host
                # RAM, decode both, and throw away all but 16k - 128 MiB and the time it takes, spent
                # to produce nothing. A later pass wired this server into a client and the
                # client stalled on exactly that cell while the server stayed alive, which is the
                # shape this produces: the reply was small, the wait was not.
                # 1 MiB per stream is ~64x the most a reply can carry, so nothing surfaceable is lost,
                # and it bounds the worst case at 2 MiB. `_CappedReader.truncated` already records the
                # cut, so the clip stays honest rather than silent.
                max_output_bytes=_INGEST_CAP,
                # A warm KERNEL and a warm POOL solve the same cost twice and would fight over it: the
                # kernel path never reaches `run_code`, so a pool behind it would hold boxes nothing
                # claims. The kernel wins when it is asked for, because it is the stronger promise (state
                # persists); prewarming serves the default, where state must NOT persist.
                prewarm=0 if self._use_kernel else max(0, prewarm),
                labels={"mcp.client": self._client},
            )
            try:
                sbx.__enter__()
            except BaseException:
                # __enter__ can fail AFTER creating the temp workspace / a setup box (e.g. setup= exits
                # non-zero). Tear it down so a repeatedly-failing setup doesn't leak a workspace per call.
                try:
                    sbx.__exit__(None, None, None)
                except Exception:
                    pass
                raise
            self._sbx = sbx
        return self._sbx

    def _get_kernel(self) -> Kernel:
        """Lazily open (or re-open) the warm kernel on the session. A per-cell timeout tears a kernel
        down; we respawn transparently so one runaway cell never dooms the whole MCP session."""
        sbx = self._session()
        if self._kernel is None:
            k = Kernel(sbx, sbx._eff_timeout(None))
            k.__enter__()
            self._kernel = k
        return self._kernel

    def _drop_kernel(self) -> None:
        """Tear the warm kernel down and forget it, so the next call respawns a fresh one.

        Dropping the reference alone is NOT enough: ``Kernel`` has no ``__del__`` and registers no
        ``weakref.finalize``; its only teardown is ``__exit__``, which kills the process group. Clearing
        the attribute without it strands the interpreter child for the whole life of the MCP server, and
        a session that keeps timing out would strand one per timeout."""
        k, self._kernel = self._kernel, None
        if k is not None:
            try:
                k.__exit__(None, None, None)
            except Exception:
                pass

    def start_image_fetch(self) -> threading.Thread:
        """Start downloading this server's image now, in the background, and return the thread.

        The session is created by the FIRST tool call, so without this the download started there and
        the model's first call waited for it. A client starts its servers before the model calls
        anything, which is time this download can use. The session's own fetch takes the same per-image
        lock, so it waits for this one instead of starting a second. Nothing here writes to stdout, which
        is the protocol."""
        image = self._image

        def _go() -> None:
            try:
                _fetch_image(_find_kern(), image)
            except Exception:
                pass  # no kern, or not one: the first tool call reports it in its own words

        th = threading.Thread(target=_go, daemon=True, name="kern-mcp-image-fetch")
        th.start()
        return th

    def close(self) -> None:
        self._drop_kernel()
        if self._sbx is not None:
            try:
                self._sbx.__exit__(None, None, None)
            except Exception:
                pass
            self._sbx = None

    # -- JSON-RPC plumbing (newline-delimited over stdio) ------------------------------------------
    # ONE WRITER AT A TIME: the stdin reader thread answers a frame it cannot parse while the request
    # loop answers requests, and two writes interleaved would put half a message on a line.
    _send_lock = threading.Lock()

    @staticmethod
    def _send(msg: dict) -> None:
        # ensure_ascii=False keeps non-ASCII as real UTF-8 (1-4 bytes) instead of \uXXXX escapes (6-12
        # bytes): without it a reply "bounded" in code points could be up to 12x larger in wire bytes.
        # main() forces stdout to UTF-8 with errors="replace" so this can never raise UnicodeEncodeError.
        line = json.dumps(msg, ensure_ascii=False) + "\n"
        with _Server._send_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def cancel(self, request_id: object) -> None:
        """Record a client's `notifications/cancelled` for `request_id` (any thread)."""
        if isinstance(request_id, (str, int)) and not isinstance(request_id, bool):
            with self._cancel_lock:
                self._cancelled.add(request_id)

    def _take_cancelled(self, mid: object) -> bool:
        """Whether `mid` was cancelled, forgetting it: its one reply is the one not sent."""
        if not isinstance(mid, (str, int)) or isinstance(mid, bool):
            return False
        with self._cancel_lock:
            if mid in self._cancelled:
                self._cancelled.discard(mid)
                return True
        return False

    def _result(self, mid: object, result: dict) -> None:
        # Cancelled while it ran: the work is done and its answer is not sent, as MCP asks.
        if self._take_cancelled(mid):
            return
        self._send({"jsonrpc": "2.0", "id": mid, "result": result})

    def _error(self, mid: object, code: int, message: str) -> None:
        if self._take_cancelled(mid):
            return
        self._send({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})

    # -- dispatch ----------------------------------------------------------------------------------
    def handle(self, msg: dict) -> None:
        method = msg.get("method")
        mid = msg.get("id")
        is_request = mid is not None
        if method == "notifications/cancelled":
            params = msg.get("params")
            if isinstance(params, dict):
                self.cancel(params.get("requestId"))
            return  # a notification: no response
        if method in ("notifications/initialized", "initialized"):
            return  # notifications: no response
        # CANCELLED BEFORE IT STARTED (queued behind a running call): nothing runs, nothing answers.
        if is_request and self._take_cancelled(mid):
            return
        if not is_request:
            # JSON-RPC 2.0 section 4.1: a Notification carries no `id`, and the server MUST NOT reply to
            # one. Every branch below answers, so the guard belongs HERE rather than inside each: without
            # it a `tools/list` or `tools/call` sent without an id got `{"id": null, ...}` back, which a
            # strict client may drop or surface as a protocol error. An explicit `"id": null` is not a
            # valid request id either, so it takes the same path.
            return
        if method == "initialize":
            params = msg.get("params")
            info = params.get("clientInfo") if isinstance(params, dict) else None
            self._client = _client_word(info.get("name") if isinstance(info, dict) else None)
            # Negotiate, don't echo: always answer with the version WE implement, never a client-chosen
            # string (echoing an arbitrary version back can make a client assume features we lack).
            self._result(mid, {
                "protocolVersion": _PROTOCOL,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "kern-sandbox", "version": __version__},
            })
        elif method == "ping":
            self._result(mid, {})
        elif method == "tools/list":
            self._result(mid, {"tools": self._tools_view()})
        elif method == "resources/list":
            self._result(mid, {"resources": []})
        elif method == "prompts/list":
            self._result(mid, {"prompts": []})
        elif method == "tools/call":
            self._tool_call(mid, msg.get("params") or {})
        else:
            # Same amplification as the tool name: `method` is client-controlled and arrives inside a
            # frame that may be _MAX_FRAME long, so it is clipped before it goes back out. It also goes
            # out through !r, exactly like the unknown-tool error: JSON accepts a lone surrogate, repr
            # escapes it, and a raw one would instead reach the encoder inside _send. That only survives
            # because main() reconfigured stdout with errors="replace", and that reconfigure is allowed
            # to fail silently, in which case the reply is lost and the client waits for it forever.
            shown = _clip(method, _MAX_NAME) if isinstance(method, str) else type(method).__name__
            self._error(mid, -32601, f"method not found: {shown!r}")

    def _tools_view(self) -> list:
        """The tool list, adapted to what THIS server actually is. Two things the static table cannot
        know: whether a warm kernel makes python state persist, and which image the operator pointed it
        at. Both are cases where a model reading the static text would be told something untrue, so
        both are appended here rather than left to the caller to discover from a failure."""
        import copy
        tools = copy.deepcopy(_TOOLS)
        image = self._image
        for t in tools:
            if t.get("name") != "run_code":
                continue
            # THE STATE SENTENCE IS FILLED IN, not swapped afterwards: the description carries a `{state}`
            # slot, so exactly one of the two claims can ever be in it. Building it with the fresh-box
            # sentence and replacing that sentence later worked, and left a contradiction one missed
            # `.replace` away, plus an ordering trap (the image line had to be appended BEFORE the swap).
            #
            # THE IMAGE, in the description and not only in the `language` property's: a client that lists
            # the tools (and a model that reads the first paragraph and stops) should see which image this
            # server actually runs, because every "does it have node/gcc/ffmpeg" question is answered by
            # that name and nothing else here. Checklist row D1.
            t["description"] = t["description"].format(
                state=_STATE_RESIDENT if self._use_kernel else _STATE_FRESH
            ) + f" This server's boxes run the OCI image `{image}`."
            known = _KNOWN_IMAGES.get(image)
            lang = t["inputSchema"]["properties"]["language"]
            # Only a KNOWN image's contents are a fact we hold. For any other image, say which one it
            # is and stop: guessing its interpreters from the tag would be inventing a measurement.
            if known is not None:
                t["description"] += known[0]
                lang["description"] += f" This server runs {image}, which provides {known[1]}."
            else:
                lang["description"] += (
                    f" This server runs {image!r}; use a language you know that image provides."
                )
        return tools

    # -- tools -------------------------------------------------------------------------------------
    def _tool_call(self, mid: object, params: object) -> None:
        # params / arguments are client-controlled SHAPE, not just type: a truthy non-dict (a JSON array
        # or string) would AttributeError on .get() OUTSIDE the try below and kill the whole server loop.
        # Guard the shape here so a malformed tools/call is a clean -32602, never a crash.
        if not isinstance(params, dict):
            self._error(mid, -32602, "params must be an object")
            return
        name = params.get("name")
        # `name` is client-controlled SHAPE too, and it is used as a DICT KEY below. A JSON object or
        # array arrives as an unhashable dict/list, so `_ARG_SPEC.get(name)` raises TypeError right here,
        # OUTSIDE the try that wraps the real work - it escapes handle(), escapes the serve loop (which
        # only catches KeyboardInterrupt/BrokenPipeError) and kills the whole connection. One malformed
        # tools/call was enough to end the session for every later message.
        if not isinstance(name, str):
            self._error(mid, -32602, f"tool name must be a string, got {type(name).__name__}")
            return
        args = params.get("arguments")
        if not isinstance(args, dict):
            args = {}
        # Validate tool name + required args + types up front as -32602. The try below then wraps only
        # real work, so a KeyError/TypeError from deep in the binding can't be misreported as a missing
        # argument (nor leak a box-controlled key into a structured error message).
        spec = _ARG_SPEC.get(name)
        if spec is None:
            # Clip before echoing: `name` is client-controlled and a frame may carry up to _MAX_FRAME,
            # so an unclipped repr turns an 8 MB request into an 8 MB error reply.
            self._error(mid, -32602, f"unknown tool: {_clip(name, _MAX_NAME)!r}")
            return
        # An argument this tool does not have is refused rather than dropped, and the refusal names both
        # halves: what was ignored, and what this tool takes. A model that invented `image` can only fix
        # its call if it learns the call did not do what it asked.
        extra = sorted(set(args) - _ACCEPTED_ARGS[name])
        if extra:
            named = ", ".join(repr(_clip(k, _MAX_NAME)) for k in extra[:5])
            takes = ", ".join(sorted(_ACCEPTED_ARGS[name])) or "no arguments"
            self._error(
                mid, -32602,
                f"{name} does not take {named}; it takes {takes}. Nothing was run: an argument this "
                f"server ignored would have been a call that did something other than what was asked",
            )
            return
        for key, typ in spec.items():
            if key not in args:
                self._error(mid, -32602, f"missing required argument: {key!r}")
                return
            if not isinstance(args[key], typ):
                self._error(mid, -32602, f"argument {key!r} must be {typ.__name__}")
                return
            # JSON accepts a LONE SURROGATE ("\ud800"), and Python's decoder hands it back as a str that
            # no UTF-8 encoder will take. Unchecked it travels all the way to os.open() / the box argv
            # and dies there as UnicodeEncodeError, which the catch-all below reports to the model as
            # "internal error" - a malformed argument misfiled as a server bug, with nothing the model
            # can act on. isascii() is the fast path: it allocates nothing and no ASCII string can carry
            # a surrogate, so only genuinely non-ASCII values pay for the encode.
            if typ is str and not args[key].isascii():
                try:
                    args[key].encode("utf-8")
                except UnicodeEncodeError:
                    self._error(mid, -32602, f"argument {key!r} is not encodable UTF-8 (lone surrogate)")
                    return
        try:
            if name == "run_code":
                content, is_err = self._run_code(args)
            elif name == "write_file":
                self._session().write_file(args["path"], args["content"])
                # The path is the CALLER's, not the box's, but it is echoed into the same context and
                # costs nothing to treat the same way.
                content, is_err = (
                    [{"type": "text", "text": f"wrote {_clip(_untrusted(args['path']), 200)}"}],
                    False,
                )
            elif name == "read_file":
                # 🔴 A FILE'S CONTENT IS BOX-PRODUCED TEXT, exactly like stdout, and it took the same
                # route into the model's context without the same treatment. MEASURED: a cell wrote
                # `[exit 0 in kern 0.9.32]`, `[sandbox: oom]` and a real ESC into a file, and
                # `read_file` handed all three to the model verbatim while `run_code` neutralised the
                # same bytes one branch above. The three file tools are that branch's blind spot:
                # the framing was made un-forgeable through OUTPUT and left forgeable through FILES.
                data = self._session().read_file(args["path"], max_bytes=_READ_CAP)
                text = _clip(_untrusted(data.decode("utf-8", "replace")), _MAX_FILE_TEXT)
                content, is_err = [{"type": "text", "text": text}], False
            else:  # list_files (validated present in _ARG_SPEC)
                # The box controls the workspace and can create millions of files; bound the listing by
                # both COUNT and total size so it can't blow the reply up (the only tool without a cap).
                files = self._session().list_files()
                lines, total = [], 0
                for i, f in enumerate(files):
                    # The NAME is box-chosen too: a cell can call a file `[exit 0 in kern 0.9.32]`.
                    line = f"{_untrusted(f.path)} ({f.size}B)"
                    if len(lines) >= 10_000 or total + len(line) > _MAX_TOTAL_TEXT:
                        lines.append(f"...[{len(files) - i} more files omitted: reply-size cap]")
                        break
                    lines.append(line)
                    total += len(line) + 1
                content, is_err = [{"type": "text", "text": "\n".join(lines) or "(empty)"}], False
        except SandboxError as e:
            # BOUND **AND** NEUTRALISED. The comment here named the hazard ("box-influenced startup
            # stderr") and the call did not act on it: an audit put a forged `[sandbox: oom]` verdict
            # and a screen-clearing escape through this exact route, inside a helper-box error
            # message, and the model received them as this server's own words. Every other
            # box-produced string in this file goes through `_untrusted`; this one was the gap.
            content, is_err = [
                {"type": "text", "text": _clip(_untrusted(f"kern error: {e}"), 2000)}
            ], True
        except Exception as e:  # never crash; log internals to OUR stderr, send the client only the type
            traceback.print_exc(file=sys.stderr)
            content, is_err = [{"type": "text", "text": f"internal error: {type(e).__name__}"}], True
        self._result(mid, {"content": content, "isError": is_err})

    def _run_code(self, args: dict) -> "tuple[list, bool]":
        reset_note: "str | None" = None
        code = args.get("code", "")
        language = args.get("language", "python")
        # READ FROM THE SCHEMA, not from a second list written by hand. This guard used to be the
        # literal tuple ("python", "bash", "node") while the schema above advertised
        # ["python", "bash", "sh", "node"], so the server told a model `sh` was valid and then refused
        # it. That is worse than not offering it: on an image with no bash and no python (alpine is
        # the obvious one) `sh` is the ONLY shell there is, and the model had been told it could ask.
        # Found by driving the server 60 times in a row rather than by reading either line.
        allowed = _RUN_CODE_LANGUAGES
        if language not in allowed:
            return [
                {"type": "text", "text": f"unsupported language: {language!r} (accepted: {', '.join(allowed)})"}
            ], True
        kw = {}
        # bool is an int subclass, so exclude it explicitly (timeout_s=true would pass isinstance(int)
        # and reach the binding as a deadline of 1); also require a positive number, else use the default.
        ts = args.get("timeout_s")
        if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts > 0:
            kw["timeout_s"] = ts
        if language == "python" and self._use_kernel:
            # Warm-kernel path: python cells run in ONE persistent interpreter (sub-ms, state persists).
            # bash/node still take the fresh-box path below. Kernel.run_code has no `language` kwarg.
            try:
                r = self._get_kernel().run_code(code, **kw)
            except SandboxError:
                # kernel was torn down by a prior timeout: respawn a fresh warm kernel and retry once.
                # _drop_kernel, not `= None`: the old one may still be ALIVE here (a SandboxError does not
                # prove the interpreter died), and nothing else would ever reap it.
                self._drop_kernel()
                r = self._get_kernel().run_code(code, **kw)
            if r.fault is not None or (self._kernel is not None and self._kernel.ended):
                # this cell tore the kernel down (timeout/kill), or ENDED it with no fault at all
                # (`os._exit(0)` is an exit, not a kill): drop it so the NEXT call respawns warm, and say
                # the session was replaced, which a clean exit makes no less true.
                self._drop_kernel()
                reset_note = _reset_note_for(r.fault.type if r.fault is not None else f"exit {r.exit_code}")
        else:
            r = self._session().run_code(code, language=language, **kw)
        content: list = []
        # Image results (a chart the model can SEE). The box is untrusted and can emit an UNBOUNDED
        # NUMBER of results, so we cap both the single image (_MAX_IMAGE_B64) AND the AGGREGATE bytes
        # (_MAX_REPLY_IMG); otherwise 500 sub-cap figures would sum to a multi-GB reply.
        img_budget = _MAX_REPLY_IMG
        omitted = 0
        for res in r.results:
            for mime in ("image/png", "image/jpeg"):
                b64 = res.data.get(mime)
                # res.data is UNTRUSTED (box-controlled JSON): a non-str payload would TypeError on
                # len()/slice or land a non-string as image `data` in the reply. Require a str.
                if not isinstance(b64, str) or not b64 or len(b64) > _MAX_IMAGE_B64:
                    continue
                if len(b64) <= img_budget:
                    content.append({"type": "image", "data": b64, "mimeType": mime})
                    img_budget -= len(b64)
                else:
                    omitted += 1
        # Text summary: accumulate against a RUNNING budget (the box can emit an unbounded NUMBER of
        # rich results), stopping as soon as it is spent - so transient host RAM is bounded too, not just
        # the final reply. Mirrors the image budget above.
        body: list = []
        text_budget = _MAX_TOTAL_TEXT
        text_truncated = False

        def take(s: str) -> None:
            nonlocal text_budget, text_truncated
            if text_budget <= 0:
                text_truncated = True
                return
            clip = _clip(s, text_budget)
            if len(clip) < len(s):
                text_truncated = True
            body.append(clip)
            text_budget -= len(clip)

        # ONE FLAG FOR BOTH STREAMS, which is all `ExecutionResult` carries: on a call whose OTHER stream
        # was the one cut, this stream's exact count reads "at least" too. That is still true (an exact
        # count is a lower bound of itself), and it is the only claim the flag supports.
        if r.stdout.strip():
            raw_out = r.stdout.rstrip()
            take(_show_cut_stream(raw_out, _MAX_TEXT) if r.truncated
                 else _clip(_untrusted(raw_out), _MAX_TEXT))
        # `code_stderr`: the same reason the LangChain renderer uses it. kern and the workload share
        # one stderr, and this string is read by a model, so kern's own `note:`/`warning:` lines are
        # context spent on the runtime's housekeeping and are easy to mistake for the code's errors.
        # Bound to a local because `code_stderr` is a PROPERTY that rescans the whole stream on every
        # read: measured 16 ms on a 200k-line stderr, so reading it twice in one statement doubled it.
        # `stdout` above is a plain field and costs nothing to repeat; this one is not.
        code_err = r.code_stderr
        if code_err.strip():
            raw_err = code_err.rstrip()
            take(_MARK_STDERR + "\n" + (_show_cut_stream(raw_err, _MAX_TEXT) if r.truncated
                                         else _clip(_untrusted(raw_err), _MAX_TEXT)))
        for res in r.results:
            if text_budget <= 0:
                text_truncated = True
                break  # stop READING further results, not just trimming - bounds transient RAM
            # surface text-shaped rich results: HTML, SVG (XML text), Markdown, JSON. SVG/markdown were
            # dropped before (only html/json were checked), so a cell that returns an SVG was invisible.
            rich = (res.data.get("text/html") or res.data.get("image/svg+xml")
                    or res.data.get("text/markdown") or res.data.get("application/json"))
            if isinstance(rich, str) and rich:  # box-controlled: only surface an actual string
                take(_MARK_RICH + "\n" + _clip(_untrusted(rich), _MAX_RICH))
        # tail + notes are appended AFTER the budget, so the exit code and the truncation notes can never
        # be clipped away in the high-output case (exactly when they matter most).
        # THE REASON TRAVELS WITH THE TYPE, because the type alone is not always actionable. MEASURED on
        # this channel: an externally stopped box (a `kern stop`, a signal, the host out of memory) gave
        # the model `(no output)` and `[exit 137, sandbox fault: killed]` and nothing else, while a real
        # OOM gave it kern's whole sentence on stderr. The binding knows why in both cases, and the
        # message is where it says so - naming the alternatives for `killed`, the limit for `timeout`,
        # the scratch charge for `oom`. Appended for EVERY type rather than for the one that prompted
        # this: a per-type branch here is a second place to keep in step with the taxonomy.
        # THE PROVENANCE STAMP, folded into the frame that is already on every reply so it costs no line.
        # WHY IT IS HERE. A later pass wired this server into Cursor correctly, asked the agent to
        # "run print(sum(range(10))) in the sandbox", and got "The sandbox run completed successfully.
        # Output: 45" from the client's OWN python, with this server's workspace untouched for eleven days.
        # Four probes said host: the caller's `init.scope` cgroup, the host's full `/dev`, `Seccomp: 0`
        # where a box is always 2, and the machine's hostname. The isolation was never involved, which is
        # the point: a client that owns the word "sandbox" can answer with its own shell and SAY it
        # sandboxed the run. Nothing in the reply could contradict it, because there was no reply.
        # The stamp is the cheapest thing that can: a reply carrying `kern <version>` came from this
        # server talking to a binary that answered `kern <version>` to `--version`
        # (`_verify_is_kern`), and a shell that is not kern cannot produce it. A cell cannot forge it
        # either: `_MARK_EXIT` is neutralised in box output, so a cell printing the whole frame gets
        # labelled "printed by the code, not the sandbox".
        stamp = self._session()._kern_version or "kern"
        tail = f"{_MARK_EXIT}{r.exit_code} in {stamp}"
        if r.fault:
            tail += f", sandbox fault: {r.fault.type}"
            # Bounded, and inside the tail that is deliberately exempt from the aggregate budget: the
            # reason is worth less than the output it must never displace.
            # Whitespace-collapsed AFTER the clip, not before: `_clip` puts its own
            # "...[truncated N chars]" annotation on a NEW line, which would split the tail in two and
            # leave the model a note that reads like output.
            reason = " ".join(_clip(" ".join((r.fault.message or "").split()), _MAX_FAULT_REASON).split())
            if reason:
                tail += f": {reason}"
        tail += "]"
        notes = [tail]
        # ON THE REPLY FOR THE CELL THAT ENDED THE INTERPRETER, and only there: a LOCAL, so "said once"
        # is structural instead of a field somebody has to remember to clear. Only kernel mode sets it,
        # because only there was state supposed to persist.
        if reset_note is not None:
            notes.append(reset_note)
        if omitted:
            notes.append(f"[{omitted}{_MARK_IMG_TAIL}")
        if text_truncated:
            notes.append(_MARK_TRUNC)
        text = ("\n\n".join(body) if body else "(no output)") + "\n\n" + "\n".join(notes)
        content.append({"type": "text", "text": text})
        return content, (not r.success)


_TERMINAL_HELP = """kern MCP {v}: a kern sandbox for any MCP client (run_code, write_file, read_file, list_files).

It is not run by hand: your MCP client starts it and talks to it over stdin/stdout, so typed at a
prompt it would only wait. Register it once in the client, then ask the model to run code:

  {{ "mcpServers": {{ "kern": {{ "command": "kern-mcp" }} }} }}     Cursor, Claude Desktop, LM Studio
  claude mcp add kern -- kern-mcp                               Claude Code

The code runs in a kern sandbox with no network. `kern sandbox ls` and `kern top` show the
sandboxes while they run, `kern sandbox history` afterwards.
Every client: https://github.com/getkern/kern/blob/main/docs/SANDBOX.md#mcp-server
"""


def _terminal_help() -> bool:
    """Print what this is and how to register it when a PERSON started it: `--help`/`-h`, or stdin a
    terminal. MEASURED: `kern-mcp` typed at a prompt printed nothing and waited for JSON-RPC, which reads
    as a hung command. No MCP client gives the server a terminal for stdin, so this never fires for one."""
    args = sys.argv[1:]
    if not (any(a in ("-h", "--help") for a in args) or sys.stdin.isatty()):
        return False
    sys.stderr.write(_TERMINAL_HELP.format(v=__version__))
    return True


def main() -> None:
    if _terminal_help():
        return
    # Non-fatal kern notes (the uncapped-caps warning, the overlayfs-scratch note) are diagnostics for a
    # human at a terminal; on the MCP channel they would land in the model's run_code output as if the
    # cell had printed them. Default them off (KERN_QUIET) so tools/call returns only the cell's own
    # stdout/stderr. Fault classification survives it because the signals it rests on are not notes: the
    # `oom` verdict comes from the 3rd byte of KERN_STARTED_FD (a pipe the workload never holds), and the
    # OOM sentence it falls back to on an older kern is printed on the SIGKILL path regardless of
    # KERN_QUIET - measured both ways on this host. Set KERN_MCP_QUIET=0 to restore the notes.
    if os.environ.get("KERN_MCP_QUIET", "1").strip().lower() not in ("0", "false", "no", ""):
        os.environ["KERN_QUIET"] = "1"
    server = _Server()
    server.start_image_fetch()
    # Deterministic stdio encoding regardless of the operator's locale: UTF-8 out (so ensure_ascii=False
    # is safe and never raises), and tolerant in, so a bad byte can't crash the transport.
    for stream, kw in ((sys.stdout, {"errors": "replace"}), (sys.stdin, {"errors": "replace"})):
        try:
            stream.reconfigure(encoding="utf-8", **kw)
        except (AttributeError, ValueError):
            pass
    # THE READER IS ITS OWN THREAD so a `notifications/cancelled` is seen while a call runs: read in
    # line with the calls, it waited behind the very request it cancelled. It reads and parses, and
    # answers what cannot be parsed, exactly as before; a cancellation is recorded at once, and every
    # other message goes to the request loop in order. `None` in the queue ends the loop.
    inbox: "queue.Queue" = queue.Queue()

    def _read() -> None:
        try:
            while True:
                # readline(_MAX_FRAME) returns AT MOST _MAX_FRAME chars, so a client flooding a gigabyte
                # with no newline is read in bounded chunks instead of buffering into host RAM.
                line = sys.stdin.readline(_MAX_FRAME)
                if line == "":  # EOF
                    break
                if len(line) >= _MAX_FRAME and not line.endswith("\n"):
                    # Oversize frame with no newline: drain the REST of this line so the next read starts at a
                    # fresh message boundary (resync), rather than parsing the tail of a giant frame.
                    #
                    # 🔴 AND ANSWER IT, because dropping it in silence leaves the client waiting FOREVER on
                    # an id that will never come back. MEASURED: a 10 MB `code` argument through `run_code`
                    # left the server alive and correct and the caller hung, with no error, no timeout and
                    # no way to tell a dropped frame from a slow one. The `id` is at the START of a
                    # JSON-RPC frame, which is inside the bytes already read, so the one thing the client
                    # needs is recoverable even though the frame is not parseable. If it is not there, the
                    # silence is unavoidable and is the only case left.
                    mid = _prefix_id(line)
                    while True:
                        chunk = sys.stdin.readline(_MAX_FRAME)
                        if chunk == "" or chunk.endswith("\n"):
                            break
                    if mid is not None:
                        server._error(
                            mid,
                            -32600,
                            f"request frame exceeds this server's {_MAX_FRAME} character limit and was "
                            f"dropped; nothing ran. Send less in one call: for a large `code`, write it "
                            f"to the workspace with write_file and run it from there",
                        )
                    continue
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line, parse_constant=_not_json)
                except (ValueError, RecursionError) as e:
                    # JSONDecodeError (a ValueError) is the ordinary malformed frame. RecursionError is the
                    # hostile one: `[`*100000 is SYNTACTICALLY valid, so the decoder recurses past the
                    # interpreter's limit and raises something that is NOT a JSONDecodeError. Caught only as
                    # JSONDecodeError, it escaped the loop and killed the connection - one frame, no reply to
                    # anything after it.
                    #
                    # 🔴 AND EVERY ID ON THE LINE IS ANSWERED, for the reason the oversize frame above is:
                    # a dropped frame leaves its client waiting forever. MEASURED before this: two `ping`s
                    # on one line, a frame cut short, and a line that is not JSON each got NO reply, and
                    # the server answered the next well-formed line normally, so nothing marked the loss.
                    # Nothing on the line runs - it is not one message, so which part was meant cannot be
                    # known - and each id gets -32700.
                    #
                    # WITH NO ID ON THE LINE THE ANSWER CARRIES `"id": null`, which is JSON-RPC 2.0's
                    # rule for a parse error (section 5: "If there was an error in detecting the id in
                    # the Request object, it MUST be Null"). MEASURED before (3 of 3): a line that is not
                    # JSON got no answer at all, so a client could not tell a server that dropped it
                    # from one still working. MCP 2025-11-25 makes the error's id optional for the same
                    # case; null is the form this server's 2024-11-05 JSON-RPC base defines.
                    why = _clip(str(e), _MAX_NAME)
                    said = (
                        f"this line is not ONE JSON-RPC message ({why}), so nothing on it ran. The "
                        f"stdio transport carries exactly one message per line, each ending in a "
                        f"newline"
                    )
                    ids = _unparsed_ids(line)
                    for mid in ids:
                        server._error(mid, -32700, said)
                    if not ids:
                        server._send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": said}})
                    continue
                if not isinstance(msg, dict):
                    continue
                if msg.get("method") == "notifications/cancelled":
                    server.handle(msg)
                    continue
                inbox.put(msg)
        except (KeyboardInterrupt, BrokenPipeError, OSError, ValueError):
            pass
        finally:
            inbox.put(None)

    threading.Thread(target=_read, name="kern-mcp-stdin", daemon=True).start()
    try:
        while True:
            msg = inbox.get()
            if msg is None:  # EOF, or the reader could not go on
                break
            try:
                server.handle(msg)
            except (KeyboardInterrupt, BrokenPipeError):
                raise  # the client is gone or the operator interrupted: leave the loop, do not "recover"
            except MemoryError:
                # Deliberately NOT contained. Answering a MemoryError means composing and writing a
                # reply from a state where the allocator has just failed, so the next _send can die
                # PART WAY THROUGH a frame and leave a truncated line on the wire. For a
                # newline-delimited protocol that is the worst outcome available: the client parses
                # half a message instead of seeing the connection close. Dying clean beats replying
                # from a state that cannot hold. A client cannot reach this by flooding (peak RSS is
                # flat at ~55 MB from 64 MB of input through 2 GB), so if it fires the pressure came
                # from the host, another process or a cgroup limit, and this process is not the one
                # that gets to decide it is fine.
                raise
            except Exception:
                # Defence in depth, not a substitute for the guards above. Every handler already contains
                # its own failures, but this is a long-lived stdio service: an unforeseen bug on ONE
                # message must cost that one reply, never the connection and every request after it.
                traceback.print_exc(file=sys.stderr)
    except (KeyboardInterrupt, BrokenPipeError):
        pass  # client closed the pipe or Ctrl-C: shut down cleanly (nobody left to answer)
    finally:
        server.close()


if __name__ == "__main__":
    main()
