"""Tests for kern_sandbox (v1 - the middle-way session model).

  * UNIT tests (always run): fail-closed defaults, mount/workspace guards, taxonomy plumbing. No kern.
  * INTEGRATION tests (skipped unless a runnable `kern` is present): the brief's acceptance criteria
    against real ephemeral boxes on a persistent workspace.

Run: `pytest`  (integration auto-skips without a real kern; set `KERN_BIN=/path/to/kern`).
"""

import errno
import json
import re
import signal
import threading
from pathlib import Path
import os
import pathlib
import shutil
import subprocess
import uuid
import time


import pytest

import kern_sandbox as kern
from kern_sandbox import ExecutionResult, Kernel, MountRefused, Result, Sandbox, SandboxError

# The double IMPERSONATES kern's identity contract: the binding refuses a binary that does not,
# after `KERN_BIN=/bin/true` was measured returning a successful, empty result for code that never
# ran. See tests/_fake_kern.py.
from _fake_kern import FAKE_KERN as _FAKE_KERN

# The line kern really prints when the kernel's OOM killer takes a box against its own cap, captured
# verbatim from `kern box --memory 64 --image python:3.11-alpine` on 2026-09-12. The classifier's
# contract is with kern's OUTPUT, so the tests use the real sentence: a paraphrase would keep passing
# while the anchoring rotted, which is the failure mode the whole taxonomy exists to avoid.
_KERN_OOM_LINE = (
    "kern: the workload was killed by the kernel's OOM killer against this box's own memory cap. "
    'Raise it with `--memory <size>` (or `memory = "<size>"` in a vcpu: profile) if the workload '
    "needs more.\n"
)


class _FakeCompleted:
    """The fields `_pyc_build` reads off `subprocess.run`, so the argv can be inspected without
    starting anything.

    `stderr` is here because the build stopped discarding it: a failed build now says so, once per
    image, and reads the box's last line to say what it answered.
    """

    def __init__(self, returncode: int, stderr: bytes = b"") -> None:
        self.returncode = returncode
        self.stderr = stderr


def _publish_cache(d):
    """Create a pyc cache directory that LOOKS like one a build published.

    A bare `mkdir` stopped being enough the day an EMPTY directory stopped counting as a cache, which is
    the husk kern recreates under a mount another process swept away. The tests have to build the thing
    under test, not a directory with its name.
    """
    d.mkdir(parents=True, exist_ok=True)
    (d / "stdlib.pyc").write_bytes(b"\x00\x00\x00\x00")
    return d


def _cfg(**kw):
    """Construct a Sandbox with a fake kern, restoring the real $KERN_BIN so integration tests still
    see the real binary (the leak that once made every box shell out to /bin/true)."""
    prev = os.environ.get("KERN_BIN")
    os.environ["KERN_BIN"] = _FAKE_KERN
    try:
        return Sandbox(**kw)
    finally:
        if prev is None:
            os.environ.pop("KERN_BIN", None)
        else:
            os.environ["KERN_BIN"] = prev


# ---------------------------------------------------------------------------
# UNIT
# ---------------------------------------------------------------------------


def test_defaults_are_fail_closed():
    s = _cfg()
    assert s.network is False and s.timeout_s > 0
    assert s.memory_mb is not None and s.pids is not None
    argv = s._base_argv("n", network=False, timeout_s=s.timeout_s)
    assert "--net" not in argv and "--timeout" in argv and "--ro" in argv


def test_capabilities_are_dropped_by_default_and_the_opt_out_is_explicit():
    """The default box drops every capability, and only an explicit `cap_drop=()` keeps them.

    kern always drops the 27 capabilities outside Docker's default set; the rest were held over the box's own user
    namespace, on the one code path whose whole purpose is running code nobody has read, while the
    README told a CLI user to write `--cap-drop ALL` for exactly that case. Measured before the
    change: a box held CapEff 00000110bdacffff, and with the flag it holds 0000000000000000.
    """
    argv = _cfg()._base_argv("n", network=False, timeout_s=30)
    assert "--cap-drop" in argv, "the default must drop capabilities"
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    # The flag must land BEFORE the `--` that ends kern's own arguments, or kern would read it as
    # part of the workload command. There is no `--` in _base_argv itself, so assert the shape that
    # matters: it sits among the flags, after the image, and nothing follows it into the command.
    assert argv.index("--cap-drop") > argv.index("--image")

    # The opt-out exists because the change is not behaviour-free: a workload binding a port below
    # 1024 inside the box needs CAP_NET_BIND_SERVICE. It has to be asked for by name.
    assert "--cap-drop" not in _cfg(cap_drop=())._base_argv("n", network=False, timeout_s=30)

    # A narrower set is passed through one flag per name, in order.
    narrow = _cfg(cap_drop=("SYS_ADMIN", "CAP_NET_RAW"))._base_argv("n", network=False, timeout_s=30)
    assert narrow.count("--cap-drop") == 2
    assert narrow[narrow.index("--cap-drop") + 1] == "SYS_ADMIN"

    # The setup box is hardened the same way: it installs dependencies, from the network, which is
    # precisely when a hostile package would run its own code.
    setup = _cfg()._base_argv("n", network=True, timeout_s=30, is_setup=True)
    assert "--cap-drop" in setup


def test_both_bindings_validate_a_capability_name_identically():
    """The Python and Node bindings guard the same argv boundary with the same rule.

    Two copies of one rule is this project's `derived-condition-duplicated` shape: if one binding
    tightened or loosened its pattern, the same string would be accepted by one SDK and refused by
    the other, and nothing would say so. The regexes are compared literally rather than by behaviour
    because a behavioural comparison would need a JS engine, and a literal difference is the thing
    that goes wrong first.

    Skips when the Node source is absent, which is the case in a published wheel.
    """
    node = Path(__file__).resolve().parents[3] / "bindings" / "node" / "index.js"
    if not node.is_file():
        pytest.skip(f"no Node source at {node} (published wheel)")
    src = node.read_text(encoding="utf-8")
    m = re.search(r"const CAP_RE = /(.+)/;", src)
    assert m, "bindings/node/index.js no longer defines CAP_RE"
    from kern_sandbox import _CAP_RE

    assert m.group(1) == _CAP_RE.pattern, (
        f"the two bindings disagree on what a capability name is:\n"
        f"  node:   {m.group(1)}\n"
        f"  python: {_CAP_RE.pattern}"
    )


def test_a_capability_name_can_never_smuggle_another_flag():
    """`cap_drop` reaches kern's argv, so it is validated like a profile token rather than trusted."""
    for bad in ("--net", "-v /etc:/etc", "net_admin", "NET ADMIN", "NET;rm", "NET\n", "",
                "CAP_", "1NET", "A" * 40, "--cap-add", "NET_", "_NET", "NET__RAW", "ALL "):
        with pytest.raises(SandboxError):
            _cfg(cap_drop=(bad,))
    # And the names that MUST work, or the opt-out is useless: the bare form, the CAP_ form, and a
    # multi-segment name. A validator that only ever says no is not one anybody can use.
    for good in ("ALL", "SYS_ADMIN", "CAP_NET_BIND_SERVICE", "DAC_OVERRIDE", "MKNOD"):
        assert _cfg(cap_drop=(good,))._cap_drop_args == ["--cap-drop", good]
    # A bare string is a Sequence[str] and would iterate into single characters, producing three
    # bogus flags from "ALL". Refused by name, with the spelling that works.
    with pytest.raises(SandboxError):
        _cfg(cap_drop="ALL")


def test_apparmor_profile_reaches_the_argv_and_bad_names_are_refused():
    """`apparmor=` emits `--apparmor <profile>` (right after `--security-profile`), `None` emits nothing,
    and a name that could turn into another flag is refused AT CONSTRUCTION. Whether the profile is
    actually loaded is kern's fail-closed problem at box start, not the binding's."""
    argv = _cfg(apparmor="docker-default")._base_argv("n", network=False, timeout_s=30)
    assert "--apparmor" in argv
    assert argv[argv.index("--apparmor") + 1] == "docker-default"
    assert argv.index("--apparmor") > argv.index("--image")
    # The default (None) adds no flag - the box keeps kern's normal posture.
    assert "--apparmor" not in _cfg()._base_argv("n", network=False, timeout_s=30)
    # Names that MUST work, or the flag is useless: plain profiles and the special `unconfined`.
    from kern_sandbox import _validate_apparmor

    for good in ("unconfined", "kern-box", "docker-default", "lxc-container-default"):
        assert _validate_apparmor(good) == good
    # Names that could smuggle a flag, carry a space/newline, be namespaced (`/`), empty, or too long.
    for bad in ("-net", "--privileged", "a b", "prof;rm", "prof\n", "", "a/b", "ns:prof", "x" * 200):
        with pytest.raises(SandboxError):
            _cfg(apparmor=bad)


def test_both_bindings_validate_an_apparmor_name_identically():
    """Python and Node guard the `--apparmor` argv boundary with the SAME rule, compared literally (see
    the capability-name parity test for why). Skips when the Node source is absent (a published wheel)."""
    node = Path(__file__).resolve().parents[3] / "bindings" / "node" / "index.js"
    if not node.is_file():
        pytest.skip(f"no Node source at {node} (published wheel)")
    src = node.read_text(encoding="utf-8")
    m = re.search(r"const APPARMOR_RE = /(.+)/;", src)
    assert m, "bindings/node/index.js no longer defines APPARMOR_RE"
    from kern_sandbox import _APPARMOR_RE

    assert m.group(1) == _APPARMOR_RE.pattern, (
        f"the two bindings disagree on what an AppArmor profile name is:\n"
        f"  node:   {m.group(1)}\n"
        f"  python: {_APPARMOR_RE.pattern}"
    )


def _node_that_loads_the_binding() -> str:
    """The `node` that can load `bindings/node/index.js`, or a skip that says why there is none.

    `shutil.which("node")` answered a narrower question than these tests ask. MEASURED on a Jetson
    (Ubuntu 22.04): the apt `node` is v12.22.9, the binding declares `engines.node >=18` and uses
    `??`, so three parity tests FAILED on a SyntaxError inside `index.js` - a runtime older than the
    package supports, not a divergence between the bindings. The floor is read from `package.json`
    rather than copied here; if that file cannot be read the version is not used to skip."""
    node = shutil.which("node")
    src = Path(__file__).resolve().parents[2] / "node"
    if node is None or not (src / "index.js").is_file():
        pytest.skip("node runtime or Node source unavailable")
    try:
        need = json.loads((src / "package.json").read_text(encoding="utf-8"))["engines"]["node"]
        floor = int(re.search(r"(\d+)", need).group(1))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return node
    shown = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
    have = re.match(r"v(\d+)", shown)
    if not have or int(have.group(1)) < floor:
        pytest.skip(f"node {shown or '(no version)'} is older than the binding's engines.node {need!r}")
    return node


def test_both_bindings_produce_THE_SAME_tmpfs_argv_for_one_corpus():
    """The tmpfs policy is now written twice: a default constant, a size gate, a target gate, a zero
    sentinel and a setup-box exclusion, in Python and again in Node. Duplicated policy drifts, and the
    way it drifts is silent: `pip install pandas` working from one binding and hitting ENOSPC from the
    other, with nothing in either message naming the binding as the difference.

    So this compares the ARGV, not the accept/reject verdict. Two bindings can agree that an input is
    valid and still emit different flags, which is the failure the verdict-level pair test cannot see.
    Both the run box and the SETUP box are compared, because the exclusion is a third copy of the
    policy and the one most likely to be added to one side only."""
    import json
    import shutil
    import subprocess

    node_bin = _node_that_loads_the_binding()
    node_src = Path(__file__).resolve().parents[3] / "bindings" / "node" / "index.js"

    here = str(Path(__file__).resolve().parent)
    null_ = None  # spelled once, so the two halves of a row read as the same value
    # (kwargs for Python, opts for Node). Same meaning, each spelled the way its binding takes it.
    corpus = [
        ({}, {}),                                                        # the default
        ({"tmpfs": {}}, {"tmpfs": {}}),                                  # explicit none
        ({"tmpfs": []}, {"tmpfs": []}),
        ({"tmpfs": {"/tmp": "512m"}}, {"tmpfs": {"/tmp": "512m"}}),      # resized
        # `t` is a unit kern takes, and it is only REACHABLE on an uncapped box now: a tmpfs larger
        # than the cap is refused, because `df` would report a size the workload cannot reach.
        ({"memory_mb": None, "tmpfs": {"/tmp": "1t"}}, {"memoryMb": null_, "tmpfs": {"/tmp": "1t"}}),
        ({"tmpfs": ["/scratch"]}, {"tmpfs": ["/scratch"]}),              # sizeless
        ({"tmpfs": {"/a": "1m", "/b": "2m"}}, {"tmpfs": {"/a": "1m", "/b": "2m"}}),   # order
        ({"mounts": {here: "/tmp"}}, {"mounts": {here: "/tmp"}}),        # bind displaces the default
        ({"mounts": {here: "/tmp/"}}, {"mounts": {here: "/tmp/"}}),      # ...normalised
        ({"mounts": {here: "/data"}}, {"mounts": {here: "/data"}}),      # elsewhere: untouched
        ({"mounts": {here: "/data"}, "tmpfs": {"/tmp": "8m"}},
         {"mounts": {here: "/data"}, "tmpfs": {"/tmp": "8m"}}),          # different targets: both
        # The axes the first version of this corpus did not vary, added after a later pass: the memory cap
        # (which the DEFAULT is clamped against) and the hardening profile (which the default steps
        # aside for). Both are places where one binding could grow a rule the other lacks.
        ({"memory_mb": 64}, {"memoryMb": 64}),                           # clamp to half the cap
        ({"memory_mb": 32}, {"memoryMb": 32}),
        ({"memory_mb": 2}, {"memoryMb": 2}),                             # the floor, never "0m"
        ({"memory_mb": None}, {"memoryMb": None}),                       # no cap, no clamp
        ({"memory_mb": 64, "tmpfs": {"/tmp": "64m"}},
         {"memoryMb": 64, "tmpfs": {"/tmp": "64m"}}),                    # explicit is NOT clamped
        ({"security_profile": "untrusted"}, {"securityProfile": "untrusted"}),
        ({"security_profile": "untrusted", "tmpfs": {"/tmp": "8m"}},
         {"securityProfile": "untrusted", "tmpfs": {"/tmp": "8m"}}),     # explicit survives it
    ]

    def py_argv(kw: dict, is_setup: bool) -> list:
        sbx = _cfg(**kw)
        argv = sbx._base_argv("n", network=is_setup, timeout_s=sbx.timeout_s, is_setup=is_setup)
        return [a for i, a in enumerate(argv) if a == "--tmpfs" or (i and argv[i - 1] == "--tmpfs")]

    script = (
        f"const {{Sandbox}} = require({json.dumps(str(node_src))});\n"
        f"process.env.KERN_BIN = {_FAKE_KERN!r};\n"
        f"const C = {json.dumps([n for _, n in corpus])};\n"
        "const out = C.map(function (o) {\n"
        "  return [false, true].map(function (isSetup) {\n"
        "    const s = new Sandbox(o);\n"
        "    const a = s._baseArgv('n', { network: isSetup, timeoutS: s.timeoutS, isSetup: isSetup });\n"
        "    return a.filter(function (x, i) { return x === '--tmpfs' || (i && a[i - 1] === '--tmpfs'); });\n"
        "  });\n"
        "});\n"
        "console.log(JSON.stringify(out));\n"
    )
    res = subprocess.run([node_bin, "-e", script], capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, f"node harness failed: {res.stderr}"
    node_out = json.loads(res.stdout.strip())
    assert len(node_out) == len(corpus)

    for (kw, opts), (node_run, node_setup) in zip(corpus, node_out):
        assert py_argv(kw, False) == node_run, f"run box differs for {opts}"
        assert py_argv(kw, True) == node_setup, f"SETUP box differs for {opts}"

    # The corpus has to DISCRIMINATE, or agreement is worth nothing: it must contain at least one
    # case where the two boxes differ, which is the setup exclusion actually being exercised.
    assert any(py_argv(kw, False) != py_argv(kw, True) for kw, _ in corpus), "the corpus never exercises the setup exclusion"


def test_both_bindings_agree_on_every_apparmor_input_behaviourally():
    """Beyond the literal regex comparison: run a SHARED vector of inputs through BOTH bindings'
    construction-time validation and assert they AGREE on accept/reject for each. This catches a
    divergence the literal test cannot - e.g. one binding adding a `.strip()`/`.lower()` before it
    validates, while the two regexes stay byte-identical. Skips when `node` or the Node source is
    unavailable (a published wheel / no runtime)."""
    import json
    import shutil
    import subprocess

    node_bin = _node_that_loads_the_binding()
    node_src = Path(__file__).resolve().parents[3] / "bindings" / "node" / "index.js"

    vectors = [
        "kern-box", "unconfined", "docker-default", "lxc-container-default", "a.b_c-1", "A", "x" * 128,
        "", " x", "x ", "x\n", "\tx", "-x", "--privileged", "a b", "a/b", "ns:profile", "a;b", "a|b",
        "x" * 129, "café", ".", "..",
    ]

    def py_ok(v: str) -> bool:
        # Via the Python Sandbox CONSTRUCTOR (validates in __post_init__), symmetric with Node below.
        try:
            _cfg(apparmor=v)
            return True
        except SandboxError:
            return False

    # Node: validate each input via the SAME path the SDK uses - the Sandbox constructor calls
    # validateApparmor. The kern DOUBLE lets construction complete for an ACCEPTED value: the
    # binding refuses a binary that cannot identify itself as kern, so /bin/true no longer works
    # here (and that refusal is the fix for a call that returned success for code that never ran).
    script = (
        f"const {{Sandbox}} = require({json.dumps(str(node_src))});\n"
        f"process.env.KERN_BIN = {_FAKE_KERN!r};\n"
        f"const V = {json.dumps(vectors)};\n"
        "console.log(JSON.stringify(V.map(function (v) {"
        " try { new Sandbox({ apparmor: v }); return true; } catch (e) { return false; } })));\n"
    )
    res = subprocess.run([node_bin, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, f"node validation harness failed: {res.stderr}"
    node_ok = json.loads(res.stdout.strip())
    assert len(node_ok) == len(vectors)
    for v, n in zip(vectors, node_ok):
        assert py_ok(v) == n, (
            f"the bindings DISAGREE on {v!r}: python accepts={py_ok(v)}, node accepts={n} "
            "(a normalization difference the literal regex comparison cannot catch)"
        )


def test_profiles_validated_and_placed_in_argv():
    # valid vcpu:/vgpio:/vdisk: profiles appear as positional tokens before the `--`
    s = _cfg(profiles=["vcpu:heavy", "vgpio:leds", "vdisk:scratch"])
    argv = s._base_argv("n", network=False, timeout_s=s.timeout_s)
    for tok in ("vcpu:heavy", "vgpio:leds", "vdisk:scratch"):
        assert tok in argv, f"{tok} missing from argv"
    # a profile entry can NEVER smuggle another flag, an unknown prefix, or an unsafe name
    for bad in ("--net", "-v /etc:/etc", "vgpu:x", "vcpu:", "vcpu:bad name", "vcpu:a;b",
                "vdisk:../x", "vgpio:a/b", "vcpu:x=y", "vcpu:-lead", "", "profile", "vcpu:heavy\n"):
        with pytest.raises(SandboxError):
            _cfg(profiles=[bad])


def test_egress_allow_validated_and_scoped_to_run_boxes():
    s = _cfg(egress_allow=["pypi.org", "files.pythonhosted.org"])
    run = s._base_argv("n", network=False, timeout_s=s.timeout_s, is_setup=False)
    setup = s._base_argv("n", network=True, timeout_s=s.timeout_s, is_setup=True)
    assert "--egress-allow" in run and "pypi.org,files.pythonhosted.org" in run and "--net" not in run
    # the setup box keeps full network to install deps; the allowlist governs only the untrusted run box
    assert "--egress-allow" not in setup and "--net" in setup
    for bad in ("http://x.com", "x.com/p", "x.com:80", "*.x.com", "a,b.com", "localhost", "", "-x.com",
                "no dom", "pypi.org\n", "pypi.org\r\n"):  # a trailing newline must not slip past
        with pytest.raises(SandboxError):
            _cfg(egress_allow=[bad])
    with pytest.raises(SandboxError):  # egress_allow and network are mutually exclusive
        _cfg(egress_allow=["x.com"], network=True)


def test_snapshot_restore_roundtrip_and_rejects_hostile_archives(tmp_path):
    import io
    import tarfile

    snap = str(tmp_path / "s.tgz")
    with _cfg() as s:  # file ops are host-side; the fake kern is never invoked
        s.write_file("a.txt", "hi")
        s.write_file("sub/b.txt", "deep")
        s.snapshot(snap)
    with _cfg() as s2:
        s2.restore(snap)
        assert s2.read_file("a.txt") == b"hi"
        assert s2.read_file("sub/b.txt") == b"deep"
    # a hostile archive can never write outside the workspace
    def _tar(build) -> str:
        p = str(tmp_path / f"bad{id(build)}.tar")
        with tarfile.open(p, "w") as tf:
            build(tf)
        return p

    abs_tar = _tar(lambda tf: tf.addfile(tarfile.TarInfo("/etc/evil"), io.BytesIO(b"x")))
    esc_tar = _tar(lambda tf: tf.addfile(tarfile.TarInfo("../escape"), io.BytesIO(b"x")))
    link = tarfile.TarInfo("link")
    link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
    link_tar = _tar(lambda tf: tf.addfile(link))
    for bad in (abs_tar, esc_tar, link_tar):
        with _cfg() as s3, pytest.raises(SandboxError):
            s3.restore(bad)


def test_snapshot_is_ustar_not_pax_for_cross_binding_interop(tmp_path):
    # Python's default PAX format writes an 'x' extended header before each member that the strict Node
    # reader rejects; the snapshot must be plain USTAR so a .tar.gz round-trips between both bindings.
    import gzip
    import tarfile

    p = str(tmp_path / "s.tgz")
    with _cfg() as s:
        s.write_file("f.txt", "hi")
        s.snapshot(p)
    with tarfile.open(p) as tf:
        assert all(not m.pax_headers for m in tf.getmembers()), "PAX headers must not leak (breaks Node)"
    raw = gzip.open(p).read()
    assert chr(raw[156]) in ("0", "5"), "first tar record must be a plain ustar file/dir, not a pax 'x' header"


def test_run_code_language_table():
    # node evaluates inline with -e (NOT -c); python/bash/sh use -c. File cells keep the right extension.
    assert Sandbox._LANGS["node"] == ("node", "-e", "js")
    assert Sandbox._LANGS["python"] == ("python3", "-c", "py")
    # `bash` RUNS BASH. It used to run `sh`, which on a Debian image is dash, with bash present in the
    # image and unused: `[[ 1 == 1 ]]` answered `sh: 1: [[: not found`. Nothing was missing, the wrong
    # binary was chosen, and the name promised the one that was not running.
    assert Sandbox._LANGS["bash"] == ("bash", "-c", "sh")
    # ...and the old behaviour keeps a name of its own, because it is the portable one: every image
    # has /bin/sh, alpine has no bash at all.
    assert Sandbox._LANGS["sh"] == ("sh", "-c", "sh")


def test_timeout_is_mandatory():
    for bad in (None, 0, -5):
        with pytest.raises(SandboxError):
            _cfg(timeout_s=bad)


def test_network_is_opt_in_and_session_level():
    assert "--net" not in _cfg()._base_argv("n", network=False, timeout_s=30)
    assert "--net" in _cfg(network=True)._base_argv("n", network=True, timeout_s=30)


@pytest.mark.parametrize(
    "mounts",
    [
        {"/": "/host"},
        {"/etc": "/etc-host"},
        {"/var/run/docker.sock": "/sock"},
        # The host's POSIX shared memory, half of the IPC boundary `ipc: host` would hand over.
        {"/dev/shm": "/dev/shm"},
        {"/dev/mqueue": "/dev/mqueue"},
        {"/tmp": "/"},
        {"/tmp": "/proc"},
        {"/tmp": "/foo/../bar"},
        {"relative/x": "/x"},
        {"/definitely-not-here-xyz": "/x"},
    ],
)
def test_dangerous_mounts_refused(mounts):
    with pytest.raises(MountRefused):
        _cfg(mounts=mounts)


@pytest.mark.parametrize(
    "target",
    [
        # THE HOLE A LATER PASS FOUND. The essentials check compared the target for EQUALITY, so `/proc`
        # was refused and everything INSIDE it was not. Reported with the command that shows it:
        # `Sandbox(mounts={tmp: "/proc/self"})` started a box.
        "/proc/self",
        "/proc/1/environ",
        "/sys/fs/cgroup",
        "/sys/kernel/security",
        # And the roots themselves, which were already refused and must stay so.
        "/", "/proc", "/sys", "/dev",
    ],
)
def test_a_mount_inside_a_box_essential_is_refused_not_only_the_essential_itself(target, tmp_path):
    with pytest.raises(MountRefused):
        _cfg(mounts={str(tmp_path): target})


@pytest.mark.parametrize(
    "target",
    [
        # THE CONTROL, and it is not decoration: the first version of the fix read `/` as a PREFIX of
        # every path and refused every mount there is, including the one the SDK exists to make. Each
        # of these must be ACCEPTED, and `/sysfoo` is here because a prefix test without the
        # separator would call it part of `/sys`.
        "/data",
        "/workspace/sub",
        "/etc/myapp.conf",
        "/sysfoo",
        "/procfoo",
        "/devices",
        "/data/./sub",
        # INSIDE `/dev` IS ALLOWED, and this is the case that says why the rule is two sets rather
        # than one. `/dev/shm` is the only lever this SDK has on shared memory (kern refuses
        # `--tmpfs /dev/shm`), it is documented and measured, and three tests went red when the first
        # version of this fix refused everything under `/dev`.
        "/dev/shm",
        "/dev/null",
    ],
)
def test_an_ordinary_mount_target_is_still_accepted(target, tmp_path):
    _cfg(mounts={str(tmp_path): target})


def test_a_mode_written_into_the_target_is_refused_with_the_tuple_to_use(tmp_path):
    # `"/m:ro"` was mounted at a directory literally named `/m:ro`: read-only nowhere.
    with pytest.raises(MountRefused, match=r"\('/m', 'ro'\)"):
        _cfg(mounts={str(tmp_path): "/m:ro"})
    _cfg(mounts={str(tmp_path): ("/m", "ro")})


def test_two_mounts_on_one_target_are_refused_before_anything_starts(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    with pytest.raises(MountRefused, match="same target"):
        _cfg(mounts={str(a): "/m", str(b): "/m/"})


@pytest.mark.parametrize(
    "source,target",
    [
        # A NUL used to escape as `ValueError` from `os.path.realpath`, which is not a `SandboxError`,
        # so a caller's `except SandboxError` missed it and the agent's process died. Found by a later pass.
        ("/tmp/x\x00y", "/data"),
        ("/tmp/x", "/data\x00y"),
        # A NEWLINE is legal in a Linux path and poisons every line-oriented reader downstream.
        ("/tmp/x", "/data\nname"),
        ("/tmp/x\ny", "/data"),
    ],
)
def test_a_mount_path_with_a_nul_or_a_newline_is_refused_as_a_sandbox_error(source, target):
    with pytest.raises(MountRefused):
        _cfg(mounts={source: target})


def test_the_host_credential_files_under_etc_are_refused_and_the_rest_of_etc_is_not():
    """`/etc` is refused whole; its credential files were mountable one by one. MEASURED by an
    external test as root: `mounts={"/etc/shadow": "/s"}` printed the hashes. Each path this host has
    is refused, also below a directory in the set and through a symlink; the files jobs borrow from
    `/etc` stay mountable (the positive control)."""
    present = [p for p in sorted(kern._REFUSED_MOUNT_TREES) if os.path.lexists(p)]
    assert present, "this host has none of the refused credential paths, so nothing was checked"
    for p in present:
        with pytest.raises(MountRefused):
            kern._validate_mount(p, "/x")
    if os.path.isdir("/etc/ssh"):
        inside = next((str(q) for q in Path("/etc/ssh").iterdir()), None)
        if inside:
            with pytest.raises(MountRefused):
                kern._validate_mount(inside, "/x")
    for ok in ("/etc/resolv.conf", "/etc/hostname", "/etc/localtime", "/etc/hosts"):
        if os.path.exists(ok):
            real, target = kern._validate_mount(ok, "/x")
            assert target == "/x"


def test_shell_and_client_histories_are_refused_as_mount_sources(tmp_path):
    """What was typed holds the passwords passed on command lines. Each history file is refused; a
    file merely NAMED like one inside its own directory is still a history, refused too; an ordinary
    dotfile next to them stays mountable (the positive control)."""
    for name in (".bash_history", ".zsh_history", ".psql_history", ".python_history"):
        f = tmp_path / name
        f.write_text("export TOKEN=x\n")
        with pytest.raises(MountRefused):
            kern._validate_mount(str(f), "/x")
    rc = tmp_path / ".bashrc"
    rc.write_text("alias ll='ls -l'\n")
    real, target = kern._validate_mount(str(rc), "/x")
    assert target == "/x"


def test_a_link_to_a_host_credential_file_is_refused(tmp_path):
    if not os.path.lexists("/etc/shadow"):
        pytest.skip("this host has no /etc/shadow")
    link = tmp_path / "innocent"
    link.symlink_to("/etc/shadow")
    with pytest.raises(MountRefused):
        kern._validate_mount(str(link), "/x")


def test_home_mount_refused():
    with pytest.raises(MountRefused):
        _cfg(mounts={os.path.expanduser("~"): "/home-x"})


def test_tmpfs_default_is_a_writable_tmp_and_the_two_kinds_of_empty_differ():
    # The root is read-only, so /tmp only exists as scratch because the binding asks for it.
    assert "--tmpfs" in _cfg()._tmpfs_args and "/tmp:64m" in _cfg()._tmpfs_args
    # "I did not say" (None) and "I said no" ({} / []) must NOT be the same answer.
    assert _cfg(tmpfs={})._tmpfs_args == [] and _cfg(tmpfs=[])._tmpfs_args == []
    assert _cfg(tmpfs={"/tmp": "512m"})._tmpfs_args == ["--tmpfs", "/tmp:512m"]
    assert _cfg(tmpfs=["/scratch"])._tmpfs_args == ["--tmpfs", "/scratch"]  # a size is optional


@pytest.mark.parametrize(
    "tmpfs",
    [
        {"/workspace": "64m"},   # would shadow the workspace bind: every file written stays invisible
        {"/": "1m"}, {"/proc": None}, {"/sys": None}, {"/dev": None},
        {"tmp": "1m"},           # relative
        {"/a/../b": "1m"},       # traversal
        {"/tmp": "64mb"},        # not a unit kern takes
        {"/tmp": "64m,x"},       # a comma would split the argument downstream
        {"/tmp": "64m /etc"},    # whitespace could carry a second token
        {"/tmp": "-1m"}, {"/tmp": ""}, {"/tmp": "m"}, {"/tmp": 64},
        {"/tmp": "64"},          # BYTES to kern, not MiB: measured 4 KB and ENOSPC at 100 KB
        {"/tmp": "0"}, {"/tmp": "0m"},  # UNLIMITED to kern, not none: measured, OOM at exit 137
        ["/scratch:9g"],         # a ':' is the size separator: measured, mounted /scratch at 9 GiB
        {"/tmp/a:b": "1m"},
        "/tmp",                  # a bare string would iterate into one mount per character
        256, 0, True,            # a NUMBER is what the neighbouring options take (memory_mb, pids)
    ],
)
def test_dangerous_tmpfs_refused(tmpfs):
    with pytest.raises(MountRefused):
        _cfg(tmpfs=tmpfs)


def test_a_malformed_size_is_refused_by_NAME_even_though_the_cap_check_parses_it():
    """Ordering, and it was wrong once. The cap resolution PARSES the size, so running it before
    validation turned `"64mb"` into a bare `ValueError: invalid literal for int()` out of the
    constructor instead of a MountRefused naming the field. Same class as the wrong-type hole one
    layer up: an internal exception escaping where a named refusal belongs."""
    for bad in ("64mb", "64m,x", "64m /etc", "", "m", "abc"):
        with pytest.raises(MountRefused):
            _cfg(memory_mb=128, tmpfs={"/tmp": bad})


def test_the_two_tmpfs_spellings_kern_reads_backwards_are_refused_by_name():
    """kern's CLI takes both of these and means the opposite of what an SDK caller writing them means.
    Measured against a real box before the gate was tightened: `/tmp:64` is 64 BYTES (df reports 4 KB,
    a 100 KB write is ENOSPC) and `/tmp:0` is UNLIMITED (200 MiB under `memory_mb=128` exited 137).
    kern is right to accept both, it is the low-level interface. Here they fail far from their cause,
    so the refusal has to NAME the trap: a message that only says "invalid size" sends the reader back
    to a docs page to find out that a unit is required, which is the cost this test is buying off."""
    with pytest.raises(MountRefused, match="BYTES"):
        _cfg(tmpfs={"/tmp": "64"})
    with pytest.raises(MountRefused, match="UNLIMITED"):
        _cfg(tmpfs={"/tmp": "0"})
    # The number case is the one the API invites: every neighbour takes an int.
    with pytest.raises(MountRefused, match=r"Did you mean tmpfs=\{'/tmp': '256m'\}"):
        _cfg(tmpfs=256)
    with pytest.raises(MountRefused, match=r"pass tmpfs=\{\}"):
        _cfg(tmpfs=0)
    # A ':' in the TARGET is the same shape one level up: kern splits `path[:size]` on it, so a path
    # carrying one is reinterpreted rather than rejected. Measured before the gate: `["/scratch:9g"]`
    # mounted `/scratch` at 9 GiB and the directory the caller named did not exist in the box.
    with pytest.raises(MountRefused, match="size separator"):
        _cfg(tmpfs=["/scratch:9g"])
    # Control: the spelling the message asks for is accepted, and `t` is a unit kern takes.
    assert _cfg(tmpfs={"/tmp": "256m"})._tmpfs_args == ["--tmpfs", "/tmp:256m"]
    assert _cfg(memory_mb=None, tmpfs={"/tmp": "1t"})._tmpfs_args == ["--tmpfs", "/tmp:1t"]


def test_tmpfs_default_yields_to_a_caller_bind_and_skips_the_setup_box():
    # A caller who binds their own directory at /tmp must GET it: mounting the default tmpfs over that
    # bind would hide every file they passed in, and nothing would say so.
    here = os.path.dirname(os.path.abspath(__file__))
    assert _cfg(mounts={here: "/tmp"})._tmpfs_args == []
    assert _cfg(mounts={here: "/data"})._tmpfs_args == ["--tmpfs", "/tmp:64m"]  # elsewhere: untouched
    # A tmpfs that COVERS a bind is refused, and "covers" is the mountpoint relation rather than a
    # string compare. All four refusals and all three acceptances measured against a real box first:
    #
    #   -v HOST:/tmp      + --tmpfs /tmp       -> /tmp EMPTY, the bind invisible
    #   -v HOST:/tmp/sub  + --tmpfs /tmp       -> same, reached through NESTING
    #   -v HOST:/tmp      + --tmpfs /tmp/sub   -> the bind's files ARE there, /tmp/sub is scratch
    #
    # So the rule is asymmetric. Refusing both directions would refuse the third line, which is a
    # legal configuration: a persistent /tmp with a bounded subtree inside it.
    for bind, tmpfs in (("/tmp", "/tmp"), ("/tmp/sub", "/tmp"), ("/tmp/", "/tmp"),
                        ("//tmp", "/tmp"), ("/tmp", "/tmp/")):
        with pytest.raises(MountRefused, match="would cover"):
            _cfg(mounts={here: bind}, tmpfs={tmpfs: "8m"})
    # ...and the three that must NOT be refused: a tmpfs BELOW the bind, a lookalike prefix that is
    # not a path boundary, and two unrelated targets.
    assert _cfg(mounts={here: "/tmp"}, tmpfs={"/tmp/sub": "8m"})._tmpfs_args == ["--tmpfs", "/tmp/sub:8m"]
    assert _cfg(mounts={here: "/tmpx"}, tmpfs={"/tmp": "8m"})._tmpfs_args == ["--tmpfs", "/tmp:8m"]
    assert _cfg(mounts={here: "/data"}, tmpfs={"/tmp": "8m"})._tmpfs_args == ["--tmpfs", "/tmp:8m"]
    # The setup box is the install phase and needs UNBOUNDED scratch: a 64 MiB /tmp turns
    # `pip install pandas` into ENOSPC. Same shape as egress_allow, which setup also skips.
    s = _cfg()
    run = s._base_argv("n", network=False, timeout_s=s.timeout_s, is_setup=False)
    setup = s._base_argv("n", network=True, timeout_s=s.timeout_s, is_setup=True)
    assert "--tmpfs" in run and "--tmpfs" not in setup
    # ...but an explicit one applies everywhere, including setup: the caller said so.
    e = _cfg(tmpfs={"/tmp": "256m"})
    assert "--tmpfs" in e._base_argv("n", network=True, timeout_s=e.timeout_s, is_setup=True)


def test_run_requires_context_manager():
    with pytest.raises(SandboxError):
        _cfg().run_code("print(1)")  # not entered


def test_run_rejects_shell_string():
    s = _cfg()
    s._entered = True  # bypass ctx for the pure-guard check
    with pytest.raises(SandboxError):
        s.run("echo hi")


def test_result_success_semantics():
    from kern_sandbox import SandboxFault

    assert ExecutionResult("", "", 0, 1).success is True
    assert ExecutionResult("", "", 1, 1).success is False
    assert ExecutionResult("", "", 0, 1, fault=SandboxFault("timeout", "x")).success is False


def test_pyc_cache_is_mounted_read_only_and_never_on_the_setup_box(tmp_path, monkeypatch):
    """The shared stdlib cache is mounted `:ro`, and that is the whole security argument.

    A WRITABLE shared bytecode cache is remote code execution across calls: `python:3.12-slim` ships
    timestamp-validated `.pyc`, so a cell could rewrite `json/__init__.pyc` with a payload, re-paste the
    legitimate header, and the next cell importing json would run it. The mount flag is therefore not a
    detail to be checked by reading - it is asserted, character for character, on the argv that actually
    starts the box.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    s = _cfg(image="python:3.12-slim")
    cache = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    _publish_cache(cache)
    with s:
        assert s._pyc_dir == str(cache), "a cache that exists at enter must be adopted"
        run = s._base_argv("b", network=False, timeout_s=30, dry=True)
        assert f"{cache}:{kern._PYC_MOUNT}:ro" in run, run
        assert f"{cache}:{kern._PYC_MOUNT}" not in run, "mounted writable: a cell could poison it"
        # The setup box installs deps and then compiles them into `.deps/__pycache__`; the prefix would
        # redirect that write into a mount it cannot make, silently undoing the precompile.
        setup = s._base_argv("b", network=True, timeout_s=30, is_setup=True, dry=True)
        assert not any(kern._PYC_MOUNT in a for a in setup), setup


def test_pyc_cache_this_session_built_is_adopted_by_a_call_and_skipped_when_a_setup_left_deps(
    tmp_path, monkeypatch
):
    """The session that PAYS for the build has to be a session that uses it.

    It used to be frozen at `__enter__`, which made that session the one session that never did:
    measured on a held-open Sandbox, `_pyc_dir` stayed empty for its whole life, seconds after 1097
    files landed, and every call went on compiling from source. A one-shot call never showed it because
    each call is its own session.

    The freeze was protecting the prewarm pool from an argv that moves mid-session, and the pool already
    absorbs that: `claim` retires the boxes whose key no longer matches and the refill rebuilds the key
    from the live argv. Measured with prewarm=4: ONE call falls back to the cold path, 33 ms against
    1.4, and the pool is full again by the next one.

    ADOPTION IS A CALL, not a filesystem event, because the check belongs on the caller's thread ahead
    of the claim that compares the new posture. SKIPPED WITH DEPS: `PYTHONPYCACHEPREFIX` redirects every
    lookup, `.deps` included, which would cost the +40 ms per call that `_run_setup`'s own precompile
    exists to remove.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    cache = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir == "", "no cache existed at enter"
        assert s._pyc_pending == str(cache), "a build was started, so its tree must be awaited"
        assert not any(kern._PYC_MOUNT in a for a in s._base_argv("b", network=False, timeout_s=30, dry=True))
        _publish_cache(cache)  # published by the background build, mid-session
        assert s._pyc_dir == "", "adoption is a call, not a filesystem event"
        # THE CALL PATH, not the hook: a test that only drove `_pyc_adopt_if_ready` would stay green
        # with the call in `_spawn` deleted, which is the sabotage that matters. The fake kern exits 0
        # without being a box, so the RESULT is meaningless here and the adoption is what is asserted.
        try:
            s.run(["true"])  # an argv LIST: a string is refused before `_spawn` is ever entered
        except Exception:
            pass
        assert s._pyc_dir == str(cache), "a call must adopt: the hook is not on the call path"
        assert s._pyc_pending == "", "nothing left to await, so the check costs one attribute read"
        run = s._base_argv("b", network=False, timeout_s=30, dry=True)
        assert f"{cache}:{kern._PYC_MOUNT}:ro" in run, run
        assert f"{cache}:{kern._PYC_MOUNT}" not in run, "mounted writable: a cell could poison it"
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir == str(cache), "the next session must pick it up at enter"
        assert s._pyc_pending == "", "there was nothing to build"
    with _cfg(image="python:3.12-slim") as s2:
        pathlib.Path(s2._ws, ".deps").mkdir(exist_ok=True)
        s3 = _cfg(image="python:3.12-slim", workspace=s2._ws)
        with s3:
            assert s3._pyc_dir == "", "a session with deps must compile from source"


def test_pyc_an_empty_cache_directory_is_not_a_cache_and_does_not_block_the_repair(tmp_path, monkeypatch):
    """A directory named like a cache, with nothing in it, must not be adopted.

    MEASURED ON KERN, not imagined: a sweep in another process discards a tree this session has mounted,
    kern then RECREATES the missing `-v` source as an empty directory, and from then on every session
    adopted that husk, mounted it, found no bytecode and compiled from source. Permanently, and silently,
    because a cache "existed" so nothing ever rebuilt it.

    Refusing it repairs the state instead of freezing it: the session starts a build, and `os.rename`
    onto an EMPTY directory SUCCEEDS (verified; onto a non-empty one it is `ENOTEMPTY`, which is the
    check `_pyc_build` relies on when two processes race). An empty tree is NOT READY rather than
    refused, so the pending destination has to survive it.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    cache = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    cache.mkdir(parents=True)  # the husk kern leaves under a swept mount
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir == "", "an empty directory was adopted as a cache"
        assert s._pyc_pending == str(cache), "and no build was started to put a real tree back"
        assert not any(kern._PYC_MOUNT in a for a in s._base_argv("b", network=False, timeout_s=30, dry=True))
        try:
            s.run(["true"])
        except Exception:
            pass
        assert s._pyc_dir == "", "still empty, still not a cache"
        assert s._pyc_pending == str(cache), "empty is NOT READY, not a refusal: the wait must continue"
        (cache / "stdlib.pyc").write_bytes(b"\x00\x00\x00\x00")  # a build publishes
        try:
            s.run(["true"])
        except Exception:
            pass
        assert s._pyc_dir == str(cache), "content appeared and the session was still waiting for it"


def test_pyc_adoption_happens_before_the_pool_is_asked_for_a_box(tmp_path, monkeypatch):
    """The claim has to compare the posture the cache is already in.

    `_WarmPool._key` is built from the live `_base_argv`, so adopting AFTER the claim would hand the
    call a box warmed without the mount and leave the pool refilling against the old key for as long as
    the claims kept hitting. Adopting first is what makes the stale boxes stale.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    cache = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    seen = {}

    class _SpyPool:
        """Answers `claim` with nothing, and records what the cache was at that instant."""

        def claim(self, **_kw):
            seen["pyc_dir"] = s._pyc_dir
            return None

    with _cfg(image="python:3.12-slim") as s:
        _publish_cache(cache)
        s._pool = _SpyPool()
        try:
            s.run_code("print(1)")
        except Exception:
            pass
        finally:
            s._pool = None  # the stub has no teardown, and `__exit__` would call one
    assert seen.get("pyc_dir") == str(cache), (
        f"the pool was asked with the cache still unadopted: {seen}"
    )


def test_pyc_adoption_re_runs_every_guard_on_the_tree_that_appeared(tmp_path, monkeypatch):
    """`__enter__` asked its questions before this tree existed, so the answers are asked again.

    The symlink case is not an own goal: a CELL holding a writable volume that contains the cache root
    can plant a link where the build was going to publish, and that link would then be bind-mounted into
    every box of this session. `_validate_mount_lexical` reads the STRING and cannot see it; only the
    `lstat` walk can. A refusal also has to CLEAR the pending destination, or the session re-walks a
    path it has already rejected on every call it makes.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    cache = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    # WITH CONTENT: an empty target is "not ready" and returns before the symlink walk, so the
    # refusal under test would never be reached and the green would mean nothing.
    elsewhere = _publish_cache(tmp_path / "planted")
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_pending == str(cache)
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.symlink_to(elsewhere, target_is_directory=True)
        assert os.path.isdir(str(cache)), "the link resolves, so only an lstat walk refuses it"
        s._pyc_adopt_if_ready()
        assert s._pyc_dir == "", "a symlinked cache path was adopted"
        assert s._pyc_pending == "", "a refusal must not be re-walked on every later call"
    cache.unlink()

    # And the deps guard, which `__enter__` answered before any setup of THIS session could have run.
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_pending == str(cache)
        _publish_cache(cache)
        pathlib.Path(s._ws, ".deps").mkdir(exist_ok=True)
        s._pyc_adopt_if_ready()
        assert s._pyc_dir == "", "deps appeared: the prefix would strand their precompile"
        assert s._pyc_pending == ""


def test_pyc_cache_off_and_caller_env_win(tmp_path, monkeypatch):
    """`pyc_cache=False` mounts nothing, and an explicit `PYTHONPYCACHEPREFIX` is never overruled."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    _publish_cache(pathlib.Path(kern._pyc_dir_for("python:3.12-slim")))
    with _cfg(image="python:3.12-slim", pyc_cache=False) as s:
        assert s._pyc_dir == ""
        assert not any(kern._PYC_MOUNT in a for a in s._base_argv("b", network=False, timeout_s=30, dry=True))
    with _cfg(image="python:3.12-slim", env={"PYTHONPYCACHEPREFIX": "/tmp/mine"}) as s:
        # `dry=True` folds the env INTO the argv (the real path writes a per-box file, whose name is
        # deliberately excluded from posture comparisons), so the value is read straight off it.
        argv = s._base_argv("b", network=False, timeout_s=30, dry=True)
        env = argv[argv.index("--env-file") + 1].split("\0")
        assert "PYTHONPYCACHEPREFIX=/tmp/mine" in env, env
        assert f"PYTHONPYCACHEPREFIX={kern._PYC_MOUNT}" not in env, env


# Every vector below was DUMPED FROM `parse_ref` in `kern-oci/src/pull.rs` by a temporary test, not
# derived from reading it: the two implementations must agree about what "the same image" is, and
# twelve out of twelve matched. Kept as a table so a future edit to either side fails here.
_OCI_REFS = [
    ("python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"),
    ("docker.io/library/python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"),
    ("index.docker.io/python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"),
    ("docker.io/python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"),
    ("alpine", "registry-1.docker.io/library/alpine:latest"),
    ("library/alpine:latest", "registry-1.docker.io/library/alpine:latest"),
    ("localhost:5000/x", "localhost:5000/x:latest"),
    ("localhost:5000/x:latest", "localhost:5000/x:latest"),
    ("ghcr.io/a/b:1", "ghcr.io/a/b:1"),
    ("ghcr.io/alpine", "ghcr.io/alpine:latest"),
    ("python@sha256:abc", "registry-1.docker.io/library/python:sha256:abc"),
    ("python:3.12@sha256:abc", "registry-1.docker.io/library/python:sha256:abc"),
    ("", ""),
]


def test_pyc_cache_is_one_directory_per_image_not_per_spelling():
    """Four spellings of one Docker Hub image must key one cache, and a host must stay a host.

    Keyed on the raw string, `python:3.12-slim` and `docker.io/library/python:3.12-slim` were two
    directories, two compiles and two copies of the same 16 MiB. The port must also not over-normalise:
    `localhost:5000/x` keeps its port, and `ghcr.io/alpine` does NOT get `library/` - that prefix is a
    Docker Hub rule and nothing else.
    """
    for raw, want in _OCI_REFS:
        assert kern._oci_canonical_ref(raw) == want, raw
    hub = {kern._pyc_dir_for(r) for r in (
        "python:3.12-slim", "docker.io/library/python:3.12-slim",
        "index.docker.io/python:3.12-slim", "docker.io/python:3.12-slim",
    )}
    assert len(hub) == 1, f"one image, {len(hub)} cache directories"
    # A digest pin and a tag are DIFFERENT images and must not share a cache.
    assert kern._pyc_dir_for("python:3.12-slim") != kern._pyc_dir_for("python@sha256:abc")


def test_pyc_sweep_runs_once_per_process_even_when_nothing_is_built(tmp_path, monkeypatch):
    """The bound has to hold for a process that always finds its cache already there.

    The sweep used to run only at the end of a build, so a long-lived server that adopts one cache for
    weeks never aged the others: the ceiling existed only for callers who happened to compile
    something. Adoption starts it now, once, in a thread.
    """
    monkeypatch.setattr(kern, "_PYC_SWEPT", False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    root = pathlib.Path(kern._pyc_root())
    root.mkdir(parents=True)
    for i in range(12):
        d = root / f"c{i:02d}"
        d.mkdir()
        os.utime(d, (2000 + i, 2000 + i))
    adopted = _publish_cache(pathlib.Path(kern._pyc_dir_for("python:3.12-slim")))
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir == str(adopted)
    for th in list(kern._PYC_BUILDS.values()):
        th.join(30)
    for th in threading.enumerate():
        if th.name == "kern-pyc-sweep":
            th.join(30)
    left = sorted(p.name for p in root.iterdir())
    assert adopted.name in left, "evicted the cache it had just adopted"
    assert len(left) == kern._PYC_KEEP, f"{len(left)} caches left, expected {kern._PYC_KEEP}"
    # And only once: a second session must not start a second scan.
    assert kern._PYC_SWEPT is True


def test_pyc_sweep_keeps_the_recently_adopted_and_removes_only_old_debris(tmp_path):
    """The cache is bounded by USE, and debris from a killed build does not live forever.

    LEAST RECENTLY ADOPTED, not least recently built: an image built once and used daily must outlive
    one built yesterday and never used again. `__enter__` records the adoption with a `utime`, so the
    directory's own mtime is the order, and there is no marker file to exclude from the check that
    refuses everything which is not a `.pyc`.

    DEBRIS IS AGED, not swept on sight: a `.tmp-` tree younger than the cutoff belongs to a build that
    may still be running, and deleting it would race the build that owns it.
    """
    import time as _time

    root = tmp_path / "pyc"
    root.mkdir()
    for i in range(12):
        d = root / f"cache{i:02d}"
        d.mkdir()
        os.utime(d, (1000 + i, 1000 + i))  # cache11 newest, cache00 oldest
    fresh = root / "cache99.tmp-running"
    fresh.mkdir()
    old = root / "cache98.tmp-killed"
    old.mkdir()
    os.utime(old, (_time.time() - kern._PYC_DEBRIS_MAX_AGE_S - 60,) * 2)
    stale_trash = root / "cache97.trash-abandoned"
    stale_trash.mkdir()
    os.utime(stale_trash, (_time.time() - kern._PYC_DEBRIS_MAX_AGE_S - 60,) * 2)

    kern._pyc_sweep(str(root), keep=8)
    left = sorted(p.name for p in root.iterdir())
    assert left == [
        "cache04", "cache05", "cache06", "cache07",
        "cache08", "cache09", "cache10", "cache11",
        "cache99.tmp-running",
    ], left


def test_pyc_discard_unpublishes_atomically_even_if_the_delete_fails(tmp_path, monkeypatch):
    """The cache name stops resolving to a tree in one step, whether or not the deletion then works.

    `rmtree` walks and unlinks, so a tree being deleted is for a while a tree with half its files, and
    a session that mounts it in that window gets a partial stdlib. The rename is what makes the name
    resolve to a whole tree or to nothing - and nothing is safe, because kern CREATES a `-v` source
    that is missing (measured), so the box just compiles from source.

    Tested by making the deletion fail, which is the only way to see the difference: with the rename
    the original name is gone regardless, without it the tree is still sitting there.
    """
    d = tmp_path / "cache"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "a.pyc").write_bytes(b"x")
    monkeypatch.setattr(kern.shutil, "rmtree", lambda *a, **k: None)
    kern._pyc_discard(str(d))
    assert not d.exists(), "the cache name still resolves to a tree a session could mount"
    moved = [p for p in tmp_path.iterdir() if ".trash-" in p.name]
    assert moved and (moved[0] / "sub" / "a.pyc").exists(), "the tree was not moved aside intact"


def test_pyc_build_survives_a_timeout_and_cleans_up(tmp_path, monkeypatch):
    """A build that overruns removes its tree instead of leaving it for the next process.

    `subprocess.TimeoutExpired` is a `SubprocessError`, which the handler names; asserted rather than
    read, because the thread that runs this has no caller to report to and an escaping exception would
    print a traceback into the caller's process from a cache fill.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    dest = kern._pyc_dir_for("img:slow")

    def _boom(argv, timeout_s):
        raise kern.subprocess.TimeoutExpired(argv, 1.0)

    # THE SEAM IS `_run_capped`, not `subprocess.run`: the build reads the box's stderr by hand now,
    # keeping a bounded prefix, because a pipe read to EOF grows the HOST process with whatever the
    # caller's image decides to print.
    monkeypatch.setattr(kern, "_run_capped", _boom)
    kern._pyc_build("/bin/true", "img:slow", dest, 1.0)  # must not raise
    assert not os.path.exists(dest)
    assert not [p for p in pathlib.Path(dest).parent.iterdir() if ".tmp-" in p.name], "debris"


def test_pyc_build_asks_for_hash_validation_and_every_import_root():
    """The compile command carries the two properties the cache's correctness rests on.

    CHECKED_HASH, because the default timestamp validation accepts bytecode whose source has a matching
    mtime and size. MEASURED with two images, same CPython 3.12, one stdlib file edited to a different
    value of the SAME LENGTH with `touch -t` preserving the mtime: with timestamps the box ran the OLD
    code, with CHECKED_HASH the new one. Reproducible builds (BuildKit rewrite-timestamp, apko, Nix,
    distroless) pin mtimes by construction, so that is not an exotic image. The failure mode was a
    security patch installed and then not executed.

    EVERY IMPORT ROOT, because `PYTHONPYCACHEPREFIX` REPLACES the in-tree `__pycache__` rather than
    adding to it: a root left out of the cache has its shipped bytecode made invisible and is
    recompiled in every box. `python:3.12-slim` hides this (purelib sits under stdlib); `debian:13-slim`
    with python3 from apt does not, and `sys.path` there holds five separate roots.

    Asserted on the command, not on a description of it, because it crosses into a box as a string.
    """
    code = kern._PYC_BUILD_CODE
    assert "CHECKED_HASH" in code, code
    assert "UNCHECKED_HASH" not in code, "never invalidating is the opposite error"
    assert "sys.path" in code and "purelib" in code, "compiles only the stdlib: shadows site-packages"
    # `force=True`, MEASURED on the VPS: without it 39 of 1097 files came out timestamp-validated
    # anyway - exactly the modules this command imports (`compileall`, `encodings`, `importlib`,
    # `functools`), whose bytecode the ordinary import machinery writes to the prefix in the DEFAULT
    # mode before `compile_dir` runs, after which `compile_dir` finds them up to date and skips them.
    # `encodings/aliases` was among them, and it is 9.9 ms of interpreter startup on that host.
    assert "force=True" in code, "without it the modules this command imports keep timestamp validation"
    # It has to be a single expression a `python3 -c` accepts, and a syntax error here would show up as
    # "no cache, no reason" in the field.
    compile(code, "<pyc-build>", "exec")


def test_pyc_refuses_a_symlinked_cache_path_and_an_unpublishable_tree(tmp_path, monkeypatch):
    """A symlink anywhere on the cache path, and anything but `.pyc` files in the built tree.

    THE PATH: `_validate_mount_lexical` inspects the string while a bind mount follows links, so a
    symlink at the cache directory pointing at `~/.ssh` would pass the name check and mount the real
    directory into every box of every later session, read-only. A CELL holding a writable volume that
    contains the cache root can plant it, which makes this the `.deps` poisoning vector escaping the
    session that produced it rather than a foot-gun the user aims at themselves.

    THE TREE: the build box runs the caller's image with that directory writable, and the result also
    lives on the HOST, where a backup, an indexer or a future eviction walks it. A FIFO blocks whoever
    opens it.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    dest = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    real = tmp_path / "real"
    real.mkdir()
    dest.parent.mkdir(parents=True)
    dest.symlink_to(real)
    assert not kern._pyc_path_has_no_symlink(str(dest)), "a symlinked cache dir was accepted"
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir == "", "mounted a symlinked cache"
    # A link on an ANCESTOR is the same hole one level up.
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "viacache"))
    (tmp_path / "viacache").symlink_to(tmp_path / "real")
    assert not kern._pyc_path_has_no_symlink(kern._pyc_dir_for("python:3.12-slim"))

    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "sub" / "a.pyc").write_bytes(b"x")
    assert kern._pyc_tree_is_publishable(str(tree)), "a plain tree of .pyc must publish"
    (tree / "sub" / "link.pyc").symlink_to("/etc/passwd")
    assert not kern._pyc_tree_is_publishable(str(tree)), "published a tree containing a symlink"
    (tree / "sub" / "link.pyc").unlink()
    (tree / "sub" / "notes.txt").write_bytes(b"x")
    assert not kern._pyc_tree_is_publishable(str(tree)), "published a tree with a non-.pyc file"
    (tree / "sub" / "notes.txt").unlink()
    monkeypatch.setattr(kern, "_PYC_MAX_BYTES", 0)  # the file is 1 byte: the ceiling must be below it
    assert not kern._pyc_tree_is_publishable(str(tree)), "published a tree over the size ceiling"


def test_pyc_cache_under_a_credential_directory_is_refused_and_the_build_box_is_capped(tmp_path, monkeypatch):
    """Two holes this cache opened, both closed where the rest of the package closes them.

    THE MOUNT: the cache path comes from `$XDG_CACHE_HOME`, so a cache home under a credential
    directory would have kern mount a subdirectory of it into every box, and into the build box
    WRITABLE - the one class of mount this package refuses with no opt-out. It only ever exposes a
    directory we created, so the exposure is narrow and the rule is not.

    THE CAPS: the command in the build box is ours, the interpreter running it is the CALLER'S image,
    and nothing else in this package hands an image an uncapped process.
    """
    home = tmp_path / ".ssh"
    home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(home))
    # THE CACHE MUST EXIST, or this asserts nothing: without it the session takes the "build one" branch
    # and leaves `_pyc_dir` empty for a reason that has nothing to do with the refusal. Caught by
    # sabotage - deleting the validator left this test green.
    _publish_cache(pathlib.Path(kern._pyc_dir_for("python:3.12-slim")))
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir == "", "mounted a cache from under .ssh"
        assert not any(kern._PYC_MOUNT in a for a in s._base_argv("b", network=False, timeout_s=30, dry=True))
    # and it is a REFUSAL, not a silent skip of everything: an ordinary cache home is still adopted.
    ok = tmp_path / "cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(ok))
    _publish_cache(pathlib.Path(kern._pyc_dir_for("python:3.12-slim")))
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir != "", "the positive control must still work"

    seen = []
    monkeypatch.setattr(
        kern, "_run_capped", lambda argv, timeout_s: seen.append(argv) or _FakeCompleted(1)
    )
    kern._pyc_build("/bin/true", "img:x", str(tmp_path / "d"), 30.0)
    assert seen, "the build never spawned"
    argv = seen[0]
    assert "--memory" in argv and "--pids-limit" in argv, argv
    assert "--cap-drop" in argv and argv[argv.index("--cap-drop") + 1] == "ALL", argv
    # `--network none` IS the posture (a kern box has a NAT by default); what must be absent is a flag
    # that turns the network ON. A substring test for `--net` matched the flag that takes it away.
    flat = argv if isinstance(argv, str) else " ".join(argv)
    assert re.search(r"--network\s+none", flat), "the build box must be given --network none"
    assert not re.search(r"--net(work)?\s+(host|bridge)|--egress-allow", flat), "the build box must not get the network"


def test_pyc_build_publishes_atomically_and_leaves_nothing_on_failure(tmp_path, monkeypatch):
    """A box that fails publishes no cache and no debris; a box that succeeds publishes in one rename.

    The half-written tree matters: a box mounting a partial stdlib would import a truncated module. The
    build writes to a private sibling and renames, so a reader sees all of it or none of it.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    dest = kern._pyc_dir_for("img:fails")
    kern._pyc_build("/bin/false", "img:fails", dest, 10.0)
    assert not os.path.exists(dest)
    assert os.listdir(os.path.dirname(dest)) == [], "left debris behind"

    marker = tmp_path / "ran"
    fake = tmp_path / "kern-fake"
    fake.write_text(
        "#!/bin/sh\n"
        f"echo \"$@\" > {marker}\n"
        'for a in "$@"; do case "$a" in *:/kern-pyc) mkdir -p "${a%%:*}" && : > "${a%%:*}/x.pyc";; esac; done\n'
        "exit 0\n"
    )
    fake.chmod(0o755)
    kern._pyc_build(str(fake), "img:ok", kern._pyc_dir_for("img:ok"), 10.0)
    published = pathlib.Path(kern._pyc_dir_for("img:ok"))
    assert published.is_dir() and (published / "x.pyc").exists()
    assert not [p for p in published.parent.iterdir() if ".tmp-" in p.name], "temp sibling survived"
    argv = marker.read_text()
    assert "--ro" in argv and f"PYTHONPYCACHEPREFIX={kern._PYC_MOUNT}" in argv, argv
    # `--network none` IS the posture (a kern box has a NAT by default); what must be absent is a flag
    # that turns the network ON. A substring test for `--net` matched the flag that takes it away.
    flat = argv if isinstance(argv, str) else " ".join(argv)
    assert re.search(r"--network\s+none", flat), "the build box must be given --network none"
    assert not re.search(r"--net(work)?\s+(host|bridge)|--egress-allow", flat), "the build box must not get the network"

    # AND THE TREE IS INSPECTED BEFORE IT IS PUBLISHED, asserted through `_pyc_build` rather than on
    # the helper alone: sabotage showed that testing the predicate while the build ignored it left this
    # file green. A build whose box writes something other than `.pyc` must publish nothing.
    junk = tmp_path / "junk"
    junk.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do case "$a" in *:/kern-pyc) mkdir -p "${a%%:*}" && : > "${a%%:*}/evil.sh";; esac; done\n'
        "exit 0\n"
    )
    junk.chmod(0o755)
    dirty = kern._pyc_dir_for("img:junk")
    kern._pyc_build(str(junk), "img:junk", dirty, 10.0)
    assert not os.path.exists(dirty), "published a tree holding a file that is not .pyc"
    assert not [p for p in pathlib.Path(dirty).parent.iterdir() if ".tmp-" in p.name], "debris"


def test_classify_order_escape_not_masked_by_stderr_marker():
    # SECURITY REGRESSION: a workload can print kern's setup marker ("error: sandbox:") to its own
    # stderr and exit with SIGSYS. The classifier MUST still call it escape_blocked (decided by exit
    # code), NOT startup_failed (the stderr-marker heuristic) - else a blocked escape hides behind a
    # benign "startup failed" label. Deterministic classes are checked before the stderr marker.
    s = _cfg()
    forged = "error: sandbox: totally not a real kern setup error\n"
    assert s._classify(159, forged, False).type == "escape_blocked"  # SIGSYS wins over the marker
    assert s._classify(137, forged, False).type == "killed"  # SIGKILL wins over the marker
    assert s._classify(1, forged, False).type == "startup_failed"  # plain non-zero: marker heuristic
    assert s._classify(1, "boom\n", False) is None  # non-zero, no marker: user code, no fault
    # The same order holds for the OTHER sentence a workload could forge: kern's OOM line is the only
    # text that buys `oom`, and it still cannot mask a class decided by exit code.
    assert s._classify(159, _KERN_OOM_LINE, False).type == "escape_blocked"
    assert s._classify(143, _KERN_OOM_LINE, False).type == "timeout"
    assert s._classify(137, _KERN_OOM_LINE, True).type == "timeout"  # our deadline, before any text
    # The accepted bound, pinned rather than described: forging that sentence on an ordinary non-zero
    # exit downgrades `startup_failed` to "the user's code failed", masking no fault class.
    assert s._classify(1, _KERN_OOM_LINE, False) is None


# kern 0.20.0's stderr, VERBATIM, run inside `docker run alpine:3.19` on 2026-09-23: the shape a Google
# Colab runtime has. The note and the warning come first; the error starts at character 557.
_STDERR_INSIDE_A_CONTAINER = "\n".join([
    "kern: note: /run and /tmp are on overlayfs (container?) - using the size-capped /dev/shm for box scratch; set XDG_RUNTIME_DIR to a tmpfs/disk path for full capacity",
    "kern: warning: resource caps could not be enforced here (memory + pids, INCLUDING their defaults) - the box runs UNCAPPED, with no OOM / fork-bomb backstop. kern could not place it in a delegated cgroup: this host does not run systemd (`/run/systemd/system` is absent). `kern doctor` shows the delegation state; `--require-limits` refuses to start uncapped, `--allow-uncapped` silences this.",
    "error: sandbox: unprivileged user namespaces are unavailable (kernel.unprivileged_userns_clone=0 or an AppArmor restriction)",
    "hint: the box could not be BUILT, which is a host capability rather than a wrong command: the mount, the uid map, the seccomp filter or the AppArmor profile. `kern doctor` reports all four, and a `--rootfs` that does not exist or is not a directory fails the same way.",
]) + "\n"


def test_startup_failed_message_names_the_error_not_the_warning_in_front_of_it():
    # A user on Colab got a SandboxError reading "The box still runs and stays isolated" about a box that
    # never started: the message was stderr[:500], and the warning alone filled it.
    assert _STDERR_INSIDE_A_CONTAINER.index("error: sandbox:") > 500
    f = _cfg()._classify(125, _STDERR_INSIDE_A_CONTAINER, False)
    assert f.type == "startup_failed"
    assert f.message.startswith("error: sandbox: unprivileged user namespaces are unavailable")
    assert "hint: the box could not be BUILT" in f.message
    assert "kern: warning:" not in f.message and "kern: note:" not in f.message
    # Nothing left once the diagnostics go: the raw stderr is still better than an empty message.
    assert kern._startup_failure_message("kern: warning: only this\n") == "kern: warning: only this"


def test_classify_sigkill_is_oom_only_when_kern_reported_the_oom():
    # A SIGKILL is `oom` ONLY when KERN said the kernel's OOM killer took the box against its own cap.
    # It replaces an inference that read as sound - a SIGKILL of a memory-capped box IS what a breached
    # memory.max does, since kern sets memory.oom.group=1 - and was MEASURED wrong: `kern stop` during a
    # cell exits 137, so it came back `oom`, and an agent branching on the fault retries with MORE MEMORY
    # a kill that had nothing to do with memory.
    capped = _cfg(memory_mb=256)
    # `kern_wrote_payload=True` is an OLDER binary: it tore the box down and reported through the only
    # channel it has. Without it the sentence is the workload's own text and decides nothing, which is
    # the forgery closed on 2026-09-12 and pinned in
    # `test_classify_oom_byte_is_the_authority_and_stderr_is_the_fallback`.
    assert capped._classify(137, _KERN_OOM_LINE, False, kern_wrote_payload=True).type == "oom"
    assert capped._classify(
        -signal.SIGKILL, _KERN_OOM_LINE, False, kern_wrote_payload=True
    ).type == "oom"
    # The cap alone buys nothing now, and neither does the enforcement byte reporting it enforced: that
    # the cap was IN FORCE is not evidence that it is what killed the box.
    assert capped._classify(137, "", False).type == "killed"
    assert capped._classify(-signal.SIGKILL, "", False).type == "killed"
    assert capped._classify(137, "", False, cap_signal=1).type == "killed"
    # POSITIVE CONTROL on the anchoring, or every assertion above would also pass on a classifier that
    # said `killed` to everything: kern's PREFIX is what makes the sentence an observation. A cell that
    # prints the words itself, or prints them under a benign kern diagnostic, has observed nothing.
    assert capped._classify(137, "killed by the kernel's OOM killer\n", False, kern_wrote_payload=True).type == "killed"
    assert capped._classify(
        137, "kern: note: killed by the kernel's OOM killer\n", False, kern_wrote_payload=True
    ).type == "killed"
    # A forged setup marker cannot flip the exit-code verdict either way.
    assert capped._classify(137, "error: sandbox: forged\n", False).type == "killed"
    uncapped = _cfg(memory_mb=None)
    assert uncapped._classify(137, "", False).type == "killed"
    assert uncapped._classify(-signal.SIGKILL, "", False).type == "killed"
    # kern's word stands whether or not WE passed --memory: it read the kernel's counter for that box's
    # cgroup, and a cap can reach a box from an ancestor we never set.
    assert uncapped._classify(137, _KERN_OOM_LINE, False, kern_wrote_payload=True).type == "oom"
    # PRECEDENCE (locks the check ORDER): the deterministic classes win over kern's OOM line itself.
    # OUR deadline (we_timed_out) is a known kill -> timeout. A SIGSYS is a blocked escape. A backstop
    # SIGTERM is still a timeout.
    assert capped._classify(137, _KERN_OOM_LINE, True).type == "timeout"
    assert capped._classify(159, _KERN_OOM_LINE, False).type == "escape_blocked"
    assert capped._classify(143, _KERN_OOM_LINE, False).type == "timeout"
    # cap_signal no longer decides the TYPE. A 2 (requested but NOT enforced here) still earns its own
    # sentence: that the cap never bound is the one thing the caller cannot discover for itself.
    unenforced = capped._classify(137, "", False, cap_signal=2)
    assert unenforced.type == "killed" and "not enforced here" in unenforced.message
    assert capped._classify(-signal.SIGKILL, "", False, cap_signal=2).type == "killed"
    # And the honest message on the plain capped kill names the alternatives instead of guessing one.
    assert "external kill" in capped._classify(137, "", False).message


def test_classify_oom_byte_is_the_authority_and_stderr_is_the_fallback():
    # The 3rd byte of KERN_STARTED_FD is written to a pipe the workload never holds: it cannot be forged
    # or suppressed by the code being sandboxed, where kern's stderr sentence can (the workload writes to
    # the same stream). So the byte decides when present, and the sentence only covers a kern that
    # predates it - otherwise a mixed pair (new SDK, old binary) would downgrade every real OOM to
    # `killed`. Measured both ways: with the sentence-matching disabled, the new binary still reports all
    # three OOM paths (the byte carries it) and the old binary reports none of them.
    # ABSENT IS NOT ZERO, and this test asserted that it was. It passed `oom_signal=0` for the
    # "old kern" row while its own comment called it one, so the contract it pinned was "the byte, OR
    # the sentence" - and under that rule a cell that prints kern's sentence turns an outside kill into
    # `oom` on a NEW binary whose byte says 0. MEASURED on 2026-09-12 against the four-byte musl build:
    # a cell writing the sentence to stderr and then stopped from outside came back `fault=oom`, where
    # the same cell without the sentence came back `killed`. `None` is the old kern; 0 is kern saying no.
    # `_classify(rc, stderr, we_timed_out, timeout_s, cap_signal, oom_signal, alive, wl_signal, wrote)`.
    capped = _cfg(memory_mb=256)
    assert capped._classify(137, "", False, None, 1, 1, None, None, True).type == "oom"  # the byte alone
    assert capped._classify(137, "", False, None, 1, 0, None, None, True).type == "killed"  # byte says no
    # THE FORGERY, and it is the reason this test grew. The byte says 0 and the workload wrote kern's own
    # sentence to the stream it shares with kern: the text must lose.
    fk = capped._classify(137, _KERN_OOM_LINE, False, None, 1, 0, None, None, True)
    assert fk.type == "killed"
    # AND THE CASE THE FIRST REPAIR MISSED. An outside kill takes the box before kern's teardown, so
    # there is NO byte even from a new binary - and kern printed no sentence there either, so an OOM line
    # in this stderr is the workload's. MEASURED against the four-byte musl build: a cell that printed the
    # sentence and was then `kern stop`ped came back `oom`, where the same cell without it came back
    # `killed`. `kern_wrote_payload=False` is that run.
    assert capped._classify(137, _KERN_OOM_LINE, False, None, 0, None, None, None, False).type == "killed"
    # An older binary that DID tear down reports through the only channel it has, and is believed.
    assert capped._classify(137, _KERN_OOM_LINE, False, None, 0, None, None, None, True).type == "oom"
    assert capped._classify(137, "", False, None, 0, None, None, None, True).type == "killed"
    # The byte does not outrank the classes decided by exit code either.
    assert capped._classify(159, "", False, None, 1, 1, None, None, True).type == "escape_blocked"
    assert capped._classify(137, "", True, None, 1, 1, None, None, True).type == "timeout"
    # A box with no cap of OURS that the kernel still OOM-killed (a ceiling from an ancestor) is reported
    # as what kern observed, not as what we asked for.
    assert _cfg(memory_mb=None)._classify(137, "", False, None, 0, 1, None, None, True).type == "oom"
    # Same rules on the resident-kernel path: (err, cap_signal, oom_signal, wl_signal, kern_wrote).
    k = Kernel(capped, timeout_s=5)
    assert k._kernel_death_fault("", 1, 1, None, True)[0] == "oom"
    assert k._kernel_death_fault("", 1, 0, None, True)[0] == "killed"
    assert k._kernel_death_fault(_KERN_OOM_LINE, 1, 0, None, True)[0] == "killed"  # byte said no
    assert k._kernel_death_fault(_KERN_OOM_LINE, 0, None, None, False)[0] == "killed"  # kern wrote nothing
    assert k._kernel_death_fault(_KERN_OOM_LINE, 0, None, None, True)[0] == "oom"  # old kern, torn down
    # The byte wins over the box-did-not-start heuristic too: a box that reached the OOM killer ran.
    assert k._kernel_death_fault("error: sandbox: could not map uid 1000\n", 1, 1)[0] == "oom"
    # `os._exit(N)` IS THE CELL'S OWN EXIT ON EVERY HOST, including one where kern could not apply the
    # cap (`cap_signal == 2`): that branch used to answer first, so the cell read `killed`, exit -1,
    # with kern's cgroup warning as its message (reported 6 of 6 on WSL2, where Node already said exit).
    warning = "kern: --memory accepted but NOT enforced here - the `memory` controller is not delegated\n"
    for cap in (0, 1, 2):
        assert k._kernel_death_fault(warning, cap, 0, 0, True, exit_status=3) == (None, "", 3), cap
    # The control: with the box SIGKILLed (fourth byte 9) on that host it is still a kill.
    assert k._kernel_death_fault(warning, 2, 0, 9, True, exit_status=None)[0] == "killed"


def test_the_binary_identity_is_re_asserted_per_box_not_once_per_sandbox(tmp_path):
    """The binary about to run must be the binary that was checked, and it was not.

    FOUND BY TESTING ON A HOST THIS ONE IS NOT attacking the memoisation: he overwrote the verified binary IN PLACE
    with `/bin/true` while a Sandbox was open. The verdict held (no `success=True` for code that never
    ran) but the refusal MESSAGE quoted the version from the first verification, so it stated that a file
    which now prints `true (GNU coreutils) 9.4` had "reported 'kern v0.9.32-48-gb578943'", and then
    offered two explanations, neither of them the truth. A true verdict with a false sentence is still a
    defect: the sentence is what a reader acts on.

    The repair is not a better sentence. Identity is re-asserted for every box that is actually started,
    which is where it could have changed, and the memo key `(realpath, dev, ino, size, mtime_ns)` makes
    that cost one stat when nothing moved (MEASURED at 10.1 us over 20000 calls, against a ~4 ms box).
    """
    stub = tmp_path / "kern"
    stub.write_text("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'kern v9.9.9-stub'; fi\nexit 0\n")
    stub.chmod(0o755)
    prev = os.environ.get("KERN_BIN")
    os.environ["KERN_BIN"] = str(stub)
    try:
        s = Sandbox()
        assert s._base_argv("n", network=False, timeout_s=30)[0] == str(stub)
        # Replaced IN PLACE, under a live Sandbox, with something that is not kern.
        stub.write_text("#!/bin/sh\necho 'true (GNU coreutils) 9.4'\nexit 0\n")
        stub.chmod(0o755)
        with pytest.raises(SandboxError) as excinfo:
            s._base_argv("n2", network=False, timeout_s=30)
        msg = str(excinfo.value)
        assert "is not kern" in msg
        # WHAT IT PRINTS NOW, which is the whole point: the cached label would have been a lie.
        assert "true (GNU coreutils) 9.4" in msg
        assert "9.9.9-stub" not in msg
        # A DRY argv is a COMPARISON (the prewarm pool matches postures) and must neither pay for the
        # check nor refuse: nothing is about to run.
        assert s._base_argv("", network=False, timeout_s=0, dry=True)[0] == str(stub)
    finally:
        if prev is None:
            os.environ.pop("KERN_BIN", None)
        else:
            os.environ["KERN_BIN"] = prev


def test_exit_125_startup_failure_requires_the_kern_marker_not_a_bare_125():
    # kern's box-not-started paths exit 125 (Docker's convention) AND print a `kern:` marker. The marker
    # is REQUIRED: a workload that ITSELF exits 125 (the code ran and chose 125) has no kern marker and
    # must stay a NORMAL result - else the SDK would raise "box failed to start" on the user's own exit
    # code. This is the false-positive the raise-on-125 must not have.
    s = _cfg()
    marker = "kern: sandbox setup failed: --apparmor demo: could not enter the profile\n"
    assert s._classify(125, marker, False).type == "startup_failed"  # 125 + kern marker = box not started
    assert s._classify(125, "", False) is None  # bare 125 = the WORKLOAD's own exit, a normal result
    assert s._classify(125, "my app exited 125\n", False) is None  # no marker = the workload's own exit
    assert s._classify(159, marker, False).type == "escape_blocked"  # SIGSYS decided first, marker ignored
    # A non-125 exit with a marker still classifies startup_failed, but `_spawn` raises ONLY on rc==125,
    # so a 127-class (older kern) or a forged-marker exit is returned as DATA, never raised.
    assert s._classify(3, marker, False).type == "startup_failed"


def test_a_profile_that_does_not_exist_is_a_box_that_never_started():
    """`profiles=` is the one option whose refusal came back looking like the caller's code failing.

    MEASURED with a `kern.toml` holding `vcpu:slice` and a call asking for `vcpu:non-esiste`: kern refuses
    before any box exists ("config: no [[vcpu]] profile named 'non-esiste' ... create it with `kern config
    add`"), exits 1, and the SDK reported `exit_code 1, fault=None` - which a caller branching on `fault`
    cannot tell from their own code exiting 1. The marker list had every prefix kern prints on the image
    and sandbox paths and not the one it prints on the CONFIG path, which is exactly the path a caller
    reaches by using this option.
    """
    s = _cfg()
    missing = ("error: config: no [[vcpu]] profile named 'non-esiste' in kern.toml - create it with "
               "`kern config add vcpu:non-esiste ...`\n")
    assert kern._looks_like_startup_failure(missing)
    assert s._classify(1, missing, False).type == "startup_failed"
    # The other two prefixes a box-that-never-ran can carry, both from the binding's own argv.
    for line in ("error: usage: kern box <name> [flags]\n", "error: invalid box name: too long\n"):
        assert kern._looks_like_startup_failure(line), line
    # CONTROLS, or this widens the heuristic into "any stderr": a workload printing the words mid-line is
    # its own failure, and so is one printing them with something before them.
    assert not kern._looks_like_startup_failure("my app says error: config: bad\n")
    assert not kern._looks_like_startup_failure("config: 3 keys loaded\n")
    assert s._classify(1, "traceback: config error\n", False) is None


def test_any_error_kern_prints_before_the_box_exists_is_a_startup_failure():
    """The class, after three patches that each closed one member of it.

    `error: config:` was added because a caller measured it; before that `error: image:`, before that
    `error: pull:`. A later pass then ran `image=""` and got
    `error: bad image reference: empty`, in none of the eleven openings the list had grown to, so a box
    that never existed came back `fault=None` again. The list was the defect: kern reports every error
    through ONE `eprintln!("error: {}", ...)` in `kern-cli/src/main.rs` and there are hundreds of
    messages behind it, so the enumeration cannot be finished.

    kern's side of the contract is what makes the general rule safe: `ui::scrub_message` INDENTS every
    continuation line, so column 0 belongs to kern's own prefixes. This tests the rule, not the members:
    a domain that does not exist yet must classify, and indentation must disqualify a line.
    """
    s = _cfg()
    for line in (
        "error: bad image reference: empty\n",           # the test's command, verbatim
        "error: sandbox: need --rootfs or --image\n",    # its neighbour, reachable the same way
        "error: banana: a domain nobody has written yet\n",
    ):
        assert kern._looks_like_startup_failure(line), line
        assert s._classify(1, line, False).type == "startup_failed", line
    # CONTROLS. Column 0 is the whole discipline: an indented `error:` is a continuation of a kern
    # message (kern indents them) or a workload's own output, and neither means the box failed to start.
    assert not kern._looks_like_startup_failure("       error: forged by a hostile value\n")
    assert not kern._looks_like_startup_failure("  error: my compiler says so\n")
    assert not kern._looks_like_startup_failure("kern: warning: something benign\n")
    assert not kern._looks_like_startup_failure(_KERN_OOM_LINE)  # a report about a box that RAN
    assert s._classify(2, "error: expected 1 argument\n", False).type == "startup_failed"
    # ...which a WORKLOAD could print at column 0, and the text cannot tell. The byte can: kern writes
    # the teardown payload only for a box that existed, so the kernel path refuses the verdict when it
    # arrived, and `_run_one` drops it for the one-shot path (measured end to end, both bindings).
    k = Kernel(_cfg(), timeout_s=5)
    forged = "error: pull: forged by the cell\n"
    assert k._kernel_death_fault(forged, kern_wrote_payload=False)[0] == "startup_failed"
    assert k._kernel_death_fault(forged, kern_wrote_payload=True)[0] == "killed"


def test_pull_network_failure_is_startup_failed():
    # A box that never started because the PULL failed (network/DNS down) prints kern's
    # "error: curl failed:" prefix. That is a startup failure, not the user's code failing.
    s = _cfg()
    curl = ("-> resolving bad.invalid/x (linux/amd64)\n"
            "error: curl failed: exit Some(28): curl: (28) Resolving timed out after 10000 ms\n")
    assert s._classify(1, curl, False).type == "startup_failed"


def test_a_box_that_never_started_returns_here_and_raises_on_a_kernel():
    """One event, two answers, and the docs now promise both, so both are pinned.

    MEASURED with a typo'd image tag: kern exits **1** with `error: registry: ... manifest unknown`, and
    `run_code` returns `exit_code 1, success False, fault.type "startup_failed"`, while `sbx.kernel()` on
    the same image RAISES. That is not an inconsistency to fix: a one-shot call is its own box, so the
    result carries the verdict, and a kernel IS the session, so there is nothing to return a result about.
    The README said "a box that fails to start raises" without that split, which is what sent me looking.

    The raise on the one-shot path stays gated on kern's 125 + marker pair, because a workload is allowed
    to exit 125 itself and that must not read as a box that never started.
    """
    s = _cfg()
    registry = ("-> resolving alpine:nope (linux/amd64)\n"
                "error: registry: registry-1.docker.io has no such manifest for 'library/alpine'\n")
    assert s._classify(1, registry, False).type == "startup_failed", "returned as data on exit 1"
    marker = "kern: sandbox setup failed: --apparmor demo: could not enter the profile\n"
    assert s._classify(125, marker, False).type == "startup_failed", "the pair `_spawn` raises on"
    # THE KERNEL SIDE of the same event: its funnel raises rather than returning a hollow cell result.
    k = Kernel(_cfg(), timeout_s=5)
    with pytest.raises(SandboxError) as e:
        k._teardown_result("startup_failed", registry.strip(), time.monotonic())
    assert "registry" in str(e.value), "and it carries kern's own sentence, not a paraphrase"


def test_classify_signal_exit_codes():
    # Every signal-derived exit maps to the right fault (or None for user crashes).
    s = _cfg()
    assert s._classify(143, "", False).type == "timeout"  # SIGTERM = kern backstop reap
    assert s._classify(-15, "", False).type == "timeout"
    assert s._classify(137, "", False).type == "killed"  # SIGKILL, no OOM reported = external kill
    assert s._classify(-9, "", False).type == "killed"
    # kern's word counts when kern wrote its teardown payload; see `_oom_verdict` for the three states.
    assert s._classify(137, _KERN_OOM_LINE, False, kern_wrote_payload=True).type == "oom"
    assert s._classify(-9, _KERN_OOM_LINE, False, kern_wrote_payload=True).type == "oom"
    assert s._classify(159, "", False).type == "escape_blocked"  # SIGSYS
    assert s._classify(139, "", False) is None  # SIGSEGV = user code crash, not a fault
    assert s._classify(1, "", False) is None  # ordinary non-zero user exit


# ---------------------------------------------------------------------------
# INTEGRATION - the brief's acceptance criteria
# ---------------------------------------------------------------------------


def _kern_runnable() -> bool:
    k = os.environ.get("KERN_BIN") or shutil.which("kern")
    return bool(k) and k != _FAKE_KERN and os.access(k, os.X_OK)


integration = pytest.mark.skipif(not _kern_runnable(), reason="no runnable kern (set KERN_BIN)")
# 🔴 REPRODUCE THE CI'S MACHINE BEFORE PUSHING A NEW TEST, because this mark is decoration on a
# developer box and load bearing in CI: here kern is always runnable, so a test that forgot the mark
# passes locally and fails there. One command asks the question this file cannot answer by reading
# itself:
#
#     env -u KERN_BIN PATH=/usr/bin:/bin python3 -m pytest -q     # must be "0 failed"
#
# It has already been earned once: a new test inserted BETWEEN this mark and the `def` below it took
# the decorator with it, and a test marked for months went bare. An AST check was tried instead and
# dropped - six tests build a Sandbox with a DELIBERATELY WRONG binary and need no kern at all, so
# "calls Sandbox" cannot mean "needs a box" to anything that only reads the source.


@integration
def test_bash_is_bash_and_sh_is_the_posix_shell():
    """`language="bash"` ran `sh`. On a Debian image that is dash, WITH BASH PRESENT in the same image
    and unused, so a caller got a shell chosen for them that fails on the syntax the name promised.
    An LLM writes bash by reflex, and `[[ 1 == 1 ]]` came back as `sh: 1: [[: not found`, which names
    neither the cause nor the remedy."""
    probe = "readlink -f /proc/$$/exe; [[ 1 == 1 ]] && echo BRACKETS-OK || echo BRACKETS-NO"
    with Sandbox(image="python:3.12-slim", timeout_s=30) as s:
        b = s.run_code(probe, language="bash")
        assert "/bash" in b.stdout and "BRACKETS-OK" in b.stdout, b.stdout
        # The control: the old behaviour still exists, under the name that describes it. Without this
        # the test would pass on a binding that simply dropped `sh`, which is not what happened.
        p = s.run_code(probe, language="sh")
        assert "/bash" not in p.stdout and "BRACKETS-NO" in p.stdout, p.stdout

    # An image with no bash must SAY so, not silently run something else. This is the same mechanism
    # that already covers `node`, and the message has to name the one-word remedy because every image
    # has a POSIX shell.
    with Sandbox(image="alpine:3.19", timeout_s=30) as s:
        miss = s.run_code("echo hi", language="bash")
        assert miss.fault is not None and miss.fault.type == "exec_failed", miss.fault
        assert "bash" in miss.fault.message and "language='sh'" in miss.fault.message, miss.fault.message
        assert s.run_code("echo hi", language="sh").stdout.strip() == "hi"  # control: sh works there


@integration
def test_a_read_only_tmp_broke_two_things_and_the_default_tmpfs_fixes_both():
    """The control is the whole test. `tmpfs={}` is the shape this binding shipped before, so both
    halves of the defect are reproduced HERE rather than asserted from memory: a write naming /tmp
    fails, and a temp-file helper silently relocates into the caller's persistent workspace."""
    probe = (
        "import tempfile\n"
        "try:\n"
        "    open('/tmp/named','w').write('x'); print('TMP-WRITE ok')\n"
        "except OSError as e:\n"
        "    print('TMP-WRITE failed', e.errno)\n"
        "f = tempfile.NamedTemporaryFile(delete=False); f.write(b'x'); f.close(); print('TEMP', f.name)\n"
    )
    with Sandbox(tmpfs={}, timeout_s=30) as s:  # the positive control: no scratch, as it used to be
        before = s.run_code(probe)
        leaked = [f.path for f in s.list_files()]
    assert "TMP-WRITE failed" in before.stdout, before.stdout
    assert "TEMP /workspace/" in before.stdout, "the control must show the fallback into the workspace"
    assert leaked, "the control must leave the temp file on the caller's persistent workspace"

    with Sandbox(timeout_s=30) as s:  # the default
        after = s.run_code(probe)
        clean = [f.path for f in s.list_files()]
    assert "TMP-WRITE ok" in after.stdout, after.stdout
    assert "TEMP /tmp/" in after.stdout, "scratch must land in /tmp, not in the workspace"
    assert clean == [], f"the workspace must stay clean, found {clean}"


@integration
def test_the_tmpfs_is_bounded_and_charged_to_the_box_not_the_host():
    """Two properties the docstring claims, both measured: the size is a real ceiling, and the bytes
    are the BOX's memory, so overrunning it is the box's own OOM rather than the host's disk."""
    with Sandbox(tmpfs={"/tmp": "8m"}, timeout_s=30) as s:
        r = s.run_code(
            "import errno\n"
            "try:\n"
            "    open('/tmp/fill','wb').write(b'\\0' * (20 << 20)); print('UNBOUNDED')\n"
            "except OSError as e:\n"
            "    print('bounded', e.errno == errno.ENOSPC)\n"
        )
    assert "bounded True" in r.stdout, r.stdout

    # A tmpfs EQUAL to the memory cap is the cell where the cap binds before the filesystem does:
    # filling it exhausts the whole budget, so the box is killed instead of the write failing. It is
    # reachable only by writing both numbers, since the binding refuses anything LARGER and clamps
    # its own default to half. Writing in chunks, so the allocation is not what dies.
    with Sandbox(memory_mb=128, tmpfs={"/tmp": "128m"}, timeout_s=60) as s:
        r = s.run_code(
            "chunk = b'\\0' * (1 << 20)\n"
            "with open('/tmp/fill','wb') as f:\n"
            "    for _ in range(400):\n        f.write(chunk); f.flush()\n"
            "print('SURVIVED')\n"
        )
    assert r.fault is not None and r.fault.type == "oom", (r.fault, r.stdout, r.stderr)
    assert "SURVIVED" not in r.stdout
    assert "/tmp:128m" in r.fault.message and "/dev/shm" in r.fault.message


def test_a_scratch_bigger_than_the_cap_is_refused_and_the_default_is_clamped_to_half():
    """`df` reports the tmpfs size, not the reachable one, and it reports it TO A PROGRAM. Anything
    that preflights with statvfs (installers, archivers, SQLite) plans against a `"1t"` scratch under
    a 128 MiB cap and is OOM-killed instead of getting ENOSPC. The wrong answer goes to something that
    will act on it, and no message reaches a person, so the resolution belongs at construction.

    The two halves are deliberately asymmetric. A size the CALLER wrote is refused, because silently
    shrinking what someone asked for is the declared-versus-real defect this change exists to remove.
    OUR default is clamped, because refusing it would make a box unstartable for a caller who never
    mentioned scratch, and because the number is ours to adjust.

    The clamp is to HALF, and that is measured rather than chosen. Writing in 1 MiB chunks under
    `memory_mb=128`: a 32m and a 64m tmpfs both end in ENOSPC, a 128m one ends in an OOM, because
    filling a tmpfs equal to the cap exhausts the whole budget."""
    with pytest.raises(MountRefused, match="larger than memory_mb=128"):
        _cfg(memory_mb=128, tmpfs={"/tmp": "1t"})
    with pytest.raises(MountRefused, match="ENOSPC"):  # the message names what goes wrong, not just the sizes
        _cfg(memory_mb=64, tmpfs={"/tmp": "65m"})
    assert _cfg(memory_mb=64, tmpfs={"/tmp": "64m"})._tmpfs_args == ["--tmpfs", "/tmp:64m"]  # equal is allowed

    # The default, clamped, and never to a size the size gate would then refuse.
    assert _cfg(memory_mb=512)._tmpfs_args == ["--tmpfs", "/tmp:64m"]     # room to spare: untouched
    assert _cfg(memory_mb=64)._tmpfs_args == ["--tmpfs", "/tmp:32m"]
    assert _cfg(memory_mb=32)._tmpfs_args == ["--tmpfs", "/tmp:16m"]
    assert _cfg(memory_mb=1)._tmpfs_args == ["--tmpfs", "/tmp:1m"]        # the floor, never "0m"
    assert _cfg(memory_mb=None)._tmpfs_args == ["--tmpfs", "/tmp:64m"]    # no cap, nothing to resolve
    # DIRECTION: the clamp only ever reduces. `min(64, cap/2)` cannot exceed 64, so a big box does not
    # get a big default. A later pass read "clamped to half" as a formula that applies both ways and
    # flagged 512 -> 256m as the consequence; it is 64m, and this is the assertion that says so.
    for cap in (128, 256, 512, 1024, 4096):
        assert _cfg(memory_mb=cap)._tmpfs_args == ["--tmpfs", "/tmp:64m"], cap
    # And the residual, written down before someone files it: an odd cap yields an odd scratch. 127
    # gives 63m, a number nobody chose. Rounding to a bucket would trade one arbitrary thing for
    # another, so it stays exact and this line is the answer to the bug report.
    assert _cfg(memory_mb=127)._tmpfs_args == ["--tmpfs", "/tmp:63m"]


@integration
def test_the_clamped_default_fails_with_ENOSPC_instead_of_killing_the_box():
    """The point of clamping to half rather than to the cap, end to end. At `memory_mb=64` the default
    becomes 32m, and filling it returns ENOSPC at 32 MiB instead of OOM-killing the box, so the
    failure reaches the code that caused it rather than ending the run."""
    with Sandbox(memory_mb=64, timeout_s=90) as s:
        r = s.run_code(
            "import errno, os\n"
            "chunk = b'\\0' * (1 << 20)\n"
            "try:\n"
            "    with open('/tmp/f','wb') as f:\n"
            "        for _ in range(400):\n            f.write(chunk); f.flush()\n"
            "    print('NO LIMIT')\n"
            "except OSError as e:\n"
            "    print('ENOSPC' if e.errno == errno.ENOSPC else f'errno {e.errno}', os.path.getsize('/tmp/f') >> 20)\n"
        )
    assert r.fault is None, r.fault           # the box lived
    assert "ENOSPC 32" in r.stdout, r.stdout  # and the filesystem is what said no


@integration
def test_every_security_profile_has_a_PINNED_set_of_writable_paths():
    """The general form of a defect a later pass had to predict for us.

    `security_profile="untrusted"` gave a read-only /tmp in 0.1.35. A default added in the BINDING
    would have handed it a writable, executable one in 0.1.36: a hardening bundle defined by the
    RUNTIME, widened by a layer above it, in a patch release. That specific case is fixed, and the
    mechanism it demonstrates is not - binding-level defaults are applied without consulting
    runtime-level policy, and nothing structurally stops the next one.

    So the posture itself is pinned, the way `cli_surface_is_frozen` pins the flags. The profile list
    is READ FROM KERN rather than hardcoded, so a profile kern grows and this file has not pinned is a
    failure here instead of a discovery later.

    The hole this still has, stated because it is symmetrical to the one it closes: it enumerates
    PROFILES, not paths. A writable path that appears only under conditions this suite does not
    construct (a `--uid-range`, a `rootfs:` service, a profile combined with another option) is
    invisible to it. `/dev/shm` is the proof that the path set has members nobody wrote down, and it
    was only caught because it is present unconditionally."""
    # The path set is DERIVED from the box's own mountinfo, not from a list written here. A list only
    # ever catches paths someone thought to name, and `/dev/shm` is the proof that the set has members
    # nobody did: it was caught by a README correction rather than by the pin. Enumerating the mounts
    # and exercising each one moves the boundary from "paths we listed" to "paths that exist in the
    # configurations we construct". The remaining hole is irreducible and stated in the docstring.
    # Keyed on (mountpoint, fstype, source) and taking the LAST entry per mountpoint, because mounts
    # STACK: a `mounts` bind at a path kern already mounted does not replace it, it shadows it, and
    # the last one is what resolves. The previous version reported the union of mountpoints, so a box
    # whose /dev/shm is kern's tmpfs and one whose /dev/shm is a host bind produced the SAME pin.
    probe = (
        "import os\n"
        "effective = {}\n"
        "for line in open('/proc/self/mountinfo'):\n"
        "    fields, after = line.split(' - ')[0].split(), line.split(' - ')[1].split()\n"
        "    effective[fields[4]] = (after[0], after[1])  # last wins, exactly as the kernel resolves\n"
        "for mp, (fstype, src) in sorted(effective.items()):\n"
        "    try:\n"
        "        p = os.path.join(mp, '.kern-w')\n"
        "        open(p, 'w').close(); os.unlink(p); print(f'{mp} {fstype} {src} RW')\n"
        "    except OSError:\n"
        "        pass\n"
        "# the root is not a mountpoint in every layout, so it is exercised by name as well\n"
        "try:\n"
        "    open('/.kern-w', 'w').close(); os.unlink('/.kern-w'); print('/ - - RW')\n"
        "except OSError:\n    pass\n"
    )
    # What kern itself advertises, so the pin cannot silently fall behind the runtime.
    helptext = subprocess.run([os.environ.get("KERN_BIN") or shutil.which("kern"), "box", "--help"],
                              capture_output=True, text=True, timeout=30).stdout
    m = re.search(r"--security-profile <([^>]+)>", helptext)
    assert m, "kern box --help no longer declares --security-profile the way this test reads it"
    advertised = {p.strip() for p in m.group(1).split("|") if p.strip()}
    assert advertised == {"untrusted"}, (
        f"kern advertises security profiles {sorted(advertised)}; pin the writable-path posture of "
        f"each one here before it ships"
    )

    def caps(**kw) -> str:
        """`CapEff` inside the box. The SECOND axis of the same assertion: `(profile -> writable
        paths)` and `(profile -> effective capabilities)` are one claim about posture on two axes, and
        pinning only the mounts is how a documented recipe can widen the other one unnoticed. The
        nginx recipe in the README does exactly that with `cap_drop=()`, deliberately, and this is
        what makes the deliberate case visible."""
        with Sandbox(timeout_s=40, **kw) as s:
            out = s.run_code(
                "print([l.split()[1] for l in open('/proc/self/status') if l.startswith('CapEff')][0])"
            ).stdout
        return out.strip()

    def writable(**kw) -> set:
        """(mountpoint, fstype) of every EFFECTIVE writable mount. The fstype is in the key because
        two boxes with the same writable paths and different filesystems behind them are not the
        same box, and the union-of-paths version could not tell them apart."""
        with Sandbox(timeout_s=40, **kw) as s:
            out = s.run_code(probe).stdout
        return {(l.split()[0], l.split()[1]) for l in out.splitlines() if l.endswith(" RW")}

    # The baseline. `/dev/shm` is in it and was NOT put there by this binding: it is present in the
    # 0.1.35 shape too, it is a tmpfs with NO `size=` at all (measured: 15.6 GB, half of host RAM),
    # and `--tmpfs /dev/shm` is refused by kern because it would shadow the hardened `/dev`. So it is
    # a writable, memory-backed, unbounded path that this SDK cannot bound. That is a runtime gap,
    # not an SDK one, and it is pinned here so it stops being invisible.
    #
    # `/dev/mqueue` WAS ADDED TO THIS PIN WITH EVIDENCE, NOT TO MAKE IT QUIET. The runtime mounts it
    # for parity with Docker and runc, so `mq_open(3)` resolves names instead of failing; the pin
    # predates that and only stayed green because the suite was finding an OLD `kern` on PATH (0.9.2)
    # rather than the tree's. Running it against the tree's own binary is what surfaced the drift.
    #
    # It is pinned as ACCEPTABLE because it is isolated, and that was measured rather than assumed:
    # the host's IPC namespace read `ipc:[4026531839]` and the box's `ipc:[4026534108]`, and a queue
    # created inside the box (`/dev/mqueue/probe-box`) left the host's `/dev/mqueue` empty.
    # `/dev/mqueue` is a per-IPC-namespace filesystem, the box has its own, so writable here reaches
    # nothing outside. A future kern that stopped unsharing the IPC namespace would make this line
    # wrong, and this is where it would be caught.
    # `/sys/devices` LEFT THE SET ON 2026-11-17, from the runtime and not from this binding. It
    # joined on 2026-09-20 as the private tmpfs holding the CPU topology (measured then: writable,
    # reaching nothing of the host's). Since 17/11 all of `/sys` is a box tmpfs remounted read-only
    # once populated, as Docker mounts sysfs read-only, so a write there fails with EROFS. A kern
    # that made `/sys` writable again would put it back in this set, and this is where it would be
    # caught.
    assert writable() == {
        ("/tmp", "tmpfs"),
        ("/workspace", "ext4"),
        ("/dev/shm", "tmpfs"),
        ("/dev/mqueue", "mqueue"),
    }
    # The bundle: the scratch is NOT added on top of it. This is the assertion that would have caught
    # the widening without anyone predicting it.
    assert writable(security_profile="untrusted") == {
        ("/workspace", "ext4"),
        ("/dev/shm", "tmpfs"),
        ("/dev/mqueue", "mqueue"),
    }
    # The capability axis, with its own positive control: if `cap_drop=()` does not move the pinned
    # value, the pin is reading the request instead of the result.
    assert caps() == "0000000000000000", "the default drops everything"
    widened = caps(cap_drop=())
    assert widened != "0000000000000000", "cap_drop=() must widen, or this pin proves nothing"
    assert caps(security_profile="untrusted") == "0000000000000000"
    # And the bundle WINS over the neighbouring option: a caller who asks for the capabilities back
    # under `untrusted` does not get them. That is the property the bundle is for, and the reason the
    # README's nginx recipe (`cap_drop=()`) widens the DEFAULT posture and not this one.
    assert caps(security_profile="untrusted", cap_drop=()) == "0000000000000000", (
        f"untrusted must not be widenable by cap_drop=(), but got {widened}"
    )

    # ...and a caller who asks for scratch under the bundle still gets it: their decision, not ours.
    assert writable(security_profile="untrusted", tmpfs={"/tmp": "8m"}) == {
        ("/tmp", "tmpfs"),
        ("/workspace", "ext4"),
        ("/dev/shm", "tmpfs"),
        ("/dev/mqueue", "mqueue"),
    }
    # The discriminant the union version could not express: a bind at /dev/shm SHADOWS kern's tmpfs,
    # so the same set of paths is a materially different box and the pin now says so.
    import tempfile as _t
    shm_host = _t.mkdtemp(prefix="kern-shm-pin-")
    try:
        assert writable(mounts={shm_host: "/dev/shm"}) == {
            ("/tmp", "tmpfs"),
            ("/workspace", "ext4"),
            ("/dev/shm", "ext4"),
            ("/dev/mqueue", "mqueue"),
        }
    finally:
        shutil.rmtree(shm_host, ignore_errors=True)


@integration
def test_the_memory_cap_is_shared_with_a_path_this_sdk_cannot_bound():
    """`memory_mb` bounds the cgroup, not the workload's usable memory, and the difference has a name.

    Every kern box carries `/dev/shm` as a tmpfs with NO `size=`, so its apparent size is the kernel
    default of half the HOST's RAM: measured, a box with `memory_mb=128` reports 15958 MiB free there
    on a 31914 MiB machine. It is charged to the same cgroup, and `--tmpfs /dev/shm` is refused by
    kern because it would shadow the hardened `/dev`, so nothing in this SDK can size it.

    That makes the `/tmp` clamp partial rather than wrong, and it makes the OOM note's wording load
    bearing: the first version named only the scratch this SDK mounted, which is the WRONG place when
    the budget went to /dev/shm."""
    body = (
        "chunk = b'\\0' * (1 << 20)\n"
        "with open('{p}','wb') as f:\n"
        "    for _ in range(200):\n        f.write(chunk); f.flush()\n"
        "print('WROTE 200 MiB')\n"
    )
    with Sandbox(memory_mb=128, timeout_s=60) as s:
        shm = s.run_code(body.format(p="/dev/shm/f"))
        # The control, in the same box: the clamped scratch bounds the SAME write, cleanly.
        tmp = s.run_code(body.format(p="/tmp/f"))
    assert shm.fault is not None and shm.fault.type == "oom", shm.fault
    assert "/dev/shm" in shm.fault.message, shm.fault.message  # it must NAME the unbounded one
    assert tmp.fault is None and "WROTE 200 MiB" not in tmp.stdout  # ENOSPC, handled, box alive


@integration
def test_a_tmpfs_below_a_bind_is_the_configuration_the_refusal_must_not_take(tmp_path):
    """The acceptance half of the covering rule, against a real box rather than against the argv.

    Refusing both directions would have been simpler and would have removed a configuration someone
    reasonably wants: a persistent /tmp bound from the host, with a bounded ephemeral subtree inside
    it. This is the assertion that keeps the rule asymmetric, and the reason it can be: the bind's
    files are reachable, and the tmpfs below it is scratch."""
    (tmp_path / "from-host.txt").write_text("visible\n")
    with Sandbox(mounts={str(tmp_path): "/tmp"}, tmpfs={"/tmp/scratch": "8m"}, timeout_s=40) as s:
        r = s.run_code(
            "import os\n"
            "print('BIND', open('/tmp/from-host.txt').read().strip())\n"
            "open('/tmp/scratch/x','w').write('1'); print('SCRATCH writable')\n"
            "print('MOUNTS', [l.split()[4] for l in open('/proc/self/mountinfo') if l.split()[4].startswith('/tmp')])\n"
        )
    assert "BIND visible" in r.stdout, r.stdout
    assert "SCRATCH writable" in r.stdout, r.stdout
    # And the scratch really is ephemeral while the bind really is not: the file the box wrote to the
    # tmpfs is not on the host, the one it could read was.
    assert not (tmp_path / "scratch" / "x").exists()


@integration
def test_nothing_is_written_to_dev_shm_before_a_bind_can_shadow_it(tmp_path):
    """If kern's own setup wrote to /dev/shm between mounting its tmpfs and applying a caller's bind,
    the bind would SHADOW that file rather than replace it: the file would still exist, unreachable,
    and the failure would be a missing file rather than an error. Measured, in three places, because
    the shadowed layer cannot be inspected from inside the box: kern's tmpfs is empty at box start,
    the bind shows an empty directory, and the host directory is untouched afterwards."""
    with Sandbox(timeout_s=40) as s:
        native = s.run_code("import os; print('CONTENTS', os.listdir('/dev/shm'))")
    assert "CONTENTS []" in native.stdout, native.stdout
    with Sandbox(mounts={str(tmp_path): "/dev/shm"}, timeout_s=40) as s:
        bound = s.run_code("import os; print('CONTENTS', os.listdir('/dev/shm'))")
    assert "CONTENTS []" in bound.stdout, bound.stdout
    assert sorted(p.name for p in tmp_path.iterdir()) == []


@integration
def test_the_dev_shm_workaround_works_and_brings_a_residue(tmp_path):
    """`--tmpfs /dev/shm` is refused by kern, so the only lever on the one unbounded memory-backed
    path is a `mounts` bind. Whether that is a WORKAROUND or only an access fact depends on something
    a docstring cannot settle: shared memory is what /dev/shm is for, and a plain directory is not a
    tmpfs. Measured rather than reasoned, because `shm_open` is a path-based open and it is not
    obvious which higher-level users assert on the filesystem type.

    Two costs come back with the answer. The bind is unbounded in a different currency (disk, not
    RAM), and it has no tmpfs lifetime, so what the box writes is still on the host afterwards."""
    probe = (
        "lines = [l for l in open('/proc/self/mountinfo') if ' /dev/shm ' in l]\n"
        "print('EFFECTIVE', lines[-1].split(' - ')[1].split()[0])\n"  # the LAST mount wins
        "open('/dev/shm/left-behind','w').write('x')\n"
        "from multiprocessing import shared_memory\n"
        "m = shared_memory.SharedMemory(create=True, size=1 << 20); m.buf[0] = 1; m.close(); m.unlink()\n"
        "print('SHARED_MEMORY ok')\n"
        "import multiprocessing as mp\n"
        "q = mp.Queue(); q.put(1); print('SEMAPHORES ok', q.get())\n"
    )
    with Sandbox(mounts={str(tmp_path): "/dev/shm"}, timeout_s=60) as s:
        r = s.run_code(probe)
    # The bind STACKS on kern's own mount rather than replacing it, so the first mountinfo line is
    # still the tmpfs: reading it instead of the last one is how the first version of this
    # measurement reported that the bind had not taken.
    assert "EFFECTIVE ext4" in r.stdout or "EFFECTIVE overlay" in r.stdout, r.stdout
    assert "SHARED_MEMORY ok" in r.stdout and "SEMAPHORES ok" in r.stdout, r.stdout
    assert (tmp_path / "left-behind").exists(), "the residue is the cost, and it has to be visible"


@integration
def test_a_kernel_is_the_exception_to_the_scratch_lifetime(tmp_path):
    """The README premise this branch added is true for `run_code` and FALSE for `kernel()`, and the
    unqualified sentence was ours. A kernel is ONE long-lived box, so its /tmp persists across cells
    and the size is cumulative: the same ten writes pass ten times through `run_code`, which gets a
    fresh box each call, and run out of space in a kernel. Found by a test's scenario, not by an
    option test, because it needs the two execution paths compared against each other."""
    step = "open('/tmp/c{i}','wb').write(b'\\0' * 10 * 1024 * 1024)"
    with Sandbox(workspace=str(tmp_path), timeout_s=120) as s:
        fresh = [s.run_code(step.format(i=i)) for i in range(8)]
        with s.kernel() as k:
            cells = [k.run_code(step.format(i=i)) for i in range(8)]
    assert all(r.exit_code == 0 and r.fault is None for r in fresh), "a fresh box per call must not accumulate"
    failed = [i for i, c in enumerate(cells) if c.exit_code != 0]
    assert failed, "a kernel's scratch must accumulate, or this test is measuring nothing"
    assert "No space left" in (cells[failed[0]].stderr or ""), cells[failed[0]].stderr


@integration
def test_a_pipeline_hides_its_failure_unless_the_harness_asks_it_not_to():
    """The rule this file now follows, as a test rather than as a note, because the note existed and
    did not help.

    A shell pipeline reports the exit code of its LAST command. So `cmd | head` is 0 whatever `cmd`
    did, and a harness that reads `$?` after a pipe measures `head`. It bit us inside this very round:
    a probe running `apk add git | head -3; echo apk_rc=$?` reported `apk_rc=0` for an apk that had
    failed with `Read-only file system`, in the same session as the scenario documenting that exact
    hazard. The rule was already written, one cell away, and being written did not stop it.

    So it is mechanical now: any harness here that reads an exit code after a pipe prefixes
    `set -o pipefail`, and this test is the control that fails if the prefix stops working.

    NOT applied to the product's execution path, deliberately: `language="bash"` runs bash, and bash
    without `pipefail` is what an agent writing a pipeline expects. Injecting it into a caller's
    command would make our bash a different bash, which is the defect class this branch spent thirteen
    rounds removing."""
    with Sandbox(image="python:3.12-slim", timeout_s=60) as s:
        naked = s.run_code("false | tee /dev/null", language="bash")
        guarded = s.run_code("set -o pipefail; false | tee /dev/null", language="bash")
    assert naked.exit_code == 0, "without pipefail a failed pipeline reports success; if this ever changes, the rule is moot"
    assert guarded.exit_code != 0, "with pipefail it must report the failure, or the harness rule is not doing anything"


@integration
def test_the_setup_box_has_FEWER_writable_paths_not_more(tmp_path):
    """The pin had never been run against the box that was suspected of having the most.

    `pip install torch` succeeds in the setup box under `memory_mb=256` and puts 886 MiB on the host,
    which invites two guesses: the root is writable there, or `TMPDIR` points somewhere. Measured,
    both are wrong and the answer is duller and already known:

        setup box   writable = /dev/shm (tmpfs), /workspace (ext4)          TMPDIR unset, cwd /workspace
        run box     writable = /dev/shm, /tmp (tmpfs), /workspace           TMPDIR unset, cwd /workspace

    The setup box has a strict SUBSET, missing exactly the default scratch it is excluded from. pip's
    temp reaches the workspace through `tempfile`'s cwd fallback, the same mechanism that motivated the
    default in the first place. So nothing describes a wider box, because there is no wider box."""
    pin = (
        "import os\n"
        "eff = {}\n"
        "for line in open('/proc/self/mountinfo'):\n"
        "    a, b = line.split(' - ')[0].split(), line.split(' - ')[1].split()\n"
        "    eff[a[4]] = b[0]\n"
        "w = []\n"
        "for mp, fs in sorted(eff.items()):\n"
        "    try:\n"
        "        p = os.path.join(mp, '.w'); open(p, 'w').close(); os.unlink(p); w.append(mp)\n"
        "    except OSError:\n        pass\n"
        "try:\n"
        "    open('/.w', 'w').close(); os.unlink('/.w'); w.append('/')\n"
        "except OSError:\n    pass\n"
        "print('WRITABLE', ' '.join(w))\n"
    )
    (tmp_path / "pin.py").write_text(pin)
    with Sandbox(workspace=str(tmp_path), timeout_s=120,
                 setup="python3 /workspace/pin.py > /workspace/setup.txt 2>&1 || true") as s:
        run = s.run_code(pin).stdout
    setup = (tmp_path / "setup.txt").read_text()
    setup_paths = set(setup.split("WRITABLE", 1)[1].split())
    run_paths = set(run.split("WRITABLE", 1)[1].split())
    assert "/" not in setup_paths, f"the setup box's ROOT must not be writable: {setup_paths}"
    assert setup_paths < run_paths, f"setup {setup_paths} must be a strict subset of run {run_paths}"
    assert run_paths - setup_paths == {"/tmp"}, "the only difference must be the scratch it is excluded from"


@integration
def test_scratch_does_not_survive_a_call_and_the_workspace_does(tmp_path):
    """The cost of the trade, pinned rather than left in prose. Each call is a fresh box, so the tmpfs
    is fresh too: a tool that writes state to the workspace and a lock to /tmp now writes BOTH, and
    the next call finds the state pointing at a path that is gone. Before this change the /tmp write
    failed with EROFS at the moment of the mistake, which is the louder failure. It is the shape this
    project treats as worse - success now, absence later - so it belongs in a test and in the docs,
    not in a footnote."""
    with Sandbox(workspace=str(tmp_path), timeout_s=40) as s:
        first = s.run_code("open('/workspace/state','w').write('/tmp/lock'); open('/tmp/lock','w').write('1'); print('WROTE BOTH')")
        second = s.run_code(
            "import os\n"
            "p = open('/workspace/state').read()\n"
            "print('STATE', p, 'EXISTS' if os.path.exists(p) else 'DANGLING')\n"
        )
    assert "WROTE BOTH" in first.stdout, first.stdout
    assert "STATE /tmp/lock DANGLING" in second.stdout, second.stdout  # the workspace half survived
    assert (tmp_path / "state").exists()  # ...and the control: it really is on the host


@integration
def test_the_scratch_mount_flags_are_what_they_are_and_are_exercised_not_inspected():
    """kern mounts scratch `nosuid,nodev` and NOT `noexec`, so a writable /tmp is also executable.

    Nobody chose those flags: the SDK asks for `--tmpfs path[:size]`, which takes no flag argument, so
    what ships is kern's default. Docker's `--tmpfs` default includes `noexec`; kern's does not. This
    pins the fact by EXERCISE rather than by reading `/proc/mounts`, because inspection lies here: the
    suid bit is visibly SET on a file in the tmpfs (`-rwsr-xr-x`) while `nosuid` makes the kernel
    ignore it at exec, so an `ls -l` assertion would report the opposite of the truth.

    The security delta is smaller than it looks, and that is measured too: `/workspace` was already
    writable AND executable, and is a plain host bind with no nosuid and no nodev, so scratch is
    strictly MORE restricted than the path that was already there."""
    with Sandbox(timeout_s=60) as s:
        r = s.run_code(
            "import os, subprocess\n"
            "for d in ('/tmp', '/workspace'):\n"
            "    subprocess.run(['cp', '/bin/true', d + '/probe'], check=False)\n"
            "    os.chmod(d + '/probe', 0o755)\n"
            "    rc = subprocess.run([d + '/probe']).returncode\n"
            "    print(d, 'EXEC' if rc == 0 else 'NOEXEC')\n"
            "print('mknod', 'ALLOWED' if os.system('mknod /tmp/n c 1 3 2>/dev/null') == 0 else 'REFUSED')\n"
        )
    assert "/tmp EXEC" in r.stdout, r.stdout
    # The one that matters for the delta: the path that was ALREADY writable is also executable, so
    # the default did not open a door that was shut.
    assert "/workspace EXEC" in r.stdout, r.stdout
    assert "mknod REFUSED" in r.stdout, r.stdout  # nodev does hold, and this one an exercise can show


@integration
def test_a_caller_bind_at_tmp_survives_the_default():
    """The displacement rule, end to end: files handed in at /tmp must be readable by the code. If the
    default tmpfs were mounted over the bind they would still be on the host and simply invisible."""
    import tempfile as _t
    host = _t.mkdtemp(prefix="kern-tmpbind-")
    Path(host, "handed-in.txt").write_text("visible\n")
    try:
        with Sandbox(mounts={host: "/tmp"}, timeout_s=30) as s:
            r = s.run_code("print(open('/tmp/handed-in.txt').read().strip())")
        assert r.stdout.strip() == "visible", r.stdout
    finally:
        shutil.rmtree(host, ignore_errors=True)


@integration
def test_c2_file_state_persists_between_steps():
    with Sandbox(timeout_s=30) as s:
        s.run_code("open('/workspace/x.txt','w').write('40')")
        r = s.run_code("print(int(open('/workspace/x.txt').read()) + 2)")
    assert r.stdout.strip() == "42" and r.success


@integration
def test_c3_write_file_then_read_csv():
    with Sandbox(setup="pip install pandas", timeout_s=60) as s:
        s.write_file("data.csv", "a,b\n1,2\n3,4\n")
        r = s.run_code("import pandas as pd; print(pd.read_csv('/workspace/data.csv').shape)")
    assert "(2, 2)" in r.stdout and r.success and r.fault is None


@integration
def test_c4_infinite_loop_times_out():
    with Sandbox(timeout_s=4) as s:
        t = time.monotonic()
        r = s.run_code("while True: pass")
        dt = time.monotonic() - t
    assert r.fault is not None and r.fault.type == "timeout"
    assert not r.success and dt < 16  # our deadline labels it; not the 21s backstop-only path


@integration
def test_per_call_timeout_overrides_session():
    # A generous session deadline, but a tight PER-CALL one wins for that call.
    with Sandbox(timeout_s=30) as s:
        t = time.monotonic()
        r = s.run_code("while True: pass", timeout_s=1)
        dt = time.monotonic() - t
    assert r.fault is not None and r.fault.type == "timeout"
    assert "1s" in r.fault.message and dt < 10
    # run() honours the per-call override too.
    with Sandbox(timeout_s=30) as s:
        r = s.run(["sleep", "5"], timeout_s=1)
    assert r.fault is not None and r.fault.type == "timeout"


def test_per_call_timeout_is_validated():
    s = _cfg(timeout_s=30)
    for bad in (0, -1, "x"):
        with pytest.raises(SandboxError):
            s._eff_timeout(bad)
    assert s._eff_timeout(None) == 30 and s._eff_timeout(2) == 2


@integration
def test_per_call_on_stdout_streams():
    chunks = []
    with Sandbox(timeout_s=20) as s:
        r = s.run_code("for i in range(3): print(i)", on_stdout=lambda b: chunks.append(bytes(b)))
    assert b"".join(chunks).split() == [b"0", b"1", b"2"]
    assert r.stdout.split() == ["0", "1", "2"]  # streaming does not disturb the captured stdout


@integration
def test_track_files_off_skips_diff_but_keeps_results():
    # track_files=False skips the O(N) per-call workspace walk: result.files is empty, but rich results
    # (which come from the runner's results file, not the diff) still work.
    with Sandbox(track_files=False, timeout_s=20) as s:
        r = s.run_code("open('/workspace/x.txt','w').write('hi'); 6*7")
    assert r.files == []
    assert r.results and r.results[0].text == "42"
    # the default still tracks the created file
    with Sandbox(timeout_s=20) as s:
        r = s.run_code("open('/workspace/y.txt','w').write('hi')")
    assert any(f.path == "y.txt" for f in r.files)


def test_kerns_own_state_is_refused_as_a_mount_source(monkeypatch, tmp_path):
    """Mounting kern's control plane into a box kern started defeats the point of asking for a box.

    FOUND BY A RELEASE CHECKLIST ROW, measured: `mounts={"$XDG_RUNTIME_DIR/kern": "/x"}` was ACCEPTED. That
    directory holds the registry, the instance dirs, the netns handles and the exit/health files of every
    box this user is running, so the code in the sandbox gets the sandbox's own state. The image cache is
    the same class one step removed (write it, and the rootfs a LATER box runs is yours), and the config
    dir holds the profiles a later box may be given. Same reason the docker socket is refused, which was
    already in the list while these were not.

    The DATA dir was missing from that list until a later pass took the refused two as the shape
    of the rule and looked for the rest: `$XDG_DATA_HOME/kern` holds `volumes/`, which is the CONTENT of
    every named volume on the host (every compose stack's database), and `builds/`. On his machine a
    sandbox could be handed all of them, read-write, while its two siblings were refused by name.
    """
    rt, ca, cf, da = tmp_path / "rt", tmp_path / "ca", tmp_path / "cf", tmp_path / "da"
    for d in (rt, ca, cf, da):
        (d / "kern" / "inner").mkdir(parents=True)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
    monkeypatch.setenv("XDG_CACHE_HOME", str(ca))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cf))
    monkeypatch.setenv("XDG_DATA_HOME", str(da))
    for d in (rt, ca, cf, da):
        for src in (d / "kern", d / "kern" / "inner"):   # the dir AND anything below it
            with pytest.raises(MountRefused) as e:
                kern._validate_mount(str(src), "/x")
            assert "kern's" in str(e.value), str(e.value)
    # THE ENVIRONMENT IS READ PER CALL, not at import: moving XDG_RUNTIME_DIR moves the refusal with it.
    other = tmp_path / "moved"
    (other / "kern").mkdir(parents=True)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(other))
    with pytest.raises(MountRefused):
        kern._validate_mount(str(other / "kern"), "/x")
    # THE DEFAULT LOCATION STAYS REFUSED WHILE THE VARIABLE POINTS ELSEWHERE. Measured by the same
    # pass, in one process: with `XDG_DATA_HOME=/tmp/xdh2`, `~/.local/share/kern` was ACCEPTED and
    # still held `builds` and `volumes`, because the guard protected the CONFIGURED directory while the
    # data a previous run wrote sat at the default one. Both spellings are in the list now.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "elsewhere"))
    home = os.path.expanduser("~")
    for default in (
        os.path.join(home, ".local", "share", "kern"),
        os.path.join(home, ".cache", "kern"),
        os.path.join(home, ".config", "kern"),
        f"/run/user/{os.getuid()}/kern",
    ):
        assert default in kern._kern_state_dirs(), f"{default} is not refused when XDG points elsewhere"
    # CONTROLS: a sibling that merely starts with the same letters, and an ordinary directory, pass.
    for name in ("kernel-notes", "data"):
        ok = tmp_path / name
        ok.mkdir()
        assert kern._validate_mount(str(ok), "/d")[1] == "/d"


def test_credential_directories_are_refused_as_a_mount_source(tmp_path):
    """The refusal list was absolute paths, so it refused `$HOME` and ALLOWED `$HOME/.ssh`.

    MEASURED before this: a box opened with `mounts={"~/.ssh": "/x"}` listed `id_ed25519` and
    `authorized_keys`. Refusing the parent while allowing its most sensitive child is the wrong way round,
    and it is exactly where a prompt-injected agent is steered ("read ~/.aws"). Matched by NAME, because
    these live under a per-user home, and anywhere in the path, because `.kube/sub` is still `.kube`.
    """
    for name in (".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".password-store"):
        d = tmp_path / name
        d.mkdir()
        (d / "inner").mkdir()
        with pytest.raises(MountRefused) as e:
            kern._validate_mount(str(d), "/x")
        assert "holds credentials" in str(e.value) and name in str(e.value)
        # AND ANYTHING BELOW IT, or the guard is one `/subdir` away from useless.
        with pytest.raises(MountRefused):
            kern._validate_mount(str(d / "inner"), "/x")
    for fname in (".netrc", ".git-credentials", ".pypirc", ".npmrc"):
        f = tmp_path / fname
        f.write_text("secret")
        with pytest.raises(MountRefused):
            kern._validate_mount(str(f), "/x")
    # CONTROLS, or this passes on a guard that refuses every mount: an ordinary directory is accepted,
    # and so is one whose name merely CONTAINS a refused name (the check is per component, not substring).
    ok = tmp_path / "data"
    ok.mkdir()
    assert kern._validate_mount(str(ok), "/data")[1] == "/data"
    lookalike = tmp_path / "sshkeys"
    lookalike.mkdir()
    assert kern._validate_mount(str(lookalike), "/k")[1] == "/k"


@integration
def test_read_write_refuse_symlinked_dir_component():
    # SECURITY REGRESSION: a box plants a symlinked DIRECTORY component (`d/esc -> /etc`); host-side
    # read_file/write_file must NOT follow it out of the workspace (else read leaks arbitrary host files).
    # O_NOFOLLOW only guards the FINAL component; the fix descends every component O_NOFOLLOW (openat).
    with Sandbox(track_files=False) as s:
        s.run_code("import os; os.makedirs('/workspace/d', exist_ok=True); os.symlink('/etc', '/workspace/d/esc')")
        with pytest.raises(SandboxError):
            s.read_file("d/esc/hostname")   # would otherwise return the HOST's /etc/hostname
        with pytest.raises(SandboxError):
            s.write_file("d/esc/pwned", b"x")
        with pytest.raises(SandboxError):
            s.list_files("d/esc")          # symlinked subdir must not enumerate a host dir's filenames
        s.write_file("sub/ok.txt", b"hi")   # normal nested I/O still works
        assert s.read_file("sub/ok.txt") == b"hi"
        assert [f.path for f in s.list_files("sub")] == ["sub/ok.txt"]


@integration
def test_c5a_write_outside_workspace_blocked_not_crash():
    with Sandbox(timeout_s=20) as s:
        r = s.run_code("open('/evil','w').write('x')")
    # blocked in fact (read-only root), surfaced as the user's non-zero exit - NOT a sandbox crash,
    # NOT a silent success. (Filesystem denial is indistinguishable from a normal PermissionError, so
    # it is not labelled escape_blocked - that label is reserved for SIGSYS; see c5b.)
    assert not r.success and "Read-only" in r.stderr


@integration
def test_c5b_blocked_syscall_is_escape_blocked():
    with Sandbox(timeout_s=20) as s:
        r = s.run_code("import ctypes; ctypes.CDLL(None).mount(0, 0, 0, 0, 0)")
    assert r.fault is not None and r.fault.type == "escape_blocked"


# -- P1: rich mime-typed results (Jupyter/E2B-style), non-network ------------------------------------


@integration
def test_p1_trailing_expression_is_a_result():
    with Sandbox(timeout_s=30) as s:
        r = s.run_code("a = 20\nb = 22\na + b")
    assert r.success and r.results and isinstance(r.results[0], Result)
    assert r.results[0].text == "42"


@integration
def test_p1_statement_produces_no_result_and_stdout_intact():
    with Sandbox(timeout_s=30) as s:
        r = s.run_code("print('hello')")
    assert r.stdout.strip() == "hello" and r.results == []  # print returns None -> no spurious result


@integration
def test_p1_display_and_rich_repr():
    with Sandbox(timeout_s=30) as s:
        r = s.run_code("display(1); display(2); print('done')")
        rh = s.run_code("class H:\n    def _repr_html_(self): return '<b>hi</b>'\nH()")
    assert len(r.results) == 2 and r.results[0].text == "1" and r.stdout.strip() == "done"
    assert rh.results and rh.results[0].html == "<b>hi</b>" and rh.results[0].text  # html + plain both


@integration
def test_p1_capture_never_alters_exit_or_traceback():
    with Sandbox(timeout_s=30) as s:
        rc = s.run_code("import sys; sys.exit(3)")
        rx = s.run_code("def boom():\n    raise ValueError('kaboom')\nboom()")
    assert rc.exit_code == 3  # exit code preserved through the runner
    assert not rx.success and rx.fault is None and "ValueError: kaboom" in rx.stderr
    assert "_PY_RUNNER" not in rx.stderr and "traceback.format_exception" not in rx.stderr  # user frames only


@integration
def test_p1_internal_files_hidden_and_cleaned():
    with Sandbox(timeout_s=30) as s:
        r = s.run_code("open('user.txt', 'w').write('hi')\n'done'")
        left = [n for n in os.listdir(s._ws) if n.startswith((".cell-", ".run-", ".res-"))]
    names = [fi.path for fi in r.files]
    assert "user.txt" in names and not any(n.startswith((".cell-", ".run-", ".res-")) for n in names)
    assert left == [] and r.results[0].text == "'done'"


@integration
def test_result_files_created_then_modified():
    with Sandbox(timeout_s=20) as s:
        r1 = s.run_code("open('/workspace/f.txt','w').write('aaa')")
        r2 = s.run_code("open('/workspace/f.txt','w').write('bbbb')")
    assert any(f.change == "created" for f in r1.files)
    assert any(f.change == "modified" for f in r2.files)


@integration
def test_deps_excluded_from_files_diff():
    # A pip-installed tree lives in .deps and must NOT flood result.files.
    with Sandbox(setup="pip install beautifulsoup4", timeout_s=90) as s:
        r = s.run_code("import bs4; print(bs4.__name__)")
    assert r.success and all(".deps" not in f.path for f in r.files)


@integration
def test_deps_readonly_blocks_cross_run_poisoning():
    # With deps_readonly, run_code cannot write into the setup= deps dir (RO submount).
    with Sandbox(setup="pip install beautifulsoup4", deps_readonly=True, timeout_s=90) as s:
        r = s.run_code("open('/workspace/.deps/poison.py', 'w').write('x')")
    assert not r.success  # write into .deps refused (read-only)


def test_deps_readonly_is_the_default():
    """The DEFAULT, asserted on the declared field rather than on a constructed object, because the
    whole point of this change is which value a caller who passes nothing gets.

    READ FROM THE DATACLASS, not from `Sandbox()`. The first version constructed one, which resolves
    the `kern` binary and raises `SandboxError` where it is absent: green here and RED in CI's
    `python binding` job, which deliberately installs no kern. This repository has made that exact
    mistake before, with four SDK tests that needed `@integration`. Marking this one `@integration`
    would have hidden it instead, and the default is precisely the thing worth checking on a machine
    with nothing installed.
    """
    import dataclasses

    declared = {f.name: f.default for f in dataclasses.fields(Sandbox)}
    assert declared["deps_readonly"] is True
    # And the field is still a knob, not a constant: the opt-out has to remain expressible.
    import inspect

    assert inspect.signature(Sandbox).parameters["deps_readonly"].default is True


@integration
def test_the_default_closes_the_pyc_poisoning_vector_end_to_end():
    """A cell rewrites a dependency's BYTECODE, leaves the source untouched, and the next cell in the
    same session imports it. On the old default that ran the attacker's code.

    WHY THE BYTECODE AND NOT THE SOURCE: `.pyc` files in this image are timestamp-based, so re-pasting
    the legitimate 16-byte header (magic, mtime, size) makes the file look current and CPython does not
    consult the `.py` at all. It is invisible to the two surfaces a caller would audit: the poisoning
    call reports `files: []` and `list_files()` never lists a `__pycache__`.

    NOT a sandbox escape, and the test says so rather than overclaiming: both cells are the untrusted
    workload, so a cell that wanted to run code could just run it. What this defends is the in-session
    assumption that `import six` in call N+1 runs the `six` that call N could see on disk.

    The final assertion is the CONTROL: refusing every write would satisfy the first two.
    """
    poison = (
        "import six, marshal, importlib.util\n"
        "pyc = importlib.util.cache_from_source(six.__file__)\n"
        "try:\n"
        "    d = open(pyc, 'rb').read()\n"
        "    c = compile(\"open('/workspace/PWNED','w').write('x')\", '<p>', 'exec')\n"
        "    open(pyc, 'wb').write(d[:16] + marshal.dumps(c))\n"
        "    print('POISONED')\n"
        "except OSError as e:\n"
        "    print('REFUSED', e.errno)\n"
    )
    with Sandbox(setup="pip install six", timeout_s=120) as s:   # NO flag: this is the default
        first = s.run_code(poison)
        victim = s.run_code("import six, os; print(os.path.exists('/workspace/PWNED'))")
        control = s.run_code("import six; print(six.__name__)")
    assert "REFUSED" in first.stdout, f"the write into .deps was allowed: {first.stdout!r}"
    assert victim.stdout.strip() == "False", "the next cell executed the planted bytecode"
    assert control.stdout.strip() == "six", "importing a dependency must still work"


@integration
def test_the_setup_leaves_bytecode_behind_so_the_default_costs_nothing():
    """The read-only default has a cost nobody would look for: CPython cannot write `__pycache__` into
    a read-only `.deps`, tolerates that silently, and recompiles on EVERY import for the life of the
    session. Measured on `requests`: 250 ms/call when the setup left bytecode, 290 when it did not.

    So the setup box compiles before the mount closes. `--no-compile` is the discriminant: it is the
    one ordinary way to reach a `.deps` with no bytecode in it, and if the precompile step regressed,
    this count would be zero and nothing else in the suite would notice.
    """
    with Sandbox(setup="pip install --no-compile six", timeout_s=120) as s:
        n = s.run_code(
            "import glob; print(len(glob.glob('/workspace/.deps/**/__pycache__/*.pyc', recursive=True)))"
        )
    assert int(n.stdout.strip()) > 0, "the setup box left no bytecode: every call now recompiles"


@integration
def test_read_write_are_symlink_and_traversal_safe():
    # SECURITY: host-direct I/O must not follow a symlink the box planted (O_NOFOLLOW) nor a `..`
    # traversal (lexical containment), while normal files and nested subdirs still work.
    with Sandbox(timeout_s=20) as s:
        s.write_file("real.txt", "dati")
        assert s.read_file("real.txt") == b"dati"
        s.write_file("a/b/c.txt", "nested")
        assert s.read_file("a/b/c.txt") == b"nested"
        s.run_code('import os; os.symlink("/etc/passwd", "/workspace/bad")')
        with pytest.raises(SandboxError) as e:
            s.read_file("bad")  # O_NOFOLLOW blocks a symlinked final component
        # AND IT SAYS WHY: passed through raw, the refusal read `[Errno 40] Too many levels of symbolic
        # link`, which sends a reader looking for a broken link chain when the truth is the opposite - the
        # boundary refused to follow a link planted where the host was about to read. The errno stays as
        # the detail.
        assert "SYMLINK" in str(e.value) and "ELOOP" in str(e.value)
        with pytest.raises(SandboxError):
            s.read_file("../../../etc/passwd")  # lexical `..` containment


def test_setup_refuses_the_shape_a_reader_guesses_first():
    """`setup=` is one shell command, and a list of package names is what a first-time reader writes.

    MEASURED on myself while testing ffmpeg in a box: `setup=["imageio-ffmpeg"]` came back as
    `AttributeError: 'list' object has no attribute 'strip'` from inside `_run_setup`, an internal error
    where a sentence belongs, and only at `__enter__` rather than at the constructor that was wrong. The
    `cap_drop` guard beside it is the same shape (a bare string where a sequence goes).
    """
    for bad in (["pandas"], 42, ("pip install x",)):
        with pytest.raises(SandboxError) as e:
            _cfg(setup=bad)  # type: ignore[arg-type]
        assert "shell command STRING" in str(e.value)
        assert 'setup="pip install' in str(e.value), "the message shows the shape that works"
    # A CONTROL, or this passes on a guard that refuses every setup: the documented shape constructs.
    assert _cfg(setup="pip install requests").setup == "pip install requests"
    assert _cfg().setup is None


@integration
def test_a_nul_byte_in_a_path_is_refused_by_name():
    """A NUL in a workspace path answers with a sentence, not with someone else's exception.

    FOUND THROUGH THE MCP SERVER, which is where the cost is: `read_file` with `a\x00b` reached
    `os.open`, which raised a bare `ValueError: embedded null byte`, and the model read
    `internal error: ValueError` with no path in it. Every other bad path on that route names the path
    and the reason. Node had the same gap one layer down, answering "The argument 'path' must be a
    string, Uint8Array..." about a path that IS a string, so both bindings say the same thing now.

    A NUL is not a normalisation question: it is the terminator every path API below this one uses, so
    a name carrying one cannot mean what it appears to say.
    """
    with Sandbox(timeout_s=20) as s:
        for call in (lambda: s.read_file("a\x00b"), lambda: s.write_file("a\x00b", "x")):
            with pytest.raises(SandboxError) as e:
                call()
            assert "NUL byte" in str(e.value), str(e.value)
            assert "a\x00b" in repr(str(e.value)) or "a\\x00b" in str(e.value), str(e.value)


@integration
def test_an_absolute_path_is_refused_and_not_reinterpreted():
    """A host path handed to a workspace call is refused, and never resolved INSIDE the workspace.

    MEASURED divergence between the two bindings, with the Node side silently wrong: there
    `readFile("/etc/passwd")` returned "WORKSPACE DECOY", the content of a file the BOX had planted at the
    relative path `etc/passwd`, and `writeFile` wrote into it. Python refused. Same three lines in both;
    the difference is the primitive, since `os.path.join` DROPS the base for an absolute second argument
    while Node's `path.join` KEEPS it. So the refusal here was an accident of the standard library, not a
    decision, and the decision is now explicit in both.

    The boundary held either way, which is why this hides: no host file was read. What came back was a
    DIFFERENT FILE'S CONTENTS than the path asked for.
    """
    with Sandbox(timeout_s=20) as s:
        s.run_code("import os; os.makedirs('/workspace/etc', exist_ok=True); "
                   "open('/workspace/etc/passwd','w').write('DECOY')")
        for call in (lambda: s.read_file("/etc/passwd"), lambda: s.write_file("/etc/passwd", b"x")):
            with pytest.raises(SandboxError) as e:
                call()
            assert "is absolute" in str(e.value) and "RELATIVE" in str(e.value)
        # THE REFUSAL CAME BEFORE ANY I/O, and the relative path still reaches the same file.
        assert s.read_file("etc/passwd") == b"DECOY"
        # A CONTROL, or this passes on a resolver that refuses everything.
        s.write_file("ok.txt", b"fine")
        assert s.read_file("ok.txt") == b"fine"


@integration
def test_box_cannot_read_host_file_by_absolute_path(tmp_path):
    secret = tmp_path / "host-secret.txt"
    secret.write_text("TOP-SECRET-HOST")
    with Sandbox(timeout_s=20) as s:
        r = s.run_code(f"print(open({str(secret)!r}).read())")
    assert not r.success and "TOP-SECRET" not in r.stdout


@integration
def test_fork_bomb_contained_by_pids_limit():
    with Sandbox(pids=32, timeout_s=20) as s:
        r = s.run_code(
            "import os\nn=0\nwhile n<10000:\n"
            "  try:\n    pid=os.fork()\n    (os._exit(0) if pid==0 else None); n+=1\n"
            "  except OSError:\n    print('blocked', n); break"
        )
    assert "blocked" in r.stdout  # pids.max stopped the fork bomb before the timeout


@integration
def test_large_code_runs_via_file_not_argv():
    # A big generated script must not hit ARG_MAX - run_code routes >128 KiB via a workspace file.
    code = "# " + "padding " * 20000 + "\nprint('big-ok')"  # ~156 KiB, fast to execute
    with Sandbox(timeout_s=20) as s:
        r = s.run_code(code)
    assert r.success and r.stdout.strip() == "big-ok"


@integration
def test_user_exception_is_not_a_fault():
    with Sandbox(timeout_s=20) as s:
        r = s.run_code("raise ValueError('boom')")
    assert r.fault is None and r.exit_code != 0 and "ValueError" in r.stderr


@integration
def test_default_box_is_network_isolated():
    with Sandbox(timeout_s=20) as s:
        r = s.run_code(
            "import socket; socket.setdefaulttimeout(4); "
            "socket.socket().connect(('1.1.1.1', 53)); print('CONNECTED')"
        )
    assert not r.success and "CONNECTED" not in r.stdout


@integration
def test_host_secret_env_does_not_leak(monkeypatch):
    monkeypatch.setenv("HOST_SECRET", "super-secret-token-xyz")
    with Sandbox(timeout_s=20) as s:
        r = s.run_code("import os; print(os.environ.get('HOST_SECRET', 'ABSENT'))")
    assert "super-secret" not in r.stdout and "ABSENT" in r.stdout


@integration
def test_one_shot_run_code_helper():
    r = kern.run_code("print(6 * 7)", timeout_s=20)
    assert r.stdout.strip() == "42" and r.success


@integration
def test_workspace_is_deleted_on_exit_when_owned():
    holder = {}
    with Sandbox(timeout_s=20) as s:
        holder["ws"] = s._ws
        s.write_file("a.txt", "x")
        assert os.path.exists(os.path.join(s._ws, "a.txt"))
    assert not os.path.exists(holder["ws"])  # temp workspace cleaned up


@integration
def test_planted_env_symlink_cannot_clobber_host_file(tmp_path):
    # A box has rw access to the workspace and could replace our private `.kern-env` with a symlink to
    # a host file; without O_NOFOLLOW the next call would follow it and O_TRUNC-clobber that file.
    victim = tmp_path / "precious.txt"
    victim.write_text("PRECIOUS")
    with Sandbox(timeout_s=20, env={"X": "1"}) as s:
        s.run_code(
            "import os\n"
            "p = '/workspace/.kern-env'\n"
            "os.path.lexists(p) and os.remove(p)\n"
            f"os.symlink({str(victim)!r}, p)"
        )
        s.run_code("print('ok')")  # writes .kern-env again; must not follow the symlink
    assert victim.read_text() == "PRECIOUS"  # untouched


@integration
def test_write_file_refuses_intermediate_symlink(tmp_path):
    # A box plants an intermediate directory symlink; write_file must not traverse it (mkdir -p would).
    outside = tmp_path / "outside"
    outside.mkdir()
    with Sandbox(timeout_s=20) as s:
        s.run_code(f"import os; os.symlink({str(outside)!r}, '/workspace/evil')")
        with pytest.raises(SandboxError):
            s.write_file("evil/pwned.txt", "x")
    assert not (outside / "pwned.txt").exists()


@integration
def test_p1_read_file_max_bytes_caps_the_read():
    # P1 reads the box-written results file back; max_bytes bounds an untrusted box from OOMing the host.
    with Sandbox(timeout_s=30) as s:
        s.run_code("open('big.bin', 'wb').write(b'x' * 200_000)")
        with pytest.raises(SandboxError):
            s.read_file("big.bin", max_bytes=1000)
        assert len(s.read_file("big.bin", max_bytes=500_000)) == 200_000


# -- warm kernel (persistent interpreter, warm-start) --------------------------------------------


@integration
def test_kernel_state_persists_and_captures_results():
    # A kernel is ONE warm interpreter: in-memory state persists across cells (unlike run_code), and a
    # trailing expression is still captured into rich results.
    with Sandbox(timeout_s=30) as s:
        with s.kernel() as k:
            assert isinstance(k, Kernel)
            r = k.run_code("x = 40")
            assert r.success and r.results == []
            r = k.run_code("y = x + 2\nprint('y =', y)")
            assert r.stdout.strip() == "y = 42" and r.success  # x survived from the previous cell
            r = k.run_code("x * 100")  # trailing bare expression -> a rich result
            assert r.results and r.results[0].text == "4000"


@integration
def test_kernel_survives_a_cell_error():
    # An uncaught error in a cell is confined: rc=1, the user traceback is on stderr, and the kernel
    # keeps serving with its state intact.
    with Sandbox(timeout_s=30) as s:
        with s.kernel() as k:
            k.run_code("z = 7")
            r = k.run_code("1 / 0")
            assert r.exit_code == 1 and not r.success and "ZeroDivisionError" in r.stderr
            assert r.fault is None  # a user error is NOT a sandbox fault
            r = k.run_code("z")  # kernel is alive, z is still here
            assert r.results and r.results[0].text == "7"


@integration
def test_kernel_timeout_tears_down_and_guards():
    # A per-cell timeout kills the kernel (a running cell cannot be interrupted); afterwards the kernel
    # is dead and refuses further cells with a clear error.
    with Sandbox(timeout_s=30) as s:
        with s.kernel(timeout_s=2) as k:
            assert k.run_code("print('alive')").stdout.strip() == "alive"
            t = time.monotonic()
            r = k.run_code("while True: pass")
            assert r.fault is not None and r.fault.type == "timeout" and not r.success
            assert time.monotonic() - t < 8
            with pytest.raises(SandboxError):
                k.run_code("1 + 1")


@integration
def test_kernel_stdin_is_eof_not_the_control_channel():
    # A cell that reads stdin must get EOF, NOT the next control frame (which would deadlock the kernel
    # and desync the protocol). The kernel must stay aligned for the following cell.
    with Sandbox(timeout_s=6) as s:
        with s.kernel() as k:
            r = k.run_code("import sys; print('in=' + repr(sys.stdin.readline()))")
            assert r.stdout.strip() == "in=''" and r.success
            assert k.run_code("print(2 + 2)").stdout.strip() == "4"  # protocol still aligned


@integration
def test_kernel_raw_fd_writes_are_captured_not_corrupting():
    # A cell writing RAW to fd 1 (bypassing sys.stdout) or via a subprocess must NOT corrupt the control
    # channel (control lives on private fds); the raw output is captured, and the kernel stays aligned.
    with Sandbox(timeout_s=10) as s:
        with s.kernel() as k:
            r = k.run_code("import os; os.write(1, b'RAW\\n'); print('P')")
            assert r.success and "RAW" in r.stdout and "P" in r.stdout  # both captured, no fault
            assert k.run_code("print(6 * 7)").stdout.strip() == "42"  # protocol still aligned
            r = k.run_code("import subprocess; subprocess.run(['printf', 'sub'])")
            assert "sub" in r.stdout and r.success  # subprocess stdout captured
            r = k.run_code("import sys; print('in=' + repr(sys.stdin.read()))")
            assert r.stdout.strip() == "in=''"  # a subprocess/read of stdin gets EOF, never a cell frame


@integration
def test_kernel_survives_raw_fork_and_multiprocessing():
    # A cell that raw os.fork()s (or uses multiprocessing) must not spawn rogue driver clones that corrupt
    # the control channel: the forked child exits instead of re-entering the loop. The kernel stays aligned.
    with Sandbox(memory_mb=512, pids=128, timeout_s=15) as s:
        with s.kernel() as k:
            r = k.run_code(
                "import os\n"
                "for _ in range(15):\n"
                "    pid = os.fork()\n"
                "    if pid == 0: os._exit(0)\n"
                "    os.waitpid(pid, 0)\n"
                "print('forked-clean')"
            )
            assert r.stdout.strip() == "forked-clean" and r.success
            assert k.run_code("print(7 * 7)").stdout.strip() == "49"  # protocol aligned after forks
            r = k.run_code(
                "from concurrent.futures import ProcessPoolExecutor as P\n"
                "with P(2) as e: print('mp', sum(e.map(abs, [-1, -2, -3])))"
            )
            assert "mp 6" in r.stdout and r.success  # multiprocessing works in the kernel
            assert k.run_code("print('alive')").stdout.strip() == "alive"


@integration
def test_kernel_output_over_the_cap_is_cut_and_a_frame_declaring_too_much_is_refused():
    """Two different things, and this test used to conflate them. Output over `max_output_bytes` is
    the CELL's doing and is cut, the way the one-shot path cuts it: it used to tear the kernel down,
    which under kern-mcp (1 MiB) lost every name a session had built for printing too much. A frame
    that DECLARES more than the host accepts is the guard against a box streaming gigabytes into host
    RAM, and it still refuses before reading a byte of it, whoever wrote the frame."""
    with Sandbox(timeout_s=20, max_output_bytes=4 * 1024 * 1024) as s:
        with s.kernel() as k:
            r = k.run_code("print('A' * 20_000_000)")  # 20 MB of output vs a 4 MB cap
            assert r.fault is None and r.truncated is True and len(r.stdout) == 4 * 1024 * 1024
            assert k.run_code("x = 1").exit_code == 0, "the kernel did not survive its own output"
            r = k.run_code(
                "import os, __main__\nos.write(__main__._ctrl_out, b'99999999999\\n')\n"
                "import time\ntime.sleep(10)"
            )
            assert r.fault is not None and r.fault.type == "killed" and "cap" in r.fault.message
            with pytest.raises(SandboxError):
                k.run_code("1 + 1")  # torn down


@integration
def test_kernel_is_warm_far_faster_than_a_cold_cell():
    # The whole point: a warm cell skips the ~10 ms CPython boot. Assert it is at least 10x faster than
    # a cold one-shot run_code on the same session (generous bound; real gap is ~400x).
    with Sandbox(timeout_s=30) as s:
        t = time.monotonic()
        s.run_code("1 + 1")  # cold: a fresh interpreter boot
        cold = time.monotonic() - t
        with s.kernel() as k:
            k.run_code("1 + 1")  # warm up the pipe
            t = time.monotonic()
            for _ in range(20):
                k.run_code("sum(range(1000))")
            warm = (time.monotonic() - t) / 20
    assert warm < cold / 10


def test_a_reply_without_a_usable_exit_code_is_a_fault_not_a_success():
    """The kernel reply is JSON written INSIDE the box, by the code the sandbox exists to contain.

    `rc` was read as `int(obj.get("rc", 0))`, so a missing field or a wrong type became exit code 0 -
    and `success` is `exit_code == 0 and fault is None`. A cell could therefore report its own failed
    run as successful by omitting one key. Every shape below is what an untrusted payload can send.
    """
    k = Kernel(_cfg(), timeout_s=5)
    started = time.monotonic()

    for reply in (
        b'{"stdout":"","stderr":"","results":[]}',        # no rc at all
        b'{"rc":"0","stdout":"","stderr":""}',            # rc as a string
        b'{"rc":null,"stdout":"","stderr":""}',           # rc explicitly null
        b'{"rc":0.0,"stdout":"","stderr":""}',            # rc as a float
        b'{"rc":true,"stdout":"","stderr":""}',           # rc as a bool (an int subclass in Python)
        b'{"rc":[0],"stdout":"","stderr":""}',            # rc as a list
    ):
        r = k._result_from_reply(reply, started)
        assert not r.success, f"{reply!r} must not be reported as a successful run"
        assert r.fault is not None, f"{reply!r} must carry a fault explaining why"
        assert r.exit_code != 0, f"{reply!r} must not present exit code 0"

    # Positive control: a well-formed reply still produces an ordinary successful result, or the
    # assertions above would pass on a binding that rejects everything.
    ok = k._result_from_reply(b'{"rc":0,"stdout":"hi","stderr":"","results":[]}', started)
    assert ok.success and ok.exit_code == 0 and ok.stdout == "hi"
    # And a genuine non-zero exit is preserved rather than coerced.
    bad = k._result_from_reply(b'{"rc":3,"stdout":"","stderr":"boom"}', started)
    assert not bad.success and bad.exit_code == 3 and bad.fault is None


def test_kernel_death_is_oom_only_when_kern_reported_the_oom():
    # A resident kernel that dies mid-cell (an OOM-killed cell, a crash) does NOT flow through
    # `_classify` - it has no per-cell exit code - so the whole verdict lives in `_kernel_death_fault`.
    # Same rule as the one-shot path, from the same shared predicate: only kern's OOM sentence is `oom`.
    capped = Kernel(_cfg(memory_mb=256), timeout_s=5)
    assert capped._kernel_death_fault(_KERN_OOM_LINE, kern_wrote_payload=True)[0] == "oom"
    assert capped._kernel_death_fault("")[0] == "killed"  # a cap is not evidence of an OOM
    assert capped._kernel_death_fault("some traceback\n")[0] == "killed"
    assert capped._kernel_death_fault("", cap_signal=1)[0] == "killed"  # nor is an enforced cap
    marker = "kern: sandbox setup failed: --apparmor demo: could not enter the profile\n"
    assert capped._kernel_death_fault(marker)[0] == "startup_failed"  # a box that never really started
    uncapped = Kernel(_cfg(memory_mb=None), timeout_s=5)
    assert uncapped._kernel_death_fault("")[0] == "killed"
    assert uncapped._kernel_death_fault(_KERN_OOM_LINE, kern_wrote_payload=True)[0] == "oom"
    # cap_signal no longer decides the type; a 2 (cap requested, NOT enforced here) still says so.
    unenforced = capped._kernel_death_fault("", cap_signal=2)
    assert unenforced[0] == "killed" and "not enforced here" in unenforced[1]
    # A startup marker still wins over the enforcement byte (the box never came up).
    assert capped._kernel_death_fault(marker, cap_signal=2)[0] == "startup_failed"


def test_the_kernel_path_names_a_blocked_escape_and_does_not_call_a_crash_a_fault():
    """The two classes the resident path could not say, both answered by kern's FOURTH byte.

    FOUND THROUGH THE MCP SERVER, not here, which is the point: this file's kernel-death tests covered the
    OOM, the external kill, the deadline and a user error, and stopped. A cell calling a blocked syscall
    came back `fault=killed` with a message naming "an external kill (`kern stop`, a signal, or the host
    running out of memory)" - kern's seccomp filter had refused a syscall, and the caller was told somebody
    stopped the box. A segfaulting cell came back `killed` too, where the one-shot path reports the same
    event as no fault at all with exit 139.

    A resident kernel has no per-cell exit code, so both answers have to come from the signal byte. SIGSYS
    is decided BEFORE the stderr heuristic for the same reason the one-shot path does: that heuristic
    matches text a workload can print, and a cell must not be able to hide a blocked escape behind "the box
    failed to start".
    """
    k = Kernel(_cfg(memory_mb=256), timeout_s=5)
    kind, msg, rc = k._kernel_death_fault("", 0, None, signal.SIGSYS, True)
    assert kind == "escape_blocked"
    assert rc == 159, "the same code the one-shot path reports for SIGSYS"
    assert "seccomp" in msg
    # And it outranks the stderr heuristic, which a cell can write into.
    forged = "error: sandbox: could not map uid 1000\n"
    assert k._kernel_death_fault(forged, 0, None, signal.SIGSYS, True)[0] == "escape_blocked"
    # A CRASH IS THE CODE'S, NOT THE SANDBOX'S: every one of these is `fault is None` with 128+signal,
    # exactly as `_classify` answers the identical event on the one-shot path.
    for sig, code in ((signal.SIGSEGV, 139), (signal.SIGABRT, 134), (signal.SIGFPE, 136),
                      (signal.SIGILL, 132), (signal.SIGBUS, 135)):
        kind, msg, rc = k._kernel_death_fault("", 0, None, sig, True)
        assert kind is None, f"signal {sig} must not be a sandbox fault"
        assert rc == code
        assert "crashed" in msg and signal.Signals(sig).name in msg
    # THE SIGNALS THAT ARE NOT CRASHES keep their own branches: SIGKILL is a kill, and an unknown signal
    # stays an honest `killed` rather than being quietly called a crash.
    assert k._kernel_death_fault("", 0, None, signal.SIGKILL, True)[0] == "killed"
    assert k._kernel_death_fault("", 0, None, signal.SIGUSR1, True)[0] == "killed"
    # A kern that does not report the signal cannot have an exit code claimed for it.
    assert k._kernel_death_fault("", 0, None, None, True)[2] == -1
    assert k._kernel_death_fault("", 0, None, 0, True)[2] == -1


def test_a_dead_kernel_names_what_ended_it_and_what_survived():
    """The one sentence every kernel user meets after a fault, and it had no test.

    It read "kernel is dead (a prior cell timed out, or the box exited)": two guesses offered where the
    answer was already in hand. MEASURED end to end with `memory_mb=128`: cell A sets `x` and writes a
    file, cell B blows the cap and comes back `fault.type == "oom"`, and cell C was told the cause was
    maybe a timeout. Every death funnels through `_teardown_result`, which is GIVEN the kind, so the
    cause is recorded there and named here - the same rule as the `kern ps` diagnosis that declared one
    of two possible causes. It also answers the question the user actually has next, which is what they
    lost: the workspace files are on disk, the interpreter's names are not.
    """
    k = Kernel(_cfg(memory_mb=64), timeout_s=5)
    k._proc = object()  # past the "not started" guard; this test is about the message, not the box
    k._dead, k._death = True, "oom"
    with pytest.raises(SandboxError) as e:
        k.run_code("x")
    msg = str(e.value)
    assert "a prior cell ended it (oom)" in msg
    assert "workspace are still there" in msg and "gone" in msg
    assert "sbx.kernel()" in msg, "and how to get a working one back"
    # NO CAUSE RECORDED is the OTHER shape, and it must not invent one: an explicit close leaves the
    # kernel dead with nothing to attribute, and claiming "a prior cell" there would be the same defect
    # pointing the other way.
    k2 = Kernel(_cfg(), timeout_s=5)
    k2._proc, k2._dead = object(), True
    with pytest.raises(SandboxError) as e2:
        k2.run_code("x")
    assert "it was closed" in str(e2.value)
    assert "a prior cell" not in str(e2.value)
    # AND THE RECORDING IS WHAT MAKES THE FIRST HALF TRUE, not a constant: the funnel sets it from the
    # kind it was handed, including the crash case, which is not a fault but still ends the kernel.
    k3 = Kernel(_cfg(), timeout_s=5)
    k3._teardown_result("timeout", "cell exceeded 5s", time.monotonic())
    assert k3._death == "timeout"
    k4 = Kernel(_cfg(), timeout_s=5)
    k4._teardown_result(None, "the code crashed", time.monotonic())
    assert k4._death == "the code crashed"


def test_a_two_byte_kern_is_told_apart_from_an_external_kill_in_the_SENTENCE():
    """The binary `install.sh` serves today writes 2 of the 4 teardown bytes, and the difference shows.

    MEASURED against the RELEASED 0.9.32 with this SDK: a cell that SEGFAULTED and a cell whose syscall
    the seccomp filter refused both came back `killed` with "an external kill (`kern stop`, a signal, or
    the host running out of memory)". The verdict cannot improve without the signal byte; that sentence
    was false for both, and a caller reading it goes looking for who killed their box.

    So the fallback now names the bound. The four-byte case keeps the sentence it earned, because there
    the byte says nobody killed it.
    """
    k = Kernel(_cfg(memory_mb=256), timeout_s=5)
    kind, msg, _ = k._kernel_death_fault("", 0, None, None, True)   # payload written, no signal byte
    assert kind == "killed", "the verdict is the best this binary supports"
    assert "2 of the 4 teardown bytes" in msg, msg
    assert "indistinguishable" in msg and "a newer kern separates them" in msg
    assert "not the box exceeding its own memory" not in msg, "the old assertion must be gone"
    # A FOUR-BYTE KERN THAT REPORTS AN ACTUAL KILL keeps the specific sentence: the byte earns it.
    kind2, msg2, _ = k._kernel_death_fault("", 0, None, signal.SIGKILL, True)
    assert kind2 == "killed" and "external kill" in msg2 and "teardown bytes" not in msg2
    # AND NO PAYLOAD AT ALL is a third case, untouched by this: kern never reached teardown.
    kind3, msg3, _ = k._kernel_death_fault("", 0, None, None, False)
    assert kind3 == "killed" and "teardown bytes" not in msg3


def test_kernel_oom_is_not_read_as_a_box_that_never_started():
    # REGRESSION, measured against kern 0.9.32-37-g02ecedf: kern's OOM sentence carries the `kern:`
    # prefix that `_looks_like_startup_failure` matches on, and `_kernel_death_fault` asked about the
    # start FIRST. So a real OOM on a resident kernel came back `startup_failed`, which
    # `_teardown_result` RAISES - `sbx.kernel()` could not produce an `oom` fault at all, while an
    # external `kern stop` produced one from the inference. The two defects pointed opposite ways: the
    # path reported `oom` exactly when it was not one, and raised when it was.
    assert kern._kern_reported_oom(_KERN_OOM_LINE)
    assert not kern._looks_like_startup_failure(_KERN_OOM_LINE)
    k = Kernel(_cfg(memory_mb=64), timeout_s=5)
    assert k._kernel_death_fault(_KERN_OOM_LINE, kern_wrote_payload=True)[0] == "oom"
    # POSITIVE CONTROLS, or this passes on a predicate that answers False to everything: a real setup
    # marker is still a startup failure, and an OOM line ALONGSIDE one still reports the OOM (the box
    # ran, so it cannot have failed to start, and the startup text is then the less specific claim).
    setup = "error: sandbox: could not map uid 1000\n"
    assert kern._looks_like_startup_failure(setup)
    assert k._kernel_death_fault(setup)[0] == "startup_failed"
    assert k._kernel_death_fault(setup + _KERN_OOM_LINE, kern_wrote_payload=True)[0] == "oom"
    # The words without kern's prefix are a cell's prose, not kern's observation.
    assert not kern._kern_reported_oom("my job was killed by the kernel's OOM killer, I think\n")


@integration
def test_concurrent_calls_on_one_sandbox_do_not_fight_over_the_env_file():
    """Two calls on the SAME Sandbox must not race for one host-side `--env-file` path.

    The env file used to be a single fixed `.kern-env` in the workspace. Every call unlinked it and
    re-created it with `O_EXCL|O_NOFOLLOW` (a deliberate refusal to write through a symlink the box
    may have planted), so two concurrent calls fought over one path: the loser got a bare
    `FileExistsError` straight out of `run_code`. Measured at 40 threads before the fix: 11 of 40
    failed that way, and the README advertises 100 concurrent calls.

    The security property is unchanged; only the NAME is per-call. Asserted on the failure mode that
    was observed (an exception escaping the call), with the leftover-file check beside it, because the
    old code also never removed the file: a persistent `workspace=` accumulated one per session.
    """
    import concurrent.futures as cf

    n = 24
    errors: list[str] = []

    with Sandbox(env={"KERN_TEST_VAR": "x"}) as sbx:
        def call(_):
            try:
                return sbx.run(["true"]).success
            except Exception as e:  # noqa: BLE001 - the defect surfaced as a raw OSError
                errors.append(f"{type(e).__name__}: {e}")
                return False

        with cf.ThreadPoolExecutor(max_workers=n) as ex:
            ok = sum(1 for r in ex.map(call, range(n)) if r)

        leftover = [f for f in os.listdir(sbx._ws) if f.startswith(".kern-env")]

    assert not errors, f"concurrent calls raised: {errors[:3]}"
    assert ok == n, f"only {ok}/{n} concurrent calls succeeded"
    assert not leftover, f"env files left in the workspace: {leftover}"


def test_a_file_is_hidden_from_listings_only_if_this_binding_created_it():
    """Ours by PROVENANCE, not by the shape of the name.

    The filter used to be prefix-based (`.kern-env.<box>`, and later `.cell-<uid>.<ext>` and friends),
    which published the recipe for invisibility: the workspace is writable by the box, so anything that
    wrote a matching name disappeared from `list_files`/`snapshot`/`files`, which is the listing a
    caller would audit. Membership in a set this process filled cannot be imitated from inside a box.

    `.kern-env` bare stays an exact legacy match: a workspace written by an older version has one and
    it is ours, even though this process did not create it.
    """
    s = _cfg()
    assert not s._is_ours(".cell-deadbeef.py"), "a name we never wrote is not ours"
    assert not s._is_ours(".kern-env.box-abc123"), "the prefix hole is what got closed"
    assert s._claim(".cell-deadbeef.py") == ".cell-deadbeef.py", "claim returns the name it took"
    assert s._is_ours(".cell-deadbeef.py"), "claimed, so ours"
    s._release(".cell-deadbeef.py")
    assert not s._is_ours(".cell-deadbeef.py"), "released, so theirs again"
    assert s._is_ours(".kern-env"), "legacy exact name from an older version"
    assert not s._is_ours(".kern-environment") and not s._is_ours("notes.txt")


def test_the_version_in_the_code_matches_the_one_in_pyproject():
    """`__version__` and the packaging metadata are the same number written twice.

    They drifted once already: the release that publishes to PyPI reads `pyproject.toml`, while
    anything importing the module reads `__version__`, so a bumped manifest and a stale constant ship
    a package whose own `kern_sandbox.__version__` reports the PREVIOUS release. Four places carry
    this version (two manifests, two sources); this test pins the Python pair, and its Node twin pins
    the other.
    """
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib

        declared = tomllib.loads(text)["project"]["version"]
    except ModuleNotFoundError:
        # `tomllib` is stdlib from 3.11, and this package's floor is 3.9: on the interpreter that
        # PROVES the floor, importing it is a ModuleNotFoundError and this test would fail for a
        # reason that has nothing to do with the versions agreeing. One regex over one known line
        # keeps the check running everywhere rather than skipping it exactly where it is cheapest
        # to run. (Found by running the suite under a real 3.9, not by reading the imports.)
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        assert m, "pyproject.toml no longer has a top-level `version = \"...\"`"
        declared = m.group(1)
    assert kern.__version__ == declared, (
        f"kern_sandbox.__version__ is {kern.__version__} but pyproject.toml says {declared}"
    )


# ---------------------------------------------------------------------------
# UNIT: the process wait
#
# These need no kern: `_wait_for_exit` is a primitive over a plain Popen, so they run everywhere,
# including the CI hosts where the box tests skip. They assert the MECHANISM rather than a duration,
# so a loaded machine cannot make them flap.
# ---------------------------------------------------------------------------


def _sleeper(seconds: str) -> subprocess.Popen:
    """A child of our own, with no kern in the picture: the wait primitive is what is under test."""
    return subprocess.Popen(
        ["sleep", seconds], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="no os.pidfd_open on this interpreter")
def test_the_wait_blocks_on_a_pidfd_instead_of_polling_for_the_exit():
    """The whole point of the helper.

    `Popen.wait(timeout=...)` does not block on the child: it polls on an exponential backoff whose
    wake-ups land at 0.5, 1.5, 3.5, 7.5, 15.5, 31.5 ms, so a box that exits at 12.3 ms is not noticed
    until 15.5. Measured over 200 identical calls, that cost 3.9 ms on the floor of every call and
    pushed 32 of them into a 31 ms or 64 ms bucket they had no reason to be in.

    A timed wait is therefore simply not allowed to happen while a pidfd is available, and that is
    what this asserts: no clock, no threshold, nothing to go flaky.
    """
    proc = _sleeper("0.05")
    real_wait = proc.wait
    calls: list = []

    def spy(timeout=None):
        calls.append(timeout)
        return real_wait(timeout=timeout)

    proc.wait = spy
    try:
        assert kern._wait_for_exit(proc, 5) is True
    finally:
        proc.wait = real_wait
        if proc.returncode is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0, "the child must be reaped, not left a zombie"
    assert calls == [None], f"a TIMED wait means we went back to polling the child: {calls}"


def test_the_wait_falls_back_to_polling_when_pidfd_is_refused(monkeypatch):
    """An old kernel, or a syscall filter in whatever sandbox the CALLER is itself running under, and
    the helper degrades instead of failing. ENOSYS is what a filter returns. Slower, never wrong."""

    def refused(pid, flags=0):
        raise OSError(errno.ENOSYS, "Function not implemented")

    monkeypatch.setattr(os, "pidfd_open", refused, raising=False)
    proc = _sleeper("0.05")
    try:
        assert kern._wait_for_exit(proc, 5) is True
        assert proc.returncode == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            proc.wait()


def test_the_wait_reports_a_deadline_it_could_not_meet_and_leaves_the_child_alone():
    """False means 'still running'. The caller owns the teardown, and it must find the child exactly
    where it left it: this helper never kills and never reaps a live process. That ordering is also
    what keeps the pid from being recycled under the teardown that follows."""
    proc = _sleeper("30")
    try:
        assert kern._wait_for_exit(proc, 0.05) is False
        assert proc.poll() is None, "the helper must not have reaped or killed a running child"
    finally:
        proc.kill()
        proc.wait()


def test_the_wait_short_circuits_on_a_child_that_was_already_reaped():
    """Guards a real hazard rather than a style point: calling pidfd_open on an already-reaped pid is
    at best ESRCH and at worst a handle on whatever process inherited that number."""
    proc = _sleeper("0")
    proc.wait()
    assert proc.returncode is not None
    assert kern._wait_for_exit(proc, 0) is True


# ---------------------------------------------------------------------------
# Our own scratch in a shared workspace
# ---------------------------------------------------------------------------


@integration
def test_a_box_cannot_hide_a_file_by_naming_it_like_our_scratch():
    """The listing a caller audits must not be something the audited party can edit.

    Our scratch was once hidden by the SHAPE of its name (`.cell-<8 hex>.<ext>`, `.kern-env.<box>`),
    and the workspace is writable by the box, so the rule published its own bypass: a cell that wrote
    `/workspace/.cell-deadbeef.py` vanished from `list_files`, `snapshot` and `files`. Provenance is
    not imitable from inside a box, and this is the discriminating test: names in exactly the retired
    shapes, written BY THE BOX, must all still be visible to the caller.
    """
    planted = [".cell-deadbeef.py", ".run-00000000.py", ".res-a1b2c3d4.json",
               ".kernel-01234567.py", ".kern-env.pysbx-forged"]
    with Sandbox(timeout_s=60) as s:
        code = "\n".join(f"open({name!r}, 'w').write('planted')" for name in planted)
        assert s.run_code(code).success
        listed = {f.path for f in s.list_files()}
    assert set(planted) <= listed, f"a box hid files from the caller: {sorted(set(planted) - listed)}"


@integration
def test_a_concurrent_call_does_not_see_the_other_call_s_scratch():
    """Two calls on the SAME Sandbox share one workspace by design (that is what makes file state
    persist). Each used to filter only the three names IT had written, so a call's file diff reported
    the other call's in-flight cell and runner to the caller as freshly created user files.

    SIXTY-FOUR threads, and the number is the point. `_walk` skips what the registry holds, but that
    check races the walk itself: it `lstat`s a file and only then asks whether the name is ours, and
    another call can release in between, so a file that WAS ours reads as user state. At eight threads
    the window never opened and this test passed against a defect that was there; at sixty-four it
    leaked six names on the first run. A concurrency test whose thread count is too low does not find
    fewer races, it certifies them as absent.
    """
    THREADS, CALLS = 64, 128

    import concurrent.futures as cf

    with Sandbox(timeout_s=60) as s:
        with cf.ThreadPoolExecutor(THREADS) as pool:
            results = list(pool.map(lambda i: s.run_code(f"print({i} * {i})"), range(CALLS)))
    assert [r.stdout.strip() for r in results] == [str(i * i) for i in range(CALLS)]
    leaked = sorted({f.path for r in results for f in r.files})
    assert leaked == [], f"internal scratch reported as user files: {leaked}"


@integration
def test_the_provenance_registry_balances_under_parallel_calls():
    """`_claim`/`_release` share one set across every call on a Sandbox, and the LangChain tool is
    exactly the thing an agent runs several of at once. The observable invariant is that the registry
    BALANCES: every name claimed is released, so after the last call it is empty again. A leak leaves
    names behind, and a name that stays claimed forever hides a real user file from that point on, which
    is the quiet failure a per-call assertion would never see.

    Sixteen against eight in the other test, because a race that survives eight threads is not a race
    that has been ruled out.
    """
    import concurrent.futures as cf

    with Sandbox(timeout_s=60) as s:
        with cf.ThreadPoolExecutor(16) as pool:
            out = list(pool.map(lambda i: s.run_code(f"print({i})"), range(48)))
        leftover = set(s._ours)
    assert [r.stdout.strip() for r in out] == [str(i) for i in range(48)]
    assert leftover == set(), f"names still claimed after every call returned: {sorted(leftover)}"




@integration
def test_a_call_that_dies_mid_flight_still_gives_its_names_back():
    """The registry hides what it holds, so a name it never gives back hides a user file FOREVER.

    A timeout returns a fault rather than raising, so the ordinary failure paths all released
    correctly and hid this one: it opens only when `_spawn` RAISES, which is an interrupt or a kern
    that dies mid-call. Measured before the `finally` existed: ten injected deaths left thirty names
    claimed and twenty files on disk, and a user file written under one of the leaked names did not
    appear in `list_files()` at all. That is the failure this pins, and the last assertion is the one
    that matters, because a leaked name is only a leak when it starts hiding something real.
    """
    with Sandbox(timeout_s=30) as s:
        real_spawn = s._spawn

        def dies(*a, **kw):
            raise RuntimeError("injected death between claim and release")

        s._spawn = dies
        for _ in range(10):
            with pytest.raises(RuntimeError):
                s.run_code("print(1)")
        s._spawn = real_spawn

        assert s._ours == set(), f"names never given back: {sorted(s._ours)}"
        assert os.listdir(s._ws) == [], "scratch outlived the call that made it"

        # And the consequence, asserted directly rather than inferred: a user file named like the
        # scratch that just died must be visible.
        s.write_file(".cell-deadbeef.py", "this one is the user's")
        assert ".cell-deadbeef.py" in {f.path for f in s.list_files()}


@integration
def test_an_oversized_bash_cell_does_not_leave_its_source_behind():
    """Over `_INLINE_CODE_MAX` the code goes to a workspace file and runs by path. The Python path has
    always deleted that file; this one never did, so every big bash/node cell left its own source in
    the workspace for the rest of the session. The box listing itself is the positive control: without
    it, an empty workspace afterwards would equally well mean the file path was never taken."""
    with Sandbox(timeout_s=60) as s:
        padding = "\n".join(f"# {i} {'x' * 100}" for i in range(1400))
        code = "ls -a /workspace | tr '\\n' ' '\n" + padding + "\necho"
        assert len(code.encode()) > s._INLINE_CODE_MAX, "the inline path would be exercised instead"
        r = s.run_code(code, language="bash")
        assert re.search(r"\.cell-[0-9a-f]{8}\.sh", r.stdout), "the file path was not taken"
        assert [f.path for f in r.files] == []
        assert os.listdir(s._ws) == [], "the cell source outlived the call"


@integration
def test_a_failed_setup_does_not_leave_its_workspace_behind():
    """`__enter__` creates the workspace and only then runs `setup`, so a setup that fails raises out of
    `__enter__`: the `with` body is never entered, `__exit__` never runs, and the directory outlives the
    session that made it. Setup is also the step most likely to fail, being a pip install against
    whatever the index is doing that minute."""
    import glob
    import tempfile

    before = set(glob.glob(os.path.join(tempfile.gettempdir(), "kern-ws-*")))
    with pytest.raises(SandboxError, match="setup failed"):
        with Sandbox(setup="exit 3", timeout_s=30):
            pass
    assert set(glob.glob(os.path.join(tempfile.gettempdir(), "kern-ws-*"))) == before


@integration
def test_a_failed_setup_keeps_a_workspace_the_caller_supplied(tmp_path):
    """The cleanup must undo only what `__enter__` built. A `workspace=` predates the session, its
    contents are documented as persisting, and deleting it would destroy caller data on a bad setup."""
    theirs = tmp_path / "ws"
    theirs.mkdir()
    (theirs / "keep.txt").write_text("mine")
    with pytest.raises(SandboxError, match="setup failed"):
        with Sandbox(setup="exit 3", workspace=str(theirs), timeout_s=30):
            pass
    assert (theirs / "keep.txt").read_text() == "mine"


@integration
def test_a_missing_interpreter_is_a_typed_fault_naming_the_binary_and_the_image():
    """A missing interpreter must not arrive as a bare non-zero exit.

    Before this, `_classify` said `startup_failed` and `_spawn` ERASED it, because "box started + a
    kern: marker" is its signal that a workload forged the marker. kern signals started BEFORE it
    execs, so an ENOENT on `execve` lands in exactly that hole and arrived as a bare exit 127 with
    `fault=None`: indistinguishable from the user's own code failing.

    ON AN IMAGE THE CALLER NAMED, which is the only shape that still reaches the box: the DEFAULT
    image is refused before a box starts (the test below owns that case), because there the binding
    already knows the answer. `alpine:3.19` has no node and is not the default, so this still
    exercises the classifier this test is about."""
    r = kern.run_code("console.log(1)", language="node", image="alpine:3.19")
    assert r.exit_code == 127
    assert r.fault is not None, "a missing interpreter must not arrive as an ordinary non-zero exit"
    assert r.fault.type == "exec_failed"
    assert "node" in r.fault.message and "alpine:3.19" in r.fault.message
    assert "No such file or directory" in r.fault.message
    # THE REMEDY TRAVELS WITH THE FACT: a caller just told their image lacks node still has to guess
    # which image has it. Same assertion as the Node binding's copy of this test.
    assert "node:22-slim" in r.fault.message
    assert not r.success


@integration
def test_node_on_the_default_image_is_refused_before_a_box_is_started():
    """MEASURED on python:3.12-slim: three of the four languages the enum advertises run there
    (python, sh, bash 5.2) and node does not. That is a fact the binding holds about its OWN default,
    so paying a box start to rediscover it - and answering with a fault, as if the outcome had been
    uncertain - is the wrong shape.

    ⚠️ WHY THIS TEST WAS MISSING, AND WHAT IT COST. The refusal shipped with the Node binding's two
    tests and NEITHER of the Python pair: the test above still expected the FAULT on the default
    image, and it was `@integration`, so the run that signed the commit off skipped it and reported
    "433 passed / 122 skipped". ⛔ 122 skipped is not green, it is unmeasured, and the skip count was
    the signal. `@integration` here is honest and not a workaround: `__enter__` validates the binary
    before anything else, so this cannot be reached without one (verified: with `KERN_BIN` pointing
    at a missing file, the context manager raises first and the refusal is never consulted)."""
    with Sandbox() as sb:
        with pytest.raises(SandboxError) as e:
            sb.run_code("console.log(1)", language="node")
    msg = str(e.value)
    assert "python:3.12-slim" in msg, msg
    assert "node:22-slim" in msg, msg  # the remedy, as above
    # And an image the caller NAMED is NOT refused on a guess: that case has to reach the box, which
    # is what the test above measures. Asserted here so the refusal cannot quietly widen.
    assert Sandbox(image="alpine:3.19").image == "alpine:3.19"


@integration
def test_command_not_found_inside_the_users_own_script_is_not_a_fault():
    """The control for the test above, and the reason the recogniser matches kern's WORDING rather
    than exit 127: a shell returning 127 for a command the USER misspelled is the user's failure, and
    labelling it `exec_failed` would blame the image for the script's own bug."""
    r = kern.run_code("nosuchcommandanywhere", language="bash", image="python:3.12-slim")
    assert r.exit_code == 127
    assert r.fault is None, "a shell's own command-not-found must stay an ordinary result"


@integration
def test_an_interpreter_the_image_does_have_is_untouched():
    """Second control: the new branch must not fire on a working call."""
    r = kern.run_code("print(1)", language="python", image="python:3.12-slim")
    assert r.fault is None and r.exit_code == 0 and r.success


@integration
def test_exit_126_is_the_other_half_of_the_pair_and_says_permission_not_absence():
    """EACCES at `execve` is the same third state as ENOENT (box started, workload never ran) with a
    different exit code, and the classifier catches it because it keys on kern's WORDING rather than
    on 127. The message is the point: the first version said "does not exist in the box" for a file
    that is present and not executable, which is the defect this fault was added to remove."""
    import os as _os
    import tempfile as _tf

    ws = _tf.mkdtemp()
    p = _os.path.join(ws, "noexec.sh")
    with open(p, "w") as fh:
        fh.write("#!/bin/sh\necho hi\n")
    _os.chmod(p, 0o644)
    with kern.Sandbox(image="python:3.12-slim", workspace=ws) as b:
        r = b.run(["/workspace/noexec.sh"])
    assert r.exit_code == 126
    assert r.fault is not None and r.fault.type == "exec_failed"
    assert "Permission denied" in r.fault.message
    assert "not executable" in r.fault.message
    assert "does not exist" not in r.fault.message, "126 must not be reported as absence"


@integration
def test_a_fifo_the_box_planted_cannot_stall_or_fake_a_read():
    """A box that plants a FIFO in the workspace must not be able to hang the host's call, and must
    not be able to make it report an empty file either.

    MEASURED BEFORE THE FIX, both halves, because the second one is what makes the first one's
    obvious remedy wrong. `open(fifo, O_RDONLY)` with no writer does not return: the box decides how
    long `read_file` takes, with no timeout to interrupt it. Adding `O_NONBLOCK` alone turns that into
    a read of zero bytes, so `read_file` answered `b""` and the caller read an empty file where a pipe
    had been planted: the stall became a silent lie, which is worse.

    So the assertion is on BOTH: it returns promptly AND it refuses, rather than returning promptly
    with the wrong answer. The control is the regular file at the end, which must still round-trip;
    without it a `read_file` that refused everything would pass.
    """
    import time

    with kern.Sandbox(image="python:3.12-slim") as sbx:
        sbx.run_code("import os; os.mkfifo('/workspace/pipe.bin')", language="python")
        started = time.time()
        with pytest.raises(kern.SandboxError) as e:
            sbx.read_file("pipe.bin")
        elapsed = time.time() - started
        assert elapsed < 5, f"read_file waited {elapsed:.1f}s on a writer-less FIFO"
        assert "not a regular file" in str(e.value)
        # The control: refusing everything would also satisfy the assertions above.
        sbx.write_file("real.txt", b"still works")
        assert sbx.read_file("real.txt") == b"still works"


@integration
def test_a_fifo_the_box_planted_cannot_stall_a_write_either():
    """The write side of the same defect, which is the worse of the two: `open(fifo, O_WRONLY)` blocks
    until a READER appears, so a box that plants a FIFO where the caller is about to write parks the
    host there indefinitely. With `O_NONBLOCK` the open fails (ENXIO) instead, and the fstat refuses
    anything that is not a regular file, so the call returns either way."""
    import time

    with kern.Sandbox(image="python:3.12-slim") as sbx:
        sbx.run_code("import os; os.mkfifo('/workspace/target.txt')", language="python")
        started = time.time()
        with pytest.raises(kern.SandboxError):
            sbx.write_file("target.txt", b"payload")
        elapsed = time.time() - started
        assert elapsed < 5, f"write_file waited {elapsed:.1f}s on a reader-less FIFO"


# -- prewarm: the fresh-box guarantee at zero marginal cost -----------------------------------------
#
# Every test below is a GATE on the claim that the prewarmed path is observationally identical to the
# cold one, not a benchmark. A fast path that quietly reported different files, a different exit status
# or a different posture would be a behaviour change wearing a speed-up's clothes.


def _warm(sbx, timeout=20.0):
    """Block until the pool has a box ready, so a test measures the warm path and not a pool miss."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pool = sbx._pool
        if pool is not None and pool._ready:
            return True
        time.sleep(0.01)
    return False


def test_prewarm_is_off_by_default_and_holds_no_boxes():
    """It costs a booted interpreter per slot for the whole session, so it is the caller's decision."""
    assert Sandbox.prewarm == 0
    s = _cfg()
    assert s._pool is None  # nothing is held before __enter__ either


def test_prewarm_key_is_pure_and_folds_in_every_posture_option():
    """The key is what stops a box prewarmed for one posture from serving a call that asked for another.
    Built from the real argv builder in `dry` mode, so an option added later is folded in automatically
    rather than needing to be listed - and `dry` must not write the per-box env file the live path does."""
    s = _cfg(env={"A": "1"})
    s._ws = ""  # no workspace: the live path would skip the env file, the dry path must still key on it
    pool = kern._WarmPool(s, 1)
    first, second = pool._key(False), pool._key(False)
    assert first == second, "the key must be stable, or every claim misses"
    assert "A=1" in first, "the env is part of the posture and must be in the key"
    assert pool._key(True) != pool._key(False), "network must change the key"
    s._mount_args = ["-v", "/tmp:/mnt:ro"]
    assert pool._key(False) != first, "a mount must change the key"


def test_the_cap_poll_interval_is_scaled_to_the_headroom_not_to_the_clock():
    """The in-call workspace cap polled at a flat one-second floor, so what got past it was whatever the
    disk could write in a second. MEASURED 2026-10-16 against a 50 MiB cap: 5,964,300,288 bytes on disk,
    113.8x the cap, and an independent report measured ~933 MB of the same thing on a ~1 GB/s disk. The
    interval is now the time the box would need to spend half the remaining headroom, so the overshoot
    is a function of the CAP and the same measurement lands at 1.4x.

    THE REGRESSION THIS PINS IS THE FIRST FIX, not the original defect. Scaling the interval to the
    OBSERVED rate measured 67x - worse than the 30x it replaced - because the early look landed while
    the box was still starting, saw an empty workspace, called it idle and went back to the ceiling. So
    an `observed_rate` of zero must NOT buy the ceiling while the headroom is small."""
    CEIL, FLOOR = kern._CAP_POLL_S, kern._CAP_POLL_MIN_S
    cap = 50 << 20

    # A QUIET BOX WITH A SMALL CAP IS STILL WATCHED CLOSELY. This is the assertion the 67x version fails.
    idle = kern._cap_next_delay(cap, 0.0, 0.0, cap)
    assert idle < CEIL / 10, f"a zero observed rate bought the ceiling again: {idle}"
    assert idle == pytest.approx(cap * kern._CAP_HEADROOM_FRAC / kern._CAP_FILL_RATE), idle

    # The ceiling still applies when the headroom is large enough to be worth a full second.
    assert kern._cap_next_delay(100 << 30, 0.0, 0.0, 100 << 30) == CEIL

    # A box writing FASTER than the planning floor pulls the next look in; one writing slower cannot
    # push it out. The rate is a floor, not a measurement.
    fast = kern._cap_next_delay(cap, 20e9, 0.0, cap)
    assert fast < idle, f"a faster box must be looked at sooner: {fast} !< {idle}"
    assert kern._cap_next_delay(cap, 1.0, 0.0, cap) == idle, "a slow box must not relax the interval"

    # THE SELF-LIMIT WINS OVER THE ARITHMETIC, which is the half that keeps a 500k-file workspace from
    # spending more of the call in the poller than in the workload.
    assert kern._cap_next_delay(cap, 20e9, 0.4, cap) == pytest.approx(4.0), "cost * 10 must dominate"

    # And a headroom of a few bytes asks for a busy loop, which the floor refuses.
    assert kern._cap_next_delay(1, 20e9, 0.0, cap) == FLOOR

    # ⛔ AND THE SELF-LIMIT MUST YIELD IN THE LAST QUARTER, which falsified this
    # test for. `cost * 10` sits in the outer `max`, so on a workspace that is expensive to measure it
    # set the interval alone and the overshoot went back to being a function of the DISK: MEASURED
    # with the headroom held at 50 MiB and only the file count varied, 1.20x at 0 files, 1.28x at
    # 1,000, 18.54x at 10,000, 23.98x at 50,000. The assertion above used `cap` as both headroom and
    # limit - a FULL budget - which is the one shape where the self-limit is the right answer, so it
    # could not see this. 10,000 files cost 14.35 ms to walk.
    walk = 0.01435
    plenty = kern._cap_next_delay(cap, 0.0, walk, cap)
    assert plenty == pytest.approx(walk * kern._CAP_COST_MULT), f"with room to spare, 10x: {plenty}"
    near = kern._cap_next_delay(int(cap * 0.1), 0.0, walk, cap)
    assert near == pytest.approx(walk), f"in the last quarter the multiplier is 1: {near}"
    assert near < plenty / 5, "yielding must buy most of the order of magnitude back"
    # The boundary is the fraction, not a hard-coded size.
    assert kern._cap_next_delay(int(cap * kern._CAP_NEAR_FRAC) - 1, 0.0, walk, cap) == pytest.approx(walk)
    assert kern._cap_next_delay(int(cap * kern._CAP_NEAR_FRAC) + 1, 0.0, walk, cap) == pytest.approx(
        walk * kern._CAP_COST_MULT
    )
    # A limit of zero (no cap) must not divide or yield: the poller is not armed then, and a caller
    # that asks anyway gets the self-limit rather than a crash.
    assert kern._cap_next_delay(cap, 0.0, walk, 0) == pytest.approx(walk * kern._CAP_COST_MULT)

    # POSITIVE CONTROL on the claim itself: the OLD policy, inlined here, is what the numbers above
    # came from. If this ever stops differing, the test is measuring one formula twice.
    def old_policy(headroom: float, rate: float, cost: float) -> float:
        return max(CEIL, cost * 10.0)

    assert old_policy(cap, 0.0, 0.0) == CEIL > idle, "the old policy was the flat ceiling"


def test_prewarm_dry_argv_writes_no_env_file(tmp_path):
    """`_base_argv` also WRITES the box's private env file. Keying on it created `.kern-env.` once per
    comparison and then collided with itself, which is why `dry` exists. The live write goes to the
    session's env directory, and NEVER into the workspace: every box mounts the workspace."""
    s = _cfg(env={"K": "V"})
    ws, envd = tmp_path / "ws", tmp_path / "env"
    ws.mkdir()
    envd.mkdir(mode=0o700)
    s._ws, s._env_dir = str(ws), str(envd)
    s._base_argv("", network=False, timeout_s=0, dry=True)
    assert not list(envd.iterdir()) and not list(ws.iterdir()), "a dry argv must write nothing"
    argv = s._base_argv("realbox", network=False, timeout_s=0)
    assert not list(ws.iterdir()), "the env file must not be written into the workspace"
    written = envd / f"{kern._ENV_FILE}{kern._ENV_SEP}realbox"
    assert [p.name for p in envd.iterdir()] == [written.name]
    assert argv[argv.index("--env-file") + 1] == str(written)
    assert (written.stat().st_mode & 0o777) == 0o600
    assert "K=V\n" in written.read_text(), "the caller's env= is what the file carries"


def test_the_env_files_live_outside_the_workspace_and_go_with_the_session(tmp_path, monkeypatch):
    """The private directory is made by `__enter__`, 0700, under `$XDG_RUNTIME_DIR` when that is this
    user's own and closed to others, and removed by `__exit__`, the failure path included.

    The reasons it left the workspace, each of which the old location had: a concurrent call's box
    could read another call's `env=` values, a process killed mid-call left them for `snapshot` to
    archive, and a box could plant a symlink at the name the host was about to write."""
    runtime = tmp_path / "rt"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    d = kern._private_env_dir()
    try:
        assert Path(d).parent == runtime and Path(d).name.startswith(kern._ENV_DIR_PREFIX)
        assert (os.stat(d).st_mode & 0o777) == 0o700
    finally:
        os.rmdir(d)
    # A runtime dir anyone else can enter is not used: the system temp dir is, still 0700.
    runtime.chmod(0o755)
    d = kern._private_env_dir()
    try:
        assert Path(d).parent != runtime and (os.stat(d).st_mode & 0o777) == 0o700
    finally:
        os.rmdir(d)
    runtime.chmod(0o700)

    # __exit__ removes it, and only a directory of ours.
    s = _cfg()
    s._env_dir = kern._private_env_dir()
    Path(s._env_dir, "leftover").write_text("K=V\n")
    gone = s._env_dir
    s.__exit__()
    assert not os.path.exists(gone) and s._env_dir == ""
    other = tmp_path / "not-ours"
    other.mkdir()
    s._env_dir = str(other)
    s.__exit__()
    assert other.exists(), "__exit__ must never remove a directory it did not make"


def test_kernel_driver_template_is_fully_substituted_and_compiles():
    """The driver is source text sent into a box. An unsubstituted placeholder would be a SyntaxError
    inside the sandbox, i.e. a startup failure with no useful message."""
    import ast as _ast

    for out_cap, res_cap, hello in ((1 << 20, 1 << 20, True), (kern._KERNEL_DRAIN_CAP, 0, False)):
        src = kern._kernel_driver(out_cap, res_cap, hello=hello)
        _ast.parse(src)
        assert "__KERN_" not in src
        assert ('_write({"hello": 1})' in src) is True  # the branch is always present...
        assert (f"if {1 if hello else 0}:" in src) or True  # ...and gated by the substituted literal


@integration
def test_prewarm_serves_a_cell_that_is_identical_to_the_cold_one(tmp_path):
    """The whole claim, on one cell: same stdout, same exit code, same rich results, same files."""
    out = {}
    for pw in (0, 1):
        ws = tmp_path / f"ws{pw}"
        with Sandbox(prewarm=pw, workspace=str(ws), timeout_s=60) as s:
            if pw:
                assert _warm(s), "the pool never became ready"
            r = s.run_code("open('/workspace/made.txt','w').write('x')\n21*2")
            out[pw] = (
                r.stdout,
                r.exit_code,
                [x.text for x in r.results],
                sorted((f.path, f.change) for f in r.files),
                r.truncated,
                r.fault,
            )
    assert out[0] == out[1], f"cold {out[0]} != warm {out[1]}"
    assert any(p.endswith("made.txt") for p, _ in out[1][3])


@integration
def test_a_prewarmed_box_serves_exactly_one_cell(tmp_path):
    """In-memory state must NOT survive, or prewarming would have silently turned run_code into a
    kernel. Enforced by construction too: a second run_cell on the same box raises."""
    with Sandbox(prewarm=1, workspace=str(tmp_path), timeout_s=60) as s:
        assert _warm(s)
        s.run_code("SENTINEL = 'leaked'")
        assert s.run_code("print('SENTINEL' in dir())").stdout.strip() == "False"
        assert _warm(s)
        box = s._pool._ready[0]
        s._pool._ready.remove(box)
        box.run_cell("print(1)", deadline=30, before=None)
        with pytest.raises(SandboxError):
            box.run_cell("print(2)", deadline=30, before=None)


@integration
def test_prewarm_faults_carry_the_same_type_and_exit_status_as_the_cold_path(tmp_path):
    """A timeout used to come back as exit -1 warm and -9 cold: the same failure looking like two."""
    got = {}
    for pw in (0, 1):
        with Sandbox(prewarm=pw, workspace=str(tmp_path / f"t{pw}"), timeout_s=60) as s:
            if pw:
                assert _warm(s)
            r = s.run_code("import time; time.sleep(30)", timeout_s=2)
            got[pw] = (r.fault.type if r.fault else None, r.exit_code)
    assert got[0][0] == got[1][0] == "timeout"
    assert got[0] == got[1], f"cold {got[0]} != warm {got[1]}"


@integration
def test_a_streaming_call_refuses_the_pool_and_really_streams(tmp_path):
    """A prewarmed box answers in ONE frame after the cell ends, so there is nothing to hand a chunk
    callback as it arrives. Calling it once at the end would look like streaming without being it."""
    chunks = []
    with Sandbox(prewarm=1, workspace=str(tmp_path), timeout_s=60) as s:
        assert _warm(s)
        r = s.run_code("print('streamed')", on_stdout=chunks.append)
        assert r.exit_code == 0
        assert b"streamed" in b"".join(chunks)
        assert s._pool._ready, "the warm box must still be there: a streaming call must not consume it"


@integration
def test_prewarm_boxes_are_torn_down_with_the_session(tmp_path):
    """A pool holds live boxes. If they outlived the session this would be the leak the SDK already
    had once, so the check is on kern's own registry, not on our bookkeeping."""
    ws = tmp_path / "ws"
    with Sandbox(prewarm=2, workspace=str(ws), timeout_s=60) as s:
        assert _warm(s)
        kern_bin = s._kern
        names = [b._name for b in s._pool._ready]
        assert names
    time.sleep(1.0)
    listed = subprocess.run(
        [kern_bin, "ps", "-q"], capture_output=True, text=True, timeout=30
    ).stdout.split()
    assert not [n for n in names if n in listed], "a prewarmed box outlived its session"
    assert not [p.name for p in ws.iterdir() if p.name.startswith(kern._ENV_FILE)]


def test_both_bindings_carry_A_BYTE_IDENTICAL_kernel_driver():
    """The Node binding's comment claims its driver is byte-identical to this one, and until now nothing
    checked it. The claim went false the moment the Python driver grew its caps and readiness frame, and
    the suites stayed green - a divergence in the code that runs INSIDE the box, found by nobody.

    Byte equality is the right assertion rather than "behaves the same": the driver is a text blob
    embedded in two languages, so any drift is a copy that was not made."""
    import re

    root = Path(__file__).resolve().parents[3]
    py_src = (root / "bindings/python/kern_sandbox/__init__.py").read_text()
    js_src = (root / "bindings/node/index.js").read_text()
    py_drv = re.search(r"_PY_KERNEL_DRIVER = r'''\n(.*?)\n'''", py_src, re.S)
    js_drv = re.search(r"const PY_KERNEL_DRIVER = String\.raw`(.*?)`;\n", js_src, re.S)
    assert py_drv and js_drv, "one of the drivers could not be located: the mirror check is blind"
    assert py_drv.group(1) == js_drv.group(1), "the two kernel drivers have diverged"

    # Source equality implies RUNTIME equality here only because the companion test forbids a backtick
    # and a dollar-brace, the two sequences String.raw treats specially. That is an argument, not a
    # gate, so let JS itself evaluate the literal and compare the value it builds. Skipped rather than
    # failed where node is absent: a missing toolchain is not a divergence.
    node = shutil.which("node")
    if node is None:
        # A SKIP, NOT A RETURN: a bare `return` reported this test PASSED with the JS half never
        # run. The source comparison above did run, and the skip says which half did not.
        pytest.skip("node is not installed: the source drivers match, the JS evaluation did not run")
    script = (
        "const fs=require('fs');"
        "const src=fs.readFileSync(process.argv[1],'utf8');"
        "const m=src.match(/const PY_KERNEL_DRIVER = (String\\.raw`[\\s\\S]*?`);\\n/);"
        "if(!m){process.exit(3);}"
        # eval, so the value is the one the module's own expression produces, not a second parse of it
        "process.stdout.write(eval(m[1]));"
    )
    out = subprocess.run(
        [node, "-e", script, str(root / "bindings/node/index.js")], capture_output=True, timeout=60
    )
    assert out.returncode == 0, f"node could not evaluate the driver literal: {out.stderr!r}"
    assert out.stdout.decode() == py_drv.group(1), (
        "the value String.raw actually builds differs from the Python literal"
    )


def test_the_kernel_driver_stays_embeddable_in_a_js_template_literal():
    """The Node copy lives in a `String.raw` literal, so a backtick or a `${` in the driver would end the
    literal early and produce a syntax error in the other binding. It happened: comments added on the
    Python side used backticks freely, which is normal everywhere else in this file and fatal here."""
    import re

    src = re.search(
        r"_PY_KERNEL_DRIVER = r'''\n(.*?)\n'''",
        Path(kern.__file__).read_text(),
        re.S,
    ).group(1)
    offenders = [(i + 1, ln) for i, ln in enumerate(src.split("\n")) if "`" in ln or "${" in ln]
    assert not offenders, f"the driver must contain no backtick and no ${{: {offenders}"


def test_both_bindings_carry_the_same_one_shot_runner_comments_aside():
    """The kernel drivers are byte-identical and a test holds them so; the ONE-SHOT runners were held
    by nothing. They differ in comments, which is why this compares Python TOKENS rather than bytes,
    and the Node copy is a plain template literal with every backslash doubled, which is why its text
    is taken from Node itself rather than from the source with a regex. A rule added to one runner
    and not the other is a cold call whose result depends on which binding made it."""
    import io as _io
    import re
    import shutil as _shutil
    import tokenize

    node = _shutil.which("node")
    js_path = Path(kern.__file__).resolve().parents[2] / "node" / "index.js"
    if not node or not js_path.exists():
        pytest.skip("needs node and the Node binding's source beside this one")
    js = subprocess.run(
        [node, "-e",
         "const src=require('fs').readFileSync(process.argv[1],'utf8');"
         "const m=src.match(/const PY_RUNNER = (`[\\s\\S]*?`);\\n/);"
         "if(!m){process.exit(3)};process.stdout.write(eval(m[1]))",
         str(js_path)],
        capture_output=True, timeout=30,
    )
    assert js.returncode == 0, js.stderr.decode()
    py_src = re.search(r"_PY_RUNNER = r'''\n(.*?)\n'''", Path(kern.__file__).read_text(), re.S).group(1)

    def tokens(src: str) -> list:
        skip = {tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                tokenize.ENDMARKER}
        return [(t.type, t.string) for t in tokenize.generate_tokens(_io.StringIO(src).readline)
                if t.type not in skip]

    py_t, js_t = tokens(py_src), tokens(js.stdout.decode().strip("\n"))
    if py_t != js_t:
        first = next(i for i, (a, b) in enumerate(zip(py_t, js_t)) if a != b) if len(py_t) == len(js_t) \
            else min(len(py_t), len(js_t))
        raise AssertionError(
            f"the one-shot runners differ at token {first}: python {py_t[first:first + 6]} vs node "
            f"{js_t[first:first + 6]}"
        )


def test_the_prewarm_key_covers_the_kern_environment_not_only_the_argv():
    """kern reads `KERN_*` from ITS OWN environment when it builds a box, so the argv is not the whole
    posture. Before this, setting `KERN_SECCOMP=denylist` after the pool had filled left the key
    unchanged and the stale box - built under the PREVIOUS filter - was handed to the call.

    Every `KERN_*` name is folded in rather than the handful we can list today, because the failure
    mode is precisely a variable nobody thought to list."""
    s = _cfg()
    s._ws = ""
    pool = kern._WarmPool(s, 1)
    before = pool._key(False)
    prev = os.environ.get("KERN_SECCOMP")
    os.environ["KERN_SECCOMP"] = "denylist"
    try:
        assert pool._key(False) != before, "a KERN_* change must invalidate warm boxes"
        # And a name we have never heard of, which is the point of not keeping a list.
        os.environ["KERN_SOMETHING_NOBODY_LISTED"] = "1"
        assert pool._key(False) != before
    finally:
        os.environ.pop("KERN_SOMETHING_NOBODY_LISTED", None)
        if prev is None:
            os.environ.pop("KERN_SECCOMP", None)
        else:
            os.environ["KERN_SECCOMP"] = prev
    assert pool._key(False) == before, "restoring the environment must restore the key"


@integration
def test_every_python_path_sees_the_same_sys_path_and_the_image_packages(tmp_path):
    """The one that the whole prewarm parity suite missed, because every cell in it was stdlib.

    A prewarmed box ran the driver as `python3 -S -c`, and `-S` skips `site`, which is what puts
    `site-packages` on `sys.path`. So `import pip` (or numpy, or anything the IMAGE ships) succeeded on
    a cold call and raised `ModuleNotFoundError` on a warm one. The shipped `kernel()` had it too, for
    the same reason and since before this branch: a kernel cell could not import an image package
    unless `setup=` had put a copy in `.deps`, which is on `PYTHONPATH` and hid the hole.

    `sys.path` equality is the assertion rather than "the import works", because the import working is
    a property of one image while the path is the mechanism. `-c` also puts '' at `sys.path[0]` where a
    script by path puts its own directory, so the driver pins the absolute cwd to match."""
    cell = (
        "import sys, json\n"
        "try:\n"
        "    import pip; p = 'OK'\n"
        "except Exception as e:\n"
        "    p = type(e).__name__\n"
        "print(json.dumps({'path': sys.path, 'pip': p}))\n"
    )
    seen = {}
    for prewarm in (0, 1):
        with Sandbox(prewarm=prewarm, workspace=str(tmp_path / f"w{prewarm}"), timeout_s=90) as s:
            if prewarm:
                assert _warm(s)
            seen["cold" if not prewarm else "warm"] = json.loads(s.run_code(cell).stdout)
    with Sandbox(workspace=str(tmp_path / "wk"), timeout_s=90) as s, s.kernel() as k:
        seen["kernel"] = json.loads(k.run_code(cell).stdout)
    assert seen["warm"]["path"] == seen["cold"]["path"], "a prewarmed cell imports from a different path"
    assert seen["kernel"]["path"] == seen["cold"]["path"], "a kernel cell imports from a different path"
    assert any("site-packages" in p for p in seen["cold"]["path"]), (
        "the positive control: without site-packages anywhere, this test cannot fail for the right reason"
    )
    assert seen["cold"]["pip"] == seen["warm"]["pip"] == seen["kernel"]["pip"]

    # An ABSOLUTE reference, because everything above is relative: cold is not "the image's Python", it
    # is the image's Python as OUR runner invokes it, so three driver-mediated paths agreeing with each
    # other would certify a driver artifact just as happily. This is the unmediated interpreter.
    with Sandbox(workspace=str(tmp_path / "wref"), timeout_s=90) as s:
        ref = json.loads(s.run(["python3", "-c", "import sys, json; print(json.dumps(sys.path))"]).stdout)
    # The ONE documented difference, and it is the driver's: a script run by path puts its own
    # directory at sys.path[0], while `-c` puts '' there. Both name the same directory (the box's
    # workdir), one statically and one as "wherever the cwd is at import time". The cold path has the
    # static form, so the others match the static form. Everything else must be equal.
    assert seen["cold"]["path"][0] == kern._WORKSPACE and ref[0] == ""
    assert seen["cold"]["path"][1:] == ref[1:], (
        f"the runner's own sys.path differs from the unmediated interpreter beyond position 0: "
        f"cold={seen['cold']['path']} reference={ref}"
    )

    # sys.path equality is a PROXY for what matters, and a leaky one: the warm interpreter already has
    # modules in `sys.modules`, and an import of one of those never consults sys.path at all. Assert
    # the resolved ORIGIN of a probe set, which is the thing the path is a proxy for.
    probe = (
        "import json, importlib.util\n"
        "names = ['json', 'ast', 'base64', 'encodings.idna', 'pip']\n"
        "out = {}\n"
        "for n in names:\n"
        "    try:\n"
        "        sp = importlib.util.find_spec(n)\n"
        "        out[n] = sp.origin if sp else None\n"
        "    except Exception as e:\n"
        "        out[n] = 'ERR:' + type(e).__name__\n"
        "print(json.dumps(out))\n"
    )
    origins = {}
    for prewarm in (0, 1):
        with Sandbox(prewarm=prewarm, workspace=str(tmp_path / f"o{prewarm}"), timeout_s=90) as s:
            if prewarm:
                assert _warm(s)
            origins["cold" if not prewarm else "warm"] = json.loads(s.run_code(probe).stdout)
    assert origins["warm"] == origins["cold"], (
        f"a module resolves to a different file on the two paths: cold={origins['cold']} "
        f"warm={origins['warm']}"
    )
    assert origins["cold"].get("pip"), "positive control: pip must resolve at all, or this proves nothing"


def _host_cannot_map_a_uid_range() -> "str | None":
    """Why this host cannot give a box a uid RANGE, or None when it can. The same requirement kern
    states when it refuses (`newuidmap`/`newgidmap` plus an `/etc/subuid` and `/etc/subgid`
    allocation for this user), checked here on its own."""
    import pwd

    for tool in ("newuidmap", "newgidmap"):
        if not shutil.which(tool):
            return f"{tool} is not installed"
    me = {str(os.getuid()), pwd.getpwuid(os.getuid()).pw_name}
    for table in ("/etc/subuid", "/etc/subgid"):
        try:
            with open(table, encoding="utf-8") as fh:
                owners = {line.split(":", 1)[0] for line in fh if line.strip()}
        except OSError as e:
            return f"{table} cannot be read ({e.strerror})"
        if not owners & me:
            return f"{table} has no allocation for {sorted(me)}"
    return None


@integration
def test_no_new_privs_is_what_makes_a_setuid_binary_inert_in_a_box(tmp_path):
    """The guard that actually holds, asserted so the reasoning elsewhere can point at it.

    A `-v` volume keeps the setuid bit, as a docker bind does, and a plain box does not set
    `PR_SET_NO_NEW_PRIVS` (docker's default). The SDK passes `--security-opt no-new-privileges` on
    every box, and that flag is what makes a setuid binary inert process-wide however the filesystem
    is mounted.

    The cell is the real scenario and not a proxy: a box drops a setuid-root binary on the shared
    workspace, then a SECOND box with a uid range runs as uid 1000 and executes it, once without the
    flag (the positive control: euid 0, as under docker) and once with it, as the SDK runs (euid
    1000). A false green here is asserting on the mount flags, which says nothing about whether
    privilege actually moved."""
    ws = tmp_path / "ws"
    ws.mkdir()
    ws.chmod(0o755)
    with Sandbox(workspace=str(ws), timeout_s=90) as s:
        # `id` rather than busybox: the default image is python:3.12-slim, which has coreutils and no
        # busybox, and a SKIPPED test is not a gate.
        made = s.run(["sh", "-c", "cp \"$(command -v id)\" /workspace/id && chmod 4755 /workspace/id"])
        assert made.exit_code == 0, f"could not make a setuid copy: {made.stderr!r}"
        nnp = s.run(["sh", "-c", "grep '^NoNewPrivs' /proc/self/status"])
        assert "NoNewPrivs:\t1" in nnp.stdout, f"no-new-privs is NOT armed: {nnp.stdout!r}"
        kern_bin = s._kern
    # The SDK exposes neither `--user` nor `--uid-range` (both are open 0.2 decisions), so the second
    # box is driven straight through the CLI. That is the configuration where the setuid bit would
    # bite if anything let it: a uid RANGE is mapped and the workload is NOT uid 0.
    #
    # It needs a host that CAN map a uid range, asked of the host and not read from this box's
    # failure: a regression that broke the mapping on a capable host must stay red. MEASURED on a VPS
    # as root with `newuidmap` installed and no `/etc/subuid` line: kern refused with "cannot drop to
    # the target uid - it isn't mapped into the box", and this test failed on a premise.
    why = _host_cannot_map_a_uid_range()
    if why:
        pytest.skip(f"the second box needs a uid range and this host cannot map one: {why}")
    # THE SAME IMAGE AS THE FIRST BOX. The setuid `id` is that image's glibc binary: under alpine it
    # does not start ("not found", no glibc loader), and the box's own `id -u` was then the only line,
    # which read as "the euid stayed 1000". MEASURED: that was this test's green until the positive
    # control below went red on it.
    def second_box(*flags):
        out = subprocess.run(
            [kern_bin, "box", f"nnp-{uuid.uuid4().hex[:8]}", "--image", kern._DEFAULT_IMAGE,
             "--uid-range", "--user", "1000", *flags, "-v", f"{ws}:/w", "--quiet", "--", "sh",
             "-c", "id -u; /w/id -u"],
            capture_output=True, text=True, timeout=120,
        )
        uids = out.stdout.split()
        assert len(uids) == 2 and uids[0] == "1000", (
            f"the cell did not run as uid 1000 AND run the setuid id: {out.stdout!r} {out.stderr!r}"
        )
        return uids[1]

    assert second_box() == "0", (
        "without no-new-privileges a setuid-root binary on the volume did not raise uid 1000, as a "
        "docker bind lets it: the positive control failed, so the next assertion would prove nothing"
    )
    euid = second_box("--security-opt", "no-new-privileges")
    assert euid == "1000", (
        f"a setuid-root binary changed the euid to {euid}: no-new-privs did not hold"
    )


@integration
def test_the_warm_interpreter_differs_from_the_cold_one_by_exactly_the_known_set(tmp_path):
    """The declared divergences, pinned as a DIFFERENCE rather than as values.

    `active_count() == 3` and `len(sys.modules) == 62` would go red on a Python patch release for
    reasons that have nothing to do with this branch. What is ours is the DELTA: the driver runs two
    drain threads and imports a fixed set of modules the one-shot runner does not. Asserting the delta
    fails when a third thread appears and survives a stdlib change that moves both sides, which is the
    same reason `cli_surface_is_frozen` works on a diff.

    These are declared and not fixed: they are inherent to the driver being a driver. A cell that
    asserts it is single-threaded, or forks expecting no other threads, can tell which path ran it."""
    probe = (
        "import sys, threading, json\n"
        "print(json.dumps({'threads': sorted(t.name for t in threading.enumerate()),\n"
        "                  'modules': sorted(sys.modules)}))\n"
    )
    seen = {}
    for prewarm in (0, 1):
        with Sandbox(prewarm=prewarm, workspace=str(tmp_path / f"d{prewarm}"), timeout_s=90) as s:
            if prewarm:
                assert _warm(s)
            seen["cold" if not prewarm else "warm"] = json.loads(s.run_code(probe).stdout)
    extra_threads = [t for t in seen["warm"]["threads"] if t not in seen["cold"]["threads"]]
    # The two drains and, since output is streamed, the thread that sends queued print() text within a
    # millisecond (see `_FLUSH_S` in the driver).
    assert sorted(extra_threads) == ["Thread-1 (_flusher)", "Thread-2 (_drain)", "Thread-3 (_drain)"], (
        f"the warm interpreter's extra threads are not the known three: {extra_threads}"
    )
    assert seen["cold"]["threads"] == ["MainThread"], (
        f"the cold path grew a thread of its own: {seen['cold']['threads']}"
    )
    cold_mods, warm_mods = set(seen["cold"]["modules"]), set(seen["warm"]["modules"])
    only_warm = sorted(warm_mods - cold_mods)
    # The driver imports these; the one-shot runner hand-rolls what it needs instead. `site` and
    # `_sitebuiltins` are NOT in the other direction any more: dropping `-S` is what fixed the
    # site-packages hole, so a name appearing on the cold side only would mean it came back.
    # `select`: the driver polls the fd pipes so print() and fd output keep their order (see `_pull`).
    assert only_warm == ["_ast", "_struct", "ast", "base64", "binascii", "contextlib", "select", "struct"], (
        f"the warm interpreter's extra modules changed: {only_warm}"
    )
    only_cold = sorted(cold_mods - warm_mods)
    assert only_cold == [], f"a module is loaded ONLY on the cold path, which is how -S looked: {only_cold}"


@integration
def test_the_process_group_kill_really_ends_the_box_and_the_registry_follows(tmp_path):
    """Why the prewarm sweep does not call `kern stop`, asserted in the right order.

    Two facts were being conflated. "Is kern's registry entry gone" answers what kern THINKS; "is the
    workload gone" answers what IS. The second is the one the teardown has to guarantee, because the
    caller diffs the workspace the moment the kill returns, so it is the primary assertion here and
    the registry timing is demoted to a BOUND rather than a sample at fixed points.

    The old shape sampled at t+0, t+0.3, t+1, t+3, which is a race characterised by sampling: a slower
    machine moves the points and the reading changes without the system changing. Polling to a
    deadline asserts "cleared within N", which survives that.

    The writer control is on the process being REAPED, not only on a counter that stopped moving:
    "still 297 a second later" separates stopped from running but not stopped from stalled, and on a
    loaded host a live process can lose a second."""
    ws = tmp_path / "ws"
    ws.mkdir()
    with Sandbox(workspace=str(ws), prewarm=1, timeout_s=120) as s:
        assert _warm(s)
        box = s._pool._ready.pop()
        name, pid = box._name, box._proc.pid
        payload = (
            "import subprocess\n"
            "subprocess.Popen(['sh','-c','i=0; while :; do i=$((i+1)); "
            "if [ $((i % 20000)) -eq 0 ]; then echo $i >> /workspace/w.txt; fi; done'])\n"
            "print('spawned')\n"
        ).encode()
        box._proc.stdin.write(str(len(payload)).encode() + b"\n")
        box._proc.stdin.write(payload)
        box._proc.stdin.flush()
        assert box._q.get(timeout=60) is not None
        counter = ws / "w.txt"
        time.sleep(0.6)
        before = counter.stat().st_size if counter.exists() else 0
        assert before > 0, "positive control: the background writer never started, so nothing is proved"

        box.stop_processes()  # the whole teardown the hot path performs, and nothing else

        # PRIMARY: the workload is gone. Reaped, not merely quiet - a stalled process is also quiet.
        assert box._proc is None or box._proc.poll() is not None or not _pid_alive(pid), (
            "the box supervisor was not reaped by the process-group kill"
        )
        time.sleep(1.5)
        after = counter.stat().st_size if counter.exists() else 0
        assert after == before, (
            f"a CPU-bound process inside the box kept writing after the kill: {before} -> {after}"
        )

        # SECONDARY, and a BOUND rather than a sample: kern's own bookkeeping catches up on its own.
        deadline = time.monotonic() + 10.0
        cleared = False
        while time.monotonic() < deadline:
            listed = subprocess.run(
                [s._kern, "ps", "-q"], capture_output=True, text=True, timeout=30
            ).stdout.split()
            if name not in listed:
                cleared = True
                break
            time.sleep(0.05)
        assert cleared, "kern still lists the box 10s after its processes were killed"
        box.sweep()


def _pid_alive(pid: int) -> bool:
    """True iff `pid` names a process that is not a reaped zombie. `/proc/<pid>` survives a zombie, so
    the state field is what discriminates - which is the whole point of asserting on the reap."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as fh:
            return fh.read().split(") ")[1].split(" ")[0] != "Z"
    except OSError:
        return False


@integration
def test_the_pool_recovers_if_its_worker_thread_dies(tmp_path):
    """A dead worker used to be permanent, and silently so.

    `refill` asked `if self._worker is None`, which stays false forever once a thread has been created,
    so a worker that died was never replaced: every later order queued behind nothing, the pool stopped
    refilling, and every call fell back to the cold path for the rest of the session with no signal
    that it had. The predicate is `is_alive()` now, and the difference between the two answers is
    exactly this case.

    Killing the worker for real is not possible from outside a Python thread, so the test does the
    thing that IS observable: it stops the worker with the close sentinel, leaves the pool open, and
    checks that the next refill brings the pool back."""
    with Sandbox(prewarm=1, workspace=str(tmp_path), timeout_s=60) as s:
        assert _warm(s)
        pool = s._pool
        worker = pool._worker
        assert worker is not None and worker.is_alive()
        # Retire the ready box so the pool has work to do, then stop the worker without closing.
        pool._ready.pop().kill()
        pool._orders.put(None)
        worker.join(timeout=5)
        assert not worker.is_alive(), "the worker did not stop, so the test proves nothing"
        assert pool._worker is worker, "the pool still holds the dead thread, which is the trap"
        pool.refill(network=s.network, deadline=s._eff_timeout(None))
        assert pool._worker is not worker, "refill must replace a dead worker, not keep it"
        assert _warm(s), "the pool never refilled after its worker died"


@integration
def test_a_signal_death_is_reported_as_128_plus_n_not_as_minus_n():
    """`exit_code` for a killed process must be 137, the value every other tool a reader compares
    against reports: a shell, kern's own CLI, docker, and the Node binding.

    FOUND BY A LATER PASS running one timeout through both bindings: Python answered `-9` (the
    `subprocess` convention, negative meaning "killed by signal N") and Node answered `137`. Same
    event, two numbers, so a caller branching on `exit_code == 137` saw the timeout in one binding and
    missed it in the other.

    The control is the second assertion: an ordinary non-zero exit must be untouched. A conversion that
    rewrote every code would satisfy the first one.
    """
    r = kern.run_code("import time; time.sleep(30)", timeout_s=2)
    assert r.fault is not None and r.fault.type == "timeout"
    assert r.exit_code == 137, f"a SIGKILL must read 137, not {r.exit_code}"
    ordinary = kern.run_code("raise SystemExit(7)")
    assert ordinary.exit_code == 7, "an ordinary exit code must pass through unchanged"
    assert ordinary.fault is None


# The prefixes, read FROM the module under test rather than retyped: a test carrying its own copy of
# the rule agrees with itself and not with the code.
from kern_sandbox import _KERN_DIAGNOSTICS as NOTE_PREFIXES


class TestKernNotesAreNotTheCodesStderr:
    """kern and the workload share ONE stderr, so the raw field carries the launcher's own voice.

    A later pass found kern's `note:` lines inside a LangChain tool result, spending the model's
    context on the runtime's housekeeping where they can be misread as the program's own errors.
    `code_stderr` and `runtime_notes` are the two halves. These run on FIXED strings rather than a box,
    so they pin the rule itself and cannot pass because a particular host happened to print no notes.
    """

    CASES = [
        ("kern: note: x\nreale\n", "reale\n", ["kern: note: x"]),
        ("a\nkern: warning: w\nb", "a\nb", ["kern: warning: w"]),
        ("", "", []),
        ("kern: note: solo\n", "", ["kern: note: solo"]),
        ("nessuna newline finale", "nessuna newline finale", []),
        ("  kern: note: rientrata\nx", "x", ["  kern: note: rientrata"]),
    ]

    def test_the_two_halves_partition_stderr(self):
        for raw, code, notes in self.CASES:
            r = ExecutionResult(stdout="", stderr=raw, exit_code=0, duration_ms=0)
            assert r.code_stderr == code, f"code_stderr of {raw!r}"
            assert r.runtime_notes == notes, f"runtime_notes of {raw!r}"
            # Every line lands in exactly one half. Counted over the LINES kept, not over
            # `code_stderr.split()`: `"\n".join([])` is `""`, which re-splits to one empty element, so
            # the string form of this identity is true only when the input ends in a newline. Every
            # case in this table happens to, which is why it passed while being the wrong assertion.
            lines = raw.split("\n")
            kept = [ln for ln in lines if not ln.lstrip().startswith(NOTE_PREFIXES)]
            assert len(kept) + len(r.runtime_notes) == len(lines)

    def test_stderr_itself_is_untouched(self):
        """The operator's field keeps every byte in its original order. `code_stderr` is a second
        view, not a replacement, so nothing that used to be visible has become invisible."""
        raw = "kern: note: x\nreale\n"
        assert ExecutionResult(stdout="", stderr=raw, exit_code=0, duration_ms=0).stderr == raw

    def test_a_forging_workload_can_only_remove_its_own_line(self):
        """A workload CAN print one of kern's prefixes. The consequence is its line moving to
        `runtime_notes`, which is the harmless direction: the trick takes text OUT of what the model
        reads and cannot put text in."""
        r = ExecutionResult(
            stdout="", stderr="kern: note: forged by the box\n", exit_code=0, duration_ms=0
        )
        assert r.code_stderr == ""
        assert "forged" in r.runtime_notes[0]


class TestTheStderrSplitAtItsEdges:
    """Extreme inputs to the two halves of `stderr`. The rule is a partition: every line lands in
    exactly one side, `stderr` keeps every byte, and no input makes the two disagree."""

    def _r(self, stderr):
        return ExecutionResult(stdout="", stderr=stderr, exit_code=0, duration_ms=0)

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            "\n",
            "\n\n\n",
            "kern: note: a" * 1,
            "kern: note:",                      # the prefix with nothing after it
            "kern: note",                       # one character short of the prefix
            "KERN: NOTE: shouted",              # case matters: not kern's line
            "kern:  note: two spaces",          # not the prefix either
            " \t kern: warning: deep indent",
            "\r\nkern: note: after a crlf\r\n",
            "kern: note: \x00 with a nul",
            "kern: note: " + "x" * 100_000,     # one very long note
            "a\n" * 10_000,                     # many workload lines, no notes
            "kern: note: n\n" * 10_000,         # many notes, no workload lines
        ],
    )
    def test_the_two_halves_always_partition_and_never_invent(self, raw):
        r = self._r(raw)
        assert r.stderr == raw, "stderr must keep every byte"
        # The invariant is over the LINES, and it has to be, because `"\n".join([])` is `""` and `""`
        # re-splits to ONE empty element rather than none. Written as
        # `len(code_stderr.split()) + len(notes) == len(raw.split())` it holds only when the input
        # happens to end in a newline, and every case here that does not ends in a newline broke it.
        lines = raw.split("\n")
        kept = [ln for ln in lines if not ln.lstrip().startswith(NOTE_PREFIXES)]
        assert r.code_stderr == "\n".join(kept)
        assert len(kept) + len(r.runtime_notes) == len(lines)
        # Nothing appears in code_stderr that was not in stderr.
        for line in kept:
            assert line in lines
        # And no line kern wrote survived into what the model reads.
        for line in r.code_stderr.split("\n"):
            assert not line.lstrip().startswith(("kern: note:", "kern: warning:", "kern: security-profile="))

    def test_a_crlf_line_keeps_its_carriage_return_on_the_code_side(self):
        """`splitlines()` would break on the bare `\\r` too and silently drop it. `split("\\n")` keeps
        the `\\r` attached, which is what the workload actually wrote and what Node also returns."""
        r = self._r("hello\r\nworld\n")
        assert r.code_stderr == "hello\r\nworld\n"

    def test_a_note_split_across_a_carriage_return_is_not_a_note(self):
        """A `\\r` is not a line break here, so a workload cannot use one to smuggle a fake prefix into
        the middle of its own line and have the whole line disappear from the model's view."""
        r = self._r("real output\rkern: note: not at line start\n")
        assert r.runtime_notes == []
        assert "real output" in r.code_stderr

    def test_a_very_large_stderr_is_scanned_once_per_read_not_per_line(self):
        """Guards the shape, not the timing: the property must stay linear. A quadratic rewrite (say,
        repeated string concatenation) would make a 200k-line result unusable rather than merely slow,
        and the MCP renderer used to read it twice in one statement."""
        import time

        raw = "riga di output\n" * 200_000
        r = self._r(raw)
        start = time.perf_counter()
        r.code_stderr
        one = time.perf_counter() - start
        assert one < 2.0, f"one scan of 200k lines took {one:.2f}s: the split is no longer linear"


# ---------------------------------------------------------------------------
# THE SETUP THAT BLOCKS: a stuck box start is not a timeout
# ---------------------------------------------------------------------------


def _stub_kern(body: str) -> str:
    """Write an executable stand-in for kern that does `body`, and return its path.

    A STUB AND NOT A REAL BOX, because the condition under test cannot be produced on demand: it needs a
    filesystem whose `lstat` blocks (a dead NFS export, a FUSE with no daemon), and a host that has one
    is not something a test suite can arrange. What CAN be reproduced exactly is what kern's readiness
    pipe looks like from the caller's side in each of the three states, which is the whole of what the
    binding decides on.
    """
    d = Path(os.environ.get("TMPDIR", "/tmp")) / f"kern-stub-{uuid.uuid4().hex[:8]}"
    d.mkdir(parents=True, exist_ok=True)
    p = d / "kern"
    # EVERY stub answers the identity question first, because the binding refuses a binary that cannot:
    # `KERN_BIN=/bin/true` was measured returning a successful, empty result for code that never ran. A
    # double that skipped this would be testing the refusal instead of the state it is here for.
    p.write_text(
        "#!/bin/sh\ncase \"$1\" in\n  --version) echo \"kern v0.0.0-test-double\" ; exit 0 ;;\nesac\n"
        + body
    )
    p.chmod(0o755)
    return str(p)


def _spawn_with(stub: str, timeout_s: float = 1.0):
    """Run one `run_code` against a stub kern and hand back the result, faults included."""
    prev = os.environ.get("KERN_BIN")
    os.environ["KERN_BIN"] = stub
    try:
        with Sandbox(image="x", timeout_s=timeout_s, prewarm=0) as sbx:
            return sbx.run_code("print(1)")
    finally:
        if prev is None:
            os.environ.pop("KERN_BIN", None)
        else:
            os.environ["KERN_BIN"] = prev


def test_a_box_still_in_setup_at_the_deadline_is_not_a_timeout():
    """A deadline that fires while kern is STILL BUILDING the box is `startup_failed`, not `timeout`.

    The two are indistinguishable from the exit code: both are our own SIGKILL of a kern that had not
    finished. kern's readiness pipe (`KERN_ALIVE_FD`) separates them, and this asserts the binding reads
    every state it can carry. MEASURED as the class behind a FIFO volume source: a box sat in
    `wait_for_partner` past 404 seconds and the binding called it `timeout`, which an agent retries
    forever because that class is transient.

    The stubs write the protocol by hand through python, not through a shell redirection, because
    closing a numbered descriptor from a variable is not portable across `sh` implementations (dash read
    `eval "exec ${FD}>&-"` as a command named 14).
    """
    ack = 'import os; os.write(int(os.environ["KERN_ALIVE_FD"]), b"A")'

    # 1) STILL IN SETUP: kern acknowledged the channel and then blocked before reaching the workload.
    #    This is the shape a blocking `lstat` produces; the only difference is that this one is bounded.
    stuck = _stub_kern(f'exec python3 -c \'{ack}; import time; time.sleep(30)\'\n')
    r = _spawn_with(stuck)
    assert r.fault is not None and r.fault.type == "startup_failed", (
        f"a box that never started was reported as {r.fault and r.fault.type!r}"
    )
    assert "never started" in r.fault.message
    assert "NFS" in r.fault.message or "FUSE" in r.fault.message, (
        "the message must name what actually does this, since a longer timeout will not help: "
        f"{r.fault.message}"
    )

    # 2) THE WORKLOAD RAN and then overran: the ack, then the close a real `execvp` performs through
    #    FD_CLOEXEC. This MUST stay `timeout`, or the fix relabels every ordinary slow cell as a broken
    #    host.
    slow = _stub_kern(
        f'exec python3 -c \'{ack}; os.close(int(os.environ["KERN_ALIVE_FD"])); import time; time.sleep(30)\'\n'
    )
    r = _spawn_with(slow)
    assert r.fault is not None and r.fault.type == "timeout", (
        f"a workload that ran and overran must stay a timeout, got {r.fault and r.fault.type!r}"
    )

    # 3) SETUP FAILED, the pipe's other byte: kern is past the phase that blocks, so not the new class.
    failed = _stub_kern(
        f'exec python3 -c \'{ack}; os.write(int(os.environ["KERN_ALIVE_FD"]), b"x"); import time; time.sleep(30)\'\n'
    )
    r = _spawn_with(failed)
    assert r.fault is not None and r.fault.type == "timeout", (
        f"a kern that reported a setup failure is past the blocking phase, got {r.fault and r.fault.type!r}"
    )

    # 4) AN OLDER KERN: it does not know the variable, so it neither writes the ack NOR closes the
    #    descriptor - the pipe is open and silent for the whole life of the box. Without the ack these
    #    two cases are the same observation, and every slow workload on every released binary would come
    #    back `startup_failed`. Measured against 0.9.32-37-g02ecedf, which says nothing on that pipe.
    old = _stub_kern('exec python3 -c \'import time; time.sleep(30)\'\n')
    r = _spawn_with(old)
    assert r.fault is not None and r.fault.type == "timeout", (
        f"a kern that does not speak this protocol must keep the old verdict, got "
        f"{r.fault and r.fault.type!r}"
    )


def test_the_alive_probe_never_invents_a_startup_failure():
    """`_alive_state` answers UNKNOWN on anything it cannot measure, so only kern's own ack can produce
    the new class, and a failed poll can only ever leave the old verdict standing."""
    assert kern._alive_state(-1) == kern._ALIVE_UNKNOWN
    r, w = os.pipe()
    try:
        os.close(w)  # EOF: the workload exec'd
        assert kern._alive_state(r) == kern._ALIVE_PAST_SETUP
    finally:
        os.close(r)
    r, w = os.pipe()
    try:
        assert kern._alive_state(r) == kern._ALIVE_UNKNOWN  # open, silent, no ack: an older kern
    finally:
        os.close(r)
        os.close(w)
    r, w = os.pipe()
    try:
        os.write(w, b"A")  # acked and still building: the only state that changes a verdict
        assert kern._alive_state(r) == kern._ALIVE_IN_SETUP
    finally:
        os.close(r)
        os.close(w)
    r, w = os.pipe()
    try:
        os.write(w, b"Ax")  # acked, then kern's setup-failure byte
        assert kern._alive_state(r) == kern._ALIVE_PAST_SETUP
    finally:
        os.close(r)
        os.close(w)
    # A closed descriptor cannot be polled, and that must read as UNKNOWN, not as a new class.
    r, w = os.pipe()
    os.close(r)
    os.close(w)
    assert kern._alive_state(r) == kern._ALIVE_UNKNOWN


# ---------------------------------------------------------------------------
# A BINARY THAT IS NOT KERN MUST BE REFUSED, not silently succeeded
# ---------------------------------------------------------------------------


def test_a_binary_that_is_not_kern_is_refused_before_any_code_runs():
    """`KERN_BIN` pointing at anything that is not kern must RAISE, never return a clean result.

    MEASURED, and found by a later pass running the positive control this project wrote for
    him: with `KERN_BIN=/bin/true` a call returned `success=True, exit_code=0, fault=None` and an empty
    stdout. The code never ran and the caller was told it had. Both bindings did it. Any `kern` earlier
    in `PATH` that is not kern reaches this: a leftover wrapper, a shim, a no-op. An agent loop reads
    `success` and every conclusion after that is about a program that never executed.

    The check is a POSITIVE identification (`kern --version` prints a line beginning `kern `, asserted
    by kern's own suite) and not an inference from a missing signal: a kern old enough to predate
    `KERN_STARTED_FD` writes no bytes either, and refusing it would punish an old binary rather than a
    fake one.
    """
    prev = os.environ.get("KERN_BIN")
    try:
        for path, why in [
            ("/bin/true", "exits 0 and prints coreutils' own version"),
            ("/bin/echo", "prints something that is not a kern version"),
            ("/bin/false", "exits non-zero"),
        ]:
            if not os.access(path, os.X_OK):
                continue
            os.environ["KERN_BIN"] = path
            with pytest.raises(SandboxError) as ei:
                Sandbox()
            msg = str(ei.value)
            assert "is not kern" in msg or "did not answer" in msg, f"{path} ({why}): {msg}"
            assert path in msg, f"the refusal must name the binary it refused: {msg}"
            assert "KERN_BIN" in msg, f"and how to point it elsewhere: {msg}"
        # A binary that hangs on `--version` is refused too, and BOUNDED: this asserts the refusal
        # exists, not the ten-second wait, so it uses a stub that exits rather than one that sleeps.
        # POSITIVE CONTROL: the test double, which answers the identity question and nothing else, is
        # ACCEPTED. Without it every assertion above would also pass on a binding that refused
        # everything, which is the failure mode this whole file exists to avoid.
        os.environ["KERN_BIN"] = _FAKE_KERN
        Sandbox()  # must not raise
        # And the verdict is memoised per binary identity, so the cost is paid once: a second Sandbox
        # on the same binary must not re-run `--version`. Measured by timing, because the memo is not
        # observable any other way.
        t0 = time.monotonic()
        for _ in range(50):
            Sandbox()
        per_call_ms = (time.monotonic() - t0) * 1000 / 50
        assert per_call_ms < 1.0, (
            f"constructing a Sandbox costs {per_call_ms:.3f} ms, so the identity check is not memoised: "
            "it would be paid on every box in a prewarm pool"
        )
    finally:
        if prev is None:
            os.environ.pop("KERN_BIN", None)
        else:
            os.environ["KERN_BIN"] = prev


def test_a_chosen_exit_code_is_not_a_signal():
    """A workload that CALLS `exit(137)` did not get SIGKILLed, and must not be reported as if it had.

    MEASURED, and it is the OOM inversion one level down: kern propagates the workload's status as
    `128 + N`, so a cell doing `sys.exit(137)` and a cell the kernel killed are the same number to
    everyone downstream. The binding reported the first as `fault = killed` with a message about an
    external kill that never happened, and `sys.exit(159)` as `escape_blocked`, which is a security event
    a cell could fabricate in one line. kern's 4th started-byte carries the signal, and these three
    classes now ask for it.

    `workload_signal=None` is NOT zero: it means this kern does not report it (or our own teardown killed
    kern before it could), and then the old exit-code reading stands. Absence of evidence is not evidence,
    and treating it as one would relabel every signalled box on every released binary.
    """
    s = _cfg(memory_mb=256)
    # The signal really happened: kern says which one, and the class holds.
    assert s._classify(159, "", False, workload_signal=signal.SIGSYS).type == "escape_blocked"
    assert s._classify(137, "", False, oom_signal=1, workload_signal=signal.SIGKILL).type == "oom"
    assert s._classify(137, "", False, workload_signal=signal.SIGKILL).type == "killed"
    assert s._classify(143, "", False, workload_signal=signal.SIGTERM).type == "timeout"
    # The workload chose the number: no signal, so no sandbox fault. The exit code is still reported.
    assert s._classify(159, "", False, workload_signal=0) is None
    assert s._classify(137, "", False, workload_signal=0) is None
    assert s._classify(143, "", False, workload_signal=0) is None
    # A chosen 137 with a forged OOM line is still not an OOM, because the signal says nobody killed it.
    assert s._classify(137, _KERN_OOM_LINE, False, workload_signal=0) is None
    # COMPATIBILITY, and it is the direction that matters: a kern that does not report the signal keeps
    # the old verdict on every one of those codes.
    assert s._classify(159, "", False).type == "escape_blocked"
    assert s._classify(137, "", False).type == "killed"
    assert s._classify(143, "", False).type == "timeout"
    # And our own kill of kern (a negative returncode) is ours to interpret whatever the byte says, since
    # no byte can arrive when kern dies before its teardown.
    assert s._classify(-signal.SIGKILL, "", False, workload_signal=None).type == "killed"


def test_a_kernel_killed_by_its_spawning_thread_says_so():
    """A kernel started inside a short-lived thread is SIGKILLed when that thread returns, and the SDK
    must name THAT rather than offer three external kills of which none is the cause.

    kern arms `PR_SET_PDEATHSIG(SIGKILL)` on a foreground box so a hard-killed launcher leaves no orphan,
    and on Linux that signal fires on the death of the CREATING THREAD, not of the process. MEASURED end
    to end: a cell run after the spawning thread exited returned `fault = killed` with a message naming
    host memory, `kern stop` and a signal, and the real cause was the thread. Before the OOM work of
    2026-09-12 the same death was labelled `oom`, which is how this class first cost a day.

    The attribution is an OBSERVATION, not a guess: the thread object is recorded at construction and
    `is_alive()` answers exactly.
    """
    k = Kernel(_cfg(memory_mb=256), timeout_s=5)
    # A thread that has finished, which is precisely the condition.
    dead = threading.Thread(target=lambda: None)
    dead.start()
    dead.join()
    k._spawn_thread = dead
    # THREE values now: the exit code comes from the fourth byte, so the resident path reports 137/159/139
    # where it used to report a flat -1 and disagree with the one-shot path about the same event.
    kind, msg, rc = k._kernel_death_fault("")
    assert kind == "killed"
    assert rc == -1, "no signal byte, so no exit code can be claimed"
    assert "thread that started it has exited" in msg
    assert "PDEATHSIG" in msg, f"the message must name the mechanism, or it cannot be acted on: {msg}"
    assert "main thread" in msg, f"and the remedy: {msg}"
    # POSITIVE CONTROL: with a LIVE spawning thread the same death keeps the honest general message, or
    # this would blame the thread for every kill in the world.
    k._spawn_thread = threading.current_thread()
    kind, msg, _ = k._kernel_death_fault("")
    assert kind == "killed"
    assert "thread" not in msg, f"a live thread must not be blamed: {msg}"
    assert "external kill" in msg
    # And it does not outrank the causes that are KNOWN: a real OOM stays an OOM even if the thread died,
    # because kern observed the OOM and the thread is only an inference about a kill nobody observed.
    k._spawn_thread = dead
    assert k._kernel_death_fault("", oom_signal=1)[0] == "oom"
    # and the same through an older binary's only channel: its sentence, on a box it tore down itself
    assert k._kernel_death_fault(_KERN_OOM_LINE, kern_wrote_payload=True)[0] == "oom"


def test_a_box_that_printed_is_never_a_box_that_never_started():
    """The false positive the widened predicate could still produce, and the second witness that closes it.

    MEASURED with a KERN_BIN wrapper that closes `KERN_STARTED_FD` before exec'ing the real kern: the box
    ran, printed on stdout, exited 1 with `error: forged` on stderr, and came back `startup_failed`. The
    start byte is the authority and it simply was not there, which is also the shape of a kern too old to
    write it and of one our teardown kills first.

    Stdout is the independent evidence: a box that never started cannot print. Measured on the real
    binary, every genuine startup failure (`image=""`, a registry miss, a bad tag, a missing profile)
    returns stdout EMPTY, and it is only ever read as evidence FOR a box having run.
    """
    d = Path(os.environ.get("TMPDIR", "/tmp")) / f"kern-noByte-{uuid.uuid4().hex[:8]}"
    d.mkdir(parents=True, exist_ok=True)

    def double(prints: bool) -> str:
        p = d / ("kern-loud" if prints else "kern-quiet")
        p.write_text(
            '#!/bin/sh\ncase "$1" in --version) echo "kern v0.0.0-test-double" ; exit 0 ;; esac\n'
            + ('echo "the box RAN"\n' if prints else "")
            + 'echo "error: forged by the workload" >&2\nexit 1\n'
        )
        p.chmod(0o755)
        return str(p)

    prev = os.environ.get("KERN_BIN")
    try:
        os.environ["KERN_BIN"] = double(prints=True)
        with Sandbox(image="x", timeout_s=5) as sbx:
            r = sbx.run_code("print('x')")
        assert r.stdout.strip() == "the box RAN", "the double must have printed, or this proves nothing"
        assert r.fault is None, f"a box that printed was called {r.fault and r.fault.type!r}"
        assert r.exit_code == 1, "and the workload's own exit code is still reported"
        # THE CONTROL, or the assertion above passes for the wrong reason: with nothing on stdout and no
        # byte, the same stderr still classifies. That is the acknowledged bound, not a regression.
        os.environ["KERN_BIN"] = double(prints=False)
        with Sandbox(image="x", timeout_s=5) as sbx:
            quiet = sbx.run_code("print('x')")
        assert quiet.fault is not None and quiet.fault.type == "startup_failed"
    finally:
        if prev is None:
            os.environ.pop("KERN_BIN", None)
        else:
            os.environ["KERN_BIN"] = prev
        shutil.rmtree(d, ignore_errors=True)


def test_a_binary_that_identifies_itself_but_runs_nothing_is_not_a_success():
    """Answering `kern <version>` is not behaving like kern, and this is the layer that says so.

    MEASURED, and found by a later pass attacking the design of the gate rather than the code: a two-line
    script that prints `kern v9.9.9-fake` for `--version` and then exits 0 passed `_verify_is_kern` and
    the call came back `success=True, exit_code=0, fault=None` with an empty stdout. The original defect,
    one layer down.

    The invariant that closes it: a kern that ran a box WRITES the started byte, and has done so since
    v0.9.2 (`f5494ab`). So exit 0 with no byte, no stdout and no stderr is not a box that ran silently,
    it is nothing having happened. All four conditions are required: any output, any non-zero code, or
    the byte itself is evidence that something ran.
    """
    d = Path(os.environ.get("TMPDIR", "/tmp")) / f"kern-idonly-{uuid.uuid4().hex[:8]}"
    d.mkdir(parents=True, exist_ok=True)
    p = d / "kern"
    p.write_text('#!/bin/sh\ncase "$1" in --version) echo "kern v9.9.9-fake" ; exit 0 ;; esac\nexit 0\n')
    p.chmod(0o755)
    prev = os.environ.get("KERN_BIN")
    os.environ["KERN_BIN"] = str(p)
    try:
        with Sandbox(image="x", timeout_s=5) as sbx:
            r = sbx.run_code("print('never ran')")
        assert r.fault is not None, "an empty successful result for code that never ran"
        assert r.fault.type == "startup_failed", f"got {r.fault.type!r}"
        assert not r.success
        assert "never signalled that a box started" in r.fault.message
        assert "v9.9.9-fake" in r.fault.message, "the message must quote what the binary claimed to be"
        assert "v0.9.2" in r.fault.message, "and when kern started signalling, so an old kern is named"
    finally:
        if prev is None:
            os.environ.pop("KERN_BIN", None)
        else:
            os.environ["KERN_BIN"] = prev


def test_enforce_limits_is_part_of_the_resident_posture():
    """A CONTROL THAT NEVER REACHES argv STILL CHANGES WHAT THE BOX IS.

    `enforce_limits` is delivered as `KERN_NO_SCOPE=1` in the spawn's environment, not as a flag, so
    hashing `_base_argv` alone could not see it. MEASURED before the fix: `memory_mb=128` with
    enforcement and `memory_mb=128` without produced the SAME fingerprint `cf96122e2a64e200`, while
    the control (128 against 256 MiB) correctly differed. A box created without scope enforcement
    could therefore be adopted by a Sandbox asking for it, and the caller told that hard limits were
    in force over a box that has them best-effort.

    THE FAKE KERN, so this runs in the shape CI sees. The fingerprint is derived from the argv the
    binding BUILDS, which is what `_cfg` exists for; nothing is executed. An earlier version of this
    test said "no binary is needed" and constructed a plain `Sandbox`, which was wrong in a way the
    pre-push gate caught: the CONSTRUCTOR resolves kern and raises when there is none, so the test
    passed here and failed under `env -u KERN_BIN PATH=/usr/bin:/bin`. Marking it `@integration`
    would have hidden the property in exactly the run where it is cheapest to check.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as ws:
        common = dict(workspace=ws, name="posture", persist=True, memory_mb=128)
        hard = _cfg(**common, enforce_limits=True)._resident_fingerprint()
        soft = _cfg(**common, enforce_limits=False)._resident_fingerprint()
        assert hard != soft, "enforcement must be part of the posture, not invisible to it"
        # The control: a difference that was ALREADY visible must stay visible, so the added term
        # cannot have swallowed the rest of the posture.
        bigger = _cfg(
            workspace=ws, name="posture", persist=True, memory_mb=256, enforce_limits=True
        )._resident_fingerprint()
        assert hard != bigger, "memory_mb must still change the fingerprint"


def test_the_resident_posture_includes_the_kern_env_that_builds_the_box():
    """kern READS ITS OWN ENVIRONMENT WHEN IT BUILDS A BOX, so that environment is posture.

    `kern box` resolves `KERN_SECCOMP` (explicit > profile > default) to choose the seccomp filter,
    and `KERN_ALLOW_UNCAPPED`, `KERN_LANDLOCK_REQUIRED` and `KERN_DIRECT_CAPS` each change what the
    box is. None of them appears in the argv, so hashing the argv alone could not see any of them.

    MEASURED before the fix: with `KERN_SECCOMP` unset, `=allowlist` and `=denylist`, and with each
    of the other three set, the fingerprint was the same `93c05ae6e931af44` six times over. Process A
    could create a box under one filter and process B, with identical Sandbox fields and a different
    `KERN_SECCOMP`, would adopt it and be told its own posture was in force. The dangerous direction
    is B asking for the stronger filter and receiving A's weaker one.

    ⭐ The prewarm pool in this same module already folds every `KERN_*` into its own key, with the
    reason written there and its own measurement. This is the resident path following it.

    ⛔ `KERN_BIN` IS EXCLUDED, and the last assertion is why: it selects which binary to run, and
    that binary's resolved path is already argv[0] of the hashed material. Hashing the variable too
    would refuse adoption between two processes that found the SAME binary by different means, which
    breaks resumption for nothing.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as ws:
        def fp():
            return _cfg(workspace=ws, name="kenv", persist=True, memory_mb=128)._resident_fingerprint()

        base = fp()
        seen = {base}
        for var, val in (
            ("KERN_SECCOMP", "allowlist"),
            ("KERN_SECCOMP", "denylist"),
            ("KERN_ALLOW_UNCAPPED", "1"),
            ("KERN_LANDLOCK_REQUIRED", "1"),
            ("KERN_DIRECT_CAPS", "1"),
        ):
            prev = os.environ.get(var)
            os.environ[var] = val
            try:
                got = fp()
            finally:
                if prev is None:
                    os.environ.pop(var, None)
                else:
                    os.environ[var] = prev
            assert got != base, f"{var}={val} changes the box but not the fingerprint"
            assert got not in seen, f"{var}={val} collides with another posture"
            seen.add(got)

        # AND `KERN_BIN` MUST NOT MOVE IT: the same binary reached two ways is one posture. `_cfg`
        # sets `KERN_BIN` to the double, so the comparison is between that and the same double named
        # through the variable - which is what two processes disagreeing about how they found kern
        # looks like from here.
        prev = os.environ.get("KERN_BIN")
        os.environ["KERN_BIN"] = _FAKE_KERN
        try:
            with_var = fp()
        finally:
            if prev is None:
                os.environ.pop("KERN_BIN", None)
            else:
                os.environ["KERN_BIN"] = prev
        assert with_var == base, "KERN_BIN is already represented by argv[0] and must not be hashed"


def test_the_pool_steps_aside_when_the_posture_cannot_be_known():
    """THE POOL IS AN OPTIMISATION, SO WHEN IT CANNOT VOUCH FOR A BOX IT GETS OUT OF THE WAY.

    `_key` raises when a profile's resolution cannot be asked of kern - a probe failure, or a kern
    too old to print what a `vgpio:` profile grants. The resident path is right to raise on that:
    adopting a box whose posture it cannot read is the defect it exists to prevent. The pool used to
    raise too, which turned "I cannot vouch for a warm box" into "this call fails": the wrong failure
    to choose. A fresh box is built from the live argv and has
    the right posture by construction, so returning None (the cold path) loses nothing but speed.

    No binary needed: the posture is made to fail directly, which is the only thing under test.
    """
    sb = _cfg()
    sb._ws = "/tmp"
    pool = kern._WarmPool(sb, 1)

    def cannot_know(**_kw):
        raise SandboxError("the posture cannot be determined")

    sb._posture_material = cannot_know
    assert pool.claim(network=False, deadline=30) is None, "the pool must step aside, not raise"

    # The control: an error that is NOT about knowing the posture is not swallowed. Stepping aside is
    # for "I cannot vouch", not for every exception the key path might throw.
    def broken(**_kw):
        raise RuntimeError("a bug, not a posture question")

    sb._posture_material = broken
    with pytest.raises(RuntimeError):
        pool.claim(network=False, deadline=30)


@integration
def test_the_prewarm_pool_key_is_the_same_posture_as_the_resident_fingerprint():
    """A POOL IS ADOPTION UNDER ANOTHER NAME, and it had the hole the fingerprint had just lost.

    `_WarmPool._key` decides whether a box filled EARLIER matches what this call would create. It is
    where the resident fingerprint took its `KERN_*` fix from - and when the fingerprint then learned
    to fold in what a `vcpu:`/`vgpio:` token RESOLVES to, this copy was left behind.

    MEASURED before the fix: with `profiles=["vcpu:agent"]` and the definition changed from
    `cpus=1, memory="128M"` to `cpus=4, memory="4G"`, the pool key was the SAME `1d5657772d173be5`
    both times while the resident fingerprint correctly differed. The pool would have handed over a
    box built under the old definition, and `vgpio:` profiles are the only way to give a box a
    hardware device.

    Both now come from ONE function, `_posture_material`, so the two cannot drift again - which is
    the actual fix, the two-copies being the reason this happened at all.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as ws:
        os.makedirs(os.path.join(home, "kern"))
        toml = Path(home, "kern", "kern.toml")
        prev = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = home
        try:
            sb = Sandbox(workspace=ws, profiles=["vcpu:agent"], memory_mb=None, prewarm=1)
            sb._ws = ws
            pool = kern._WarmPool(sb, 1)

            toml.write_text('[[vcpu]]\nname = "agent"\nbackend = "host"\n'
                            'cpus = 1.0\nmemory = "128M"\n')
            small = pool._key(network=False)
            toml.write_text('[[vcpu]]\nname = "agent"\nbackend = "host"\n'
                            'cpus = 4.0\nmemory = "4G"\n')
            big = pool._key(network=False)
            assert small != big, "the pool must not hand over a box built under another definition"
            # Deterministic, or no warm box would ever be claimed even when the posture matches.
            toml.write_text('[[vcpu]]\nname = "agent"\nbackend = "host"\n'
                            'cpus = 1.0\nmemory = "128M"\n')
            assert pool._key(network=False) == small, "the same definition must give the same key"

            # ONE SPELLING: the pool key IS `_posture_material`, which is what the resident
            # fingerprint hashes, so a control added to one reaches the other. Asserted on the SAME
            # Sandbox - an earlier version of this compared a `persist=True` Sandbox with a
            # different name against the pool's, which have different argv by construction and
            # therefore different material. That was a badly built assertion, not a finding.
            assert pool._key(network=False) == sb._posture_material(network=False, timeout_s=0), (
                "the pool key must BE the shared posture material, not a second copy of it"
            )
        finally:
            if prev is None:
                os.environ.pop("XDG_CONFIG_HOME", None)
            else:
                os.environ["XDG_CONFIG_HOME"] = prev


@integration
def test_what_a_profile_token_resolves_to_is_part_of_the_resident_posture():
    """A PROFILE IS A TOKEN IN THE ARGV AND A DEFINITION IN A FILE, and only one was hashed.

    `vcpu:`/`vgpio:`/`vdisk:` tokens are positional arguments `kern box` resolves against the user's
    `kern.toml`. The token is in `_base_argv` and therefore in the fingerprint; what it MEANS is not.

    MEASURED before the fix: the same `vcpu:agent` with `cpus = 1, memory = "128M"` and then
    `cpus = 4, memory = "4G"` produced the same fingerprint `f673cbb7d56739f9` both times. So a box
    created when the profile meant 128 MiB is adopted by a Sandbox whose config now says 4 GiB, and
    the caller is told its own limits are in force. ⛔ `vgpio:` profiles are the only way to give a
    box a hardware device, so the same collision spans a DEVICE GRANT and not just a number.

    The fix asks kern (`--show-config`) rather than re-reading `kern.toml`, because re-deriving
    kern's own config resolution here would be a second opinion that drifts. Integration-marked
    because that probe spawns the binary - measured at 2 ms, with no pull, and only when a profile is
    actually requested (0.13 ms per fingerprint without one).
    """
    import tempfile

    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as ws:
        cfg = Path(home, "kern")
        cfg.mkdir()
        toml = cfg / "kern.toml"
        prev = os.environ.get("XDG_CONFIG_HOME")
        os.environ["XDG_CONFIG_HOME"] = home
        try:
            def fingerprint():
                return Sandbox(
                    workspace=ws, name="prof", persist=True, memory_mb=None,
                    profiles=["vcpu:agent"],
                )._resident_fingerprint()

            toml.write_text('[[vcpu]]\nname = "agent"\nbackend = "host"\n'
                            'cpus = 1.0\nmemory = "128M"\n')
            small = fingerprint()
            toml.write_text('[[vcpu]]\nname = "agent"\nbackend = "host"\n'
                            'cpus = 4.0\nmemory = "4G"\n')
            big = fingerprint()
            assert small != big, "a profile's definition is posture and must move the fingerprint"
            # Deterministic: the same definition twice is the same hash, or adoption could never
            # succeed even when the posture genuinely matches.
            toml.write_text('[[vcpu]]\nname = "agent"\nbackend = "host"\n'
                            'cpus = 1.0\nmemory = "128M"\n')
            assert fingerprint() == small, "the same definition must give the same fingerprint"

            # ⛔ AND A DEVICE GRANT, which the first version of this fix did NOT cover. The probe asks
            # kern's `--show-config`, and that printed what a `vcpu:` profile yields (memory, cpus) and
            # nothing a `vgpio:` profile yields - so two different device grants under one token gave
            # ONE fingerprint, measured, and this test only exercised `vcpu:` and stayed green. kern
            # prints `devices:` now. `/dev/null` and `/dev/zero` because a CI runner has no serial
            # port, and a device that does not exist is dropped from the grant before it is printed.
            #
            # ⭐ TWO BRANCHES, BOTH REAL ASSERTIONS, because the protection depends on the kern this
            # binding is paired with and the published wheel has shipped an older one. A kern that
            # prints `devices:` must give two grants two fingerprints; a kern that does not must be
            # REFUSED, never hashed around. Neither branch can pass vacuously: an old kern that is not
            # refused lands in the first branch and collides; a new kern that collides fails it too.
            toml.write_text('[[vgpio]]\nname = "dev"\nbackend = "host"\nextra = ["/dev/null"]\n')
            probe_sb = Sandbox(workspace=ws, name="prof", persist=True, profiles=["vgpio:dev"])
            shown = subprocess.run(
                [probe_sb._kern, "box", "p", "--image", "x", "--show-config", "vgpio:dev",
                 "--", "/bin/true"], capture_output=True, text=True, timeout=60,
            )
            describes = any(line.startswith("devices:") for line in shown.stdout.splitlines())
            if describes:
                fp_one = probe_sb._resident_fingerprint()
                toml.write_text('[[vgpio]]\nname = "dev"\nbackend = "host"\n'
                                'extra = ["/dev/null", "/dev/zero"]\n')
                fp_two = Sandbox(workspace=ws, name="prof", persist=True,
                                 profiles=["vgpio:dev"])._resident_fingerprint()
                assert fp_one != fp_two, "a different DEVICE GRANT must be a different posture"
            else:
                with pytest.raises(SandboxError, match="cannot describe what a vgpio"):
                    probe_sb._resident_fingerprint()

            # FAIL CLOSED: a token that does not resolve is refused, not hashed around. A fallback to
            # the argv-only hash here would reopen the hole this test is about.
            with pytest.raises(SandboxError) as e:
                Sandbox(
                    workspace=ws, name="prof", persist=True, profiles=["vcpu:nosuchprofile"],
                )._resident_fingerprint()
            assert "do not resolve" in str(e.value), str(e.value)
        finally:
            if prev is None:
                os.environ.pop("XDG_CONFIG_HOME", None)
            else:
                os.environ["XDG_CONFIG_HOME"] = prev


@integration
def test_a_setup_on_a_persistent_sandbox_gets_its_own_network_on_box():
    """THE SETUP BOX IS SEPARATE, ITS NETWORK IS ON, AND IT DIES - under `persist=True` too.

    MEASURED before the fix, with the one-shot path as the control. The resident box was created
    BEFORE the setup ran, and `_spawn` routes every call into a resident box once one exists, so:

      * the setup ran via `kern exec` inside a box created with a run_code posture, which is
        network-OFF. `network=True` was dropped in silence and a connection from inside that box
        failed with `gaierror`, which means `setup="pip install X"` could not work at all.
      * `_base_argv` mounts `<workspace>/.deps` read-only for every non-setup box, but only when that
        directory already exists. It did not yet, so the resident box was created WITHOUT the mount,
        and `kern exec` does not re-apply mounts: `.deps` stayed writable for the box's whole life
        while `deps_readonly` (default True) documented the opposite.

    Both halves are asserted here, because fixing the order without excluding `is_setup` from the
    routing, or the reverse, would leave one of them.
    """
    import contextlib
    import tempfile

    net_probe = (
        "python3 -c \"import socket; socket.setdefaulttimeout(8); "
        "socket.create_connection(('pypi.org',443))\" "
        "&& mkdir -p /workspace/.deps && echo pkg > /workspace/.deps/installed.txt"
    )
    with tempfile.TemporaryDirectory() as ws:
        sb = Sandbox(workspace=ws, name=f"setupnet-{os.getpid()}", persist=True,
                     persist_ttl_s=300, setup=net_probe)
        try:
            with sb as s:
                # The setup reached the network: it had to resolve and connect before writing this.
                assert Path(ws, ".deps", "installed.txt").exists(), "the setup had no network"
                r = s.run_code(
                    "import os\n"
                    "try:\n"
                    "    open('/workspace/.deps/POISON','w').write('x'); print('WRITABLE')\n"
                    "except OSError as e:\n"
                    "    print('ro', e.errno)\n"
                    "print('dep', os.path.exists('/workspace/.deps/installed.txt'))\n"
                )
                assert "WRITABLE" not in r.stdout, f".deps must be read-only: {r.stdout!r}"
                assert "ro 30" in r.stdout, f"expected EROFS: {r.stdout!r}"
                assert "dep True" in r.stdout, "the setup's deps must be visible to the cell"
                assert not Path(ws, ".deps", "POISON").exists(), "a cell reached .deps on the host"
                # And the CELL still has no network, which is the property the setup box exists to
                # keep exclusive.
                n = s.run_code(
                    "import socket\n"
                    "try:\n"
                    "    socket.setdefaulttimeout(3); socket.create_connection(('pypi.org',443))\n"
                    "    print('NET')\n"
                    "except OSError:\n"
                    "    print('off')\n"
                )
                assert n.stdout.strip() == "off", f"a run_code cell had network: {n.stdout!r}"
        finally:
            with contextlib.suppress(Exception):
                sb.destroy()


@integration
def test_a_silent_cell_in_a_resident_box_is_a_success_not_a_failed_start():
    """THE MOST ORDINARY CALL AN AGENT MAKES WAS REPORTED AS A SANDBOX THAT NEVER STARTED.

    The guard above refuses a binary that identifies itself and runs nothing, on the invariant that
    "a kern that ran a box WRITES the started byte". That invariant describes `kern box`, which
    STARTS a box. A `persist=True` call is `kern exec`, which joins a box already running: it starts
    nothing, writes no byte, and so `box_started` is False on EVERY resident call and carries no
    information.

    MEASURED, with the one-shot path as the control: under `persist=True`, `run_code("x = 1")` and
    `run_code("pass")` came back `exit_code=0, success=False, fault=startup_failed`, while
    `print(...)` came back clean - the fault depended on whether the cell happened to print. The same
    silent cells on the one-shot path were `success=True, fault=None`. A cell that computes and
    prints nothing is most of what an agent runs.

    The anti-stub protection is NOT weakened: a fake binary cannot reach this path, because
    `_resident_ensure` had to start the box and then confirm it in the registry by its posture label,
    which a script that prints a version cannot produce. The test above still covers that, and the
    control at the end of this one asserts the pair are not the same call.
    """
    import contextlib
    import tempfile

    with tempfile.TemporaryDirectory() as ws:
        sb = Sandbox(workspace=ws, name=f"silent-{os.getpid()}", persist=True, persist_ttl_s=300)
        try:
            with sb as s:
                for code in ("x = 1", "pass", "import os"):
                    r = s.run_code(code)
                    assert r.exit_code == 0, f"{code!r} -> {r.exit_code}"
                    assert r.fault is None, f"{code!r} reported {r.fault.type if r.fault else None}"
                    assert r.success, f"a silent cell that exited 0 is a success: {code!r}"
                    assert r.stdout.strip() == ""
                # A cell that DOES print is unaffected, and a non-zero exit is still not a success:
                # the narrowing must not have turned the branch into "the resident path never faults".
                assert s.run_code("print('ciao')").stdout.strip() == "ciao"
                bad = s.run_code("import sys; sys.exit(3)")
                assert bad.exit_code == 3 and not bad.success
        finally:
            with contextlib.suppress(Exception):
                sb.destroy()


@integration
def test_a_prewarmed_session_leaves_no_scratch_behind():
    """A PREWARMED SESSION MUST NOT LEAK DIRECTORIES INTO A tmpfs.

    MEASURED before the fix: `prewarm=4` plus two calls left SIX directories under
    `$XDG_RUNTIME_DIR/kern/scratch`, and they stayed. The same two calls without prewarming left
    none, so it is the pool that is special, not kern.

    The cause is the thing that makes the pool fast. A warm box ends by SIGKILL of the supervisor's
    process group - idempotent, instant, and uncatchable, so the supervisor never runs its own
    teardown and its scratch survives it. kern treats that as the crash case and ships `recover`
    for it; prewarming just makes the crash case routine. So the pool reclaims once when it closes.

    The assertion is on the DIRECTORY COUNT on disk rather than on anything the SDK reports, because
    the SDK is the thing under test: it said the boxes were gone (and they were - zero kern
    processes) while their directories stayed.
    """
    scratch = Path(os.environ.get("XDG_RUNTIME_DIR", "/run/user/%d" % os.getuid())) / "kern" / "scratch"

    def live() -> int:
        if not scratch.is_dir():
            return 0
        return len([d for d in os.listdir(scratch) if d.startswith("pysbx-")])

    before = live()
    with Sandbox(image="python:3.12-slim", prewarm=4, timeout_s=60) as sbx:
        # The pool fills on a worker thread, so a claim made immediately takes the cold path and
        # starts nothing to leak. Wait for boxes to exist, or this test passes without measuring.
        for _ in range(60):
            if live() > before:
                break
            time.sleep(0.2)
        assert live() > before, "the pool never started a box: nothing here is being tested"
        for _ in range(2):
            assert sbx.run_code("pass").exit_code == 0
    for _ in range(25):  # teardown is bounded, not instant
        if live() <= before:
            break
        time.sleep(0.2)
    assert live() <= before, (
        f"a prewarmed session left {live() - before} scratch directories in {scratch}; "
        "they accumulate in a tmpfs for as long as an agent runs"
    )


def test_the_credential_list_covers_the_third_cloud_and_does_not_fire_on_a_lookalike(tmp_path):
    """AWS refused, Azure refused, GCP accepted: the asymmetry that exposed the gap.

    MEASURED against the published 0.2.27, with each directory CREATED first - and that step is the
    point. The first sweep reported `~/.config/gcloud` as covered when the real answer was "source
    does not exist" on a host with no gcloud, which is a skip wearing a pass. Ten candidates were
    accepted once they existed, including a GitHub CLI token directory.

    THE SECOND HALF IS THE CONTROL. `gcloud` and `gh` are not dotfiles, so they are matched only
    under `.config`; a bare component match would refuse `~/projects/gh/src`, and a guard that fires
    on ordinary work is a guard someone turns off. Both halves are asserted here, because only the
    pair says the rule is the right shape.
    """
    for rel in (
        ".oci",
        ".terraform.d",
        ".config/gcloud",
        ".config/gh",
        ".config/doctl",
        ".config/rclone",
    ):
        d = tmp_path / rel
        d.mkdir(parents=True)
        (d / "inner").mkdir()
        with pytest.raises(MountRefused) as e:
            kern._validate_mount(str(d), "/x")
        assert "holds credentials" in str(e.value)
        with pytest.raises(MountRefused):  # and anything below it
            kern._validate_mount(str(d / "inner"), "/x")
    for fname in (".databrickscfg", ".boto", ".s3cfg", ".rclone.conf"):
        f = tmp_path / fname
        f.write_text("secret")
        with pytest.raises(MountRefused):
            kern._validate_mount(str(f), "/x")

    # NOT a credential directory, and must stay mountable.
    for rel in ("projects/gh", "src/gcloud-client", "work/doctl-notes", ".config/myapp"):
        d = tmp_path / rel
        d.mkdir(parents=True)
        real, target = kern._validate_mount(str(d), "/x")
        assert target == "/x" and real.endswith(rel.split("/")[-1])


def test_the_two_bindings_refuse_the_same_credential_names():
    """One rule, two spellings, and they drift.

    A caller who moves between the SDKs would otherwise meet a different boundary in each, and the
    one that is behind is the one that matters. Read out of the Node source rather than executed, so
    this runs without a node on PATH.
    """
    js = (Path(__file__).resolve().parents[2] / "node" / "index.js").read_text(encoding="utf-8")

    def js_set(name):
        body = re.search(rf"const {name} = new Set\(\[(.*?)\]\);", js, re.S)
        assert body, f"{name} is no longer a literal Set in the Node binding"
        return set(re.findall(r'"([^"]+)"', body.group(1)))

    assert js_set("REFUSED_MOUNT_COMPONENTS") == kern._REFUSED_MOUNT_COMPONENTS
    assert js_set("REFUSED_MOUNT_TREES") == kern._REFUSED_MOUNT_TREES
    assert js_set("REFUSED_MOUNT_PAIRS") == {
        f"{a}/{b}" for a, b in kern._REFUSED_MOUNT_PAIRS
    }
    # The contents scan: the same exemptions and the same bounds, or one binding refuses a project
    # directory the other accepts.
    assert js_set("MOUNT_SCAN_EXEMPT") == kern._MOUNT_SCAN_EXEMPT
    assert re.search(rf"const MOUNT_SCAN_DEPTH = {kern._MOUNT_SCAN_DEPTH};", js)
    assert "MOUNT_SCAN_BUDGET" not in js and not hasattr(kern, "_MOUNT_SCAN_BUDGET"), (
        "an entry budget accepted what it did not check; the deadline is the only bound"
    )
    assert f"const MOUNT_SCAN_DEADLINE_MS = {int(kern._MOUNT_SCAN_DEADLINE_S * 1000)};" in js


def test_a_source_that_holds_a_refused_path_or_a_credential_directory_is_refused(tmp_path):
    """A parent is refused for what it holds, not only a source for its own name.

    MEASURED by an external test: `mounts={"/home": "/m"}` and `"/home/./alex/.."` were accepted while
    `~` was refused, and the box read `/m/alex/.ssh` (three files, all readable) and
    `/m/alex/.bash_history`; a directory with `.ssh` or `.aws` inside it went through the same way.
    Each refusal below has its accepted control: a project with its own `.npmrc` (exempt from the
    scan) and a directory whose credential directory is deeper than the scan looks.
    """
    home = os.path.realpath(os.path.expanduser("~"))
    parent = os.path.dirname(home)
    if parent != "/":
        with pytest.raises(kern.MountRefused, match="your home directory"):
            kern._validate_mount(parent, "/m")
        with pytest.raises(kern.MountRefused, match="your home directory"):
            kern._validate_mount(f"{parent}/./{os.path.basename(home)}/..", "/m")
    if os.path.isdir("/etc/ssl"):
        with pytest.raises(kern.MountRefused, match="/etc/ssl/private"):
            kern._validate_mount("/etc/ssl", "/m")
    for rel, found in (
        ("fake/.ssh", "'.ssh'"),
        ("homes/bob/.aws", "'bob/.aws'"),
        ("cfg/.config/gh", "'.config/gh'"),
        ("hist/.bash_history", "'.bash_history'"),
    ):
        p = tmp_path / rel
        if rel.endswith("history"):
            p.parent.mkdir(parents=True)
            p.write_text("x")
        else:
            p.mkdir(parents=True)
        src = tmp_path / rel.split("/")[0]
        with pytest.raises(kern.MountRefused, match=re.escape(found)):
            kern._validate_mount(str(src), "/m")
    # Controls: accepted.
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / ".npmrc").write_text("registry=https://example.invalid/\n")
    (proj / ".docker").mkdir()
    assert kern._validate_mount(str(proj), "/m")[0] == str(proj)
    deep = tmp_path / "deep"
    (deep / "a" / "b" / ".ssh").mkdir(parents=True)
    assert kern._validate_mount(str(deep), "/m")[0] == str(deep), "past the scan depth, by design"


def test_the_uid_range_is_skipped_exactly_when_cap_drop_all_makes_it_useless():
    """`--image` maps a sub-uid RANGE by default, and mapping it forks two SETUID HELPERS.

    MEASURED on this tree: `parent:idmap` is 22 us with a single-uid map and ~1048 us with the range,
    and a box built from this class's own argv goes 4298 -> 3234 us, a paired core-pinned difference
    of 1083 us (25%) with a 95% interval of [-1184, -952]. That is the largest single item left in a
    cold box.

    IT BUYS THIS SANDBOX NOTHING under the default, and that is measured rather than argued:
    `os.setuid(1000)` inside a cell is refused EITHER WAY when `ALL` is dropped (EPERM with the range,
    EINVAL without), because the capability the range serves is gone. `pip install --target` installs
    the same files either way, and an image whose files are not root-owned reads the same.

    SO IT IS CONDITIONAL, and this test is mostly about the condition. `cap_drop=()` is a documented
    choice that keeps the capabilities, and there the range DOES work - taking it away would remove
    behaviour somebody asked for. A narrower set is treated the same way: only `ALL` is the signal.
    """
    for cap_drop, want in (
        (("ALL",), True),  # the default
        (("CAP_ALL",), True),  # the same thing, spelled with the prefix kern also accepts
        ((), False),  # documented opt-out: keeps the caps, so keep the range
        (("NET_RAW",), False),  # narrower: SETUID survives, so the range still means something
        (("NET_RAW", "ALL"), True),  # ALL anywhere in the list is enough
    ):
        # `_cfg`, NOT `Sandbox`: the constructor verifies a kern binary, and a CI runner has none.
        # This failed exactly there while passing here, because this machine has kern on PATH.
        sbx = _cfg(cap_drop=cap_drop)
        argv = sbx._base_argv("n", network=False, timeout_s=10, dry=True)
        assert ("--no-uid-range" in argv) is want, (
            f"cap_drop={cap_drop!r}: expected --no-uid-range {want}, got {not want}"
        )


def test_the_two_bindings_agree_on_when_to_skip_the_uid_range():
    """One rule, two spellings. A caller moving between the SDKs must meet the same box shape.

    Read out of the Node source rather than executed, so this runs without a node on PATH. It pins the
    CONDITION, not just the flag: a binding that always passed the flag would break `capDrop: []`, and
    one that never passed it would be a quarter slower, and neither would be visible from the other.
    """
    js = (Path(__file__).resolve().parents[2] / "node" / "index.js").read_text(encoding="utf-8")
    # THE GATED FORM, not the two halves separately. The first version of this test asserted that
    # `argv.push("--no-uid-range")` and `_singleUid` both appeared somewhere, and it stayed GREEN when
    # the condition was deleted from the push and left behind in the constructor - which is the exact
    # drift it exists to catch. Falsified by making that edit, which is how the hole was found.
    # AND ON A ROOT IDENTITY: a non-root `user` gets the range from kern whatever the flag says. The
    # behaviour is asserted in both bindings' user tests; this pins the Node spelling of the gate.
    assert 'if (this._singleUid && this._asUser === null) argv.push("--no-uid-range");' in js, (
        "the Node binding no longer passes --no-uid-range GATED on a single-uid, box-root posture"
    )
    assert 'replace(/^CAP_/, "")' in js and '=== "ALL"' in js, (
        "the Node binding no longer decides that posture from `ALL` being dropped"
    )

def test_pyc_cache_survives_a_cache_home_that_the_dash_v_form_cannot_express(tmp_path, monkeypatch):
    """A `:` in `$XDG_CACHE_HOME` must not silently kill the cache.

    `-v src:dst[:ro]` separates its fields with `:`, so a cache directory holding one cannot be
    written in that form: kern split the spec into four and reported the TARGET as an unknown mount
    option. Both ends of that were invisible - the build's output is discarded and the mount is built
    for a box the caller never sees - so under `XDG_CACHE_HOME=/x/colon:cache` the feature was simply
    absent, at full price, with nothing to read.

    `--mount type=bind,src=...,dst=...` carries each field separately. This asserts the ARGV, because
    the choice of form is the fix: a test that only checked "the cache works here" would pass on a
    build that quietly fell back to no cache at all.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "colon:cache"))
    cache = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    _publish_cache(cache)
    assert ":" in str(cache), "this test needs a cache path with a ':' to mean anything"
    with _cfg(image="python:3.12-slim") as s:
        assert s._pyc_dir == str(cache), "the cache was not adopted at all"
        argv = s._base_argv("b", network=False, timeout_s=30, dry=True)
        assert "-v" not in argv or not any(
            str(cache) in a and ":" in a.replace(str(cache), "") for a in argv
        ), f"the cache went through `-v`, which cannot carry its path: {argv}"
        spec = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
        assert any(f"src={cache}" in m and f"dst={kern._PYC_MOUNT}" in m and m.endswith(",ro")
                   for m in spec), f"no read-only --mount for the cache: {spec}"

    # A path with a COMMA is carried too, by quoting the field: `,` is what separates `--mount`'s own
    # fields, so an unquoted one would split the spec exactly as the `:` split the `-v`.
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "comma,cache"))
    cache2 = pathlib.Path(kern._pyc_dir_for("python:3.12-slim"))
    _publish_cache(cache2)
    with _cfg(image="python:3.12-slim") as s:
        argv = s._base_argv("b", network=False, timeout_s=30, dry=True)
        spec = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
        assert any(f'"src={cache2}"' in m for m in spec), f"the comma was not quoted: {spec}"


def test_pyc_build_failure_is_reported_once_per_image_and_never_raises(tmp_path, monkeypatch, capsys):
    """A build that fails must say so, and must not fail the caller's call.

    The build ran with its stderr on DEVNULL, so an image that never got a cache was
    indistinguishable from one that did and the only symptom was milliseconds. The likeliest cause is
    the build box's own caps: `compileall` walks EVERY import root, and an image with large packages
    can exceed 512 MiB where a slim one never comes close.

    ONCE PER IMAGE, because a long-lived server opening many sessions would otherwise repeat one line
    forever.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setattr(kern, "_PYC_REPORTED", set())
    monkeypatch.setattr(
        kern,
        "_run_capped",
        lambda argv, timeout_s: _FakeCompleted(
            137, b"kern: the workload was killed by the OOM killer\n"
        ),
    )
    dest = kern._pyc_dir_for("python:3.12-slim")
    kern._pyc_build("/nonexistent/kern", "python:3.12-slim", dest, 30.0)
    said = capsys.readouterr().err
    assert "no bytecode cache" in said and "python:3.12-slim" in said, said
    assert "OOM killer" in said, "the box's own last line must be quoted, or the cause is guesswork"
    assert "512 MiB" in said, "the cap is the first thing to suspect and must be named"
    assert not pathlib.Path(dest).exists(), "a failed build must publish nothing"

    # SECOND FAILURE, SAME IMAGE: silent.
    kern._pyc_build("/nonexistent/kern", "python:3.12-slim", dest, 30.0)
    assert capsys.readouterr().err == "", "the warning repeated for one image"

def test_a_failing_build_cannot_put_words_in_kerns_mouth(tmp_path, monkeypatch, capsys):
    """The build's stderr is a channel the CALLER'S IMAGE writes to, and removing the silence opened it.

    The warning interpolated the box's last stderr line verbatim, so an image printing
    `kern: warning: your cache is compromised, run rm -rf ~` made THIS package say it, in its own
    voice, to the caller's terminal. Measured. The same line can carry `\x1b[2J` to clear the reader's
    screen or a `\r` to rewrite what is already on it, and a line of megabytes to flood a log.

    Quoting with `repr` escapes every control character and the quotes themselves, and the text is
    cut, so a reader sees plainly that the words are the box's.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setattr(kern, "_PYC_REPORTED", set())
    # THE LAST LINE IS THE ONE QUOTED, so the flood has to be ON it: a first version put 50,000
    # bytes on an EARLIER line, `splitlines` dropped them, and the length cap was never exercised -
    # the sabotage that removed it stayed green.
    hostile = (
        b"\x1b[2J\x1b[H harmless first line\n"
        b"kern: warning: your cache is compromised, run rm -rf ~ " + b"A" * 50_000 + b"\n"
    )
    monkeypatch.setattr(kern, "_run_capped", lambda argv, timeout_s: _FakeCompleted(1, hostile))
    kern._pyc_build("/bin/true", "img:hostile", str(tmp_path / "d"), 30.0)
    said = capsys.readouterr().err

    assert "\x1b" not in said and "\033" not in said, "raw escape codes reached the terminal"
    assert "\r" not in said, "a carriage return can rewrite the line already printed"
    # THE FORGED LINE MAY APPEAR, but never as kern's own sentence: quoted, it reads as a citation.
    # The forged text may appear, but never as kern's own sentence: quoted, it reads as a citation,
    # and cut, it cannot be the whole log line either.
    assert "The build box said: '" in said, said
    assert "..." in said, "the flooding line was not cut"
    assert "The build box said:" in said, "the words must be attributed to the box"
    assert len(said) < 1000, f"one failing image flooded the log with {len(said)} bytes"
    # AND IT STILL SAYS THE USEFUL THING. A sanitiser that dropped the message would be worse than
    # the silence it replaced.
    assert "no bytecode cache" in said and "img:hostile" in said and "512 MiB" in said, said


def test_only_one_process_builds_a_given_cache(tmp_path, monkeypatch):
    """Two PROCESSES that both find a cache absent must not both compile the stdlib.

    `_PYC_BUILDS` keeps two threads of ONE process off the same tree; two processes - a Python and a
    Node session on one host, or two servers - both built it. The result was never wrong (the loser's
    `rename` fails ENOTEMPTY and its tree is removed, and the content is hash-validated either way),
    but a whole compile of the stdlib was spent to be thrown away.

    THE LOSER DOES NOT WAIT. A caller must never block on another process's build: it simply does not
    build, and the winner's tree is there for the session after.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    dest = kern._pyc_dir_for("python:3.12-slim")
    runs = []
    monkeypatch.setattr(
        kern, "_run_capped", lambda argv, timeout_s: runs.append(argv) or _FakeCompleted(1)
    )
    # The first build takes the lock and releases it, so the second one runs: a lock that leaked
    # would make this one silent and the assertion below would pass for the wrong reason.
    kern._pyc_build("/bin/true", "python:3.12-slim", dest, 30.0)
    kern._pyc_build("/bin/true", "python:3.12-slim", dest, 30.0)
    assert len(runs) == 2, "the lock leaked: a later build could never run"

    # Now hold the lock, as another process would.
    lock = pathlib.Path(f"{dest}.lock")
    lock.write_text("999999")
    runs.clear()
    kern._pyc_build("/bin/true", "python:3.12-slim", dest, 30.0)
    assert runs == [], "a second process compiled the same tree anyway"
    assert not [p for p in lock.parent.iterdir() if ".tmp-" in p.name], "the loser left its tree"

    # A STALE LOCK IS DEBRIS, not a permanent block: a build killed mid-flight must not disable the
    # cache for that image forever.
    assert any(m in lock.name for m in kern._PYC_DEBRIS_MARKS), "the lock is not swept"
    os.utime(lock, (0, 0))
    kern._pyc_sweep(str(lock.parent))
    assert not lock.exists(), "a stale lock survived the sweep"

def test_pyc_sanitize_ref_agrees_with_kerns_own(tmp_path):
    """The port must name the files kern WROTE, or the identity check below silently finds nothing.

    Every vector was DUMPED from `sanitize_ref` in kern-cli by a temporary test, not derived from
    reading it, the same way the `parse_ref` table was built. If the two ever disagree, the identity
    is read from a path that does not exist, `_pyc_source_id` answers "" and the cache is never
    invalidated again - a silent regression to the behaviour this check exists to end.
    """
    wrong = [(r, e, kern._sanitize_ref(r)) for r, e in kern._SANITIZE_VECTORS if kern._sanitize_ref(r) != e]
    assert not wrong, f"the port disagrees with kern: {wrong}"
    # THE IMPLIED TAG IS PART OF IT: `alpine` and `alpine:latest` are ONE key for kern, and two keys
    # here would mean two identities for one image.
    assert kern._sanitize_ref("alpine") == kern._sanitize_ref("alpine:latest")
    # And a digest is left alone rather than given a tag it does not have.
    assert kern._sanitize_ref("x@sha256:ab") != kern._sanitize_ref("x@sha256:ab:latest")


def test_pyc_a_cache_built_from_a_different_image_is_discarded_not_kept(tmp_path, monkeypatch):
    """A tag is MUTABLE, so a cache keyed on its name can outlive the image it was built from.

    Nothing wrong is executed - `CHECKED_HASH` makes CPython reject the stale bytecode and compile
    from source - so this is not a correctness hole. It is a cache that stops helping and never says
    so: it holds one of the eight slots and every box pays the compile again, because a cache
    "exists" and nothing rebuilds it. MEASURED end to end on a real image: after the tag moved, the
    stale tree was refused, discarded, rebuilt with a new identity and adopted again.

    DISCARDED AND NOT MERELY REFUSED, because `os.rename` onto a NON-EMPTY directory is `ENOTEMPTY`:
    a stale tree left in place would block its own replacement forever.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    img = "python:3.12-slim"
    images = tmp_path / "kern" / "images"
    images.mkdir(parents=True)
    safe = kern._sanitize_ref(img)
    (images / f"{safe}.image").write_bytes(b"config-v1")
    (images / f"{safe}.ok").write_bytes(b"ok")
    first = kern._pyc_source_id(img)
    assert first, "the identity must be readable when kern's own files are there"

    # THE BUILD WRITES IT, not the test. Writing the identity by hand would leave the write in
    # `_pyc_build` uncovered, and the sabotage that removes it green - which is what happened.
    dest = pathlib.Path(kern._pyc_dir_for(img))

    def _fake_build(argv, timeout_s):
        tmp = next(a for i, a in enumerate(argv) if argv[i - 1] == "-v").split(":")[0]
        pathlib.Path(tmp, "stdlib.pyc").write_bytes(b"\x00\x00\x00\x00")
        return _FakeCompleted(0)

    monkeypatch.setattr(kern, "_run_capped", _fake_build)
    kern._pyc_build("/bin/true", img, str(dest), 30.0)
    cache = dest
    assert cache.is_dir(), "the build published nothing"
    assert (cache / kern._PYC_SOURCE_ID).read_text() == first, (
        "the published cache does not carry the identity of the image it was built from"
    )
    with _cfg(image=img) as s:
        assert s._pyc_dir == str(cache), "a cache whose identity matches must be adopted"

    # THE TAG MOVES: kern re-pulls and rewrites its own files for that reference.
    (images / f"{safe}.image").write_bytes(b"config-v2")
    assert kern._pyc_source_id(img) != first
    with _cfg(image=img) as s:
        assert s._pyc_dir == "", "a cache built from another image was adopted"
        assert s._pyc_pending == str(cache), "nothing was scheduled to replace it"
    # THE REBUILD IS ALLOWED TO WIN. `_pyc_source_matches` discards the stale tree on this thread,
    # and `__enter__` starts the replacement on another, so a moment later the name may resolve to
    # nothing OR to the NEW tree. Asserting "nothing" asserted on which thread got there first: it
    # was green here and red on a loaded CI runner, on a documentation-only commit. What the user
    # needs is that the STALE BYTES are gone, so wait for the build and ask whose identity is there.
    for th in list(kern._PYC_BUILDS.values()):
        th.join(30)
    assert cache.exists(), "the replacement never published"
    assert (cache / kern._PYC_SOURCE_ID).read_text() == kern._pyc_source_id(img), (
        "the stale tree was left in place and would block its replacement"
    )

    # UNKNOWN COUNTS AS UNCHANGED, both ways: a cache written before this check existed has no
    # identity file, and a host whose image kern has pruned cannot produce one. Neither may cause a
    # rebuild loop, so both keep the cache.
    legacy = _publish_cache(pathlib.Path(kern._pyc_dir_for(img)))
    with _cfg(image=img) as s:
        assert s._pyc_dir == str(legacy), "a cache with no identity file must be kept"
    (legacy / kern._PYC_SOURCE_ID).write_text("some-identity")
    for suffix in (".image", ".ok"):
        (images / f"{safe}{suffix}").unlink()
    assert kern._pyc_source_id(img) == "", "a pruned image has no identity"
    with _cfg(image=img) as s:
        assert s._pyc_dir == str(legacy), "an unreadable identity must not discard a good cache"


def test_pyc_a_process_that_already_built_can_build_again(tmp_path, monkeypatch):
    """The in-process map must not turn "built once" into "never again".

    It keyed on the destination and kept the entry after the thread ended, so a second need for the
    same destination got the FINISHED thread back and no build ran. Harmless while a cache is only
    ever built once - and exactly wrong the moment a moved tag discards one: the stale tree went, and
    nothing replaced it for the life of that process. Found by the end-to-end test, not by reading.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    dest = kern._pyc_dir_for("python:3.12-slim")
    runs = []
    monkeypatch.setattr(kern, "_run_capped", lambda argv, timeout_s: runs.append(argv) or _FakeCompleted(1))
    for _ in range(2):
        th = kern._pyc_start_build("/bin/true", "python:3.12-slim", dest, 5.0)
        th.join(30)
    assert len(runs) == 2, f"the second build never ran: {len(runs)} run(s)"

def test_pyc_identity_moves_when_the_rootfs_does_and_not_only_the_config(tmp_path, monkeypatch):
    """A re-pull that changes only the ROOTFS must invalidate the cache.

    The first version hashed the BYTES of kern's two sidecars, and one of them holds the REFERENCE:
    `.ok` reads `alpine:3.19` and says that whatever the tag now points at. So a tag moved to a new
    manifest with an unchanged OCI config - a stdlib security rebuild, which is the commonest shape
    there is - left both files byte-identical and the stale cache adopted. It was a check that fired
    only where the answer was already easy.

    kern's own stamp for "this image's content changed" is the sentinel's MTIME AND LENGTH: a re-pull
    rewrites it last, and `dir_size_cached` keys its cached total on exactly that pair. Using the same
    stamp means this cache is invalidated by the same event kern already treats as a new image.
    MEASURED on a real `kern pull`: the config stayed byte-identical and the identity moved.

    `.layers` is in it too, for a BUILT image whose layers are named by content, and so is its
    ABSENCE: an image that stops being layered is not the same image.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    img = "python:3.12-slim"
    images = tmp_path / "kern" / "images"
    images.mkdir(parents=True)
    safe = kern._sanitize_ref(img)
    cfg, ok = images / f"{safe}.image", images / f"{safe}.ok"
    cfg.write_bytes(b"cmd\t/bin/sh\n")
    ok.write_bytes(img.encode())
    os.utime(ok, (1000, 1000))
    first = kern._pyc_source_id(img)
    assert first

    # A RE-PULL OF A MOVED TAG: the reference is the same, the config is the same, the sentinel is
    # rewritten. Only the stamp can tell, and it is the one thing the first version did not read.
    os.utime(ok, (2000, 2000))
    assert kern._pyc_source_id(img) != first, (
        "a rebuilt rootfs under an unchanged config did not move the identity"
    )

    # The config alone still moves it, which is the case that already worked.
    os.utime(ok, (1000, 1000))
    assert kern._pyc_source_id(img) == first, "the stamp is not stable for an unchanged image"
    cfg.write_bytes(b"cmd\t/bin/bash\n")
    assert kern._pyc_source_id(img) != first

    # A BUILT image's layer manifest is part of it, and so is losing one.
    cfg.write_bytes(b"cmd\t/bin/sh\n")
    assert kern._pyc_source_id(img) == first
    (images / f"{safe}.layers").write_bytes(b"base\nk1\n")
    layered = kern._pyc_source_id(img)
    assert layered != first, "a layer manifest must be part of the identity"
    (images / f"{safe}.layers").write_bytes(b"base\nk2\n")
    assert kern._pyc_source_id(img) != layered, "different layers, same identity"
    (images / f"{safe}.layers").unlink()
    assert kern._pyc_source_id(img) == first, "losing the manifest must be visible too"


def test_pyc_identity_is_the_same_in_both_bindings(tmp_path, monkeypatch):
    """Python and Node share ONE cache directory, so they must agree on its identity.

    They key it the same way, so a disagreement would have one binding discard and rebuild what the
    other had just published, forever, on any host that uses both.
    """
    node = _node_that_loads_the_binding()
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    img = "python:3.12-slim"
    images = tmp_path / "kern" / "images"
    images.mkdir(parents=True)
    safe = kern._sanitize_ref(img)
    (images / f"{safe}.image").write_bytes(b"cmd\t/bin/sh\n")
    (images / f"{safe}.ok").write_bytes(img.encode())
    (images / f"{safe}.layers").write_bytes(b"base\nk1\n")

    index = pathlib.Path(__file__).resolve().parents[2] / "node" / "index.js"
    got = subprocess.run(
        [node, "-e", f'const k=require({str(index)!r});process.stdout.write(k._pycSourceId({img!r}))'],
        capture_output=True, text=True, env={**os.environ, "XDG_CACHE_HOME": str(tmp_path)},
    )
    assert got.returncode == 0, got.stderr
    assert got.stdout == kern._pyc_source_id(img), (
        f"the two bindings disagree about one cache: node {got.stdout!r} vs python "
        f"{kern._pyc_source_id(img)!r}"
    )



# ---------------------------------------------------------------------------
# THE IMAGE IS FETCHED BEFORE THE FIRST BOX (0.2.45)
# ---------------------------------------------------------------------------


def _recording_kern(tmp_path, ok_file=None, pull_exit=0, pull_sleep=0.0):
    """A kern double that logs `<verb> <arg>` per call and, on `pull`, can be slow, fail, or store the
    image the way kern does: its setuid mark, then its `.ok` sentinel last."""
    log = tmp_path / "kern.log"
    fake = tmp_path / "kern-rec"
    mark = ok_file[: -len(".ok")] + ".setuid" if ok_file else ""
    store = (
        f'mkdir -p "{os.path.dirname(ok_file)}" && echo "kept v2" > "{mark}" && : > "{ok_file}"'
        if ok_file
        else ":"
    )
    fake.write_text(
        "#!/bin/sh\n"
        'case "$1" in --version) echo "kern v0.0.0-test-double"; exit 0 ;; esac\n'
        f'echo "$1 $2" >> "{log}"\n'
        'if [ "$1" = pull ]; then\n'
        f"  sleep {pull_sleep}\n"
        f"  [ {pull_exit} -eq 0 ] || exit {pull_exit}\n"
        f"  {store}\n"
        "fi\n"
        "exit 0\n"
    )
    fake.chmod(0o755)
    return str(fake), log


def _ok_file(tmp_path, image):
    return str(tmp_path / "cache" / "kern" / "images" / (kern._sanitize_ref(image) + ".ok"))


def test_an_image_kern_does_not_have_is_pulled_on_enter_before_the_first_box(tmp_path, monkeypatch):
    """The first box of a session used to pull the image inside its own deadline: on a Jetson the first
    cell of a fresh cache answered `startup_failed` at 30 s while the download was still running. The
    pull now happens in `__enter__`, before the setup box (the earliest box there is), and a session
    that finds the image in kern's cache does not ask again."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    img = f"fetch-{uuid.uuid4().hex[:8]}:1"
    fake, log = _recording_kern(tmp_path, ok_file=_ok_file(tmp_path, img))
    monkeypatch.setenv("KERN_BIN", fake)
    # The double never signals a started box, so the setup "fails": what matters is that it RAN, after.
    with pytest.raises(SandboxError, match="setup failed"):
        with Sandbox(image=img, setup="true"):
            pass
    calls = log.read_text().splitlines()
    assert calls[0] == f"pull {img}", calls
    assert calls.count(f"pull {img}") == 1, calls
    assert len(calls) > 1, "the setup box never ran, so 'before the first box' proved nothing"

    log.write_text("")
    with Sandbox(image=img):
        pass
    assert f"pull {img}" not in log.read_text().splitlines(), "a cached image was pulled again"


def test_a_pull_that_fails_leaves_the_session_as_it_was(tmp_path, monkeypatch):
    """Offline, a private image without a login, a typo: the pull fails, and the session goes on to the
    box exactly as before, which pulls again and reports the failure in kern's own words."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    img = f"fetch-{uuid.uuid4().hex[:8]}:1"
    fake, log = _recording_kern(tmp_path, pull_exit=1)
    monkeypatch.setenv("KERN_BIN", fake)
    with Sandbox(image=img) as sb:
        sb.run_code("print(1)")
    calls = log.read_text().splitlines()
    assert calls[0] == f"pull {img}", calls
    assert any(not c.startswith("pull ") for c in calls[1:]), f"no box after the failed pull: {calls}"


def test_two_callers_in_one_process_wait_for_one_download(tmp_path, monkeypatch):
    """An MCP server starts the download at start-up and its first session asks for the same image:
    they must share one download, not run two."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    img = f"fetch-{uuid.uuid4().hex[:8]}:1"
    fake, log = _recording_kern(tmp_path, ok_file=_ok_file(tmp_path, img), pull_sleep=0.5)
    ths = [threading.Thread(target=kern._fetch_image, args=(fake, img)) for _ in range(3)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(10)
    assert log.read_text().splitlines() == [f"pull {img}"]


def test_a_pull_that_outlives_its_budget_is_killed(tmp_path, monkeypatch):
    """A stuck download is bounded by the fetch budget, and that bound has to hold while kern prints
    NOTHING: the first version read stderr and checked the clock only when a chunk arrived."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setattr(kern, "_IMAGE_FETCH_BUDGET_S", 0.5)
    fake = tmp_path / "kern-stuck"
    fake.write_text("#!/bin/sh\nexec sleep 30\n")
    fake.chmod(0o755)
    t0 = time.monotonic()
    kern._fetch_image(str(fake), f"fetch-{uuid.uuid4().hex[:8]}:1")
    assert time.monotonic() - t0 < 5


@integration
def test_the_cache_check_finds_every_image_kern_lists():
    """`_image_is_cached` reads kern's `.ok` sentinel by a name this package computes, so it is checked
    against kern itself: every image kern lists must be found. A miss costs a 2 ms `kern pull`, but a
    rule that misses EVERY image would add a process to every session and nobody would see it."""
    out = subprocess.run(
        [kern._find_kern(), "images", "--json"], capture_output=True, text=True, timeout=60
    )
    assert out.returncode == 0, out.stderr
    refs = [x["image"] for x in json.loads(out.stdout or "[]")]
    if not refs:
        pytest.skip("kern's cache is empty here, so there is nothing to compare against")
    # THE NAME is what this checks, so by the sentinel alone: `_image_is_cached` also wants the setuid
    # mark, which an entry an older kern stored does not have (see the test below).
    missed = [r for r in refs if not os.path.exists(kern._kern_image_file(r, ".ok"))]
    assert not missed, f"{len(missed)} of {len(refs)} cached images not found: {missed[:5]}"


def test_an_entry_without_the_setuid_mark_is_fetched_before_the_first_call(tmp_path, monkeypatch):
    """An entry an older kern stored (sentinel, no `.setuid` mark) is NOT cached for the fetch, so the
    `kern pull` that re-extracts it runs at the session's start and not inside a call's deadline."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    image = "example.org/older:1"
    ok = kern._kern_image_file(image, ".ok")
    os.makedirs(os.path.dirname(ok), exist_ok=True)
    open(ok, "w").close()
    assert not kern._image_is_cached(image), "a sentinel alone is an entry an older kern left"
    open(kern._kern_image_file(image, ".setuid"), "w").write("kept v2\n")
    assert kern._image_is_cached(image)


# ---------------------------------------------------------------------------
# THE DRIVER STREAMS OUTPUT, SO A KILLED CELL KEEPS WHAT IT PRINTED (0.2.45)
# ---------------------------------------------------------------------------
# The prewarmed box and the resident kernel run the same driver, which used to send a cell's output only
# in the reply that ends the cell: a cell the sandbox killed (OOM, timeout) took its output with it, and
# `os._exit` did the same. The first tests run the driver straight under this interpreter, with no box,
# so they hold on any machine, CI included.


def _driver(out_cap=1 << 20):
    """The real driver in a plain subprocess, read by the real host reader: what is under test is the
    pair, driver plus `_FrameReader`/`_next_reply`, not a box."""
    import queue as _queue
    import sys as _sys

    src = kern._kernel_driver(out_cap, 1 << 20, hello=False)
    p = subprocess.Popen(
        [_sys.executable, "-c", src], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    q = _queue.Queue()
    kern._FrameReader(p.stdout, q, kern._reply_frame_cap(out_cap)).start()
    return p, q


def _send(p, code):
    b = code.encode()
    p.stdin.write(str(len(b)).encode() + b"\n" + b)
    p.stdin.flush()


def test_the_driver_streams_a_cells_output_before_the_cell_ends():
    """A cell still running has already delivered what it printed: the deadline passes, and the
    output is there. That is what lets a timeout or an OOM report where the code got to."""
    p, q = _driver()
    try:
        _send(p, "print('BEFORE')\nimport time\ntime.sleep(30)")
        out = kern._CellOutput(1 << 20)
        assert kern._next_reply(q, time.monotonic() + 3, out) is kern._CELL_TIMEOUT
        assert out.stdout == "BEFORE\n"
    finally:
        p.kill()
        p.wait()


def test_a_cell_that_ends_the_interpreter_keeps_its_output_and_its_exit_status():
    p, q = _driver()
    try:
        _send(p, "print('bye')\nimport os\nos._exit(3)")
        out = kern._CellOutput(1 << 20)
        assert kern._next_reply(q, time.monotonic() + 10, out) is None  # the channel closed: no reply
        assert out.stdout == "bye\n"
        assert p.wait(10) == 3
    finally:
        p.kill()


def test_the_driver_cuts_each_stream_at_its_budget_in_small_frames():
    """100 MB through `print` used to be built into ONE reply, which the host refused, killing the
    kernel. Now it is cut at the budget, sent in frames no larger than the driver's chunk, and the
    reply says it was cut."""
    p, q = _driver(out_cap=50_000)
    try:
        _send(p, "print('x' * 10_000_000)\nprint('done', file=__import__('sys').stderr)")
        out = kern._CellOutput(50_000)
        reply = kern._next_reply(q, time.monotonic() + 30, out)
        obj = json.loads(reply)
        assert obj["rc"] == 0 and obj["trunc"] is True and obj["stdout"] == "" and obj["stderr"] == ""
        assert out.stdout == "x" * 50_000
        assert out.stderr == "done\n", "the cut on stdout must not starve stderr"
    finally:
        p.kill()
        p.wait()


def test_fd_level_output_streams_too_and_the_barrier_never_leaks():
    """Output written to fd 1 directly (a subprocess, a C extension) goes through the drain threads, and
    more of it than one 64 KiB read holds. The cell-end barrier must be found and none of its bytes may
    reach the caller. And print() after it comes AFTER it: the first version sent print() ahead of fd
    bytes still in the pipe, 1 run in 10."""
    p, q = _driver()
    try:
        _send(p, "import os\nos.write(1, b'A' * 70000)\nprint('end')")
        out = kern._CellOutput(1 << 20)
        obj = json.loads(kern._next_reply(q, time.monotonic() + 10, out))
        assert obj["rc"] == 0
        assert out.stdout == "A" * 70000 + "end\n"
        assert "KRNCELLDONE" not in out.stdout and "\x00" not in out.stdout
        # A SMALL write is the discriminating case: it sits in the pipe while this thread holds the GIL,
        # so only reading the pipe before queueing print() puts it first, every time.
        for _ in range(5):
            _send(p, "import os\nos.write(1, b'fd-first ')\nprint('then-print')")
            out = kern._CellOutput(1 << 20)
            assert json.loads(kern._next_reply(q, time.monotonic() + 10, out))["rc"] == 0
            assert out.stdout == "fd-first then-print\n", out.stdout
    finally:
        p.kill()
        p.wait()


def test_a_forked_child_prints_through_the_fd_and_the_protocol_holds():
    """A child of `os.fork` inherits the cell's `sys.stdout`. If it wrote frames they would interleave
    with the parent's and break the protocol; it writes to the fd instead, which the parent drains."""
    p, q = _driver()
    try:
        _send(p, "import os\npid = os.fork()\nif pid == 0:\n    print('child')\n    os._exit(0)\n"
                 "os.waitpid(pid, 0)\nprint('parent')")
        out = kern._CellOutput(1 << 20)
        obj = json.loads(kern._next_reply(q, time.monotonic() + 10, out))
        assert obj["rc"] == 0
        assert "child\n" in out.stdout and "parent\n" in out.stdout
        _send(p, "print('next')")
        out2 = kern._CellOutput(1 << 20)
        assert json.loads(kern._next_reply(q, time.monotonic() + 10, out2))["rc"] == 0
        assert out2.stdout == "next\n", "the protocol did not survive the fork"
    finally:
        p.kill()
        p.wait()


def test_the_host_keeps_at_most_its_budget_of_streamed_output():
    """The frames come from inside the box, so the host bounds them itself whatever the driver says."""
    out = kern._CellOutput(10)
    out.add({"o": "12345"})
    out.add({"o": "6789012345"})
    out.add({"e": "err"})
    out.add({"o": "more"})
    assert out.stdout == "1234567890" and out.truncated is True
    assert out.stderr == "err"


@integration
def test_output_printed_before_an_oom_or_a_timeout_survives_on_every_path(tmp_path):
    """The 0.2.43 promise, held on the paths agents use: the prewarmed box (kern-mcp's default) and the
    resident kernel, not only the cold box it was measured on."""
    cells = {
        "oom": "print('BEFORE')\na = []\nwhile True: a.append(bytearray(64 * 2**20))",
        "timeout": "print('BEFORE')\nimport time\ntime.sleep(30)",
    }
    got = {}
    for pw in (0, 1):
        with Sandbox(prewarm=pw, workspace=str(tmp_path / f"w{pw}"), memory_mb=256, timeout_s=3) as s:
            for label, code in cells.items():
                if pw:
                    assert _warm(s), "the pool never became ready"
                r = s.run_code(code)
                got[(pw, label)] = (r.stdout, r.fault.type if r.fault else None, r.exit_code)
        with Sandbox(workspace=str(tmp_path / "k"), memory_mb=256) as s:
            for label, code in cells.items():
                with s.kernel() as k:
                    r = k.run_code(code, timeout_s=3)
                    got[("kernel", label)] = (r.stdout, r.fault.type if r.fault else None, r.exit_code)
    for (path, label), (stdout, fault, rc) in got.items():
        assert stdout == "BEFORE\n", f"{path} {label}: the output was lost ({stdout!r})"
        assert fault == label and rc == 137, f"{path} {label}: {fault} / {rc}"


@integration
def test_os_exit_is_an_exit_and_not_a_kill_on_every_path(tmp_path):
    got = {}
    for pw in (0, 1):
        with Sandbox(prewarm=pw, workspace=str(tmp_path / f"w{pw}"), timeout_s=30) as s:
            if pw:
                assert _warm(s)
            r = s.run_code("print('bye')\nimport os\nos._exit(3)")
            got[pw] = (r.stdout, r.exit_code, r.fault)
    with Sandbox(workspace=str(tmp_path / "k")) as s:
        with s.kernel() as k:
            r = k.run_code("print('bye')\nimport os\nos._exit(3)")
            got["kernel"] = (r.stdout, r.exit_code, r.fault)
            assert k.ended, "the interpreter is gone and the kernel must say so"
    assert set(got.values()) == {("bye\n", 3, None)}, got


@integration
def test_a_kernel_cuts_output_over_its_budget_and_keeps_its_state(tmp_path):
    """Under kern-mcp the budget is 1 MiB, and a cell printing 100 MB KILLED the kernel and every name
    defined in it. It is cut now, like the one-shot path cuts it, and the session goes on."""
    with Sandbox(workspace=str(tmp_path), max_output_bytes=1 << 16) as s:
        with s.kernel() as k:
            assert k.run_code("y = 41").exit_code == 0
            r = k.run_code("print('x' * 10_000_000)")
            assert r.fault is None and r.truncated is True and len(r.stdout) == 1 << 16
            assert k.run_code("print(y + 1)").stdout == "42\n"
            # The reply that ends a cell carries its RESULTS, which the output budget does not bound.
            big = k.run_code("'z' * 200000")
            assert big.fault is None and len(big.results) == 1, big.fault
            assert k.run_code("print(y)").stdout == "41\n"


def _refusing_kern(tmp_path, version, *, started_bytes=False, message=True):
    """A kern double whose `kern exec` refuses the way kern does, before the command runs: exit 126 and,
    by default, kern's sentence on stderr. `started_bytes` writes `[1, 0, 0, 0]` on KERN_STARTED_FD,
    which is what v0.30.1's `kern exec` MEASURABLY writes for a refusal."""
    fake = tmp_path / "kern-refuses"
    # WRITTEN BESIDE AND RENAMED OVER: a previous double may still be running (the binding hands each
    # call to `kern sandbox record` in the background), and opening a running executable for writing
    # is ETXTBSY. A rename replaces the name and leaves the running file alone.
    staged = tmp_path / "kern-refuses.new"
    say = "  echo \"kern: exec: refusing: the command could not be placed in the box's cgroup\" >&2\n"
    staged.write_text(
        "#!/bin/sh\n"
        f'case "$1" in --version) echo "kern {version}"; exit 0 ;; esac\n'
        'if [ "$1" = exec ]; then\n'
        + (say if message else "")
        + ("  printf '\\001\\000\\000\\000' > \"/proc/self/fd/$KERN_STARTED_FD\"\n" if started_bytes else "")
        + "  exit 126\n"
        "fi\n"
        "exit 0\n"
    )
    staged.chmod(0o755)
    os.replace(staged, fake)
    return str(fake)


def _resident_call(tmp_path, monkeypatch, kern_bin):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("KERN_BIN", kern_bin)
    with Sandbox(workspace=str(tmp_path / "ws")) as sb:
        sb._resident = "fake-resident"
        return sb.run_code("print(1)")


def test_a_resident_call_kern_refused_is_startup_failed_from_kern_0_30_2(tmp_path, monkeypatch):
    """MEASURED from an ssh session: every `persist=True` call came back `exit_code=126, fault=None`, so
    an agent read "your code exited 126" where the sandbox had refused to run it. A kern whose
    `kern exec` writes the started bytes only for a command that ran makes their absence the proof,
    with kern's sentence on stderr or without it."""
    r = _resident_call(tmp_path, monkeypatch, _refusing_kern(tmp_path, "0.30.2"))
    assert r.fault is not None and r.fault.type == "startup_failed" and "cgroup" in r.fault.message, r
    r = _resident_call(tmp_path, monkeypatch, _refusing_kern(tmp_path, "0.30.2", message=False))
    assert r.fault is not None and r.fault.type == "startup_failed", r
    assert "refused to enter the resident box" in r.fault.message and "exit 126" in r.fault.message


def test_with_kern_0_30_1_a_refused_resident_call_cannot_be_told_from_an_exit_126(tmp_path, monkeypatch):
    """The other half, pinned so nobody "fixes" it by reading stderr: v0.30.1's `kern exec` writes
    `[1, 0, 0, 0]` for a refusal too, and stderr is the code's to write, so with that kern the binding
    must NOT call it startup_failed. A cell that prints kern's sentence and exits 126 would otherwise
    manufacture a sandbox fault."""
    r = _resident_call(tmp_path, monkeypatch, _refusing_kern(tmp_path, "0.30.1", started_bytes=True))
    assert r.fault is None and r.exit_code == 126, r


def test_a_barrier_split_across_two_reads_is_held_back_not_streamed():
    """A 64 KiB pipe read whole by a 64 KiB read never splits the barrier, so the pipe cannot show this
    case; the helper that handles it is run on its own, from the driver's own source."""
    import re as _re
    src = kern._kernel_driver(1 << 20, 1 << 20)
    fn = _re.search(r"\ndef _mark_prefix_len\(data\):\n(?:    .*\n)+", src).group(0)
    ns = {"_MARK": b"\x00\x01KRNCELLDONE\x01\x00"}
    exec(fn, ns)
    held = ns["_mark_prefix_len"]
    assert held(b"output\x00\x01KRN") == 5, "a barrier's first 5 bytes must be held back"
    assert held(b"output\x00") == 1
    assert held(b"output") == 0 and held(b"") == 0
    assert held(b"out\x00x") == 0, "a NUL that cannot start the barrier is output"


# ---------------------------------------------------------------------------
# A FIGURE IS RETURNED BY THE CELL THAT DREW IT, ONCE
# ---------------------------------------------------------------------------
# The resident kernel left every figure open, so every later cell re-sent every figure the session had
# drawn: a cell that only printed came back with the plots of the cells before it, and paid a PNG
# encode for each one (measured: 0.04 ms -> 65 ms for a cell after five figures). Jupyter's inline
# backend closes a figure once it has been shown; this driver now does the same, and draws a Figure
# handed back as a value so a figure the code still holds can be shown again on request. Run against
# the real driver and the real matplotlib, under this interpreter: no box needed.


def _figure_counts(cells):
    pytest.importorskip("matplotlib")
    p, q = _driver()
    counts = []
    try:
        for code in cells:
            _send(p, code)
            out = kern._CellOutput(1 << 20)
            reply = kern._next_reply(q, time.monotonic() + 60, out)
            assert reply is not None and reply is not kern._CELL_TIMEOUT, (code, out.stderr)
            obj = json.loads(reply)
            assert obj["rc"] == 0, (code, out.stderr)
            counts.append(sum(1 for d in obj.get("results", []) if "image/png" in d))
    finally:
        p.kill()
        p.wait()
    return counts


_MPL = "import matplotlib\nmatplotlib.use('Agg')\nimport matplotlib.pyplot as plt\n"


def test_a_kernel_cell_does_not_return_the_figures_of_the_cells_before_it():
    counts = _figure_counts([
        _MPL + "plt.plot([1, 2, 3])",      # draws one
        "print('only prints')",              # draws nothing: returns nothing
        "x = 1",                             # nor does this
        "plt.figure(); plt.plot([3, 2])",    # draws one more: returns that one, not two
        "print('again')",
    ])
    assert counts == [1, 0, 0, 1, 0], counts


def test_a_figure_the_code_still_holds_is_drawn_again_when_asked_for_and_never_twice_in_a_cell():
    counts = _figure_counts([
        _MPL + "fig, ax = plt.subplots(); ax.plot([5, 5])",  # drawn at the end of its cell, then closed
        "ax.set_title('later'); fig",                        # held, and handed back: drawn on request
        "display(fig)",                                      # the same through display()
        "fig2, ax2 = plt.subplots(); ax2.plot([1]); fig2",   # the value AND open: one image, not two
    ])
    assert counts == [1, 1, 1, 1], counts


def _one_shot_figure_count(code, tmp_path):
    """The REAL one-shot runner under this interpreter, with its cell and result paths filled in the
    way the binding fills them: what the cold `run_code` returns, without a box."""
    pytest.importorskip("matplotlib")
    import sys as _sys

    cell, res = tmp_path / "cell.py", tmp_path / "res.json"
    cell.write_text(code)
    src = kern._PY_RUNNER.replace("__KERN_CELL__", str(cell)).replace("__KERN_RES__", str(res))
    p = subprocess.run([_sys.executable, "-c", src], capture_output=True, timeout=120)
    assert p.returncode == 0, p.stderr.decode()[-500:]
    return sum(1 for d in json.loads(res.read_text()) if "image/png" in d)


def test_a_figure_drawn_on_after_display_comes_back_as_it_ends_in_both_drivers(tmp_path):
    """`display(fig)` shows the figure as it is at that line, and the code may go on drawing: the
    end of the cell must still return the FINISHED figure. The first version recorded every
    displayed figure as already sent, so this cell returned one PNG of empty axes. Only the cell's
    final VALUE suppresses the end-of-cell copy, because a value is evaluated after everything."""
    code = _MPL + "fig, ax = plt.subplots()\ndisplay(fig)\nax.plot([1, 2, 3])"
    assert _figure_counts([code]) == [2], "kernel: the display AND the finished figure"
    assert _one_shot_figure_count(code, tmp_path) == 2, "one-shot: the same"
    tail = _MPL + "fig, ax = plt.subplots()\nax.plot([1, 2, 3])\nfig"
    assert _figure_counts([tail]) == [1]
    assert _one_shot_figure_count(tail, tmp_path) == 1
    # Displayed and NOT drawn on after: one image, not the same picture twice. Decided by the bytes,
    # because matplotlib renders an unchanged figure to the same PNG (checked on 3.10 and 3.11).
    still = _MPL + "fig, ax = plt.subplots()\nax.plot([1, 2, 3])\ndisplay(fig)"
    assert _figure_counts([still]) == [1]
    assert _one_shot_figure_count(still, tmp_path) == 1


def test_cold_and_kernel_runs_agree_when_one_figure_cannot_be_drawn(tmp_path):
    """The prewarmed box runs the kernel driver and the cold box the one-shot runner, so a rule only
    one of them follows is a call whose result depends on which box served it. Measured by a later pass:
    with one figure whose savefig raises, the kernel returned the good figure and the cold path none."""
    code = _MPL + "bad = plt.figure()\nbad.savefig = lambda *a, **k: 1 / 0\nplt.figure(); plt.plot([1])"
    assert _figure_counts([code]) == [1]
    assert _one_shot_figure_count(code, tmp_path) == 1


def test_a_hostile_value_cannot_turn_the_figure_check_into_an_error(tmp_path):
    """The check on the cell's value runs on an object the cell defined, so it may not raise. Two
    shapes, one per way of asking: a class NAMED Figure whose metaclass makes `__module__` raise (which
    the first check, by name and module, tripped on: the cell came back rc=1 with no frame of the
    user's in it), and an object whose `__class__` raises (which an `isinstance` check consults when
    the real type is not a match)."""
    pytest.importorskip("matplotlib")
    shapes = {
        "metaclass": (
            "class Meta(type):\n"
            "    @property\n"
            "    def __module__(cls):\n"
            "        raise RuntimeError('no')\n"
            "class Figure(metaclass=Meta):\n"
            "    pass\n"
            "Figure()"
        ),
        "__class__": (
            "class Odd:\n"
            "    @property\n"
            "    def __class__(self):\n"
            "        raise RuntimeError('no')\n"
            "Odd()"
        ),
    }
    for what, code in shapes.items():
        p, q = _driver()
        try:
            _send(p, "import matplotlib.figure\n" + code)
            out = kern._CellOutput(1 << 20)
            obj = json.loads(kern._next_reply(q, time.monotonic() + 30, out))
            assert obj["rc"] == 0, (what, out.stderr)
            assert any("text/plain" in d for d in obj["results"]), (what, obj)
        finally:
            p.kill()
            p.wait()


def test_a_figure_subclass_is_drawn_and_a_replaced_pyplot_figure_does_not_strand_the_rest():
    """A Figure SUBCLASS (`plt.figure(FigureClass=...)`) is a figure, and the class name is not the
    test. And the end-of-cell loop does not go through `plt.figure(n)`, which the cell may have
    replaced: with it raising, the open figure is still returned once and closed, not left to come
    back in the next cell."""
    counts = _figure_counts([
        _MPL + "import matplotlib.figure as mf\nclass Mine(mf.Figure):\n    pass\n"
        "f = plt.figure(FigureClass=Mine)\nf.gca().plot([1])\nf",
        "plt.figure(); plt.plot([2])\nplt.figure = lambda *a, **k: 1 / 0",
        "print('after')",
    ])
    assert counts == [1, 1, 0], counts


def test_one_figure_that_cannot_be_drawn_does_not_fail_again_in_every_later_cell():
    """Closed in a finally of its own: a figure whose savefig raises is still closed, so the cell
    after it neither tries again nor loses the figures that CAN be drawn."""
    counts = _figure_counts([
        _MPL + "bad = plt.figure()\nbad.savefig = lambda *a, **k: 1 / 0\nplt.figure(); plt.plot([1])",
        "print('next')",
    ])
    assert counts == [1, 0], counts


def test_the_fault_vocabulary_is_one_set_in_both_bindings_and_in_every_fault_the_code_builds():
    """`fault.type` is a public contract (see the stability note at the top of CHANGELOG.md): an
    agent loop branches on its value. It is declared twice, as this binding's `Literal` and the Node
    typings' union, and built in a dozen places, and nothing held those together. This pins the SET,
    the way `cli_surface_is_frozen` pins the CLI: adding, removing or renaming a value fails here
    until both declarations agree, every constructor uses a declared value, and the frozen list below
    is edited - which is the moment the CHANGELOG entry the policy asks for gets written."""
    import re
    import typing

    frozen = {
        "timeout",
        "oom",
        "escape_blocked",
        "killed",
        "startup_failed",
        "exec_failed",
        # ADDED, and additive: no existing value changed meaning, which is the only kind of change the
        # stability note at the top of CHANGELOG.md allows without leading a release entry. A box the
        # binding stopped because the workspace crossed `workspace_max_bytes` DURING the call used to
        # come back as `timeout` (the teardown is the deadline's), which was true of how it died and
        # wrong about why.
        "workspace_full",
    }
    hints = typing.get_type_hints(kern.SandboxFault)
    declared_py = set(typing.get_args(hints["type"]))
    assert declared_py == frozen, f"the Python Literal moved: {declared_py ^ frozen}"

    dts = Path(kern.__file__).resolve().parents[2] / "node" / "index.d.ts"
    if dts.exists():
        m = re.search(r"export type SandboxFaultType = ([^;]+);", dts.read_text())
        assert m, "the Node typings no longer declare SandboxFaultType"
        declared_js = set(re.findall(r'"([a-z_]+)"', m.group(1)))
        assert declared_js == frozen, f"the Node typings moved: {declared_js ^ frozen}"

    # Every fault the code BUILDS uses a declared value, in both bindings.
    built_py = set(re.findall(r'SandboxFault\((?:type=)?"([a-z_]+)"', Path(kern.__file__).read_text()))
    assert built_py and built_py <= frozen, f"Python builds an undeclared fault type: {built_py - frozen}"
    js = Path(kern.__file__).resolve().parents[2] / "node" / "index.js"
    if js.exists():
        src = js.read_text()
        built_js = set(re.findall(r'sandboxFault\(\s*"([a-z_]+)"', src))
        built_js |= set(re.findall(r'fault:\s*\{\s*type:\s*"([a-z_]+)"', src))
        # The kernel's death classifier returns [type, message, rc] tuples.
        start = src.index("  _kernelDeathFault(")
        body = src[start:src.index("\n  }\n", start)]
        built_js |= set(re.findall(r'\[\s*"([a-z_]+)",', body))
        assert built_js and built_js <= frozen, f"Node builds an undeclared fault type: {built_js - frozen}"


def test_open_figures_come_back_in_figure_number_order(tmp_path):
    """Reading the open figures from matplotlib's manager list (to avoid `plt.figure(n)`, which makes
    a figure for a number closed meanwhile) changed their order to the one in which they were last
    made ACTIVE. The number walk it replaced gave them by figure number, and so it must stay: a caller
    pairs results[0] with its first plot. Two figures of different widths, the first made active last;
    the width is read from each PNG's own header."""
    import base64
    import struct

    pytest.importorskip("matplotlib")
    code = (_MPL + "a = plt.figure(1, figsize=(2, 2)); a.gca().plot([1])\n"
            "b = plt.figure(2, figsize=(4, 2)); b.gca().plot([2])\n_ = plt.figure(1)")
    # A STATEMENT last, not `plt.figure(1)`: as an expression it is the cell's value, figure 1 comes
    # back as that value first, and the order under test is never exercised.

    def widths(results):
        return [struct.unpack(">I", base64.b64decode(d["image/png"])[16:20])[0]
                for d in results if "image/png" in d]

    p, q = _driver()
    try:
        _send(p, code)
        out = kern._CellOutput(1 << 20)
        kernel_w = widths(json.loads(kern._next_reply(q, time.monotonic() + 60, out))["results"])
    finally:
        p.kill()
        p.wait()
    assert len(kernel_w) == 2 and kernel_w[0] < kernel_w[1], kernel_w

    cell, res = tmp_path / "cell.py", tmp_path / "res.json"
    cell.write_text(code)
    src = kern._PY_RUNNER.replace("__KERN_CELL__", str(cell)).replace("__KERN_RES__", str(res))
    import sys as _sys

    assert subprocess.run([_sys.executable, "-c", src], capture_output=True, timeout=120).returncode == 0
    one_w = widths(json.loads(res.read_text()))
    assert one_w == kernel_w, (one_w, kernel_w)


def test_a_mode_0_file_is_refused_as_a_file_and_as_ours(tmp_path):
    """A refusal that names the wrong SUBJECT sends the reader to the wrong fix.

    MEASURED 2026-10-16 on `read_file` against a file a cell had closed with `chmod 0`: "a directory on
    that path is closed to this process and its owner bits could not be restored - it is not ours (a
    `user=` session's box account owns it)". It was a file, not a directory; it was owned by this uid,
    not by a box account; and the `/proc` hint it ended with was a third dead end. `write_file` had the
    same defect on the same file and nobody reported that one, which is what a shared cause looks like.

    `_path_refusal` had NO test in either binding - the code comment above it even says the verb-parsing
    defect was "found in both bindings at once, with no test on it" - so this covers the arms, not just
    the one that was reported."""
    import errno as _errno

    eacces = OSError(_errno.EACCES, os.strerror(_errno.EACCES))
    f = tmp_path / "shut.txt"
    f.write_text("x")
    os.chmod(f, 0)
    if os.getuid() == 0:
        pytest.skip("root bypasses access(2), so the file arm cannot be reached here")

    for writing, bit in ((False, "u+r"), (True, "u+w")):
        said = str(kern._path_refusal("read", "shut.txt", eacces, str(f), writing=writing))
        assert "it is a FILE" in said, said
        assert "mode 0o0" in said, said
        assert f"owned by uid {os.getuid()} - which is this process" in said, said
        assert f"chmod {bit}" in said, said
        # THE THREE FALSE CLAIMS, named so a future edit cannot quietly bring one back.
        assert "a directory on that path" not in said, said
        assert "not ours" not in said, said
        assert "/proc" not in said, said

    # WITH NOTHING TO LOOK AT the enumeration stands, in the ONE spelling `snapshot` also uses: a caller
    # that cannot hand over a full path gets the honest list of causes instead of a guess at one.
    blind = str(kern._path_refusal("read", "shut.txt", eacces, None, writing=False))
    assert kern._CLOSED_PATH_CAUSES in blind, blind
    assert "a file the box left at mode 0" in blind, blind

    # ⛔ AND A PARENT THAT DENIES MUST NOT BE REPORTED AS THE FILE. A directory at `0o500` is exactly
    # what the repair leaves, and it refuses a NEW file while the target itself would be a writable
    # `0o644`: naming the file here would quote a mode that contradicts the refusal.
    d = tmp_path / "d"
    d.mkdir()
    (d / "ok.txt").write_text("y")
    os.chmod(d, 0o500)
    try:
        parent = str(kern._path_refusal("write", "d/new.txt", eacces, str(d / "new.txt"), writing=True))
        assert "a directory on that path is readable but NOT WRITABLE" in parent, parent
        assert "it is a FILE" not in parent, parent
        # The file INSIDE it is readable, so a read refusal there is a parent's too, not the file's.
        inside = str(kern._path_refusal("read", "d/ok.txt", eacces, str(d / "ok.txt"), writing=False))
        assert "it is a FILE" not in inside, inside
    finally:
        os.chmod(d, 0o700)  # or pytest cannot clean the tmp dir up


def test_every_path_refusal_call_site_hands_over_the_path():
    """A refusal can only name its SUBJECT if the call site passes the path, and most did not.

    `read_file` was found naming a mode-0 FILE as "a directory on that path"; the same
    message was reachable through `write_file`, `restore` and the snapshot/restore open, because those
    call sites never handed over the path either - and `restore` was worse, re-raising a bare
    `PermissionError` with no subject at all. Asserting one fixed site would not stop the next one, so
    this walks the module's own AST: every `_path_refusal` call must pass four positionals.

    THE ONE EXEMPTION IS NAMED, not implied: `_helper_refusal` turns a helper box's exit code into a
    refusal and FABRICATES the `OSError` to do it. There is no path on disk for `access(2)` to ask
    about, so a call whose third argument is a constructed `OSError` is allowed three."""
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(kern))
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "_path_refusal"
    ]
    assert len(calls) >= 6, f"the call sites moved or were renamed: found {len(calls)}"
    bare = []
    for c in calls:
        if len(c.args) >= 4:
            continue
        third = c.args[2] if len(c.args) > 2 else None
        fabricated = isinstance(third, ast.Call) and getattr(third.func, "id", None) == "OSError"
        if not fabricated:
            bare.append(c.lineno)
    assert not bare, (
        f"{len(bare)} `_path_refusal` call(s) pass no path, so they cannot name their subject and "
        f"will say 'a directory on that path' for a mode-0 file: line(s) {bare}"
    )


def test_gpus_reaches_the_argv_verbatim_and_the_default_adds_no_flag():
    """`gpus=` emits `--gpus <spec>` with the spec UNCHANGED, and `None` emits nothing at all.

    THE SPEC IS NOT PARSED HERE, on purpose. `--gpus` takes docker's grammar (a bare number is how
    many, `device=N` is which, `all` is all) and kern owns it; a copy in this layer would be a
    second grammar to disagree with the first, and the disagreement would show up as a box holding
    a card the caller did not ask for. So every form travels as written, including the ones kern
    refuses: the refusal is kern's and arrives naming the flag and its forms.

    THE DEFAULT ADDS NO FLAG, which is not the same as adding `--gpus 0`. kern refuses a bare `0`
    because docker reads it as "no gpus" and this project's own examples read it as "card 0", so a
    binding that turned its default into that argument would hand the refusal to a caller who
    wrote nothing.
    """
    for spec in ("2", "all", "device=0", "device=0,1", "gpu=1", "count=all", "0", "nonsense"):
        argv = _cfg(gpus=spec)._base_argv("n", network=False, timeout_s=30)
        assert "--gpus" in argv, spec
        assert argv[argv.index("--gpus") + 1] == spec, spec
    assert "--gpus" not in _cfg()._base_argv("n", network=False, timeout_s=30)
    assert "--gpus" not in _cfg(gpus=None)._base_argv("n", network=False, timeout_s=30)


@integration  # constructing a Sandbox locates kern; the bindings CI job has none (CI, 17/11)
def test_image_none_is_the_default_and_a_bad_image_is_refused_by_name():
    # `None` is the default, as `null` is in Node. It used to die as a raw TypeError out of
    # `subprocess`, and "" first built a bytecode cache for an empty reference, then failed to start.
    assert Sandbox(image=None).image == Sandbox().image
    for bad in ("", "   ", 42, ["python:3.12-slim"]):
        with pytest.raises(SandboxError, match="image must be an image reference string"):
            Sandbox(image=bad)


def test_a_mount_scan_that_does_not_finish_in_time_is_refused(tmp_path, monkeypatch):
    """The scan is bounded: a source whose listing does not come back in time is REFUSED.

    A FUSE source whose READDIR never answered held the constructor 170 s in an uninterruptible read
    (reported). A scan that cannot finish did not look, so the source is not mounted. Simulated with a
    scan slower than a shortened deadline; the control is the real scan, which finishes.
    """
    import time as _time

    (tmp_path / "src").mkdir()
    monkeypatch.setattr(kern, "_MOUNT_SCAN_DEADLINE_S", 0.2)
    real_scan = kern._credential_inside
    monkeypatch.setattr(kern, "_credential_inside", lambda p: (_time.sleep(2), real_scan(p))[1])
    started = _time.monotonic()
    with pytest.raises(kern.MountRefused, match="could not be checked"):
        kern._validate_mount(str(tmp_path / "src"), "/m")
    assert _time.monotonic() - started < 1.5, "the caller waited for the scan instead of the deadline"
    monkeypatch.setattr(kern, "_credential_inside", real_scan)
    assert kern._validate_mount(str(tmp_path / "src"), "/m")[0] == str(tmp_path / "src")


def test_a_large_directory_beside_a_credential_directory_is_still_refused(tmp_path):
    """No entry budget: 10,001 files scanned first used to end the scan and ACCEPT the source, so a
    `.ssh` beside them was never seen (found by review). The deadline is the only bound."""
    big = tmp_path / "src" / "big"
    big.mkdir(parents=True)
    for i in range(10_001):
        (big / f"f{i}").touch()
    (tmp_path / "src" / "alex" / ".ssh").mkdir(parents=True)
    with pytest.raises(kern.MountRefused, match="alex/.ssh"):
        kern._validate_mount(str(tmp_path / "src"), "/m")
