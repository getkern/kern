"""``kern_sandbox.browser()``: the argv it hands ``kern browser``, what it returns, and ``close()``.

A fake ``kern`` records every argv and answers as ``kern browser --json`` does, so this runs without a
browser; the real one is exercised in the field (``kern browser`` and the image), not here."""

import json
import os
import stat
import sys

import pytest

import kern_sandbox as k


@pytest.fixture
def fake_kern(tmp_path, monkeypatch):
    log = tmp_path / "argv.jsonl"
    exe = tmp_path / "kern"
    exe.write_text(
        "#!" + sys.executable + "\n"
        "import json, sys\n"
        f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "a = sys.argv[1:]\n"
        "if a == ['--version']: print('kern 0.62.0'); sys.exit(0)\n"
        "if a[:1] == ['browser'] and 'old-kern' in a: sys.stderr.write(\"error: unknown command 'browser'\\n\"); sys.exit(1)\n"
        "if a[:1] == ['browser']:\n"
        "    if 'fail-me' in a: sys.stderr.write('error: no such image\\n'); sys.exit(125)\n"
        "    d = 'http://127.0.0.1:2/vnc.html?password=x' if '--desktop' in a else None\n"
        "    print(json.dumps({'name': a[1], 'cdp': 'http://127.0.0.1:1', "
        "'ws': 'ws://127.0.0.1:1/devtools/browser/id', 'desktop': d, 'ready_ms': 150}))\n"
    )
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("KERN_BIN", str(exe))

    def calls():
        return [json.loads(l) for l in log.read_text().splitlines()] if log.exists() else []

    return calls


def test_the_flags_reach_kern_browser_and_the_answer_comes_back(fake_kern):
    b = k.browser(
        "web",
        url="https://example.com",
        desktop=True,
        memory_mb=512,
        pids_limit=400,
        network=False,
        egress_allow=["example.com"],
        size="800x600",
    )
    argv = [c for c in fake_kern() if c[:1] == ["browser"]][0]
    assert argv[:3] == ["browser", "web", "--json"]
    assert "https://example.com" in argv and "--desktop" in argv
    assert argv[argv.index("--memory") + 1] == "512m"
    assert argv[argv.index("--pids-limit") + 1] == "400"
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--egress-allow") + 1] == "example.com"
    assert argv[argv.index("--size") + 1] == "800x600"
    assert (b.name, b.cdp_url, b.ready_ms) == ("web", "http://127.0.0.1:1", 150)
    assert b.ws_url.startswith("ws://127.0.0.1:1/") and b.desktop_url.startswith("http://127.0.0.1:2/")


def test_close_removes_the_box_once_and_with_closes_it(fake_kern):
    with k.browser("web2") as b:
        assert b.desktop_url is None
    b.close()
    rms = [c for c in fake_kern() if c[:2] == ["browser", "rm"]]
    assert rms == [["browser", "rm", "web2"]]


def test_an_unnamed_browser_gets_a_name_and_a_failure_is_raised(fake_kern):
    b = k.browser()
    assert b.name.startswith("kbrowser-") and len(b.name) == len("kbrowser-") + 12
    with pytest.raises(k.SandboxError, match="exit 125"):
        k.browser("x", image="fail-me")


def test_a_kern_without_the_verb_is_named_with_what_to_do(fake_kern):
    with pytest.raises(k.SandboxError, match="needs kern 0.63.0 or later.*kern 0.62.0.*self-update"):
        k.browser("old-kern")


def test_copy_out_is_kern_cp_from_the_box(fake_kern):
    b = k.browser("web3")
    b.copy_out("/tmp/playwright-artifacts-x/1", "/tmp/out.csv")
    assert ["cp", "web3:/tmp/playwright-artifacts-x/1", "/tmp/out.csv"] in fake_kern()


def test_a_profile_and_a_ca_reach_kern_and_close_stops_first(fake_kern, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    b = k.browser("prof", profile="work", ca=[str(ca)])
    argv = [c for c in fake_kern() if c[:1] == ["browser"]][0]
    assert argv[argv.index("--profile") + 1] == "work"
    assert argv[argv.index("--ca") + 1] == str(ca)
    b.close()
    # One verb: `kern browser rm` stops a browser that writes a profile before removing it.
    assert [c for c in fake_kern() if c[:2] == ["browser", "rm"]] == [["browser", "rm", "prof"]]


def test_a_read_only_profile_and_a_desktop_ttl_reach_kern(fake_kern):
    b = k.browser("ro", profile="work", profile_readonly=True, desktop=True, desktop_ttl_s=1800)
    argv = [c for c in fake_kern() if c[:1] == ["browser"]][0]
    assert "--profile-readonly" in argv
    assert argv[argv.index("--desktop-ttl") + 1] == "1800"
    assert b.desktop_view_url is None and b.desktop_expires is None
    b.close()


def test_on_a_mac_no_pid_is_handed_to_kern_and_a_watcher_here_does_its_job(fake_kern, monkeypatch):
    # On a Mac kern runs in a VM where this process's pid names nothing (MEASURED: refused as "no such
    # process", so every browser() failed there). The SDK watches from this host instead.
    monkeypatch.setattr(k.sys, "platform", "darwin")
    b = k.browser("macweb")
    argv = [c for c in fake_kern() if c[:1] == ["browser"]][0]
    assert "--close-with" not in argv
    assert b._watcher is not None and b._watcher.poll() is None
    b.close()
    assert b._watcher.poll() is not None  # ended by close(), before it could remove a later namesake
    assert [c for c in fake_kern() if c[:2] == ["browser", "rm"]] == [["browser", "rm", "macweb"]]


def test_the_watcher_removes_the_browser_once_its_owner_ends(fake_kern):
    import subprocess

    owner = subprocess.Popen(["sleep", "0.3"])
    w = subprocess.Popen(["/bin/sh", "-c", k._WATCH_SCRIPT, "kern-browser-watch", str(owner.pid),
                          os.environ["KERN_BIN"], "gone"])
    owner.wait()
    assert w.wait(timeout=10) == 0
    assert ["browser", "rm", "gone"] in fake_kern()
    # Not before: nothing was removed while the owner ran (one rm, after it ended).
    assert [c for c in fake_kern() if c[:2] == ["browser", "rm"]] == [["browser", "rm", "gone"]]


def test_off_a_mac_kern_watches_the_pid_itself(fake_kern, monkeypatch):
    monkeypatch.setattr(k.sys, "platform", "linux")
    b = k.browser("linweb")
    argv = [c for c in fake_kern() if c[:1] == ["browser"]][0]
    assert argv[argv.index("--close-with") + 1] == str(os.getpid())
    assert b._watcher is None
    b.close()
