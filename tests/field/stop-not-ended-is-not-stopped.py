#!/usr/bin/env python3
"""A light box that could not be ended is not written down as ended: `kern stop` says so, `kern start` does
not run a second one on the same files, and once it can end it is stopped and started as ever.

What cannot be ended is a program that waits for a file of a filesystem which took the request and never
answers (a FUSE one, made here): the kernel waits it out, `SIGKILL` or not.
Usage: KERN=/path/kern stop-not-ended-is-not-stopped.py   (exit 0 = holds, 77 = no FUSE here)"""
import array, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time

K = os.environ["KERN"]
IMAGE = os.environ.get("IMAGE", "busybox:1.36")
NAME = f"ne{os.getpid()}"
INIT, LOOKUP, FORGET, GETATTR, STATFS, BATCH_FORGET = 26, 1, 2, 3, 17, 42
asked = []  # the request that waits


def kern(*a):
    # Not a pipe: a box left running would hold it.
    with tempfile.TemporaryFile("w+") as out:
        rc = subprocess.run([K, *a], stdout=out, stderr=out, stdin=subprocess.DEVNULL, timeout=60).returncode
        out.seek(0)
        return rc, out.read().strip()


def mounted(at):
    """The descriptor of a FUSE filesystem at `at`, or None."""
    tool = shutil.which("fusermount3") or shutil.which("fusermount")
    if not tool:
        return None
    ours, its = socket.socketpair()
    r = subprocess.run([tool, "-o", "fsname=ne,subtype=ne", "--", at], pass_fds=[its.fileno()],
                       env={**os.environ, "_FUSE_COMMFD": str(its.fileno())}, capture_output=True, text=True)
    its.close()
    if r.returncode:
        print(r.stderr.strip())
        return None
    _, extra, _, _ = ours.recvmsg(1, socket.CMSG_SPACE(4))
    return array.array("i", extra[0][2])[0]


def serve(fd):
    """The root, a folder; whoever asks for a name in it gets no answer."""
    while True:
        try:
            req = os.read(fd, 1 << 20)
        except OSError:
            return
        _, op, unique, _ = struct.unpack_from("<IIQQ", req)
        if op in (FORGET, BATCH_FORGET):
            continue
        if op == LOOKUP:
            if req[40:].startswith(b"never\0") and not asked:
                asked.append(unique)
                continue
            body, err = b"", -2
        elif op == INIT:
            major, minor, ahead, _ = struct.unpack_from("<IIII", req, 40)
            body, err = struct.pack("<IIIIHHIIHHI28x", major, min(minor, 31), ahead, 0, 12, 9, 1 << 16, 1, 0, 0, 0), 0
        elif op == GETATTR:
            attr = struct.pack("<QQQQQQIIIIIIIIII", 1, 0, 0, 0, 0, 0, 0, 0, 0, 0o40755, 2, os.getuid(), os.getgid(), 0, 4096, 0)
            body, err = struct.pack("<QII", 60, 0, 0) + attr, 0
        elif op == STATFS:
            body, err = bytes(80), 0
        else:
            body, err = b"", -38
        try:
            os.write(fd, struct.pack("<IiQ", 16 + len(body), err, unique) + body)
        except OSError:
            pass


bad = 0


def check(ok, what):
    global bad
    print(("ok   " if ok else "FAIL ") + what, flush=True)
    bad |= not ok


def of_the_box():
    n = 0
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            n += NAME in open(f"/proc/{p}/cgroup").read() and "\nState:\tZ" not in open(f"/proc/{p}/status").read()
        except OSError:
            pass
    return n


at = tempfile.mkdtemp(prefix="ne-")
fd = None
try:
    fd = mounted(at)
    if fd is None:
        print("SKIP: no FUSE filesystem can be made here")
        sys.exit(77)
    threading.Thread(target=serve, args=(fd,), daemon=True).start()
    rc, said = kern("run", "-d", "--name", NAME, "-v", f"{at}:/f", IMAGE, "sh", "-c", "[ -e /tmp/again ] && exec sleep 4321; touch /tmp/again; exec cat /f/never")
    if rc:
        sys.exit(f"FAIL: run: {said}")
    until = time.monotonic() + 10
    while not asked and time.monotonic() < until:
        time.sleep(0.05)
    if not asked:
        sys.exit("FAIL: the program never asked for the file")
    rc, said = kern("stop", "-t", "0", NAME)
    check(rc != 0 and "did not exit in time" in said, f"stop says it was not seen to end (rc {rc}): {said[:200]}")
    check(of_the_box() == 1, "its program is still there")
    rc, said = kern("start", NAME)
    check(rc != 0 and of_the_box() == 1, f"start does not run a second one (rc {rc}, {of_the_box()} running): {said[:200]}")
    # Answered now: there is no such file.
    os.write(fd, struct.pack("<IiQ", 16, -2, asked[0]))
    until = time.monotonic() + 10
    while of_the_box() and time.monotonic() < until:
        time.sleep(0.05)
    check(of_the_box() == 0, "it ends once it can")
    rc, said = kern("start", NAME)
    check(rc == 0 and of_the_box() >= 1, f"and starts again (rc {rc}): {said[:200]}")
finally:
    if fd is not None:
        subprocess.run([shutil.which("fusermount3") or "fusermount", "-u", "-z", at])
        os.close(fd)
    kern("rm", "-f", NAME)
    os.rmdir(at)
if not bad:
    print("ok: not seen to end, not stopped")
sys.exit(bad)
