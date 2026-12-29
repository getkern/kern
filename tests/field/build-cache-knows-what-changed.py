#!/usr/bin/env python3
"""A build after one change: the step the change is about is made again, and nothing is when only a date changed.

Each file ends with a RUN that writes a random number: the same number after the second build means that step was taken from the cache.
What the image holds is compared with the same build made with --no-cache.

Usage: KERN=kern [DOCKER=docker] [FLAT=1] build-cache-knows-what-changed.py [CASE...]     (exit 1 = a change was not seen, or a date was)
"""
import concurrent.futures as cf
import os
import shutil
import subprocess as sp
import sys
import tempfile

KERN, DOCKER = os.environ.get("KERN", "kern"), os.environ.get("DOCKER")
I = os.environ.get("IMAGE", "busybox:1.36")
ENV = dict(os.environ, DOCKER_BUILDKIT="1", **({"KERN_BUILD_FLAT": "1"} if os.environ.get("FLAT") else {}))
P = f"{os.getpid()}"
END = "RUN head -c 8 /dev/urandom | md5sum >/stamp\n"
F = f"FROM {I}\n"
ALL, ONE = F + "COPY . /o/\n", F + "COPY d/a /o/\n"
STAGE = f"FROM {I} AS s\nRUN mkdir /s && echo one >/s/f\n" + F + "COPY --from=s /s /o\n"


def put(d, name, text="", mode=0o644):
    os.makedirs(os.path.dirname(f"{d}/{name}"), exist_ok=True)
    with open(f"{d}/{name}", "w") as o:
        o.write(text)
    os.chmod(f"{d}/{name}", mode)


def link(d, to):
    if os.path.lexists(f"{d}/d/l"):
        os.remove(f"{d}/d/l")
    os.symlink(to, f"{d}/d/l")


def dates(d):
    for r, ds, fs in os.walk(d):
        for n in ds + fs + ["."]:
            os.utime(f"{r}/{n}", (1, 1), follow_symlinks=False)


def clone(d):
    shutil.copytree(d, d + ".c", symlinks=True, copy_function=shutil.copy)
    shutil.rmtree(d)
    os.rename(d + ".c", d)


def text(old, new):
    return lambda d, t: t.replace(old, new)


def on(f):
    return lambda d, t: f(d) or t


# name: (Dockerfile, the change, is the last step made again?)
CASES = {
    "nothing": (ALL, on(lambda d: None), False),
    "date": (ALL, on(dates), False),
    "date-file": (ONE, on(dates), False),
    "date-clone": (ALL, on(clone), False),
    "date-add": (F + "ADD d /o/\n", on(dates), False),
    "content": (ONE, on(lambda d: put(d, "d/a", "other\n")), True),
    "file-renamed": (ALL, on(lambda d: os.rename(f"{d}/d/a", f"{d}/d/z")), True),
    "file-moved": (ALL, on(lambda d: os.rename(f"{d}/d/a", f"{d}/d/in/a")), True),
    "source-renamed": (ONE, text("d/a", "d/same"), True),
    "source-renamed-glob": (F + "COPY d/a* /o/\n", on(lambda d: os.rename(f"{d}/d/a", f"{d}/d/ab")), True),
    "folder-renamed": (ALL, on(lambda d: os.rename(f"{d}/d/in", f"{d}/d/out")), True),
    "mode-file": (ONE, on(lambda d: os.chmod(f"{d}/d/a", 0o755)), True),
    "mode-in-folder": (ALL, on(lambda d: os.chmod(f"{d}/d/a", 0o755)), True),
    "mode-folder": (ALL, on(lambda d: os.chmod(f"{d}/d/in", 0o700)), True),
    "file-gone": (ALL, on(lambda d: os.remove(f"{d}/d/a")), True),
    "file-empty": (ALL, on(lambda d: put(d, "d/empty")), True),
    "folder-empty": (ALL, on(lambda d: os.mkdir(f"{d}/d/void")), True),
    "folder-empty-gone": (ALL, on(lambda d: os.rmdir(f"{d}/d/none")), True),
    "link": (ALL, on(lambda d: link(d, "same")), True),
    "link-to-file": (ALL, on(lambda d: (os.remove(f"{d}/d/l"), shutil.copy(f"{d}/d/a", f"{d}/d/l")) and None), True),
    "link-source": (F + "COPY d/l /o/\n", on(lambda d: link(d, "big")), True),
    "ignore": (F + "COPY d /o/\n", on(lambda d: put(d, ".dockerignore", "d/a\n")), True),
    "ignore-of-nothing": (F + "COPY d /o/\n", on(lambda d: put(d, ".dockerignore", "**/*.log\nnowhere\n")), False),
    "ignored-changes": (F + "COPY d /o/\n", on(lambda d: put(d, "d/skip.log", "other\n")), False),
    "chown": (ONE, text("COPY ", "COPY --chown=5:6 "), True),
    "chown-other": (F + "COPY --chown=5:6 d/a /o/\n", text("5:6", "5:7"), True),
    "chmod": (ONE, text("COPY ", "COPY --chmod=700 "), True),
    "chmod-other": (F + "COPY --chmod=700 d/a /o/\n", text("700", "711"), True),
    "to": (ONE, text("/o/\n", "/p/\n"), True),
    "to-slash": (F + "COPY d/a /o\n", text("/o\n", "/o/\n"), True),
    "workdir": (F + "WORKDIR /w\nCOPY d/a .\n", text("/w", "/v"), True),
    "arg": (F + "ARG V=1\nRUN echo $V >/v\n", text("V=1", "V=2"), True),
    "arg-of-command": (F + "ARG V\nRUN echo $V >/v\n", lambda d, t: (t, ["--build-arg", "V=2"]), True),
    "arg-in-copy": (F + "ARG V=a\nCOPY d/$V /o/\n", text("V=a", "V=same"), True),
    "env": (F + "ENV V=1\nRUN echo $V >/v\n", text("V=1", "V=2"), True),
    "user": (F + "USER 5\nRUN id -u >/tmp/v\nUSER 0\n", text("USER 5", "USER 6"), True),
    "shell": (F + 'SHELL ["/bin/sh", "-c"]\nRUN echo $- >/tmp/v\n', text('"-c"', '"-ec"'), True),
    "inline": (F + "COPY <<E /o/f\none\nE\n", text("one", "two"), True),
    "inline-chown": (F + "COPY <<E /o/f\none\nE\n", text("COPY ", "COPY --chown=5 "), True),
    "exclude": (F + "COPY d /o/\n", text("COPY ", "COPY --exclude=a "), True),
    "parents": (F + "COPY d/a /o/\n", text("COPY ", "COPY --parents "), True),
    "stage": (STAGE, text("echo one", "echo two"), True),
    "stage-mode": (STAGE, text("echo one >/s/f", "echo one >/s/f && chmod 700 /s/f"), True),
    "stage-other": (f"FROM {I} AS r\nRUN mkdir /s && echo two >/s/f\n" + STAGE, text("--from=s", "--from=r"), True),
    "stage-same": (STAGE, text("echo one", "true; echo one"), False),
    "stage-file": (f"FROM {I} AS s\nCOPY d /s\n" + F + "COPY --from=s /s /o\n", on(lambda d: put(d, "d/a", "other\n")), True),
    "stage-private": (f"FROM {I} AS s\nRUN mkdir -p /s/in && echo one >/s/in/f && chown -R 5 /s/in && chmod 700 /s/in\n" + F + "COPY --from=s /s /o\n", text("echo one", "echo two"), True),
    "stage-owner": (STAGE, text("echo one >/s/f", "echo one >/s/f && chown 5 /s/f"), True),
    "mount": (F + "RUN --mount=type=bind,source=d,target=/m cp /m/a /v\n", on(lambda d: put(d, "d/a", "other\n")), True),
    "base": ("FROM {base}\n", "base", True),
    "base-of-stage": (f"FROM {{base}} AS s\n{F}COPY --from=s /b /o/\n", "base", True),
    "from-image": (F + "COPY --from={base} /b /o/\n", "base", True),
}
# Where docker does another thing, and why kern does not follow. Printed, not hidden.
UNLIKE = {"mode-folder": "docker keeps the step, and the folder its old mode"}
LOOK = "cd / && for f in $(find o p v w b tmp 2>/dev/null | sort); do echo \"$f $(stat -c '%F %a %u:%g' $f) $([ -L $f ] && readlink $f || { [ -f $f ] && md5sum <$f; })\"; done"


def make(tool, tag, d, dockerfile, *more):
    with open(f"{d}.Dockerfile", "w") as o:
        o.write(("# syntax=docker/dockerfile:1\n" if tool == DOCKER else "") + dockerfile)
    b = sp.run([tool, "build", "-t", tag, "-f", f"{d}.Dockerfile", *more, d], capture_output=True, text=True, env=ENV, timeout=300)
    made.append((tool, tag))
    if b.returncode:
        raise RuntimeError(f"{tool} did not build: {(b.stdout + b.stderr)[-300:]}")


def look(tool, tag, what):
    r = sp.run([tool, "run", "--rm", *([] if tool == DOCKER else ["--pull", "never"]), "--network", "none", tag, "sh", "-c", what],
               capture_output=True, text=True, stdin=sp.DEVNULL, timeout=120)
    if r.returncode:
        raise RuntimeError(f"{tool} run: {r.stderr[-300:]}")
    return r.stdout


def tried(tool, name):
    dockerfile, change, _ = CASES[name]
    d, tag, base = f"{root}/{name}.{'d' if tool == DOCKER else 'k'}", f"cachekey{P}-{name}:1", f"cachekey{P}-{name}-base:1"
    for f, t in {"d/a": "a\n", "d/same": "a\n", "d/big": "big\n", "d/in/x": "x\n", "d/skip.log": "log\n", ".dockerignore": "**/*.log\n"}.items():
        put(d, f, t)
    os.mkdir(f"{d}/d/none")
    link(d, "a")
    for r, _, _ in os.walk(d):
        os.chmod(r, 0o755)
    based = lambda n: make(tool, base, d, F + f"RUN echo {n} >/b\n")
    more = []
    if change == "base" or "{base}" in dockerfile:
        based(1)
    dockerfile = dockerfile.replace("{base}", base) + END
    make(tool, tag, d, dockerfile)
    before = look(tool, tag, "cat /stamp")
    if change == "base":
        based(2)
    else:
        dockerfile = change(d, dockerfile)
        if isinstance(dockerfile, tuple):
            dockerfile, more = dockerfile
    make(tool, tag, d, dockerfile, *more)
    after, holds = look(tool, tag, "cat /stamp"), look(tool, tag, LOOK)
    make(tool, tag + "n", d, dockerfile, "--no-cache", *more)
    return before != after, holds, look(tool, tag + "n", LOOK)


def one(name):
    bad = []
    try:
        again, holds, anew = tried(KERN, name)
        # Without layers there is only the whole image to take from the cache.
        if again != CASES[name][2] and not (again and name == "stage-same" and os.environ.get("FLAT")):
            bad.append("the step was made again" if again else "THE STEP WAS TAKEN FROM THE CACHE")
        if holds != anew:
            bad.append(f"the image is not that of a build with no cache:\n{holds}---\n{anew}")
        if DOCKER:
            theirs, _, _ = tried(DOCKER, name)
            if theirs != again and name in UNLIKE:
                print("unlike", name, UNLIKE[name], flush=True)
            elif theirs != again:
                bad.append(f"docker {'makes it again' if theirs else 'takes it from the cache'}")
    except (RuntimeError, sp.TimeoutExpired) as e:
        bad.append(str(e))
    return name, bad


names, made = sys.argv[1:] or list(CASES), []
root, bad = tempfile.mkdtemp(prefix="kern-key-", dir=os.path.expanduser("~")), 0
try:
    sp.run([KERN, "pull", I], capture_output=True)
    with cf.ThreadPoolExecutor(6) as ex:
        for name, wrong in ex.map(one, names):
            bad += bool(wrong)
            print("FAIL" if wrong else "ok  ", name, *[f"\n       {w}" for w in wrong], flush=True)
finally:
    for tool in {t for t, _ in made}:
        sp.run([tool, "rmi", *(["-f"] if tool == DOCKER else []), *{g for t, g in made if t == tool}], capture_output=True)
    shutil.rmtree(root)
print(f"{len(names) - bad} of {len(names)}{' and as docker' if DOCKER else ''}")
sys.exit(bool(bad))
