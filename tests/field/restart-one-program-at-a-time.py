#!/usr/bin/env python3
"""A database with `restart: always`: the kern process that runs it is killed (`kill -9`, the kernel out of memory) again and
again, and at no moment do two of it run on its volume; every row it confirmed is there at the end.

KERN=path  IMAGE=postgres:17-alpine  STACKS=10  KILLS=5  (50 kills by default: a restart waits 1, 2, 4... seconds, so
several stacks share them). WAY=compose: kern's own supervisor. WAY=unit: what the systemd unit of a single
`--restart always` container runs, as a unit of this test alone (nothing is enabled, nothing outlives it).
Its own data and runtime directories, under DIR; ends only what it started.

MEASURED on 0.63.8 and 0.64.0 before the fix: two programs at once, both writing to the volume."""
import os, signal, subprocess, sys, tempfile, threading, time

KERN = os.environ.get("KERN", "kern")
IMAGE = os.environ.get("IMAGE", "postgres:17-alpine")
STACKS, KILLS, WAY = int(os.environ.get("STACKS", 10)), int(os.environ.get("KILLS", 5)), os.environ.get("WAY", "compose")
DIR = os.environ.get("DIR") or tempfile.mkdtemp(prefix="kern-one-")
RUN = os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}") + f"/kern-one-{os.getpid()}"
os.makedirs(RUN, mode=0o700)
for name in ("bus", "systemd"):
    os.symlink(f"../{name}", f"{RUN}/{name}")
ENV = dict(os.environ, XDG_RUNTIME_DIR=RUN, XDG_DATA_HOME=DIR + "/data", XDG_CONFIG_HOME=DIR + "/conf")
ENV["XDG_CACHE_HOME"] = os.environ.get("CACHE", DIR + "/cache")


def run(*a, timeout=60):
    try:
        r = subprocess.run(a, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip()
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def stat(pid):
    return read(f"/proc/{pid}/stat").rpartition(")")[2].split()


def databases():
    """Every live `postgres` of this test by its stack: the first process of each, never kern's."""
    found = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        argv = read(f"/proc/{pid}/cmdline").split("\0")
        mark = next((a for a in argv if a.startswith(f"cluster_name=one{os.getpid()}x")), None)
        if mark and os.path.basename(argv[0]) == "postgres" and stat(pid)[:1] not in ([], ["Z"]):
            found.setdefault(mark, []).append(int(pid))
    return found


most, watching = {}, True


def watch():
    while watching:
        for mark, pids in databases().items():
            # A fork of the first process carries its command line until it names itself.
            first = [p for p in pids if int((stat(p) or [0, 0])[1]) not in pids]
            if len(first) > most.get(mark, (0,))[0]:
                most[mark] = (len(first), first)
        time.sleep(0.005)


def until(what, seconds):
    end = time.time() + seconds
    while time.time() < end:
        got = what()
        if got:
            return got
        time.sleep(0.05)
    return None


faults = []


def one(i):
    name = f"one{os.getpid()}x{i}"
    mark, home = f"cluster_name={name}", f"{DIR}/{name}"
    os.makedirs(home + "/pg")
    args = ["postgres", "-c", mark]
    unit = f"kern-{name}.service"
    if WAY == "compose":
        with open(home + "/compose.yml", "w") as f:
            f.write(f"services:\n  db:\n    image: {IMAGE}\n    container_name: {name}\n    restart: always\n    command: {args}\n"
                    "    environment:\n      POSTGRES_PASSWORD: x\n    volumes:\n      - pg:/var/lib/postgresql/data\nvolumes:\n  pg:\n")
        start = lambda: run(KERN, "compose", "-f", home + "/compose.yml", "-p", name, "up", "-d")
        stop = lambda: run(KERN, "compose", "-f", home + "/compose.yml", "-p", name, "down")
    else:
        os.makedirs(DIR + "/conf/systemd/user", exist_ok=True)
        with open(f"{DIR}/conf/systemd/user/{unit}", "w") as f:  # read by kern, never by systemd: another config directory
            f.write(f"[Unit]\nDescription=kern box {name}\nX-KernManagedBox={name}\nX-KernRestart=always\n")
        props = ["Restart=always", "RestartSec=1", "KillMode=mixed", "TimeoutStopSec=15", "OOMPolicy=continue", "StartLimitIntervalSec=0"]
        sets = [f"--setenv={k}={ENV[k]}" for k in ENV if k.startswith("XDG_")] + ["--setenv=KERN_MANAGED=1", "--setenv=KERN_STOP_GRACE=10"]
        start = lambda: run("systemd-run", "--user", f"--unit={unit}", *[x for p in props for x in ("-p", p)], *sets, KERN, "box", name,
                            "-e", "POSTGRES_PASSWORD=x", "-v", f"{name}:/var/lib/postgresql/data", "--image", IMAGE, "--", *["docker-entrypoint.sh", *args])
        stop = lambda: run("systemctl", "--user", "stop", unit)
    sql = lambda q: run(KERN, "exec", name, "--", "psql", "-h", "127.0.0.1", "-U", "postgres", "-Atc", q, timeout=20)
    rows = 0
    try:
        code, said = start()
        if code:
            return faults.append(f"{name}: did not start: {said[-300:]}")
        for k in range(KILLS + 1):
            if not until(lambda: sql("create table if not exists t(k int); select 7")[1].endswith("7"), 60):
                return faults.append(f"{name}: no answer after {k} kills: {run(KERN, 'logs', name)[1][-300:]}")
            if "INSERT 0 1" not in sql(f"insert into t values({k})")[1]:
                return faults.append(f"{name}: a row was refused after {k} kills")
            rows += 1
            if k == KILLS:
                break
            pid = databases()[mark][0]
            while int(stat(pid)[1]) in databases()[mark]:
                pid = int(stat(pid)[1])
            runner = int(stat(pid)[1])
            if "kern" not in read(f"/proc/{runner}/comm"):
                return faults.append(f"{name}: the parent of the database is not kern: {read(f'/proc/{runner}/comm')}")
            os.kill(runner, signal.SIGKILL)
            kills.append(name)
            if not until(lambda: pid not in databases().get(mark, []), 15):
                faults.append(f"{name}: 15 s after kill {k + 1} the old database still runs")
        there = sql("select count(*) from t")[1]
        if there != str(rows):
            faults.append(f"{name}: {rows} rows were confirmed, {there} are there")
    except (KeyError, IndexError, ValueError, ProcessLookupError) as e:
        faults.append(f"{name}: {type(e).__name__} {e}")
    finally:
        code, said = stop()
        left = until(lambda: mark not in databases(), 5)
        if not left:
            faults.append(f"{name}: runs after stop ({code}): {databases().get(mark)}")
            for p in databases().get(mark, []):
                os.kill(p, signal.SIGKILL)


kills = []
print(run(KERN, "--version")[1], WAY, f"{STACKS} databases, {KILLS} kills each", flush=True)
watcher = threading.Thread(target=watch)
watcher.start()
work = [threading.Thread(target=one, args=(i,)) for i in range(STACKS)]
[t.start() for t in work]
[t.join() for t in work]
watching = False
watcher.join()
two = {m: n for m, (n, _) in most.items() if n > 1}
for f in faults:
    print("  FAULT", f)
print(f"{len(kills)} kills, two at once in {len(two)} of {STACKS}, other faults {len(faults)}")
good = not two and not faults and len(kills) == STACKS * KILLS and len(most) == STACKS
print("PASS" if good else "FAIL")
sys.exit(not good)
