#!/bin/bash
# bench.sh: every number about kern's speed, from one command, on this machine.
#
#   ./bench.sh [--quick] [--against docker] [--kern PATH] [--rounds N] [--only LIST]
#              [--cores LIST] [--dir DIR] [--busy]
#
#   --quick           about a minute: start, exec and one published port, with fewer rounds
#   --kern PATH       the kern to measure (default: the one on PATH)
#   --against docker  the same measures on Docker, when it is installed; the rounds alternate
#   --rounds N        rounds of the start and exec rows (default 200); longer jobs take a share of it
#   --only LIST       some sections only: start,exec,burst,idle,disk,port,apps
#   --cores LIST      cores to use (default: four of the fastest, one per physical core)
#   --dir DIR         where the containers' files go, so the disk to measure (default: /var/tmp)
#   --busy            measure on a busy machine too: the numbers are worse, and the table says so
#
# HOW IT MEASURES. The rounds alternate between the things compared, one each, and the order moves by
# one every round, so a clock or temperature drift falls on all of them alike. It keeps to its own
# data, image and runtime directories and removes them. On a busy machine it says who is busy,
# waits up to a minute for it to end, and then stops (exit 3): a number taken then describes the other
# program. --busy goes on instead.
#
# WHAT IT SHOWS MEANWHILE, on stderr: a line for the section at work, drawn between two measures and at
# most twice a second, that stays with the section's main result. Into a file: one line a section.
# Ctrl-C removes the test containers and prints what was measured so far, marked as incomplete.
#
# Exit: 0 all measured, 1 something failed (the table says what), 2 wrong usage, 3 machine busy,
# 130 stopped with Ctrl-C.
command -v python3 >/dev/null || { echo "bench.sh needs python3: install it with your package manager" >&2; exit 2; }
exec python3 -I /dev/fd/3 "$@" 3<<'PY'
import argparse, contextlib, glob, hashlib, json, math, os, random, shutil, signal, socket, statistics, subprocess as sp, sys, tempfile, time

ALPINE = "public.ecr.aws/docker/library/alpine:3.20"
PYTHON = "public.ecr.aws/docker/library/python:3.13-alpine"
NODE = "public.ecr.aws/docker/library/node:22-alpine"
GIT = "docker.io/alpine/git:2.47.2"
SECTIONS = ["start", "exec", "burst", "idle", "disk", "port", "apps"]
IDLE_BOXES, BURST, NEIGHBOURS = 50, 100, 10
CALM_SECONDS = 60
QUICK, QUICK_ROUNDS = ["start", "exec", "port"], 30

# Seconds one step takes, for the time left BEFORE a step of that kind was timed here; from then on the
# time measured in this run is used. From a run with Docker on an i7-14700KF, 2026-12-28.
SECONDS = {
    ("start", "kern"): 0.038, ("start", "docker"): 0.28, ("exec", "kern"): 0.001, ("exec", "docker"): 0.039,
    ("burst", "kern"): 0.64, ("burst", "docker"): 5.4, ("idle", "kern"): 16.4, ("idle", "docker"): 27.8,
    ("disk", "kern"): 1.5, ("disk", "docker"): 1.5, ("disk", "outside"): 1.5,
    ("port", "kern"): 8.1, ("port", "docker"): 8.1, ("port", "outside"): 8.1, ("neighbours", ""): 3.6,
    ("port, neighbours", "kern"): 8.1, ("port, neighbours", "docker"): 8.1,
    ("port, quick", "kern"): 2.1, ("port, quick", "docker"): 2.1, ("port, quick", "outside"): 2.1,
    ("sqlite", "kern"): 3.4, ("sqlite", "docker"): 3.5, ("apps", ""): 20.0, ("npm", "kern"): 0.6, ("npm", "docker"): 0.65,
    ("git", "kern"): 0.013, ("git", "docker"): 0.067,
}
BETWEEN = 3.2  # before each section: a pause, and the check that the machine is quiet

# The row that stands for each section on its line: the row's name, and a short one.
MAIN = {
    "start": ("start, network, warm", "with a network, warm"),
    "exec": ("exec in a running container", "a command in a running container"),
    "burst": (f"{BURST} starts at once, until the last ends", f"{BURST} at once"),
    "idle": (f"{IDLE_BOXES} idle, memory in all", f"memory of {IDLE_BOXES} idle containers"),
    "disk": ("disk, seq write", "one large file, write"),
    "port": ("port at 127.0.0.1, in, 1 connection", "in, 1 connection"),
    "apps": ("npm ci, 90 packages, no download", "npm ci"),
}

# The rows shown side by side at the end, when Docker was measured too.
HEADLINES = [
    ("start, network, warm", "start a container, with a network"),
    ("exec in a running container", "a command in a running container"),
    (f"{BURST} starts at once, until the last ends", f"start {BURST} at once"),
    ("port at 127.0.0.1, in, 1 connection", "published port, one connection"),
    ("git status, 10,000 files", "git status, 10,000 files"),
    (f"{IDLE_BOXES} idle, memory in all", f"memory of {IDLE_BOXES} idle containers"),
]

SAME = 1.05  # closer than this is the same: two runs of one program differ by as much

# The work done inside a container and, for the comparison, outside: the same file in both places.
JOB = r'''
import json, mmap, os, random, socket, sqlite3, sys, time
def disk(path):
    MB, size, out = 1 << 20, 512, {}
    block = mmap.mmap(-1, MB); block.write(os.urandom(MB))
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600); t = time.perf_counter()
    for _ in range(size): os.write(fd, block)
    os.fsync(fd); out["seq write"] = size / (time.perf_counter() - t); os.close(fd)
    # O_DIRECT: the disk, not the memory that still holds what was just written
    fd = os.open(path, os.O_RDONLY | os.O_DIRECT); t = time.perf_counter()
    for i in range(size): os.preadv(fd, [block], i * MB)
    out["seq read"] = size / (time.perf_counter() - t)
    small = mmap.mmap(-1, 4096); r = random.Random(1); n = 4000; t = time.perf_counter()
    for _ in range(n): os.preadv(fd, [small], r.randrange(size * 256) * 4096)
    out["random 4k reads"] = n / (time.perf_counter() - t); os.close(fd)
    fd = os.open(path, os.O_WRONLY); n = 200; t = time.perf_counter()
    for i in range(n): os.pwrite(fd, small, i * 4096); os.fsync(fd)
    out["4k writes, each fsync"] = n / (time.perf_counter() - t); os.close(fd); os.unlink(path)
    return out
def sqlite(path):
    c = sqlite3.connect(path); c.execute("create table t(a integer primary key, b text)"); c.commit(); t = time.perf_counter()
    for i in range(200): c.execute("insert into t(b) values(?)", ("x" * 100,)); c.commit()
    a = time.perf_counter()
    c.executemany("insert into t(b) values(?)", (("y%d" % i,) for i in range(200000))); c.commit()
    c.execute("select count(*) from t where b like '%9'").fetchone(); b = time.perf_counter()
    c.close(); os.unlink(path)
    return {"SQLite, 200 commits": (a - t) * 1000, "SQLite, 200k rows and a scan": (b - a) * 1000}
def serve(port):
    import signal
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen(64)
    while True:
        c, _ = s.accept()
        if os.fork(): c.close(); continue
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); mode = c.recv(1); buf = bytearray(1 << 18); n = 0
            if mode == b"I":  # in: count what arrives, answer the count
                while (k := c.recv_into(buf)): n += k
                c.sendall(b"%d\n" % n)
            elif mode == b"O":
                while True: c.sendall(buf)
            elif mode == b"P":
                while (b := c.recv(1)): c.sendall(b)
        except OSError: pass
        os._exit(0)
if __name__ == "__main__":
    if sys.argv[1] == "serve": serve(int(sys.argv[2]))
    else: print(json.dumps({"disk": disk, "sqlite": sqlite}[sys.argv[1]](sys.argv[2])))
'''


class Busy(Exception):
    pass


def out(cmd, **kw):
    try:
        return sp.run(cmd, capture_output=True, text=True, timeout=30, **kw).stdout.strip()
    except (OSError, sp.TimeoutExpired):
        return ""


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def fast_cores(n):
    """n of the fastest allowed cores, one thread of each physical core."""
    seen, found = set(), []
    for c in sorted(os.sched_getaffinity(0)):
        d = f"/sys/devices/system/cpu/cpu{c}"
        core = (read(d + "/topology/physical_package_id"), read(d + "/topology/core_id") or str(c))
        if core not in seen:
            seen.add(core)
            found.append((-int(read(d + "/cpufreq/cpuinfo_max_freq") or 0), c))
    # The top bin of a hybrid CPU is often two cores: a tenth below the best is still a fast one.
    top = -min(found)[0]
    fast = [c for f, c in found if -f >= top * 0.9]
    rest = [c for f, c in sorted(found) if c not in fast]
    return sorted((fast + rest)[:n])


def cpu_times():
    t = {}
    for line in read("/proc/stat").splitlines():
        if line.startswith("cpu"):
            name, *v = line.split()
            v = [int(x) for x in v[:8]]
            t[name] = (sum(v) - v[3] - v[4], sum(v))
    return t


def ticks():
    """CPU ticks of every process, by (pid, start time) so that a reused pid is another process."""
    t = {}
    for p in filter(str.isdigit, os.listdir("/proc")):
        s = read(f"/proc/{p}/stat")
        if s:
            name, v = s[s.index("(") + 1:s.rindex(")")], s[s.rindex(")") + 2:].split()
            t[(int(p), v[19])] = (int(v[11]) + int(v[12]), name)
    return t


def who_is_busy(cores):
    """The programs that would spoil a measure now, in words; empty on a quiet machine. Takes 2 s."""
    a, pa = cpu_times(), ticks()
    time.sleep(2)
    b, pb = cpu_times(), ticks()
    use = {c: 100 * (b[c][0] - a[c][0]) / max(1, b[c][1] - a[c][1]) for c in b if c in a}
    mine = sum(use[f"cpu{c}"] for c in cores) / len(cores)
    if use["cpu"] <= 12 and mine <= 10:
        return ""
    top = sorted(((v[0] - pa[k][0], k[0], v[1]) for k, v in pb.items() if k in pa), reverse=True)[:3]
    who = ", ".join(f"{n} (pid {p}, {t * 100 / os.sysconf('SC_CLK_TCK') / 2:.0f}% of a core)" for t, p, n in top if t)
    return f"{use['cpu']:.0f}% of the CPU, {mine:.0f}% of the cores to measure on. Most busy: {who or 'short-lived processes'}"


def wait_quiet(cores, go_on):
    busy = who_is_busy(cores)
    if not busy or go_on:
        return
    print(f"bench: the machine is busy: {busy}. Waiting up to {CALM_SECONDS} s for it to calm down.", file=sys.stderr, flush=True)
    end = time.monotonic() + CALM_SECONDS
    while busy and time.monotonic() < end:
        busy = who_is_busy(cores)
    if busy:
        raise Busy(f"the machine is still busy: {busy}. Close them, or run with --busy: the numbers will be worse.")
    print("bench: quiet now, going on.", file=sys.stderr, flush=True)


class Engine:
    """What kern and Docker both do, so every measure is written once."""
    n = 0

    def name(self):
        Engine.n += 1
        return f"bench-{os.getpid()}-{Engine.n}"

    def call(self, cmd, timeout=180):
        r = sp.run(cmd, env=self.env, stdin=sp.DEVNULL, capture_output=True, text=True, timeout=timeout)
        if r.returncode:
            raise RuntimeError(f"`{' '.join(cmd)[:160]}` exit {r.returncode}: {(r.stderr or r.stdout).strip()[:300]}")
        return r.stdout

    def pull(self, image):
        # A public registry answers 429 when asked too often: waiting is the only remedy.
        for wait in (0, 15, 30, 60):
            time.sleep(wait)
            try:
                return self.fetch(image)
            except RuntimeError as e:
                last = e
        raise last


class Kern(Engine):
    label = "kern"

    def __init__(self, binary, top, run):
        self.bin, self.top, self.run = binary, top, run
        self.kept = set()
        self.env = {**os.environ, "XDG_CACHE_HOME": top + "/cache", "XDG_DATA_HOME": top + "/data", "XDG_CONFIG_HOME": top + "/config", "XDG_RUNTIME_DIR": run + "/warm"}
        os.makedirs(run + "/warm", 0o700, exist_ok=True)

    def fetch(self, image):
        self.call([self.bin, "pull", image], 600)

    def start(self, net):
        return [self.bin, "box", self.name(), *([] if net else ["--network", "none"]), "--image", ALPINE, "--", "/bin/true"]

    def up(self, image, cmd, ports=(), mount="", net=True, disk=False):
        # --keep puts the container's files on the disk, as `kern run` does; without it they are in
        # memory, and a disk row would measure that.
        n = self.name()
        if disk:
            self.kept.add(n)
        self.call([self.bin, "box", n, "-d", "--keep" if disk else "--rm", *([] if net else ["--network", "none"]), *[x for a, p in ports for x in ("-p", f"{a}:{p}:5001")], *(["-v", mount] if mount else []),
                   "--image", image, "--entrypoint", cmd[0], "--", *cmd[1:]])
        return n

    def exec(self, n, cmd):
        return [self.bin, "exec", n, "--", *cmd]

    def down(self, names):
        for i in range(0, len(names), 25):
            self.call([self.bin, "stop", "-t", "0", *names[i:i + 25]])
        for n in self.kept.intersection(names):
            self.call([self.bin, "rm", n])
            self.kept.discard(n)

    def cold(self):
        """An environment with no network made ready ahead, and the image and the binary dropped from memory."""
        d = tempfile.mkdtemp(prefix="cold.", dir=self.run)
        for base, _, files in os.walk(self.top):
            for f in files:
                evict(os.path.join(base, f))
        return {**self.env, "XDG_RUNTIME_DIR": d}, lambda: end_processes(d + "/")


class Docker(Engine):
    label = "docker"

    def __init__(self, cores):
        self.env, self.cpus, self.pulled = dict(os.environ), ",".join(map(str, cores)), []

    def pin(self, cores):
        self.cpus = ",".join(map(str, cores))

    def fetch(self, image):
        if sp.run(["docker", "image", "inspect", image], capture_output=True).returncode:
            self.call(["docker", "pull", "-q", image], 600)
            self.pulled.append(image)

    def base(self, net, *flags):
        return ["docker", "run", "--rm", "--name", self.name(), "--cpuset-cpus", self.cpus, *([] if net else ["--network", "none"]), *flags]

    def start(self, net):
        return [*self.base(net), ALPINE, "/bin/true"]

    def up(self, image, cmd, ports=(), mount="", net=True, disk=False):  # disk: always, with Docker
        c = self.base(net, "-d", *[x for a, p in ports for x in ("-p", f"{a}:{p}:5001")], *(["-v", mount] if mount else []), "--entrypoint", cmd[0])
        self.call([*c, image, *cmd[1:]])
        return c[4]

    def exec(self, n, cmd):
        return ["docker", "exec", n, *cmd]

    def down(self, names):
        self.call(["docker", "rm", "-f", *names])

    def clean(self):
        left = [n for n in out(["docker", "ps", "-a", "--format", "{{.Names}}"]).split() if n.startswith(f"bench-{os.getpid()}-")]
        if left:
            self.down(left)
        while self.pulled:
            self.call(["docker", "rmi", self.pulled.pop()])


def evict(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except OSError:
        pass
    finally:
        os.close(fd)


def end_processes(needle):
    """Ends what this run left: processes whose command line or environment names OUR directory."""
    def ours():
        for p in filter(str.isdigit, os.listdir("/proc")):
            if int(p) != os.getpid():
                try:
                    with open(f"/proc/{p}/cmdline", "rb") as f:
                        hit = needle.encode() in f.read()
                    if not hit:
                        with open(f"/proc/{p}/environ", "rb") as f:
                            hit = needle.encode() in f.read()
                except OSError:
                    continue
                if hit:
                    yield int(p)
    for _ in range(40):
        left = list(ours())
        if not left:
            return
        for p in left:
            try:
                os.kill(p, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.05)
    print(f"bench: still alive after the end: {left}", file=sys.stderr)


def number(v):
    return f"{v:.2f}" if v < 100 else f"{v:.0f}"


def lasting(s):
    """A time to wait, in words; no more precise than an estimate is."""
    return f"{max(5, 5 * round(s / 5))} s" if s < 90 else f"{round(s / 60)} min"


def label(subject):
    s = subject[0] if isinstance(subject, tuple) else subject
    return s.label if s else "outside"


class Progress:
    """The line of the section at work, and the time left. `plan` holds, for each section, its steps as
    {(kind, who): how many}, and how many rounds they are."""

    def __init__(self, plan):
        self.plan, self.names = plan, list(plan)
        self.spent = {}  # (kind, who) -> [steps timed, seconds]
        self.live = sys.stderr.isatty() and os.environ.get("TERM") != "dumb"
        self.full, self.empty = ("\u2588", "\u2591") if "utf" in (sys.stderr.encoding or "").lower() else ("#", ".")
        self.section, self.drawn = None, 0.0

    def each(self, step):
        n, t = self.spent.get(step, (0, 0.0))
        return t / n if n else SECONDS.get(step, 1.0)

    def later(self, after):
        return sum(BETWEEN + sum(n * self.each(k) for k, n in self.plan[s][0].items()) for s in self.names[after:])

    def begin(self, section):
        self.section, self.at, self.t0 = section, self.names.index(section) + 1, time.perf_counter()
        self.left, self.rounds, self.round = dict(self.plan[section][0]), self.plan[section][1], 0
        self.drawn = 0.0
        self.draw()

    def did(self, step, seconds, end_of_round=False):
        self.time(step, seconds)
        self.left[step] = max(0, self.left.get(step, 0) - 1)
        self.round += end_of_round
        self.draw()

    def time(self, step, seconds):
        n, t = self.spent.get(step, (0, 0.0))
        self.spent[step] = (n + 1, t + seconds)

    @contextlib.contextmanager
    def once(self, kind):
        t = time.perf_counter()
        yield
        self.did((kind, ""), time.perf_counter() - t)

    def draw(self):
        # BETWEEN TWO MEASURES ONLY, since every call comes from a step that has just ended.
        now = time.perf_counter()
        if not self.live or now - self.drawn < 0.5:
            return
        self.drawn = now
        past, left = now - self.t0, sum(n * self.each(k) for k, n in self.left.items())
        part = past / (past + left) if past + left else 0
        bar = self.full * int(part * 20)
        line = f"  [{self.at}/{len(self.names)}] {self.section:6}  {bar:{self.empty}<20}  {100 * part:3.0f}%  {self.round}/{self.rounds}  {lasting(left)} left"
        rest = self.later(self.at)
        if rest:
            line += f", {lasting(left + rest)} to the end"
        try:
            width = os.get_terminal_size(2).columns
        except OSError:
            width = 80
        self.write("\r" + line[:max(1, (width or 80) - 1)] + "\x1b[K")

    def write(self, text):
        try:
            sys.stderr.write(text)
            sys.stderr.flush()
        except OSError:  # the terminal went away: the measures go on
            self.live = False

    def clear(self):
        if self.live and self.section:
            self.write("\r\x1b[K")

    def end(self, table, failed):
        s = round(time.perf_counter() - self.t0)
        took = f"{s // 60}m{s % 60:02}s" if s >= 60 else f"{s}s"
        row, short = MAIN[self.section]
        unit, _, who = table.rows.get(row, ("", False, {}))
        said = "    ".join(f"{w} {number(statistics.median(x))} {unit}" for w, x in who.items() if w != "outside")
        self.clear()
        self.write(f"  [{self.at}/{len(self.names)}] {self.section:6}  {'FAILED after' if failed else 'done in'} {took:6}  {said}{f'   ({short})' if said else ''}\n")
        self.section = None


class Table:
    def __init__(self):
        self.rows, self.failed, self.notes = {}, [], []

    def add(self, what, who, unit, value, more_is_better=False):
        self.rows.setdefault(what, (unit, more_is_better, {}))[2].setdefault(who, []).append(value)

    def show(self):
        f, w = number, max([len(k) for k in self.rows] + [10])
        print(f"\n{'':{w}}  {'':9}  {'median':>8}  {'99%':>8}  {'worst':>8}  {'best':>8}  rounds")
        for what, (unit, more, who) in self.rows.items():
            for i, (name, x) in enumerate(who.items()):
                x = sorted(x, reverse=more)
                print(f"{what if not i else '':{w}}  {name:9}  {f(statistics.median(x)):>8}  {f(x[math.ceil(0.99 * len(x)) - 1]):>8}  {f(x[-1]):>8}  {f(x[0]):>8}  {len(x):6}  {unit}")
        self.against_docker()
        for s in self.failed:
            print("FAILED  " + s)
        for i, s in enumerate(self.notes):
            print(("" if i else "\n") + s)

    def against_docker(self):
        """The rows most people look for, side by side, then where kern is behind: one row a test."""
        pairs = {k: (who["kern"], who["docker"], unit, more) for k, (unit, more, who) in self.rows.items()
                 if "kern" in who and "docker" in who and min(map(statistics.median, (who["kern"], who["docker"]))) > 0}
        first = [(k, said) for k, said in HEADLINES if k in pairs]
        if first:
            print(f"\n{'kern vs Docker, medians':42}  {'kern':>12}  {'Docker':>12}")
            for k, said in first:
                x, y, unit, more = pairs[k]
                a, b = statistics.median(x), statistics.median(y)
                print(f"  {said:40}  {number(a) + ' ' + unit:>12}  {number(b) + ' ' + unit:>12}  {versus(x, y, unit, more)}")
        behind = {}
        for k, (x, y, unit, more) in pairs.items():
            a, b = statistics.median(x), statistics.median(y)
            loss = b / a if more else a / b
            if loss > SAME and apart(x, y) and loss > behind.get(test_of(k), (0,))[0]:
                behind[test_of(k)] = (loss, f"{k}: {number(a)} against {number(b)} {unit}, {loss:.2f} times")
        if behind:
            print("\nWhere kern loses to Docker, the worst row of each test:")
            for _, said in sorted(behind.values(), reverse=True)[:5]:
                print("  " + said)


def apart(x, y):
    """Whether the two medians differ by more than the rounds do: their 95% intervals, taken from the
    sorted rounds, do not meet. With 5 rounds or fewer an interval is all of them."""
    def interval(v):
        v, n = sorted(v), len(v)
        i = max(0, math.floor(n / 2 - 0.98 * math.sqrt(n)))
        return v[i], v[n - 1 - i]
    (a, b), (c, d) = interval(x), interval(y)
    return b < c or d < a


def versus(x, y, unit, more_is_better):
    """kern's rounds against Docker's, in words."""
    a, b = statistics.median(x), statistics.median(y)
    ratio = a / b if more_is_better else b / a
    if 1 / SAME <= ratio <= SAME:
        return "the same"
    if not apart(x, y):
        return "no clear difference"
    word = ("less", "more") if unit == "MB" else ("faster", "slower")
    times = max(ratio, 1 / ratio)
    return f"{times:.{0 if times >= 10 else 1}f}x {word[ratio < 1]}"


def test_of(row):
    """The test a row belongs to: the same thing at another address, the other way, or with other
    containers running is the same test."""
    parts = row.split(", ")
    if row.startswith("port"):
        return "port, " + ("short messages" if "byte" in row or "ask" in row else parts[-1])
    return "idle, " + parts[1].split()[0] if " idle, " in row else parts[0]


def turns(subjects, rounds, progress=None, kind=""):
    for i in range(rounds):
        for j in range(len(subjects)):
            s, t = subjects[(i + j) % len(subjects)], time.perf_counter()
            yield i, s
            if progress:
                progress.did((kind, label(s)), time.perf_counter() - t, j == len(subjects) - 1)


def timed(cmd, env):
    t = time.perf_counter_ns()
    r = sp.run(cmd, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.PIPE, timeout=180)
    t = (time.perf_counter_ns() - t) / 1e6
    if r.returncode:
        raise RuntimeError(f"`{' '.join(cmd)[:160]}` exit {r.returncode}: {r.stderr.decode(errors='replace').strip()[:300]}")
    return t


class Bench:
    def __init__(self, a, cores, engines, top):
        self.a, self.cores, self.engines, self.top, self.t = a, cores, engines, top, Table()
        self.kern, self.job = engines[0], top + "/job.py"
        share = lambda part, least: max(least, a.rounds * part // 200)
        self.n = {"start": a.rounds, "exec": a.rounds, "burst": share(5, 2), "idle": share(3, 3), "disk": share(5, 2),
                  "port": 3 if a.quick else share(5, 2), "sqlite": share(5, 2), "npm": share(5, 2), "git": share(50, 5)}
        self.runs = [(cores, "")] if a.quick else [(cores, ""), (cores[:1], ", 1 core")]
        self.cases = [(self.kern, net, cold) for net in (False, True) for cold in (False, True)]
        self.cases += [(e, net, False) for net in (False, True) for e in engines if isinstance(e, Docker)]
        with open(self.job, "w") as f:
            f.write(JOB)

    def plan(self, sections):
        """What each section will do, for the time left: the same counts its loops use."""
        def of(*kinds, once=()):
            steps, rounds = {(k, ""): 1 for k in once}, 0
            for kind, subjects, n in kinds:
                rounds += n
                for s in subjects:
                    steps[kind, label(s)] = steps.get((kind, label(s)), 0) + n
            return steps, rounds
        e, n = self.engines, self.n
        all_of = {
            "start": lambda: of(("start", self.cases, n["start"] * len(self.runs))),
            "exec": lambda: of(("exec", e, n["exec"])),
            "burst": lambda: of(("burst", e, n["burst"])),
            "idle": lambda: of(("idle", e, n["idle"])),
            "disk": lambda: of(("disk", [*e, None], n["disk"])),
            "port": lambda: of(("port, quick", [*e, None], n["port"])) if self.a.quick else
                    of(("port", [*e, None], n["port"]), ("port, neighbours", e, n["port"]), once=["neighbours"]),
            "apps": lambda: of(("sqlite", e, n["sqlite"]), ("npm", e, n["npm"]), ("git", e, n["git"]), once=["apps"]),
        }
        return Progress({s: all_of[s]() for s in sections})

    def rehearse(self):
        """Two rounds of starts, not kept: how long the longest section will take on this machine."""
        for e, net, cold in self.cases:
            timed(e.start(net), e.env)
        os.sync()
        for _, case in turns(self.cases, 2):
            t = time.perf_counter()
            self.one_start(*case)
            self.p.time(("start", label(case)), time.perf_counter() - t)

    def one_start(self, e, net, cold):
        env, after = e.cold() if cold else (e.env, None)
        ms = timed(e.start(net), env)
        if after:
            after()
        elif net:
            time.sleep(0.04)  # the next network is made ready after a start, not during it
        return ms

    def pin(self, cores):
        os.sched_setaffinity(0, cores)
        for e in self.engines:
            if isinstance(e, Docker):
                e.pin(cores)

    def start(self):
        for cores, tag in self.runs:
            self.pin(cores)
            for e, net, cold in self.cases:  # once, untimed: what a first start builds is not a warm start
                timed(e.start(net), e.env)
            os.sync()  # what is not on the disk yet cannot be dropped from memory, so a cold start would be warm
            for _, (e, net, cold) in turns(self.cases, self.n["start"], self.p, "start"):
                self.t.add(f"start, {'network' if net else 'no network'}, {'cold' if cold else 'warm'}{tag}", e.label, "ms", self.one_start(e, net, cold))
        self.pin(self.cores)

    def exec(self):
        up = {e: e.up(ALPINE, ["sleep", "100000"], net=False) for e in self.engines}
        for _, e in turns(self.engines, self.n["exec"], self.p, "exec"):
            self.t.add("exec in a running container", e.label, "ms", timed(e.exec(up[e], ["/bin/true"]), e.env))
        for e, n in up.items():
            e.down([n])

    def burst(self):
        for _, e in turns(self.engines, self.n["burst"], self.p, "burst"):
            cmds = [e.start(False) for _ in range(BURST)]
            t = time.perf_counter()
            ps = [sp.Popen(c, env=e.env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL) for c in cmds]
            bad = sum(p.wait(timeout=180) != 0 for p in ps)
            t = time.perf_counter() - t
            if bad:
                raise RuntimeError(f"{e.label}: {bad} of {BURST} starts at once failed")
            self.t.add(f"{BURST} starts at once, until the last ends", e.label, "ms", t * 1000)
            time.sleep(0.5)

    def idle(self):
        free = lambda: int(next(l for l in read("/proc/meminfo").splitlines() if l.startswith("MemAvailable")).split()[1]) / 1024
        for _, e in turns(self.engines, self.n["idle"], self.p, "idle"):
            before, m = set(ticks()), free()
            names = [e.up(ALPINE, ["sleep", "100000"]) for _ in range(IDLE_BOXES)]
            time.sleep(3)
            used, a, t = m - free(), ticks(), time.perf_counter()
            time.sleep(10)
            b, t = ticks(), time.perf_counter() - t
            cpu = sum(b[k][0] - a[k][0] for k in b if k in a and k not in before) / os.sysconf("SC_CLK_TCK") / t * 100
            e.down(names)
            self.t.add(f"{IDLE_BOXES} idle, memory in all", e.label, "MB", used)
            self.t.add(f"{IDLE_BOXES} idle, memory each", e.label, "MB", used / IDLE_BOXES)
            self.t.add(f"{IDLE_BOXES} idle, CPU in all", e.label, "% of a core", cpu)
            time.sleep(3)

    def inside(self, what, rounds, unit, more, outside):
        """The same job inside each engine's container, and outside when that is the same program."""
        up = {e: e.up(PYTHON, ["sleep", "100000"], mount=f"{self.job}:/job.py:ro", disk=True) for e in self.engines}
        for _, e in turns([*self.engines, *([None] if outside else [])], rounds, self.p, what):
            cmd = e.exec(up[e], ["python3", "/job.py", what, "/bench.bin"]) if e else [sys.executable, self.job, what, self.top + "/bench.bin"]
            r = sp.run(cmd, env=e.env if e else None, capture_output=True, text=True, timeout=300)
            if r.returncode:
                raise RuntimeError(f"{what} {e.label if e else 'outside'}: {r.stderr.strip()[-300:]}")
            for k, v in json.loads(r.stdout).items():
                self.t.add(k if what == "sqlite" else f"disk, {k}", e.label if e else "outside", unit(k), v, more)
        for e, n in up.items():
            e.down([n])

    def disk(self):
        self.inside("disk", self.n["disk"], lambda k: "MB/s" if "seq" in k else "per second", True, True)
        rate = {who: statistics.median(x) for who, x in self.t.rows["disk, 4k writes, each fsync"][2].items()}
        for who, x in rate.items():
            if x > 20 * rate["outside"]:
                raise RuntimeError(f"{who} wrote to memory, not to the disk ({x:.0f} fsync a second against {rate['outside']:.0f} outside): its disk rows are not a disk's")

    def port(self):
        # Both ways in from this machine: at 127.0.0.1, and at the address other machines use, where an
        # engine may take another road. Only the second is open to the network while this runs.
        addresses = [a for a in ("127.0.0.1", None if self.a.quick else own_address()) if a]
        at, up, others = {}, {}, {e: [] for e in self.engines}
        for e in [*self.engines, None]:
            at[e] = []
            for a in addresses:
                with socket.socket() as s:
                    s.bind((a, 0))
                    at[e].append((a, s.getsockname()[1]))
        at[None] = [(a, at[None][0][1]) for a in addresses]
        host = sp.Popen([sys.executable, self.job, "serve", str(at[None][0][1])])
        try:
            for e in self.engines:
                up[e] = e.up(PYTHON, ["python3", "/job.py", "serve", "5001"], ports=at[e], mount=f"{self.job}:/job.py:ro")
            for places in at.values():
                for place in places:
                    ready(place)
            for e in self.engines:
                if isinstance(e, Docker):
                    for place in at[e]:
                        self.t.notes.append(f"Docker's port at {named(place)}: {road(place)}")
            self.flows([*self.engines, None], at, "", "port, quick" if self.a.quick else "port")
            # The same port with others running, which is how a machine is used: each network costs
            # its user something, and one container alone does not show it.
            if not self.a.quick:
                with self.p.once("neighbours"):
                    for e in self.engines:
                        others[e] = [e.up(ALPINE, ["sleep", "100000"]) for _ in range(NEIGHBOURS - 1)]
                    time.sleep(2)
                self.flows(self.engines, at, f", {NEIGHBOURS} containers", "port, neighbours")
        finally:
            host.kill()
            host.wait()
        for e, n in up.items():
            e.down([n, *others[e]])

    def flows(self, subjects, at, tag, kind):
        for _, e in turns(subjects, self.n["port"], self.p, kind):
            for place in at[e]:
                who, what = e.label if e else "outside", f"port at {named(place)}{tag}"
                for conns in (1,) if self.a.quick else (1, 8):
                    n = f"{conns} connection{'s' if conns > 1 else ''}"
                    self.t.add(f"{what}, in, {n}", who, "Gbit/s", flow(place, b"I", conns), True)
                    self.t.add(f"{what}, out, {n}", who, "Gbit/s", flow(place, b"O", conns), True)
                for us in pings(place):
                    self.t.add(f"{what}, one byte and back", who, "us", us)
                for us in requests(place):
                    self.t.add(f"{what}, connect, ask, answer", who, "us", us)

    def apps(self):
        # No row outside: this machine's SQLite is another version, and its commits cost another time.
        self.inside("sqlite", self.n["sqlite"], lambda k: "ms", False, False)
        with self.p.once("apps"):
            js, gi = self.projects()
        for _, e in turns(self.engines, self.n["npm"], self.p, "npm"):
            self.t.add("npm ci, 90 packages, no download", e.label, "ms", timed(e.exec(js[e], ["sh", "-c", "cd /app && npm ci --offline --no-audit --no-fund"]), e.env))
        for _, e in turns(self.engines, self.n["git"], self.p, "git"):
            self.t.add("git status, 10,000 files", e.label, "ms", timed(e.exec(gi[e], ["git", "-C", "/r", "status", "--short"]), e.env))
        for e in self.engines:
            e.down([js[e], gi[e]])

    def projects(self):
        js = {e: e.up(NODE, ["sleep", "100000"], disk=True) for e in self.engines}
        gi = {e: e.up(GIT, ["sleep", "100000"], net=False, disk=True) for e in self.engines}
        for e in self.engines:  # untimed: npm's cache is filled here, so the rounds do not measure the line
            e.call(e.exec(js[e], ["sh", "-c", "mkdir /app && cd /app && npm init -y >/dev/null && npm install --no-audit --no-fund express@4.21.2 typescript@5.7.3 eslint@9.18.0"]), 300)
            e.call(e.exec(gi[e], ["sh", "-c", "mkdir /r && cd /r && git init -q && for d in $(seq 100); do mkdir $d; for f in $(seq 100); do echo $f > $d/$f; done; done && git add . && git -c user.name=b -c user.email=b@localhost commit -qm x && sleep 1 && git status >/dev/null"]), 300)
        return js, gi


def own_address():
    """This machine's address on its network, or None. A UDP connect sends nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            a = s.getsockname()[0]
        except OSError:
            return None
    return None if a.startswith("127.") else a


def named(place):
    return "127.0.0.1" if place[0] == "127.0.0.1" else "this machine's address"


def road(place):
    """Which way Docker carries a port: its proxy program is at work during a flow, or it is not."""
    proxy = lambda: sum(t for t, name in ticks().values() if name == "docker-proxy")
    before = proxy()
    flow(place, b"I", 1)
    return "through its docker-proxy program" if proxy() - before > os.sysconf("SC_CLK_TCK") / 10 else "through the kernel's address translation (NAT)"


def connect(port, mode):
    c = socket.create_connection(port if isinstance(port, tuple) else ("127.0.0.1", port), 10)
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c.sendall(mode)
    return c


def ready(port):
    # A port can accept before the server behind it does: only an answer counts.
    for _ in range(200):
        try:
            with connect(port, b"P") as c:
                c.sendall(b"x")
                if c.recv(1) == b"x":
                    return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"nothing answers on port {port} after 10 s")


def flow(port, mode, conns, seconds=1.0):
    """Gbit/s over `conns` connections, a process each. What counts is what the receiver got."""
    pipes = []
    for _ in range(conns):
        r, w = os.pipe()
        if os.fork() == 0:
            code = 1
            try:
                c, buf, n, t = connect(port, mode), bytearray(1 << 18), 0, time.perf_counter()
                if mode == b"I":
                    while time.perf_counter() - t < seconds:
                        c.sendall(buf)
                    c.shutdown(socket.SHUT_WR)
                    n = int(c.makefile().readline())
                else:
                    while time.perf_counter() - t < seconds:
                        k = c.recv_into(buf)
                        if not k:
                            raise OSError("closed early")
                        n += k
                os.write(w, b"%f" % (n * 8 / 1e9 / (time.perf_counter() - t)))
                code = 0
            finally:
                os._exit(code)
        os.close(w)
        pipes.append(r)
    got = []
    for r in pipes:
        with os.fdopen(r) as f:
            got.append(f.read())
        os.wait()
    if "" in got:
        raise RuntimeError(f"a connection to port {port} broke during the measure")
    return sum(map(float, got))


def pings(port, n=200):
    with connect(port, b"P") as c:
        for i in range(n + 20):
            t = time.perf_counter_ns()
            c.sendall(b"x")
            if c.recv(1) != b"x":
                raise RuntimeError(f"port {port} closed during the measure")
            if i >= 20:
                yield (time.perf_counter_ns() - t) / 1000


def requests(port, n=100):
    """A small request on a connection of its own, as a page asks: connect, one byte, the answer."""
    for _ in range(n):
        t = time.perf_counter_ns()
        with connect(port, b"P") as c:
            c.sendall(b"x")
            if c.recv(1) != b"x":
                raise RuntimeError(f"port {port} closed during the measure")
            t = time.perf_counter_ns() - t
        yield t / 1000


def header(kern, cores, top, against):
    v = out([kern, "--version"])
    tag = "v" + v.split()[-1].lstrip("v")
    commit = out(["git", "rev-list", "-n1", "--abbrev-commit", tag]) if "-g" not in tag else tag.split("-g")[-1]
    with open(kern, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()[:12]
    cpu = next((l.split(":")[1].strip() for l in read("/proc/cpuinfo").splitlines() if l.startswith("model name")), os.uname().machine)
    ram = int(read("/proc/meminfo").split()[1]) / 1048576
    dev = out(["findmnt", "-no", "SOURCE,FSTYPE", "--target", top]).split()
    model = out(["lsblk", "-dsno", "MODEL", dev[0].split("[")[0]]) or out(["lsblk", "-sno", "MODEL", dev[0].split("[")[0]]) if dev else ""
    print(f"date    {time.strftime('%Y-%m-%d %H:%M %z')}\nkern    {v.split()[-1]}, commit {commit or 'not known here'}, sha256 {digest}")
    if against:
        print("docker  " + (out(["docker", "version", "--format", "{{.Server.Version}}"]) or "?"))
    print(f"CPU     {cpu}, cores used {','.join(map(str, cores))} of {os.cpu_count()}\nRAM     {ram:.0f} GB\ndisk    {' '.join(model.split()) or '?'} ({' '.join(dev[1:]) or '?'})\nkernel  {os.uname().release}", flush=True)


def main():
    p = argparse.ArgumentParser(prog="bench.sh", description="Every number about kern's speed, on this machine.", allow_abbrev=False)
    p.add_argument("--kern", default=shutil.which("kern"), help="the kern to measure (default: the one on PATH)")
    p.add_argument("--against", choices=["docker"], help="measure this too, the rounds alternating")
    p.add_argument("--quick", action="store_true", help="about a minute: " + ", ".join(QUICK) + f", {QUICK_ROUNDS} rounds")
    p.add_argument("--rounds", type=int, help=f"rounds of the start and exec rows (default 200, {QUICK_ROUNDS} with --quick)")
    p.add_argument("--only", help="sections, comma separated: " + ",".join(SECTIONS))
    p.add_argument("--cores", help="cores to use, comma separated (default: four of the fastest)")
    p.add_argument("--dir", default="/var/tmp", help="where the containers' files go (default: /var/tmp)")
    p.add_argument("--busy", action="store_true", help="measure on a busy machine too: the numbers will be worse")
    a = p.parse_args()
    only = a.only.split(",") if a.only else QUICK if a.quick else SECTIONS
    if a.rounds is None:
        a.rounds = QUICK_ROUNDS if a.quick else 200
    if not a.kern or not os.access(a.kern, os.X_OK):
        p.error("no kern to measure: install it, or pass --kern PATH")
    if a.rounds < 2:
        p.error("--rounds must be at least 2")
    if set(only) - set(SECTIONS):
        p.error("--only takes " + ",".join(SECTIONS))
    try:
        cores = [int(c) for c in a.cores.split(",")] if a.cores else fast_cores(4)
        os.sched_setaffinity(0, cores)
    except (ValueError, OSError):
        p.error("--cores takes cores of this machine, comma separated, e.g. 0,2,4,6")
    if a.against and not out(["docker", "version", "--format", "{{.Server.Version}}"]):
        p.error("--against docker: no Docker answers here (`docker version`)")

    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, lambda n, _: sys.exit(128 + n))
    top = tempfile.mkdtemp(prefix="kern-bench.", dir=a.dir)
    # Runtime files belong in memory, as in a login session: on a disk every start pays for them.
    base = os.environ.get("XDG_RUNTIME_DIR", "")
    run = tempfile.mkdtemp(prefix="kern-bench.", dir=base if os.path.isdir(base) else "/dev/shm")
    code, docker, bench, finished = 0, None, None, []
    try:
        wait_quiet(cores, a.busy)
        shutil.copy(a.kern, top + "/kern")
        kern = Kern(top + "/kern", top, run)
        engines = [kern]
        if a.against:
            docker = Docker(cores)
            engines.append(docker)
        bench = Bench(a, cores, engines, top)
        header(kern.bin, cores, top, a.against)
        todo = [s for s in SECTIONS if s in only]
        bench.p = progress = bench.plan(todo)
        if "start" in todo:
            for e in engines:
                e.pull(ALPINE)
            bench.rehearse()
        print(f"\n  {len(todo)} section{'s' if len(todo) > 1 else ''}, about {lasting(progress.later(0))}, plus the images to download the first time", file=sys.stderr, flush=True)
        for s in todo:
            for image in {"disk": [PYTHON], "port": [PYTHON, ALPINE], "apps": [PYTHON, NODE, GIT]}.get(s, [ALPINE]):
                for e in engines:
                    e.pull(image)
            time.sleep(1)
            wait_quiet(cores, a.busy)
            progress.begin(s)
            failures = len(bench.t.failed)
            try:
                getattr(bench, s)()
            except (RuntimeError, OSError, sp.TimeoutExpired) as e:
                bench.t.failed.append(f"{s}: {e}")
                code = 1
            progress.end(bench.t, len(bench.t.failed) > failures)
            finished.append(s)
    except Busy as e:
        print(f"bench: {e}", file=sys.stderr)
        code = 3
    except (RuntimeError, sp.TimeoutExpired) as e:
        print(f"bench: {e}", file=sys.stderr)
        code = 1
    except KeyboardInterrupt:
        code = 130
    except SystemExit as e:
        code = e.code
    finally:
        for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(s, signal.SIG_IGN)
        stopped = code >= 128 or code == 3
        if stopped and bench and hasattr(bench, "p"):
            bench.p.clear()
        if code >= 128:
            print("bench: stopped. Removing the test containers.", file=sys.stderr, flush=True)
        if bench and bench.t.rows:
            incomplete = f"INCOMPLETE: stopped after {len(finished)} of {len(todo)} sections" + (f" ({', '.join(finished)})" if finished else "") + ". These are the numbers up to then."
            if stopped:
                print("\n" + incomplete)
            bench.t.show()
            print("\nwarm: the image is in memory and a network is ready. cold: the image is read from\n"
                  "the disk and the network is made during the start.\n"
                  "outside: the same job with no container. 99%: 99 rounds in 100 are at least this good.\n"
                  "port: a published port, with the client on this machine and not across a network."
                  + ("\nDocker's own service cannot be held to the chosen cores; its containers are. It has no cold row:\nits files belong to root." if a.against else ""))
            if a.busy:
                print("\nmeasured on a busy machine")
            if stopped:
                print("\n" + incomplete, flush=True)
        if docker:
            try:
                docker.clean()
                if code >= 128:  # a `docker run` that was on its way when we stopped may arrive late
                    time.sleep(1)
                    docker.clean()
            except (RuntimeError, sp.TimeoutExpired) as e:
                print(f"bench: Docker cleanup: {e}", file=sys.stderr)
                code = code or 1
        for d in (run, top):
            end_processes(d + "/")
        # Files a container wrote belong to other ids of the user's range: removed from inside it.
        sp.run(["unshare", "--user", "--map-auto", "--map-root-user", "--", "rm", "-rf", "--", top, run], capture_output=True)
        for d in (top, run):
            shutil.rmtree(d, ignore_errors=True)
            if os.path.exists(d):
                print(f"bench: could not remove {d}", file=sys.stderr)
                code = code or 1
    return code


sys.exit(main())
PY
