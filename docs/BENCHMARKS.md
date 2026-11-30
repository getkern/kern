# Benchmarks

One isolated `/bin/true`, on kern **v0.9.35-77-g1ed9ebd** built exactly as it ships (static-pie
musl), measured on 2026-09-20: Intel i7-14700KF, Linux 7.0.0, `powersave` governor, free scheduler.

| runtime | one container | 200 in parallel | what it does per start |
|---|---:|---:|---|
| **kern** `box --rootfs` | **2.7 ms** | **0.10 s** | namespaces, overlay, `pivot_root`, seccomp allowlist, memory and PID cap |
| **kern** `box --image` | **3.6 ms** | **0.12 s** | the same, plus unpacking an OCI image into the overlay |
| bubblewrap | 2.7 ms | 0.15 s | namespaces, bind mount, no seccomp and no cgroup cap |
| runc, rootless | 13.2 ms | 0.32 s | OCI runtime, normally driven by an engine above it |
| podman `run --rm` | 288 ms | 43.6 s | forks `conmon` and the full OCI stack every run |
| docker `run --rm` | 294 ms | 16.6 s | client, daemon round trip, containerd, runc |

The kern rows are a box with no network, which is `--network none` since v0.61.0: a box now gets a
NAT of its own by default, and that adds about 11 ms to a start (14.7 ms against 4.0 ms).

**Method.** Each runtime starts one container running `/bin/true` and tears it down, caches warm. The
figure is total time divided by runs, not a per-call timer. Five replicas of five batches of 200,
medians of medians, in one session, with the CPU read idle from `/proc/stat` before and after each
replica. Across the replicas `runc` read 12.2 to 13.8 ms and `podman` 286 to 299.

**Read the 3.6 ms as the quiet-machine figure.** It is the fastest of 34 replicas taken that day; their
median is 4.05 ms and the slowest 4.31. On a working machine expect about 4 ms.

The parallel cell on the `--image` row was measured on 2026-09-21 on kern **v0.10.0-2-gdcb1d1a**:
the median of three replicas of 200 starts at once (0.10 / 0.12 / 0.12 s, 200 of 200 succeeding each
time), alternating with docker at 16.36 to 16.93 s.

kern and bubblewrap are inside each other's run-to-run noise, and kern applies a memory and PID cap
that bubblewrap does not. The engines are two orders of magnitude slower serially, and further behind
in parallel, because a daemon serialises the starts.

## On your machine: `kern bench`

```sh
kern bench --image alpine:3.19                    # 20 runs, image in the cache first
kern bench --image alpine:3.19 --compare podman   # paired with podman, run by run
kern bench --image alpine:3.19 --json             # one JSON object
```

It prints the median with p10 and p90, the floor (what spawning `/bin/true` costs there, below which
no difference is real), and an A/A interval: the same start in two interleaved series, so the noise of
the machine is a number. A comparison is reported as the median of the per-pair differences with a
95% interval, never as a ratio. Each run is saved under `~/.local/share/kern/bench/`. Measured on
2026-11-20 on the machine above, load 1.4: kern 4.48 ms median (p10 4.00, p90 4.76), floor 0.31 ms,
A/A [-0.25, +0.35] ms, podman 283.5 ms more per pair [+278.9, +289.9].

To reproduce the table against whatever runtimes you have installed:

```sh
python3 examples/benchmark.py --runs 200 --conc 200
```

## A first run is a pull

Every row above is warm: the image is already local. A first run pays a registry pull, which is
almost all of it. Measured 2026-11-01 on this host, `alpine:3.19`, both caches cleared before every
replica: kern 9.50 to 11.29 s end to end, docker 10.68 to 15.18 s. That is mostly the network
connection, so it is not a row in the table.

## In a pod: 2.59 ms

An `--image` box maps a sub-uid range so an official image can drop privilege in its entrypoint.
Rootless, the range is written by the setuid helpers `newuidmap`/`newgidmap`: 886 us of a 3.9 ms
start. A pod maps one user namespace once and every member uses it, so a member box measures
**2.59 ms**, a paired delta of -1.185 ms [-1208, -1166]. The range is still there: `chown` to a
non-root uid succeeds inside a member.

Pod members share the **user** namespace (one identity and capability domain) and the **network**
namespace (`127.0.0.1` and abstract sockets). Mount, PID, IPC, UTS and cgroup stay private:

```sh
kern pod create p
kern box srv --image alpine --pod p -d -- sh -c 'echo secret | nc -l -p 9999 -s 127.0.0.1'
kern box cli --image alpine --pod p    -- nc -w 2 127.0.0.1 9999    # prints: secret
```

So 2.59 ms is the figure for workloads you would already put in one pod, not one to compare with the
3.6 ms row, which is a box with all seven namespaces of its own.

## Python imports cost more than the box

A `run_code` call that imports two stdlib modules measures **46.8 ms** on `python:3.12-slim`, against
13.8 ms for one that imports nothing. That image ships 164 `.py` files in the standard library and 9
`.pyc`, so every import compiles its source (`-X importtime`: 29.5 ms in `re`, 34.0 cumulative in
`json`). Precompiling the bytecode is one line:

```dockerfile
FROM python:3.12-slim
RUN python3 -m compileall -q -j 0 /usr/local/lib/python3.12
```

| `run_code` | `python:3.12-slim` | precompiled | |
|---|---:|---:|---:|
| `print(1)` | 13.82 ms | 12.27 ms | -1.55 |
| `import json,re` | **46.82 ms** | **17.66 ms** | **-29.15** |

On the same image, `import json,re` reads **45.4 ms** through kern-sandbox against **329.7 ms**
through `docker run --rm` (2026-09-22, p50 of 24 each, alternated call by call): 7.3x, where
`print(1)` gives 20x.

## A hundred calls, so "one container per call" has a price on it

Measured 2026-09-22, kern 0.20.0: one hundred sequential `run_code` calls in one process, each
printing a different value:

| image | 100 calls, wall | per call | CPU the children burned | left behind |
|---|---:|---:|---:|---|
| `python:3.12-slim` | **1.36 s** | 13.6 ms | 1.30 s | nothing |
| precompiled | **1.15 s** | 11.5 ms | 1.10 s | nothing |

The kern state directory was 90266 bytes in 336 files before the hundred calls and byte for byte the
same after, and `kern ps -a` listed zero boxes. Peak RSS of the largest child was 15.9 MiB. Where state
has to carry, a `Sandbox()` kept open shares `/workspace` across fresh boxes, and `kernel()` holds one
warm interpreter: both are measured in [docs/SANDBOX.md](SANDBOX.md).

## Against nono, by model rather than by verb

[nono](https://github.com/nolabs-ai/nono) fences the environment you already have with Landlock;
kern builds a new one from an image. Each row is a model, measured on both.

Measured 2026-09-22 on the machine above, load average under 0.6: nono 0.78.0, kern 0.20.0,
`kern-sandbox` 0.2.34. Nine replicas, medians, arms alternated, each arm checking its own output.
`scripts/bench-nono.py` runs it.

| | nono | kern |
|---|---:|---:|
| **one command, from cold** | 60.3 ms (59.0 to 65.4) | **15.3 ms** (12.9 to 17.7) |
| **50 commands in an environment opened once**, per command | 7.74 ms (7.66 to 8.26) | **0.07 ms** (0.05 to 0.13) |

Read the second row as a cost, not a ratio: kern's figure is tens of microseconds, so the ratio moves
between 61x and 161x across runs. nono's fence costs nothing per command, but each `python3` inside
it is a fresh interpreter (7.74 ms). kern's `kernel()` keeps one interpreter warm, so a cell is a round
trip; the trade is that a warm interpreter carries state between cells, and a box per call does not.

A fresh container per command costs about 2.8 ms and nono's fence about 57 ms once, so below roughly
20 commands a container each is cheaper end to end, and above it the fence is.

Numbers for older releases are not kept here. They are in the git history, with the commit that
measured them.
