# Benchmarks

kern **0.63.8** and Docker **29.1.3** on the same machine, 2026-12-28. Run them on yours:

```sh
./bench.sh --quick --against docker    # start, exec and a published port, about a minute
./bench.sh --against docker            # everything, about 15 minutes
```

Every number is a median, in bold where one is clearly better; the script also prints the 99% and the worst round. kern and Docker take turns, with the
images already on the disk.

<sub>Intel i7-14700KF (4 fast cores used), 31 GB, Samsung 990 PRO, Ubuntu 24.04, kernel 7.0. kern is rootless with default
settings; Docker is as its packages install it, with its daemon as root. Two full runs agree within 5% on most rows; memory of
idle containers and 8 connections into a port move more.</sub>

## Start and run

|  | kern | kern 99% | Docker | Docker 99% | unit |
|---|---:|---:|---:|---:|---|
| with a network, warm | **3.07** | 4.67 | 298 | 354 | ms |
| no network, warm | **3.50** | 3.97 | 214 | 252 | ms |
| with a network, cold | **12.02** | 14.20 | - | - | ms |
| no network, cold | **6.61** | 8.02 | - | - | ms |
| with a network, warm, 1 core | **8.09** | 11.62 | 297 | 327 | ms |
| a command in a running container | **1.06** | 1.50 | 39.77 | 51.64 | ms |
| 100 starts at once, no network | **129** | - | 4844 | - | ms |

A start is from the command to the end of `true`, container removed. *Warm*: the image is in memory and a network is ready,
and kern keeps two ready. *Cold*: the image is read from the disk and the network is made during the start; Docker's
files belong to root, so the script cannot make that case for it. A first run also downloads the image.

## A sandbox for each call

Python code in a new sandbox, from the call to its result, with the image in memory:

|  | median | 99% | unit |
|---|---:|---:|---|
| `run_code("print(6 * 7)")`, Python SDK 0.5.3 | **11.7** | 16.7 | ms |
| `kern sandbox run 'print(6 * 7)'` | **12.0** | 14.4 | ms |
| the same line with the host's own Python, no sandbox | 5.7 | 7.9 | ms |

Two runs of 200 calls each with kern 0.63.8; the slower of the two is written. In a `kernel()` that stays open a call takes
0.05 ms ([what stays between calls](SANDBOX.md#what-stays-between-calls)).

## Published ports

A server in the container and a client on the same machine. Across a real network, the network card is the limit
long before these numbers.

|  | kern | Docker | no container | unit |
|---|---:|---:|---:|---|
| in, 1 connection | 102 | 102 | 104 | Gbit/s |
| out, 1 connection | 102 | 103 | 103 | Gbit/s |
| in, 1 connection, 10 more containers running | 101 | 103 | - | Gbit/s |
| in, 8 connections | **146** | 136 | 193 | Gbit/s |
| out, 8 connections | 125 | **172** | 177 | Gbit/s |
| one byte and back | 13.51 | 13.48 | 6.70 | us |
| one byte and back, at the machine's own address | 13.19 | **6.94** | 6.74 | us |
| connect, ask, answer | 365 | **327** | 288 | us |

At `127.0.0.1` where not said. At the machine's own address Docker is also faster with 8 connections (in: 163 against 138,
out: 153 against 126 Gbit/s), and kern with one going out (103 against 86).

## Disk and real programs

|  | kern | Docker | no container | unit |
|---|---:|---:|---:|---|
| one large file, write | 3322 | 3326 | 3355 | MB/s |
| one large file, read | 4158 | 4162 | 4171 | MB/s |
| random reads of 4 KB | 23403 | 23472 | 23685 | per second |
| writes of 4 KB, each made safe on the disk | 199 | 200 | 202 | per second |
| SQLite, 200 commits | 3021 | 3023 | - | ms |
| `npm ci`, 90 packages, nothing downloaded | **412** | 460 | - | ms |
| `git status`, 10,000 files, start included | **10.12** | 52.30 | - | ms |

## Where Docker does better

- **Memory of idle containers**: 50 of them took 540 to 620 MB with kern and 280 to 440 MB with Docker in three runs, its
  daemon not counted. Each kern box has a process that looks after it and one for its network. With nothing running, kern holds
  about 30 MB for two networks kept ready, until ten minutes pass with no container started; Docker holds 128 MB.
- **Many connections out of a container, and short messages at the machine's own address**: Docker, as root, has the
  kernel pass the data on. kern needs no root, so a small process of its own does it.

## What changed in 0.63.8

|  | 0.63.7 | 0.63.8 | unit |
|---|---:|---:|---|
| published port, in | 27.3 | **101** | Gbit/s |
| published port, out | 26.5 | **101** | Gbit/s |
| published port, in, 10 containers running | 27.1 | **100** | Gbit/s |
| published port, out, 10 containers running | 26.4 | **102** | Gbit/s |
| 8 uploads at once, host with BBR, 4 fast cores | 37.4 | **56.6** | Gbit/s |
| one 200 MB upload, host with BBR, 2 busy cores, longest | 107 | **2.5** | s |
| the same upload, the typical one | **0.08** | 0.48 | s |

The port rows are `./bench.sh --only port --kern PATH`, one connection at `127.0.0.1`, two runs of each version on the same
four fast cores. The cores decide much of the number: on this machine's slow ones, kern, Docker and no container at all
move 56 to 60 Gbit/s. The upload rows come from a test of their own.

## Other runtimes

Not measured again with 0.63.8: kern v0.9.35, 2026-09-20, same machine, no network, image already local.

| runtime | one container | 200 at once |
|---|---:|---:|
| **kern** `box --rootfs` | **2.7 ms** | **0.10 s** |
| **kern** `box --image` | **3.6 ms** | **0.12 s** |
| bubblewrap, with no memory or process cap | 2.7 ms | 0.15 s |
| runc, rootless | 13.2 ms | 0.32 s |
| podman `run --rm` | 288 ms | 43.6 s |

**Python imports cost more than the box.** `python:3.12-slim` ships no compiled bytecode, so `import json,re` takes 46.8 ms.
One line in the Dockerfile brings it to 17.7 ms:

```dockerfile
RUN python3 -m compileall -q -j 0 /usr/local/lib/python3.12
```

## A quick check

```sh
kern bench --image alpine:3.19
kern bench --image alpine:3.19 --compare podman
```

It prints the median, the spread, and how much your machine's own noise moves the result.
