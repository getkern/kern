# `kern top --json`: the task manager for a program

```sh
kern version --json                          # {"version":"<version>","json_schema":2}
kern top --json                              # one frame, one line
kern top --json --stream                     # one frame a line, every second (NDJSON)
kern top --json --stream --interval 0.5      # every half second (0.2 to 3600)
kern top --json --tab images,sandboxes       # a frame with those tabs' records too
```

A frame is built by the same function the `kern top` screen draws from. A program keeps ONE `--stream`
open per machine and runs single commands only for actions (`kern stop`, `kern logs`); on Windows the
same line runs through `kern.exe`.

## The version contract

Every frame opens with `"schema"`, and `kern version --json` reports the same number as
`json_schema`. Compare that number, never the version string. Under one schema a field is never
renamed or retyped; fields may be added, so ignore keys you do not know. Schema 2 (kern 0.61.0)
removed the `runs` object; everything else is as in schema 1.

## A frame

| key | what it holds |
|---|---|
| `schema`, `kern`, `ts_ms`, `tabs` | the schema, kern's version, the frame's time (Unix ms), the tabs it carries |
| `host` | `cpu_pct`, `cores`, `load1`, `mem_used`, `mem_total`, `disk_used`, `disk_total`, `disk_fill_pct`, `logs_used`, `logs_total`, `logs_fill_pct` (bytes) |
| `gpus` | one object per NVIDIA card: `index`, `name`, `bus`, `mem_used_mib`, `mem_total_mib`, `util_pct`, `temp_c`, `power_w` (`null` when the driver does not say) |
| `box_starts` | box starts: `total`, `per_sec`, `peak_per_sec` |
| `services` | `docker_api` and `https`: the Docker API socket and HTTPS, in `kern info`'s words |
| `boxes` | one object per running box, and per `--restart` box between two runs: `name`, `pid` (`null` between two runs), `restarting`, `uptime_s`, `mem_bytes`, `cpu_pct`, `tasks`, `paused`, `orphaned`, `health`, `ports`, `pod`, `isolation` (`net:host`, `net:nat`, `root-mapped`, `caps:+`, `gpu:0,1`), `confinement` (`egress`, `landlock`), `oom_kills` and `oom_killed` (processes the OOM killer ended while the box runs on), `restarts` (Docker's `RestartCount`), `network` (`nat`, `pod`, `host`, `none`, or empty when the box's init could not be read), `kind` (`box` for a container, `browser` for a `kern browser` box; for a sandbox, the kind `kern sandbox ls --json` gives it: `sandbox-py`, `sandbox-js`, `sandbox-resident`, `sandbox-cli`, `sandbox-osb`) |
| `counts` | `boxes` (every running box), `containers` and `sandboxes_live` (the two split), `images`, `builds`, `profiles` (the profiles in `kern.toml`), `volumes`, `sandboxes` (finished) |

Rates and CPU% are deltas against the previous frame; the first frame is taken 120 ms after a
baseline, so it carries real numbers. A streamed frame costs about 2 ms of kern's CPU (measured with
2 GPUs, 557 volumes and 8951 finished sandboxes); the GPUs are read from one `nvidia-smi` kept running
for the stream, and `services` and `restarts` are re-read from `systemctl` every 5 s.

## The tabs' records

`--tab` adds the records of those tabs, read only when asked:

| `--tab` | adds |
|---|---|
| `images` | `images`, in the shape of `kern images --json`: `image`, `size_bytes`, `pulled`, `dangling` |
| `builds` | `builds`: the newest 512, in the shape of `kern builds --json`; `counts.builds` is the total |
| `storage` | `volumes`: `name`, `size_bytes`, `quota_bytes`, `path` (the directory of a volume made with `--path`, else `null`); a stream measures sizes at most every 30 s, and a newer volume reads `null` |
| `sandboxes` | `sandboxes`: the newest 512 finished sandboxes, in the shape of `kern sandbox history --json`; `counts.sandboxes` is the total |

`overview` and `boxes` add nothing: their data is in every frame. `--tab logs` is refused:
`kern logs --all -f` is that stream already.
