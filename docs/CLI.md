# Kern CLI reference

Every command, as `kern --help` lists it, in its groups and its order. Each verb also answers `kern <verb> --help`; the options of the verbs that have their own are below the tables.

Also here: [settings](#settings-kerntoml), [stacks in TOML](#stacks-in-toml-boxname), [limits](#limits), [volumes](#volumes), [local names](#local-names), [JSON for programs](#json-for-programs) and [another computer](#from-another-computer).

## Essentials

<table><thead><tr><th>Command</th><th>What it does</th></tr></thead><tbody>
<tr><td><code>kern box &lt;name&gt; (--rootfs &lt;dir&gt;|--image &lt;ref&gt;) [opts] [-- CMD...]</code></td><td>Run CMD in a sandbox</td></tr>
<tr><td><code>kern box &lt;name&gt; --plan</code></td><td>Preview the isolation sequence + device grants</td></tr>
<tr><td><code>kern run [opts] &lt;image&gt; [CMD...]</code></td><td>Run CMD in a sandbox from &lt;image&gt;, docker run&#x27;s shape (box&#x27;s options); -d prints the name</td></tr>
<tr><td><code>kern exec &lt;name&gt; [-d] [-i|-t|-it] [-u &lt;user&gt;] [--env K=V] [-w &lt;dir&gt;] [--] [CMD...]</code></td><td>Run CMD in a running box (-d: in the background)</td></tr>
<tr><td><code>kern ps [-a] [--json] [-q] [--filter name=|status=|id=|label=|pod=|health=] [--format T] [--no-trunc] [--last N|-n N]</code></td><td>List boxes (-a also lists recently-exited: transient, gc-reaped, no name hold)</td></tr>
<tr><td><code>kern logs &lt;name&gt;|--all [--tail N] [-f|--follow] [-t|--timestamps] [--since T] [--until T]</code></td><td>Show a box&#x27;s output</td></tr>
<tr><td><code>kern stop [-t N] &lt;name&gt;... | --all</code></td><td>Stop containers, or all; -t: seconds before the kill</td></tr>
</tbody></table>

## Images

<table><thead><tr><th>Command</th><th>What it does</th></tr></thead><tbody>
<tr><td><code>kern search &lt;query&gt; [--json]</code></td><td>Search the public image registry</td></tr>
<tr><td><code>kern pull &lt;image&gt; [-q|--quiet]</code></td><td>Fetch an image into the cache (`--image` uses it)</td></tr>
<tr><td><code>kern pull &lt;image&gt; --dest &lt;dir&gt; [--platform os/arch]</code></td><td>Extract a rootfs instead, for `--rootfs`</td></tr>
<tr><td><code>kern push &lt;local-ref&gt; [as &lt;remote-ref&gt;]</code></td><td>Publish a cached image to a registry</td></tr>
<tr><td><code>kern tag &lt;src&gt; &lt;dst&gt; [--platform P]</code></td><td>Give a cached image a second name</td></tr>
<tr><td><code>kern commit &lt;box&gt; &lt;image&gt;</code></td><td>Snapshot a running box&#x27;s fs into a reusable image (warm start)</td></tr>
<tr><td><code>kern build -t &lt;name&gt; [-t &lt;name&gt;…] [-f &lt;file&gt;] [--build-arg K=V] [--build-context N=DIR|docker-image://REF] [--target S] [ctx|-]</code></td><td>Build a local image; without -f it reads a Containerfile, else a Dockerfile (--target: stop at that `FROM … AS S` stage; `-` or -f -: from stdin)</td></tr>
<tr><td><code>kern build --check [-f &lt;file&gt;] [--build-arg K=V] [ctx]</code></td><td>Say what kern does with every instruction of that file, and build NOTHING</td></tr>
<tr><td><code>kern images [&lt;repo&gt;] [--json] [--digests] [--filter K=V] [--format T]</code></td><td>List pulled (cached) images (&lt;repo&gt; = --filter reference=&lt;repo&gt;)</td></tr>
<tr><td><code>kern image ls|inspect|rm|pull|push|tag|save|load|build</code></td><td>The same verbs grouped under `image` (one parser each, not a second)</td></tr>
<tr><td><code>kern image history &lt;image&gt; [--json] [--no-trunc] [-q] [--platform P] The image&#x27;s steps, newest first, with each layer&#x27;s compressed size</code></td><td></td></tr>
<tr><td><code>kern rmi [-f] &lt;image&gt;...</code></td><td>Remove cached images (frees unshared layers); -f also one a stopped container uses</td></tr>
<tr><td><code>kern save &lt;image&gt;... [-o file]</code></td><td>Export images to one tar (the common image-archive format)</td></tr>
<tr><td><code>kern load [-i file] | --from-docker &lt;image&gt;...</code></td><td>Import an image from a tar, or from Docker&#x27;s own engine (`docker save`; Docker is only read)</td></tr>
<tr><td><code>kern builds [&lt;tag&gt;] [--status S] [-n N] [--json]</code></td><td>List past builds; S is ok|warn|failed|running|interrupted</td></tr>
<tr><td><code>kern build logs|inspect|rm|prune &lt;id&gt;</code></td><td>Inspect/manage build-history records</td></tr>
</tbody></table>

## Manage boxes

<table><thead><tr><th>Command</th><th>What it does</th></tr></thead><tbody>
<tr><td><code>kern top</code></td><td>Interactive task manager (TUI): host, every GPU, boxes, sandboxes (finished too)</td></tr>
<tr><td><code>kern top --json [--tab T,..] [--stream [--interval S]]</code></td><td>The same frames as JSON for a program: one, or one a line every S s (NDJSON)</td></tr>
<tr><td><code>kern top &lt;name&gt;</code></td><td>The processes of one box, `ps -ef`&#x27;s columns (as `docker top`)</td></tr>
<tr><td><code>kern stats [--json] [--no-stream] [name...]</code></td><td>Per-box memory + CPU (always a snapshot; --no-stream names that, `kern top` is the live view)</td></tr>
<tr><td><code>kern browser [url] [--egress-allow H] [--profile P]</code></td><td>Kern Browser in one window: the browser and a chat; type or say what you want, the AI you choose does it (Claude Code with your subscription, OpenRouter, Gemini, OpenAI, Anthropic, or a model on this computer), you watch and can take over</td></tr>
<tr><td><code>kern browser stop</code></td><td>Close Kern Browser and its isolated browser (as ⏻ in its panel)</td></tr>
<tr><td><code>kern browser ls [--json]</code></td><td>The running browsers and their URLs (desktop passwords included), then those that ended by themselves</td></tr>
<tr><td><code>kern browser &lt;name&gt; [url] [--desktop] [--open] [--profile P] [--ca FILE] [--network MODE] [--egress-allow H] [--json]</code></td><td>A browser for AI agents, in a kern container: Chromium with its own sandbox on, DevTools on this host&#x27;s loopback (--desktop: a visible one, behind a password; --open: that one, opened in your browser)</td></tr>
<tr><td><code>kern browser rm &lt;name&gt;...</code></td><td>End browsers: one that writes a profile is stopped first, so its cookies are written</td></tr>
<tr><td><code>kern browser profile (ls [--json]|copy &lt;src&gt; &lt;dst&gt;|rm &lt;name&gt;...)</code></td><td>The kept profiles, who writes and who reads each; copy one; forget them</td></tr>
<tr><td><code>kern sandbox run [-l python|node|sh] [--image I] [--net] [--memory M] [--gpus G] [--timeout S] &lt;code|-&gt;</code></td><td>Run code in a one-off sandbox: no network (--net: the host&#x27;s, loopback included), read-only, the SDKs&#x27; caps</td></tr>
<tr><td><code>kern sandbox create &lt;name&gt; [--image I] [--net] [--memory M] [--gpus G] | exec &lt;name&gt; [-l L] &lt;code|-&gt; | rm &lt;name&gt;</code></td><td>A sandbox that stays up between calls</td></tr>
<tr><td><code>kern sandbox ls [--json] | history [-n N] [--failed] [--all] [--json] | stats [--all] [--json]</code></td><td>Sandboxes (SDK, MCP, `sandbox run`, OpenSandbox): running now, finished, outcomes</td></tr>
<tr><td><code>kern sandbox show [&lt;box&gt;] [-n N] [--json]</code></td><td>The code SDK sandboxes ran and their output (kept with the history)</td></tr>
<tr><td><code>kern sandbox keep|clear [memory|disk|off]</code></td><td>Where the finished ones are kept (default memory: until reboot), or remove them</td></tr>
<tr><td><code>kern inspect &lt;name&gt; [--json] [-f|--format T] [--platform P]</code></td><td>Full detail for one box, running or kept (stopped, or between two runs); -f renders a Go-style template</td></tr>
<tr><td><code>kern port &lt;box&gt; [&lt;container-port&gt;[/tcp|/udp]]</code></td><td>Host address serving that box port, or every mapping it has</td></tr>
<tr><td><code>kern port-forward &lt;box&gt; [--address A] [LOCAL:]PORT...</code></td><td>A running box&#x27;s port on 127.0.0.1 until Ctrl-C, no restart (your user only)</td></tr>
<tr><td><code>kern attach &lt;name&gt;</code></td><td>Enter a `-dit`/`-di` box (Ctrl-P Ctrl-Q detaches); any other: follow its output</td></tr>
<tr><td><code>kern cp [-L] &lt;box&gt;:&lt;src&gt; &lt;dst&gt; | [-L] &lt;src&gt; &lt;box&gt;:&lt;dst&gt;</code></td><td>Copy files or directories host&lt;-&gt;box, running or kept (stopped, or between two runs) (- = a tar on stdout/stdin; -L follows a symlink SRC)</td></tr>
<tr><td><code>kern pause &lt;name&gt;... | --all</code></td><td>Freeze containers (cgroup freezer)</td></tr>
<tr><td><code>kern unpause &lt;name&gt;... | --all</code></td><td>Thaw frozen containers</td></tr>
<tr><td><code>kern kill [-s SIGNAL] &lt;name&gt;... | killall</code></td><td>Kill containers at once (SIGKILL), or send SIGNAL to the init</td></tr>
<tr><td><code>kern create [OPTIONS] IMAGE [CMD...]</code></td><td>A kept box recorded and not started (box&#x27;s options, --name N); prints its name</td></tr>
<tr><td><code>kern start [-a] &lt;name&gt;...</code></td><td>Run a `box --keep`/`create` box again, on the layer it left behind; -a follows its output</td></tr>
<tr><td><code>kern restart [-t N] &lt;name&gt;...</code></td><td>Stop a kept box and start it again, or start it if stopped (N: seconds before the kill)</td></tr>
<tr><td><code>kern rm [-f] [-v] &lt;name&gt;...</code></td><td>Remove a stopped or exited box, its record, its layer and its anonymous volumes (-v is accepted: they always go); -f stops a running one first. Prints each name removed</td></tr>
<tr><td><code>kern rename &lt;old&gt; &lt;new&gt;</code></td><td>Give a box (running or kept) a new name</td></tr>
<tr><td><code>kern update [--memory M] [--cpus N] [--pids-limit P] [--timeout S] &lt;box&gt;</code></td><td>Change a box&#x27;s caps: live when running (needs delegated cgroup), and a kept box&#x27;s record</td></tr>
<tr><td><code>kern wait &lt;box&gt;...</code></td><td>Wait for containers to exit and print the code; one that already exited answers at once</td></tr>
<tr><td><code>kern diff &lt;box&gt; [--json]</code></td><td>List filesystem changes vs the image (C/D); a kept box&#x27;s too, running or not</td></tr>
<tr><td><code>kern export &lt;box&gt; [-o file]</code></td><td>A running box&#x27;s filesystem as a tar (stdout without -o)</td></tr>
<tr><td><code>kern container &lt;verb&gt; ...</code></td><td>The box verbs under one name (container ls = ps, container top &lt;name&gt; = top &lt;name&gt;)</td></tr>
<tr><td><code>kern container prune [-f]</code></td><td>Remove every stopped kept box (asks first; -f does not), as docker container prune</td></tr>
<tr><td><code>kern unshare [--] [CMD...]</code></td><td>Run CMD (default: your shell) with the ids a box&#x27;s files carry on disk</td></tr>
<tr><td><code>kern compat docker (-- CMD...|link &lt;dir&gt;|unlink &lt;dir&gt;|status)</code></td><td>Run CMD with `docker` answered by kern (kern-docker) and DOCKER_HOST on kern&#x27;s API, or a recorded `docker` link</td></tr>
<tr><td><code>kern compat docker (enable [--with-cli]|disable|serve|status [--json])</code></td><td>The Docker API on a socket of this user, answered by kern (Testcontainers);</td></tr>
<tr><td><code>kern compat opensandbox (serve [--warm LANG]|status [--json]|key|enable|disable)</code></td><td>The OpenSandbox API on 127.0.0.1:8080, answered by kern: their SDKs and CLI drive kern boxes</td></tr>
<tr><td><code>kern proxy (trust|untrust|status)</code></td><td>HTTPS for the .localhost names, with kern&#x27;s own local CA</td></tr>
<tr><td><code>kern events</code></td><td>Stream box start/die/rename events (Ctrl-C; best-effort)</td></tr>
<tr><td><code>kern prune</code></td><td>Remove the leftovers of every ended box: logs, health, environment, recorded exit codes (one box: rm &lt;name&gt;)</td></tr>
<tr><td><code>kern gc [--images]</code></td><td>Cleanup: prune + scratch + build layers. --images DELETES every image no container uses</td></tr>
<tr><td><code>kern recover</code></td><td>Reclaim orphaned scratch of dead boxes (also done by gc)</td></tr>
<tr><td><code>kern history [-n N]</code></td><td>Recently-run boxes</td></tr>
</tbody></table>

## Multi-box

<table><thead><tr><th>Command</th><th>What it does</th></tr></thead><tbody>
<tr><td><code>kern compose [&lt;file&gt;] [up|down|stop|start|restart|ps|logs|build|pull|config|watch|port|systemd|run|cp|exec|wait|events|images|push|rm|top|version|kill|scale]</code></td><td>Run a stack (kern TOML or a compose file); [--profile P] selects optional services</td></tr>
<tr><td><code>kern up [--no-pod|--pod|--bridge] [-d] / down</code></td><td>Bring up / tear down the stack (--no-pod: a namespace per service, peers through relays; --pod: one shared)</td></tr>
<tr><td><code>kern compose &lt;file&gt; watch [service...]</code></td><td>Rebuild + restart ONE service when its `build:` context changes</td></tr>
<tr><td><code>kern compose &lt;file&gt; port &lt;service&gt; &lt;container-port&gt;</code></td><td>Print the host address serving that box port (non-zero if none)</td></tr>
<tr><td><code>kern compose &lt;file&gt; scale &lt;service&gt;=&lt;n&gt;...</code></td><td>Set how many replicas each named service runs (up -d --no-recreate --scale)</td></tr>
<tr><td><code>kern compose &lt;file&gt; run [--rm] [--no-deps] &lt;service&gt; [cmd...]</code></td><td>One-off box from a service definition, in the foreground; its exit code is kern&#x27;s</td></tr>
<tr><td><code>kern compose &lt;file&gt; cp &lt;service&gt;:&lt;path&gt; &lt;dst&gt; | &lt;src&gt; &lt;service&gt;:&lt;path&gt;</code></td><td>Copy a file in or out, naming the SERVICE rather than the box</td></tr>
<tr><td><code>kern compose &lt;file&gt; exec [-T] &lt;service&gt; &lt;cmd...&gt;</code></td><td>Run a command in a RUNNING service; its exit code is kern&#x27;s</td></tr>
<tr><td><code>kern compose &lt;file&gt; ps [-q] [--services] [--format json|T]</code></td><td>Docker&#x27;s table (NAME IMAGE COMMAND SERVICE CREATED STATUS PORTS); -q ids, json NDJSON</td></tr>
<tr><td><code>kern compose &lt;file&gt; config [service...] [--format yaml|json] [--services|--images|--volumes|--networks|--profiles|--environment|--variables|--hash S] [--no-interpolate] [-q] [-o F]</code></td><td>The project as Docker Compose prints it; kern&#x27;s summary on stderr</td></tr>
<tr><td><code>kern up [-d] [--wait [--wait-timeout N]] / down [-v] [--remove-orphans]</code></td><td>--wait holds until every service is ready (-d alone exits 0 if one dies at once); down -v deletes this project&#x27;s named volumes</td></tr>
<tr><td><code>kern up [--abort-on-container-exit] [--exit-code-from &lt;service&gt;]</code></td><td>Stop the stack when a service exits, and adopt that service&#x27;s status</td></tr>
<tr><td><code>kern pod create &lt;name&gt; [--no-outbound] [--no-uid-range] [--bridge &lt;cidr&gt;]...</code></td><td>Shared-network pod: peers reach each other by name.</td></tr>
<tr><td><code>kern pod ls [--json] | pod rm &lt;name&gt;</code></td><td>List pods, or remove one</td></tr>
<tr><td><code>kern network create &lt;name&gt; | network ls [--json] | network inspect &lt;name&gt; [--json] [-f T] | network rm &lt;name&gt;</code></td><td>A network shared between projects (compose `external: true`); alias: net</td></tr>
<tr><td><code>kern network connect [--alias A] &lt;network&gt; &lt;box&gt; | network disconnect &lt;network&gt; &lt;box&gt;</code></td><td>A running box onto or off another network of its stack, as docker network connect</td></tr>
</tbody></table>

## Config & storage

<table><thead><tr><th>Command</th><th>What it does</th></tr></thead><tbody>
<tr><td><code>kern config [edit|clear]</code></td><td>Edit kern.toml, or remove it (alias: cfg)</td></tr>
<tr><td><code>kern config set &lt;key&gt; &lt;value&gt;</code></td><td>Set a [kern] key, e.g. log_max_size 10m, build_keep 200, log_keep_ended 24h</td></tr>
<tr><td><code>kern config get [&lt;key&gt;] [--json]</code></td><td>The [kern] keys and their values; one key prints its value, exit 1 if unset, 3 if kern.toml does not parse</td></tr>
<tr><td><code>kern config unset &lt;key&gt;</code></td><td>Remove a [kern] key, back to kern&#x27;s default</td></tr>
<tr><td><code>kern validate [path]</code></td><td>Check a kern.toml</td></tr>
<tr><td><code>kern self-update [--check [--json]] [--to X.Y.Z] [--rollback]</code></td><td>Replace kern with a newer SIGNED release (keeps the old one for --rollback)</td></tr>
<tr><td><code>kern uninstall [--yes] [--keep-images]</code></td><td>Remove everything kern created (lists it first)</td></tr>
<tr><td><code>kern examples</code></td><td>Print an example kern.toml (alias: example)</td></tr>
<tr><td><code>kern volume &lt;create|rm|edit|prune&gt; / &lt;ls|inspect&gt; [--json]</code></td><td>Manage named volumes (alias: vol)</td></tr>
<tr><td><code>kern login [registry] [--username U] [--password-stdin|--password P] / logout [registry]</code></td><td>Registry credentials (private pulls)</td></tr>
</tbody></table>

## Diagnostics

<table><thead><tr><th>Command</th><th>What it does</th></tr></thead><tbody>
<tr><td><code>kern doctor [--apparmor-profile]</code></td><td>Preflight: will boxes run here?</td></tr>
<tr><td><code>kern info</code></td><td>Runtime + host snapshot</td></tr>
<tr><td><code>kern version [--json]</code></td><td>kern&#x27;s version; --json adds the `kern top --json` schema</td></tr>
<tr><td><code>kern bench (--image &lt;ref&gt;|--rootfs &lt;dir&gt;) [--bind-rootfs] [-n N] [--compare docker|podman] [--json]</code></td><td>Time box start→exit latency</td></tr>
<tr><td><code>kern completions &lt;bash|zsh|fish&gt;</code></td><td>Print a shell-completion script</td></tr>
</tbody></table>

## Options: kern box and kern run

```text
    box <name> (--rootfs <dir>|--image <ref>) [opts] [-- CMD...]   Run CMD in a sandbox
    box <name> --plan                                              Preview the isolation sequence + device grants
OPTIONS for box and run:
    --rootfs <dir>      Root filesystem to enter
    --image <ref>       OCI image to pull and run (e.g. alpine, alpine:3.19)
    --pull missing|never|always  missing = default (pull only when absent); never = fail if not
                        already cached (no network pull); always = force a fresh pull (atomic swap;
                        a locally-built image is used as-is)
    --platform os/arch  Run that platform's image (e.g. linux/arm64), through the kernel's
                        qemu-user handler when it is not this machine's; cached apart from it
    -d, --detach        Run in the background (track with `kern ps`)
    --read-only         Read-only root (default is a writable overlay)
    -v, --volume S:D[:ro]   Mount into the box (repeatable). S = a host path, a named volume
                        (auto-created; see `kern volume`), or nfs://|smb://|sshfs:// URL. kern's
                        own state and image cache (and a directory holding one) are refused, so
                        are two of the box's mounts on one path; a file mounted on /etc/hosts,
                        /etc/hostname or /etc/resolv.conf is left as it is
    --volumes-from BOX[:ro|:rw]  Every mount of another box, running, kept, or ended detached
                        within the hour (repeatable); :ro makes them all read-only, and the box's
                        own -v, --mount or --tmpfs on the same path wins
    --mount type=…,src=…,dst=…  The same mount, written with named fields (repeatable); type=volume takes volume-subpath=<dir> for a directory inside the volume.
                        type=bind|volume|tmpfs, src=|source=, dst=|destination=|target=,
                        ro|readonly, tmpfs-size=<sz>. A type= that disagrees with its src is
                        refused rather than reinterpreted
    --name <box>        Name the box (the same field as the positional name; pass one, not both)
    --rm                Remove the box when it exits, as `docker run --rm` does. `kern run`
                        without it keeps the box (--keep below) until `kern rm`, as Docker keeps a
                        container. `kern box` keeps nothing unless asked; without --rm a detached
                        (-d) box leaves an exit record for an hour so `kern wait` can read it
    --keep              Keep this box's writable layer after it exits (the default of `kern run`), under
                        $XDG_DATA_HOME/kern/boxes/<name>, and record its command line: `kern start
                        <name>` runs it again on the same files, `kern restart` stops and starts
                        it, `kern rm <name>` removes it, `rename`, `diff` and `update` act on it,
                        and `kern ps -a` lists it. Without it a `kern box` leaves nothing behind;
                        the layer is yours to delete and `gc` will not touch it.
                        `--rm` does NOT undo it: that flag drops the hour-long exit breadcrumb, and
                        the layer is the thing `--keep` asked to survive. Its name is taken until
                        `kern rm`: another box of that name with `--keep` or `-d` is refused
    -e, --env K=V       Set an environment variable (repeatable)
    -w, --workdir <dir> Working directory inside the box
        --entrypoint <a> Replace the image's ENTRYPOINT (repeat for an exec-form list;
                         `--entrypoint ""` clears it). Discards the image's CMD too
    -m, --memory <size> Hard memory cap (e.g. 512m, 1g; default the host's RAM, as Docker's)
    --cpus <n>          CPU cap in cores (e.g. 1.5, 2; default uncapped)
    --cpuset-cpus <list>  Pin to specific CPUs (e.g. 0-3, 0,2,4; default no pinning)
    --memory-swap-max <size>  Swap allowance → cgroup-v2 memory.swap.max (default: = --memory, else the host's)
    -it, -ti, -t        Allocate an interactive PTY (shells/REPLs); with -d (`-dit`) the box keeps
                        it for `kern attach` (Ctrl-P Ctrl-Q leaves it running)
    -i, --interactive   Keep stdin attached WITHOUT a PTY. stdin is
                        inherited either way, so this asks for what already happens: it is
                        accepted so `-i < file.sql` runs here unchanged. A PTY would echo
                        that file back and never see its EOF
    -p, --publish H:B   Publish box port B on host port H ([ip:]H:B[/tcp|/udp]; a port RANGE
                        like 8000-8010:8000-8010 works, and 8080-8095:80 takes a
                        free port of the range; binds 0.0.0.0 (all interfaces);
                        use 127.0.0.1:H:B for loopback only, or set
                        `[kern] publish_bind` in kern.toml to make loopback the
                        host's policy; repeatable)
    --add-host N:IP     Add an /etc/hosts entry N → IP in the box; IP may be `host-gateway`
                        (the host's address, to reach a service on the host); repeatable
    --dns IP            Set the box's resolver: one `nameserver` line in /etc/resolv.conf per
                        flag (repeatable). Without it the image's own file is left untouched
    --dns-search DOM    Add a domain to the resolver's `search` line (repeatable)
    --dns-option OPT    Add a resolv.conf option, e.g. ndots:2 or timeout:2 (repeatable)
    --log-max-size <sz> Rotate the box's captured log at this size (default: [kern] log_max_size, else 16m)
    --log-max-file <n>  How many log files to keep, the active one included (default: [kern] log_max_file, else 2)
    --log-driver <d>    json-file or local (default: output kept for `kern logs`), journald (also
                        to the systemd journal, `journalctl -t <name>`; refused with no journal),
                        or none (kept nowhere, as Docker's none; with --log-max-size/--log-max-file
                        it is refused, as Docker refuses it); drivers that ship output elsewhere are
                        refused. `[kern] log_driver` sets the default
    --memory-reservation <size>  Soft memory floor (cgroup memory.low): protected under pressure,
                        never a cap and never an OOM kill (compose mem_reservation)
    --cpu-weight <n>    Relative CPU share under contention (cgroup cpu.weight, 1-10000, 100 =
                        normal). Orthogonal to --cpus, which is an absolute ceiling
    --secret SPEC       Deliver a secret as /run/secrets/NAME: SRC[:NAME] (file), NAME=- (from
                        stdin), or NAME=value (inline - the value lands in argv, so it is readable
                        by any user via `ps`: use a file or stdin for a real one); repeatable
    --secret-env NAME   Deliver a secret whose CONTENT is in this process's environment, at
                        KERN_SECRET_NAME. Nothing reaches argv, so `ps` shows nothing: this is
                        what a compose file's secret with an `environment:` source becomes
    --secret-mode OCT   File mode for every --secret of this box (octal, default 400 = owner
                        only). `kern compose` sends 444, the Compose Specification's default, so
                        an image that runs as a non-root user can read its own secret
    --ssh PORT          Run an in-box sshd, published on host PORT (→ box :22); prints the ssh
                        command (auto-generates a keypair). Needs openssh in the image
    --ssh-key FILE      Authorize this public key instead of generating a throwaway keypair
    --restart [POLICY]  Restart a detached box when it exits: on-failure (a bare --restart),
                        always, unless-stopped, no. on-failure:N gives up after N retries
                        (as --restart-max N). Every policy restarts the SAME box: its name
                        and its files carry over from one run to the next. always and
                        unless-stopped run under a unit of your systemd user manager: they
                        survive a reboot, list as restarting between runs (in `kern ps` and
                        `kern top` too), `kern stop` then `kern start` keeps the policy, and
                        `kern rm -f` removes the unit and the files
    --health-cmd <cmd>  Shell command probed in the box; sets ps HEALTH (exit 0 = healthy)
    --health-cmd-argv A The same check with NO shell: one argv element per flag, repeated
                        (the exec form). Use it when the image has no /bin/sh
    --health-interval N Seconds between health checks (default 30). Every --health-* time and
                        the auto-stop timeout take seconds (10) or a duration as Docker writes it (30s, 1m30s)
    --health-retries N  Consecutive failures before a box is unhealthy (default 3)
    --health-start-period N  Grace period where failures keep it starting (default 0)
    --health-start-interval N  Probe this often INSIDE the start period (default: the interval)
    --health-timeout N  Kill a single check that exceeds N seconds (default 0 = none)
    --health-action A   On unhealthy: restart | stop | none (default none)
    --net [host|none]   Share the host network (bare/host); none = loopback only. Default: a NAT of
                        the box's own (outbound + the host's DNS), as Docker's bridge
    --network <mode>    host = share host net (= --net); none = loopback only; bridge = the default; the NAME of
                        a running pod; or a running `kern compose` stack, by its project name or
                        as <project>_<network>: the box joins that network, with an address of
                        its own on a bridge stack and every name of that network in its
                        /etc/hosts (`kern pod ls` names the stacks); repeated, several
                        networks of one bridge stack
    --pod <name>        Join a shared-network pod (reach peers by name; see `kern pod`)
    --network-alias N   Another name the box is reached by on its pod's network (repeatable)
    --egress-allow d,d  Restrict outbound to an allowlist via a filtering proxy (also with -d): domains
                        (and their subdomains), addresses and ranges (`10.1.2.0/24`, which may be
                        private), or `*` for any public host. HTTP(S) on ports 80 and 443
    --egress-deny d,d   Domains, addresses and ranges refused even when the allowlist covers them
                        (deny wins); alone it means `--egress-allow '*'` minus these. Loopback,
                        link-local (cloud metadata) and multicast are never reachable
    --egress-secret host=H,header=N,env=VAR|file=PATH[,scheme=Bearer]
                        A header the egress proxy adds to the box's plain http:// requests to H,
                        sent on as https: the key is read from kern's environment or the file and
                        never enters the box (an echo of it in an answer comes back as
                        [kern-secret]). H is added to the allowlist; a CONNECT to H is refused
    --hostname <name>   Set the box's hostname (default: the box name)
    --tun               Expose /dev/net/tun in the box (WireGuard / userspace VPN)
    --gpus <spec>       Hand the box NVIDIA cards. A bare number
                        is HOW MANY (--gpus 2), device=0 or device=0,1 names which, and
                        all takes every one. count=2 and count=all also work. The nodes
                        and the host's driver libraries are resolved from the driver's own
                        version and bound read-only. A card you did not get has no device
                        node in the box, so CUDA cannot initialise it, and the driver's
                        per-card directory names only the cards you did get. The host's
                        PCI bus stays readable, so how many cards it has is discoverable.
                        One request: if any card named is missing or unreachable the whole
                        grant is refused, never granted in part. Compute and NCCL
                        collectives work on every card granted: ncclAllReduce returns the
                        right answer with one card and with two (docs/DOCKER-COMPAT.md). The
                        topology reports as on the host: the box gets a read-only view
                        of the cards' sysfs, their bridges and the CPU topology
    --device <ref>      ONE card, named as CDI names it: nvidia.com/gpu=0, or by UUID. An
                        alias over --gpus: the spec says which card the name means and the
                        mounts come from the driver's own layout. Several cards are asked
                        for with the other flag. Pass one of the two, not both. A host path,
                        /dev/X[:/dev/Y[:rwm]], binds that node (read-only
                        without `w`), beside --gpus too; a missing node is refused
    --init              Run a built-in reaping init as PID 1 (no zombies; forwards SIGTERM)
    --pids-limit <N>    Cap the box's process count (pids.max), fork-bomb containment
    --io-weight <N>     cgroup-v2 io.weight, relative I/O priority (1-10000; best-effort)
    --nice <n>          Scheduling niceness for the box workload (-20 high … 19 low)
    --env-file <file>   Load K=V lines into the box env, values as written, as Docker's CLI (repeatable; --env wins)
    --show-config       Print the resolved box configuration and exit (a dry run)
    -q, --quiet         Suppress the foreground status line
    --verbose           Expand the status line into the full isolation panel
    --tmpfs <path[:sz]> Mount a fresh tmpfs at path in the box (e.g. /tmp:64m; repeatable)
    --shm-size <size>   Cap /dev/shm (e.g. 64m; default: the --memory cap, so what the box is
                        told matches what its cgroup enforces)
    --runtime nvidia    The GPUs the box's own NVIDIA_VISIBLE_DEVICES names (the image's ENV or -e),
                        as NVIDIA's container runtime grants them; any other runtime is refused
    --ipc <mode>        Every box has its own IPC namespace already (private);
                        `host` is accepted and NOT applied, said when the box starts. For a larger
                        /dev/shm, which is what `--ipc=host` buys most GPU examples, use --shm-size
    -u, --user <u[:g]>  Run the box command as this user[:group], numeric or named in the image's /etc/passwd
    --group-add <g>     Add a supplementary group, numeric or named in the image's /etc/group; repeatable
    --cap-add <CAP>     Keep a capability kern would otherwise drop (e.g. NET_ADMIN, or ALL); repeatable
    --cap-drop <CAP>    Drop an extra capability (e.g. NET_RAW, or ALL); repeatable
                        `--cap-drop ALL` with no --cap-add ALSO drops the default uid RANGE: the
                        range exists so a box can own files as another uid, which no capability
                        makes possible anyway. Add --uid-range to keep it, which is what a later
                        `kern exec -u <non-root>` needs
    --no-uid-range      Use the single-uid map (an --image box maps a uid RANGE by default)
    --stop-signal <s>   Signal sent before the SIGKILL on stop (name or number; default SIGTERM)
    --stop-timeout <n>  Seconds the workload gets to exit before the SIGKILL (default 10; skipped if its init has no handler for the signal)
    --timeout <n>       Auto-stop: SIGTERM at n seconds, SIGKILL 2 seconds later (so n+2 worst case)
    --restart-max <n>   How many times --restart retries before giving up (default 10)
    --ulimit <n=s[:h]>  Set a resource limit (e.g. nofile=1024:2048); rootless can only LOWER; repeatable
    --sysctl <k=v>      Set a namespaced kernel knob (e.g. net.core.somaxconn=1024); repeatable
    --pod-bridge <ip>/<n>[@b] Join the pod through its BRIDGE with this address, instead of sharing
                        the pod's network namespace. The box then keeps its own 127.0.0.1, which no
                        peer can reach, and meets its peers at their addresses, each on its own
                        network namespace. Needs a pod made with `pod create --bridge <cidr>`.
                        Repeatable, once per network: `@b` names the pod's bridge b (its b+1th
                        `--bridge`), and the box gets eth0, eth1, ... in the order given
    --ip <addr>         Extra IPv4 address the box's loopback answers on, as a /32; repeatable.
                        This is what a compose file's `ipv4_address:` becomes: the literal address
                        a peer hard-codes exists inside the box's network namespace instead of
                        nowhere. It claims one address, not a subnet, and adds no route out
    -l, --label <k=v>   Attach metadata, selectable with `ps --filter label=`; repeatable
    --landlock-rw <path> Confine writes to these paths with the Landlock LSM; root stays read+exec (repeatable)
    --uid-range         Map a sub-uid/gid range (needed for apt/dpkg, www-data, and for
                        `kern exec -u <non-root>` later); an --image box maps it by DEFAULT, and
                        this flag asks for it where the default is dropped: with --no-uid-range,
                        on a host with no /etc/subuid entry, or with --cap-drop ALL
    --bind-rootfs       Bind --rootfs directly instead of an overlay, faster on kernels with a
                        slow overlayfs, but the source is mutable & shared (no per-box isolation)
    --privileged        A box a container runtime runs in (docker-in-docker, BuildKit, a nested
                        kern): every capability in its own user namespace, a cgroup tree below
                        its caps, a sysfs of its own; rootless-only; no host device, and
                        kexec/modules/bpf/io_uring stay blocked
    --require-limits    Refuse to start unless the memory and pids caps (incl. their defaults) are
                        actually enforced (the OOM/fork-bomb backstop); cpu/cpuset stay best-effort,
                        as on the scope path. Default warns and runs uncapped
    --oom-group         An OOM kills every process in the box at once (memory.oom.group); default:
                        the process the kernel picks, the box stays up, as under Docker
    --allow-uncapped    Accept running uncapped silently where no cgroup is delegated (nested CI);
                        mutually exclusive with --require-limits
    --security-profile <untrusted>  Opt-in hardening bundle (seccomp allowlist + cap-drop ALL +
                        read-only), applied as a base explicit flags override; prints its constituents
    --apparmor <profile>  Enter a pre-loaded AppArmor profile on exec (the
                        `--security-opt apparmor=` form too), layered over seccomp; a missing/unloaded profile fails closed
    --security-opt V    no-new-privileges[:true|:false]; seccomp-deny=eperm|kill: a denied syscall
                        answers EPERM, as under Docker (default), or kill ends the caller with SIGSYS;
                        seccomp-deny-extra=NAME,...: these syscalls also answer EPERM, in kern exec too;
                        nested-userns: the box may make namespaces of its own, a user namespace first
                        (a browser's own sandbox); mount, setns and pivot_root stay refused
    --plan              Preview the isolation sequence and any device grants, without running

```

## Options: kern compose

```text
    compose [<file>] [up|down|stop|start|restart|ps|logs|build|pull|config|watch|port|systemd|run|cp|exec|wait|events|images|push|rm|top|version|kill|scale]  Run a stack (kern TOML or a compose file); [--profile P] selects optional services
                                                                     With no file the directory is searched for docker-compose.yml, docker-compose.yaml, compose.yml, compose.yaml, kern.toml
                                                                     up: [--force-recreate|--no-recreate] [-V|--renew-anon-volumes]; logs: [-t] [--since T] [--until T] [--no-log-prefix] (each line is `service-1  | text`)
                                                                     up on a terminal draws one row per service (pulling, building step n/N, waiting, started, exited)
                                                                     wait/events/images/push/rm/top/version scope the box-level verb to this stack; kill is an alias of stop
                                                                     images takes --format json, as ps does; wait exits with the status of the first service to stop
                                                                     -f FILE repeats (merged left to right, `!reset`/`!override` honoured); -p NAME; --profile P; --env-file F
                                                                     the project is -p, COMPOSE_PROJECT_NAME, the file's `name:`, else the directory's name; boxes are <project>-<service>-1
                                                                     --allow-device-grants: give the file's GPUs and `devices:` (a file cannot grant itself hardware)
                                                                     --allow-privileged: honour `privileged: true`; --project-root DIR: let paths reach anywhere under DIR
                                                                     --pod | --no-pod | --bridge: one namespace, one per service with relays, or a bridge (default: from the file)
                                                                     up: -d, --wait [--wait-timeout S], --abort-on-container-exit, --exit-code-from S, --pull P, --remove-orphans
                                                                     down: [-v|--volumes] [--rmi]
    compose <file> watch [service...]                              Rebuild + restart ONE service when its `build:` context changes
    compose <file> port <service> <container-port>                 Print the host address serving that box port (non-zero if none)
    compose <file> scale <service>=<n>...                           Set how many replicas each named service runs (up -d --no-recreate --scale)
    compose <file> run [--rm] [--no-deps] <service> [cmd...]       One-off box from a service definition, in the foreground; its exit code is kern's
    compose <file> cp <service>:<path> <dst> | <src> <service>:<path>  Copy a file in or out, naming the SERVICE rather than the box
    compose <file> exec [-T] <service> <cmd...>                     Run a command in a RUNNING service; its exit code is kern's
    compose <file> ps [-q] [--services] [--format json|T]          Docker's table (NAME IMAGE COMMAND SERVICE CREATED STATUS PORTS); -q ids, json NDJSON
    compose <file> config [service...] [--format yaml|json] [--services|--images|--volumes|--networks|--profiles|--environment|--variables|--hash S] [--no-interpolate] [-q] [-o F]  The project as Docker Compose prints it; kern's summary on stderr
```

## Options: kern pod

```text
    pod create <name> [--no-outbound] [--no-uid-range] [--bridge <cidr>]...  Shared-network pod: peers reach each other by name.
                                                                        Members share the user and network namespaces; a sub-uid
                                                                        range is mapped by default, --no-uid-range asks for the
                                                                        single-uid map instead. With --bridge each member keeps its
                                                                        own namespace and a 127.0.0.1 no peer can reach; each further
                                                                        --bridge is another network, with no forwarding between them
    pod ls [--json] | pod rm <name>                                List pods, or remove one
```

## Options: kern volume

```text
    volume <create|rm|edit|prune> / <ls|inspect> [--json]          Manage named volumes (alias: vol)
                                                                     `create <n> --path DIR` (or --opt device=DIR) keeps one's data
                                                                     in DIR; `ls` and `inspect` say where (`path` in --json)
```

## Options: kern image

```text
    image ls|inspect|rm|pull|push|tag|save|load|build             The same verbs grouped under `image` (one parser each, not a second)
    image history <image> [--json] [--no-trunc] [-q] [--platform P] The image's steps, newest first, with each layer's compressed size
```

## Options: kern config

```text
    compose <file> config [service...] [--format yaml|json] [--services|--images|--volumes|--networks|--profiles|--environment|--variables|--hash S] [--no-interpolate] [-q] [-o F]  The project as Docker Compose prints it; kern's summary on stderr
    config [edit|clear]                                            Edit kern.toml, or remove it (alias: cfg)
    config set <key> <value>                                       Set a [kern] key, e.g. log_max_size 10m, build_keep 200, log_keep_ended 24h
    config get [<key>] [--json]                                    The [kern] keys and their values; one key prints its value, exit 1 if unset, 3 if kern.toml does not parse
    config unset <key>                                             Remove a [kern] key, back to kern's default
```

## Options: kern top

```text
    top                                                            Interactive task manager (TUI): host, every GPU, boxes, sandboxes (finished too)
    top --json [--tab T,..] [--stream [--interval S]]               The same frames as JSON for a program: one, or one a line every S s (NDJSON)
    top <name>                                                     The processes of one box, `ps -ef`'s columns (as `docker top`)
```

<!-- by hand from here on: scripts/gen-cli-reference.py keeps it -->

## Settings: `kern.toml`

kern reads `~/.config/kern/kern.toml` (another file: `KERN_CONFIG=<path>`). Change it from the command line, which checks the
value first:

```sh
kern config get                     # every key, its value and what it does
kern config set log_max_size 10m
kern config unset log_max_size      # back to the default
kern info                           # what is in force, and where everything is
```

| key in `[kern]` | default | what it does |
|---|---|---|
| `publish_bind` | every interface | the address of a published port that names none. `"127.0.0.1"` keeps them on this computer |
| `privileged_port` | `"shift"` | a port below 1024 kern may not use: `"shift"` moves it (80 to 8080), `"refuse"` stops |
| `compose_memory_max` | the host's RAM | the most memory a compose service can have |
| `allow_gpu_grants` | `false` | compose files may take GPUs |
| `allow_device_grants` | `false` | compose files may take host devices |
| `compose_privileged` | `false` | compose files may use `privileged: true` |
| `net_pool` | `2` | networks kept ready for the next start, about 15 MB each, ended after 10 minutes without a start; `0` to `8` |
| `local_domains`, `local_domains_port` | `true`, 80 or 8780 | the [local names](#local-names) |
| `data_dir` | `~/.local/share/kern` | where everything is kept; `images_dir`, `volumes_dir`, `logs_dir` and `history_dir` move one part |
| `log_max_size`, `log_max_file` | `16m`, `2` | size and number of the log files of each box |
| `log_keep_ended` | `7d` | how long the log of an ended box stays |
| `log_driver` | `json-file` | also `local`, `journald`, `none` |
| `log_level` | | kern's own messages: `trace`, `debug`, `info`, `warn`, `error` |
| `build_keep` | all | build records kept |
| `sandbox_history` | `"memory"` | one line per ended sandbox: until reboot, `"disk"` or `"off"` |
| `sandbox_history_max_size` | `1m` | the most that history takes |
| `sandbox_transcripts` | `true` | keep the code and the output of SDK sandboxes. They can hold secrets: `kern sandbox clear` removes them |
| `sandbox_transcripts_max_size` | `16m` | the most those take |

A file you download cannot give itself anything: the `allow_` keys and `compose_privileged` count only in your own file. If the
file has an error, none of it is applied, and `kern validate <file>` says where it is.

**What stays on when nothing runs.** No daemon. After the first container with a network, kern keeps two networks ready, about
30 MB in all, and ends them when ten minutes pass with no such container started. The next one makes them again.
`kern config set net_pool 0` turns them off; each start is then a little slower.

## Stacks in TOML: `[box.NAME]`

A `docker-compose.yml` works as it is. kern's own format has the flags as keys, with `_` for `-`:

```toml
[box.db]
image = "redis:7-alpine"

[box.api]
image      = "alpine:3.19"
command    = ["/bin/sh", "-c", "exec sleep 60"]
depends_on = ["db"]
ports      = ["127.0.0.1:8080:80"]
memory     = "512m"
```

| | keys |
|---|---|
| source | `image`, `rootfs`, `bind_rootfs`, `pull` or `pull_policy` |
| command and order | `command`, `depends_on`, `depends_healthy`, `depends_completed`, `init` |
| files | `workdir`, `read_only`, `tmpfs`, `volumes`, `volumes_from`, `secrets`, `user`, `uid_range`, `hostname` |
| limits | `memory`, `cpus`, `cpuset`, `swap_max`, `pids_limit`, `cpu_weight`, `io_weight`, `nice`, `mem_reservation` or `memory_reservation`, `shm_size`, `ulimits` |
| network | `net`, `tun`, `ports`, `port`, `expose`, `networks`, `links`, `add_host`, `dns`, `dns_search`, `dns_opt` or `dns_options`, `ssh`, `ssh_key` |
| security | `security_profile`, `cap_add`, `cap_drop`, `devices`, `sysctls`, `labels` |
| environment | `env`, `env_file` |
| running | `restart`, `restart_max`, `stop_signal`, `stop_grace_period`, `timeout`, `health_cmd`, `health_interval`, `health_retries`, `health_timeout`, `health_start_period`, `health_start_interval`, `health_action` |
| logs | `log_max_size`, `log_max_file`, `log_driver` |

## Limits

| | flag | what holds it |
|---|---|---|
| memory | `--memory`, `--memory-swap-max` | the kernel (cgroup); past it a process of the box is killed, exit 137. `--oom-group` ends the whole box |
| processes | `--pids-limit` | the kernel; threads count too |
| CPU | `--cpus`, `--cpuset-cpus`, `--nice` | best effort |
| disk | `--tmpfs /path:size=2g`, `--io-weight` | the tmpfs is memory, and counts in `--memory` |
| writes | `--landlock-rw <path>` | writes only under these paths; refuses to start where the kernel cannot do it |

- **No `--memory`** means the host's memory, as under Docker. The SDKs' sandboxes have 512 MiB.
- **Where your user has no cgroup of its own**, limits are not enforced and kern warns. `--require-limits` refuses to start
  instead. `kern inspect` and `kern doctor` say what is enforced.
- `free` and `top` in a box show the host's memory. Its limit is in `/sys/fs/cgroup/memory.max`.
- **All boxes together**: `KERN_MAX_CONCURRENT=N` refuses one more box.

## Volumes

```sh
kern run --rm -v data:/out alpine sh -c 'echo hello > /out/note.txt'     # made at the first use
kern volume create media --path /mnt/ssd2/media                          # in a folder you choose
kern run --rm -v nfs://server/export:/data alpine ls /data               # also smb:// and sshfs://
```

`kern volume create --size 2g` is enforced only for a foreground box run as root; elsewhere kern says it is not.

## Local names

`kern compose up` gives each service with a published port a name on this computer, and nothing to install:

| name | goes to |
|---|---|
| `http://<service>.<project>.localhost:8780` | the service (port 80 of the container, else 8080, 3000, 8000, 5000, else the first) |
| `<port>.<service>.<project>.localhost` | that port of the container |
| `<service>-2.<project>.localhost` | its second replica |
| `<box>.kern.localhost` | a box with a published port and a name |

The port is 80 where your user may use it. The program that answers stops a few seconds after the last published port.

```sh
kern proxy trust      # once: https too, on 8443, trusted by Chrome and Firefox
kern proxy untrust    # takes it out again
```

The certificate authority is made on your computer and can sign only names under `localhost`. On Windows, `curl.exe` and the
browsers know these names; a program that uses Windows' own resolver may not.

## JSON for programs

```sh
kern top --json                       # one frame
kern top --json --stream              # one a second; --interval 0.5 for two
kern top --json --tab images,builds,storage,sandboxes    # with these lists too
```

Every frame starts with `"schema"`, the same number as `json_schema` in `kern version --json`. Under one number no field is
renamed or removed; new ones can appear. A frame has `host`, `gpus`, `boxes`, `box_starts`, `services` and `counts`.

## From another computer

Over SSH, as any command: `ssh workstation kern ps`, `ssh -t workstation kern top`. Nothing listens on the other side. If SSH
does not find it, use `'~/.local/bin/kern'`. A box started with `-d` outlives the session only after `loginctl enable-linger`.

**`kern ps` says "also running, not in this list"** when a box was started with another `XDG_RUNTIME_DIR`, as a systemd unit
does. Run kern with the same one to manage it: `XDG_RUNTIME_DIR=/run/kern kern ps`.
