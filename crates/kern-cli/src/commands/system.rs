//! Housekeeping verbs: `version`, `help`, `examples`, `prune`, `gc`, `bench`, `update`, `events`,
//! `uninstall`.
//!
//! What maintains the installation rather than running a workload. Split out of `commands/mod.rs`
//! for size; the parent keeps the box lifecycle these read, reached through `use super::*`.

use super::imageuse::InUse;
use super::*;

pub fn version() -> Result<(), Error> {
    println!("kern {}", kern_common::VERSION);
    Ok(())
}

pub fn help() -> Result<(), Error> {
    let p = crate::ui::Palette::detect();
    println!("{}", crate::ui::logo(&p));
    println!("{}", help_overview(&p));
    Ok(())
}

/// Is this reference line a CONTINUATION of the verb above it, rather than a signature?
///
/// ONE RULE, ONE SPELLING. The reference distinguishes the two by INDENTATION and by nothing else,
/// and that decision cost a bug: a content-based rule ("a continuation starts with a word") read
/// the tail of `network create` as a signature and printed it under `compose ps`. By the time the
/// root overview was added on 2026-09-22 the comparison was written out in three places with the
/// magic 8 in each, and a fourth used `!= 4` for the same idea from the other side. A rule spelled
/// four times is four chances to fix three of them.
///
/// A signature sits at four spaces. Anything out at the description column is prose about the verb
/// above it. `flat` must be the line with the colour escapes already removed: comparing the raw
/// line would stop matching the day the palette changes, and it would stop matching in the
/// direction that looks like success.
fn is_continuation(flat: &str, trimmed: &str) -> bool {
    !trimmed.is_empty() && flat.len() - trimmed.len() > 8
}

/// The root view: every verb, and none of their options.
///
/// WHAT THIS FIXES. `kern --help` printed the WHOLE reference: 258 non-empty lines, of which 141
/// were the `OPTIONS for box` and `OPTIONS for run` blocks that `kern box --help` and
/// `kern run --help` already serve, byte for byte, and another 31 were continuation notes under
/// single verbs (`ps` has four, `logs` three). Five screens scrolling past the first command
/// somebody types after installing, to answer a question they have not asked yet: not "what can
/// this do" but "what are every flag of box".
///
/// NOTHING IS LOST AND THERE IS STILL ONE TEXT. This is the same filter idea as [`help_for`],
/// pointed the other way: that one keeps a verb's options, this one drops every verb's options and
/// every continuation. Both read [`help_text`], so the reference cannot drift from the views of it.
/// What this hides, `kern <verb> --help` shows, which is where someone asking about a verb looks.
fn help_overview(p: &crate::ui::Palette) -> String {
    let (b, c, d, z) = (p.b, p.c, p.d, p.z);
    let full = help_text(p);
    let mut out: Vec<String> = Vec::new();
    let mut in_commands = false;
    let mut skipping_verb_options = false;
    for line in full.lines() {
        let flat = strip_ansi(line);
        let trimmed = flat.trim_start();
        if flat.contains("COMMANDS:") {
            in_commands = true;
            out.push(line.to_string());
            continue;
        }
        if trimmed.starts_with("OPTIONS for ") {
            in_commands = false;
            if !skipping_verb_options {
                skipping_verb_options = true;
                out.push(String::new());
                out.push(format!(
                    "{b}OPTIONS:{z}\n    {d}Per verb, where you are asking about it:{z} \
                     {c}kern <verb> --help{z}{d} (box, run, compose, pod, volume, image, config, top){z}"
                ));
            }
            continue;
        }
        if trimmed.starts_with("OPTIONS:") {
            // The reference's own OPTIONS block (-V, -h) folds into the one written above.
            skipping_verb_options = true;
            in_commands = false;
            continue;
        }
        if skipping_verb_options {
            // EVERYTHING to the end is option bodies and their continuations, except the footer.
            // Keeping "lines that are not a flag" was tried first and leaked: an option's second
            // and third lines are prose at the description column, indistinguishable from any
            // other prose by shape. The footer is the one line that has to survive, so it is the
            // one line named.
            if flat.contains("Docs & issues") {
                out.push(String::new());
                out.push(line.to_string());
            }
            continue;
        }
        // A CONTINUATION IS RECOGNISED BY INDENTATION, the same rule `help_for` settled on after a
        // content-based one put `network create`'s tail under `compose ps`. A signature sits at four
        // spaces; anything out at the description column is prose about the verb above it.
        if in_commands && is_continuation(&flat, trimmed) {
            continue;
        }
        out.push(line.to_string());
    }
    out.join("\n")
}

/// The full reference as a STRING, so `kern <verb> --help` can serve a slice of the very same text.
///
/// `kern volume --help` used to print this whole page, and so did `pod`, `config`, `compose`,
/// `image` and `top`: six out of six subcommands answered the universal `<tool> <verb> --help`
/// habit with a 160-line wall in which the reader has to find their verb. Writing a second help
/// text per verb is the obvious fix and the wrong one, because two texts describing one parser
/// drift, which is the defect class this project keeps paying for. So there is still exactly one
/// text and [`help_for`] filters it.
fn help_text(p: &crate::ui::Palette) -> String {
    let (b, c, d, z) = (p.b, p.c, p.d, p.z);
    // The compose sub-verbs come from COMPOSE_VERBS, so help cannot describe a set of verbs the
    // parser does not accept, nor omit one it does.
    let cv = compose_verbs_help();
    format!(
        "\
  {b}kern {ver}{z}{d}: {tag}{z}

{b}USAGE:{z}
    kern <COMMAND> [ARGS]

{b}COMMANDS:{z}
  {d}Essentials{z}
    {c}box{z} <name> (--rootfs <dir>|--image <ref>) [opts] [-- CMD...]   Run CMD in a sandbox
    {c}box{z} <name> --plan                                              Preview the isolation sequence + device grants
    {c}run{z} [opts] <image> [CMD...]                                    Run CMD in a sandbox from <image>, docker run's shape (box's options); -d prints the name
    {c}exec{z} <name> [-d] [-i|-t|-it] [-u <user>] [--env K=V] [-w <dir>] [--] [CMD...]  Run CMD in a running box (-d: in the background)
                                                                     -t allocates a PTY; -i only keeps stdin attached, so
                                                                     `exec -i <box> psql … < file.sql` reaches EOF instead of hanging
                                                                     CMD runs as the box's own user (the image's USER, --user), like docker exec;
                                                                     -u <user>[:<group>] picks another account of the box (a name or a number,
                                                                     from the box's own /etc/passwd); -u root is box root
                                                                     --isolate: CMD in a session nested in the box (own pid/mount/net, private
                                                                     /tmp); --isolate-share-net keeps the box's network; --isolate-workspace
                                                                     P[:ro|:overlay] gives it P read-only or copy-on-write
    {c}ps{z} [-a] [--json] [-q] [--filter name=|status=|id=|label=|pod=|health=] [--format T] [--no-trunc] [--last N|-n N]  List boxes (-a also lists recently-exited: transient, gc-reaped, no name hold)
                                                                     health= is healthy|unhealthy|starting|none; --last N keeps the N newest across live and exited (implies -a), newest first
                                                                     a row is an INSTANCE, not a name: a name reused after a box exited appears once per instance, identified by PID
                                                                     the exited rows are DETACHED boxes: the exit note is written by the supervisor, which a foreground box has none of
                                                                     -a also lists `box --keep` and `kern create` boxes, which are state on disk and NOT transient: status=kept selects exactly those, and `kern start` runs one
                                                                     a `--restart` box between two runs is UP and listed without -a, as `restarting (code)`; status=restarting selects those
                                                                     --last N is about boxes that RAN, so it does not list the kept ones (they outlive the boot and share no clock with a run)
                                                                     --format fields: .Names .ID .Image .Command .Ports .URL .Pod .Service .Status .State .Health .ExitCode .RunningFor .Labels .Label \"k\"
                                                                     --format json prints Docker's line per box (`docker ps --format json`)
                                                                     .Status is Docker's (Up 4 seconds (healthy), Exited (3) 4 seconds ago, Created), .State the word (running, exited); `table ...` prints headers
    {c}logs{z} <name>|--all [--tail N] [-f|--follow] [-t|--timestamps] [--since T] [--until T]  Show a box's output
                                                                     --all: every box's, one stream ordered by time, each line `box  | `; --tail is per box
                                                                     --since/--until take 10m, 1h30m, unix seconds, or RFC3339 UTC; a line the index cannot place in time is kept
                                                                     a kept or --restart always box shows its earlier runs too (the last 16); --tail N counts the last run
                                                                     -t: the recorded time per line, bucketed from 100 ms; `-` where none was recorded
                                                                     -f is a diagnostic stream, not an audit log: under load it may drop a line, never reorder time
    {c}stop{z} [-t N] <name>... | --all                                  Stop containers, or all; -t: seconds before the kill

  {d}Images{z}
    {c}search{z} <query> [--json]                                        Search the public image registry
    {c}pull{z} <image> [-q|--quiet]                                      Fetch an image into the cache (`--image` uses it)
                                                                     -q prints the resolved reference and nothing else, for `ref=$(kern pull -q X)`
    {c}pull{z} <image> --dest <dir> [--platform os/arch]                 Extract a rootfs instead, for `--rootfs`
    {c}push{z} <local-ref> [as <remote-ref>]                             Publish a cached image to a registry
    {c}tag{z} <src> <dst> [--platform P]                                 Give a cached image a second name
    {c}commit{z} <box> <image>                                           Snapshot a running box's fs into a reusable image (warm start)
    {c}build{z} -t <name> [-t <name>…] [-f <file>] [--build-arg K=V] [--build-context N=DIR|docker-image://REF] [--target S] [ctx|-]  Build a local image; without -f it reads a Containerfile, else a Dockerfile (--target: stop at that `FROM … AS S` stage; `-` or -f -: from stdin)
    {c}build{z} --check [-f <file>] [--build-arg K=V] [ctx]              Say what kern does with every instruction of that file, and build NOTHING
                                                                     --progress auto|tty|plain|json|quiet (also on compose, before the verb or after up/build/pull):
                                                                     plain = the step lines, json = one event per line on stdout, quiet = none;
                                                                     each step says how long it took last time; KERN_PROGRESS sets the default
                                                                     Exit 0 if it builds here; the lines kern does not act on are marked `dropped`
                                                                     -t is repeatable: one build, every name applied (layers shared, not copied)
                                                                     --secret id=X,src=FILE|env=VAR and --ssh default|ID=KEY: what RUN --mount=type=secret|ssh read
                                                                     --platform A[,B]: build for those platforms (qemu-user for another arch); --no-cache: reuse nothing
    {c}images{z} [<repo>] [--json] [--digests] [--filter K=V] [--format T]  List pulled (cached) images (<repo> = --filter reference=<repo>)
                                                                     --filter: reference=PAT (`*` allowed; no tag = any tag), dangling=BOOL, label=K or K=V, before=REF, since=REF
    {c}image{z} ls|inspect|rm|pull|push|tag|save|load|build             The same verbs grouped under `image` (one parser each, not a second)
    {c}image history{z} <image> [--json] [--no-trunc] [-q] [--platform P] The image's steps, newest first, with each layer's compressed size
    {c}rmi{z} [-f] <image>...                                            Remove cached images (frees unshared layers); -f also one a stopped container uses
    {c}save{z} <image>... [-o file]                                      Export images to one tar (the common image-archive format)
    {c}load{z} [-i file] | --from-docker <image>...                      Import an image from a tar, or from Docker's own engine (`docker save`; Docker is only read)
    {c}builds{z} [<tag>] [--status S] [-n N] [--json]                    List past builds; S is ok|warn|failed|running|interrupted
    {c}build{z} logs|inspect|rm|prune <id>                               Inspect/manage build-history records

  {d}Manage boxes{z}
    {c}top{z}                                                            Interactive task manager (TUI): host, every GPU, boxes, sandboxes (finished too)
    {c}top{z} --json [--tab T,..] [--stream [--interval S]]               The same frames as JSON for a program: one, or one a line every S s (NDJSON)
    {c}top{z} <name>                                                     The processes of one box, `ps -ef`'s columns (as `docker top`)
    {c}stats{z} [--json] [--no-stream] [name...]                         Per-box memory + CPU (always a snapshot; --no-stream names that, `kern top` is the live view)
    {c}browser{z} [url] [--egress-allow H] [--profile P]                  Kern Browser in one window: the browser and a chat; type or say what you want, the AI you choose does it (Claude Code with your subscription, OpenRouter, Gemini, OpenAI, Anthropic, or a model on this computer), you watch and can take over
                                                                     closing its window closes it, its isolated browser with it (so do ⏻ in its panel and kern browser stop); while it is open kern browser again opens its page at once; --foreground: in this terminal, Ctrl-C closes it too
                                                                     in its Settings: the AI, the voice (who hears you, who reads the answers, live commentary), the search engine, a floating chat island; each start is a new session on a blank page; the browser's sound and clipboard reach this computer
                                                                     📎 gives the AI images and text files; the downloads folder can be shown to the isolated browser read-only as /tmp/Kern Browser (🔒 beside its path, off by default)
                                                                     on a Linux desktop its first start puts Kern Browser in your applications (an icon; again: kern browser --launcher); ⏻ in its panel quits it
                                                                     --downloads DIR (or off): where its downloads are saved (default: your downloads folder, its Kern Browser folder; kept for the next starts)
    {c}browser stop{z}                                                   Close Kern Browser and its isolated browser (as ⏻ in its panel)
    {c}browser ls{z} [--json]                                            The running browsers and their URLs (desktop passwords included), then those that ended by themselves
    {c}browser{z} <name> [url] [--desktop] [--open] [--profile P] [--ca FILE] [--network MODE] [--egress-allow H] [--json]  A browser for AI agents, in a kern container: Chromium with its own sandbox on, DevTools on this host's loopback (--desktop: a visible one, behind a password; --open: that one, opened in your browser)
                                                                     e.g. kern browser web --open   ·   kern browser web --open --egress-allow wikipedia.org,wikimedia.org (those sites only)
                                                                     an agent drives it over the DevTools address it prints: claude mcp add kern-browser -- npx -y @playwright/mcp --cdp-endpoint <DevTools>
                                                                     --profile P keeps cookies and logins (volume kern-browser-profile-P; one browser writes it), --profile-readonly starts from a copy and writes nothing back (as many as wanted); --ca FILE trusts your authority
                                                                     --desktop gives a full page and a view-only one (input refused), --desktop-ttl 30m ends their links; --close-with PID removes it when that process ends; also --memory M, --cpus N, --pids-limit N, -e, -v, --port P, --desktop-port P, --size WxH, --image I (or KERN_BROWSER_IMAGE)
    {c}browser rm{z} <name>...                                           End browsers: one that writes a profile is stopped first, so its cookies are written
    {c}browser profile{z} (ls [--json]|copy <src> <dst>|rm <name>...)     The kept profiles, who writes and who reads each; copy one; forget them
    {c}sandbox run{z} [-l python|node|sh] [--image I] [--net] [--memory M] [--gpus G] [--timeout S] <code|->  Run code in a one-off sandbox: no network (--net: the host's, loopback included), read-only, the SDKs' caps
    {c}sandbox create{z} <name> [--image I] [--net] [--memory M] [--gpus G] | {c}exec{z} <name> [-l L] <code|-> | {c}rm{z} <name>  A sandbox that stays up between calls
    {c}sandbox{z} ls [--json] | history [-n N] [--failed] [--all] [--json] | stats [--all] [--json]  Sandboxes (SDK, MCP, `sandbox run`, OpenSandbox): running now, finished, outcomes
    {c}sandbox show{z} [<box>] [-n N] [--json]                         The code SDK sandboxes ran and their output (kept with the history)
    {c}sandbox{z} keep|clear [memory|disk|off]                             Where the finished ones are kept (default memory: until reboot), or remove them
    {c}inspect{z} <name> [--json] [-f|--format T] [--platform P]         Full detail for one box, running or kept (stopped, or between two runs); -f renders a Go-style template
                                                                     (`-f '{{{{.State.Status}}}}'`, the common field paths; .Image is the image's id, .Config.Image its name);
                                                                     --platform picks an image's entry for that platform
    {c}port{z} <box> [<container-port>[/tcp|/udp]]                       Host address serving that box port, or every mapping it has
    {c}port-forward{z} <box> [--address A] [LOCAL:]PORT...              A running box's port on 127.0.0.1 until Ctrl-C, no restart (your user only)
    {c}attach{z} <name>                                                  Enter a `-dit`/`-di` box (Ctrl-P Ctrl-Q detaches); any other: follow its output
    {c}cp{z} [-L] <box>:<src> <dst> | [-L] <src> <box>:<dst>               Copy files or directories host<->box, running or kept (stopped, or between two runs) (- = a tar on stdout/stdin; -L follows a symlink SRC)
    {c}pause{z} <name>... | --all                                        Freeze containers (cgroup freezer)
    {c}unpause{z} <name>... | --all                                      Thaw frozen containers
    {c}kill{z} [-s SIGNAL] <name>... | killall                           Kill containers at once (SIGKILL), or send SIGNAL to the init
    {c}create{z} [OPTIONS] IMAGE [CMD...]                                A kept box recorded and not started (box's options, --name N); prints its name
    {c}start{z} [-a] <name>...                                           Run a `box --keep`/`create` box again, on the layer it left behind; -a follows its output
    {c}restart{z} [-t N] <name>...                                       Stop a kept box and start it again, or start it if stopped (N: seconds before the kill)
    {c}rm{z} [-f] [-v] <name>...                                         Remove a stopped or exited box, its record, its layer and its anonymous volumes (-v is accepted: they always go); -f stops a running one first. Prints each name removed
    {c}rename{z} <old> <new>                                             Give a box (running or kept) a new name
    {c}update{z} [--memory M] [--cpus N] [--pids-limit P] [--timeout S] <box>  Change a box's caps: live when running (needs delegated cgroup), and a kept box's record
                                                                     --timeout S: a running detached box ends S seconds from now (0: no deadline)
    {c}wait{z} <box>...                                                  Wait for containers to exit and print the code; one that already exited answers at once
    {c}diff{z} <box> [--json]                                            List filesystem changes vs the image (C/D); a kept box's too, running or not
    {c}export{z} <box> [-o file]                                         A running box's filesystem as a tar (stdout without -o)
    {c}container{z} <verb> ...                                           The box verbs under one name (container ls = ps, container top <name> = top <name>)
    {c}container prune{z} [-f]                                           Remove every stopped kept box (asks first; -f does not), as docker container prune
    {c}unshare{z} [--] [CMD...]                                          Run CMD (default: your shell) with the ids a box's files carry on disk
                                                                     (chown/rm what a box's non-root users wrote in a bind), as podman unshare
    {c}compat docker{z} (-- CMD...|link <dir>|unlink <dir>|status)        Run CMD with `docker` answered by kern (kern-docker) and DOCKER_HOST on kern's API, or a recorded `docker` link
    {c}compat docker{z} (enable [--with-cli]|disable|serve|status [--json])  The Docker API on a socket of this user, answered by kern (Testcontainers);
                                                                     beside Docker a `kern` docker context, else DOCKER_HOST at login; --with-cli installs Docker's CLI
                                                                     Windows programs: `kern compat docker pipe` in Windows (\\\\.\\pipe\\kern-docker)
    {c}compat opensandbox{z} (serve [--warm LANG]|status [--json]|key|enable|disable)   The OpenSandbox API on 127.0.0.1:8080, answered by kern: their SDKs and CLI drive kern boxes
                                                                     serve [--port N] [--host A] [--config F]: --config reads their server file (~/.sandbox.toml)
    {c}proxy{z} (trust|untrust|status)                                   HTTPS for the .localhost names, with kern's own local CA
                                                                     (localhost names only): trust adds it to your browsers' stores, untrust
                                                                     takes it out and deletes it
    {c}events{z}                                                         Stream box start/die/rename events (Ctrl-C; best-effort)
    {c}prune{z}                                                          Remove the leftovers of every ended box: logs, health, environment, recorded exit codes (one box: rm <name>)
    {c}gc{z} [--images]                                                  Cleanup: prune + scratch + build layers. --images DELETES every image no container uses
    {c}recover{z}                                                        Reclaim orphaned scratch of dead boxes (also done by gc)
    {c}history{z} [-n N]                                                 Recently-run boxes

  {d}Multi-box{z}
    {c}compose{z} [<file>] [{cv}]  Run a stack (kern TOML or a compose file); [--profile P] selects optional services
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
    {c}up{z} [--no-pod|--pod|--bridge] [-d] / {c}down{z}                        Bring up / tear down the stack (--no-pod: a namespace per service, peers through relays; --pod: one shared)
                                                                     DEFAULT: a namespace per service, as soon as the stack has two of them.
                                                                     They meet on the pod's bridge, which is Docker's own arrangement.
                                                                     `--bridge` asks for exactly that, explicitly.
                                                                     One service alone keeps a single namespace.
                                                                     When `networks:` SEPARATE two services, relays are built instead.
                                                                     Each service then has its own 127.0.0.1, so two may share a port
    {c}compose{z} <file> {c}watch{z} [service...]                              Rebuild + restart ONE service when its `build:` context changes
    {c}compose{z} <file> {c}port{z} <service> <container-port>                 Print the host address serving that box port (non-zero if none)
    {c}compose{z} <file> {c}scale{z} <service>=<n>...                           Set how many replicas each named service runs (up -d --no-recreate --scale)
    {c}compose{z} <file> {c}run{z} [--rm] [--no-deps] <service> [cmd...]       One-off box from a service definition, in the foreground; its exit code is kern's
    {c}compose{z} <file> {c}cp{z} <service>:<path> <dst> | <src> <service>:<path>  Copy a file in or out, naming the SERVICE rather than the box
    {c}compose{z} <file> {c}exec{z} [-T] <service> <cmd...>                     Run a command in a RUNNING service; its exit code is kern's
    {c}compose{z} <file> {c}ps{z} [-q] [--services] [--format json|T]          Docker's table (NAME IMAGE COMMAND SERVICE CREATED STATUS PORTS); -q ids, json NDJSON
    {c}compose{z} <file> {c}config{z} [service...] [--format yaml|json] [--services|--images|--volumes|--networks|--profiles|--environment|--variables|--hash S] [--no-interpolate] [-q] [-o F]  The project as Docker Compose prints it; kern's summary on stderr
    {c}up{z} [-d] [--wait [--wait-timeout N]] / {c}down{z} [-v] [--remove-orphans]  --wait holds until every service is ready (-d alone exits 0 if one dies at once); down -v deletes this project's named volumes
    {c}up{z} [--abort-on-container-exit] [--exit-code-from <service>]        Stop the stack when a service exits, and adopt that service's status
    {c}pod{z} create <name> [--no-outbound] [--no-uid-range] [--bridge <cidr>]...  Shared-network pod: peers reach each other by name.
                                                                        Members share the user and network namespaces; a sub-uid
                                                                        range is mapped by default, --no-uid-range asks for the
                                                                        single-uid map instead. With --bridge each member keeps its
                                                                        own namespace and a 127.0.0.1 no peer can reach; each further
                                                                        --bridge is another network, with no forwarding between them
    {c}pod{z} ls [--json] | {c}pod{z} rm <name>                                List pods, or remove one
    {c}network{z} create <name> | {c}network{z} ls [--json] | {c}network{z} inspect <name> [--json] [-f T] | {c}network{z} rm <name>  A network shared between projects (compose `external: true`); alias: net
    {c}network{z} connect [--alias A] <network> <box> | {c}network{z} disconnect <network> <box>  A running box onto or off another network of its stack, as docker network connect
                                                                     Services of DIFFERENT files on one resolve and reach each other by name

  {d}Config & storage{z}
    {c}config{z} [edit|clear]                                            Edit kern.toml, or remove it (alias: cfg)
    {c}config set{z} <key> <value>                                       Set a [kern] key, e.g. log_max_size 10m, build_keep 200, log_keep_ended 24h
    {c}config get{z} [<key>] [--json]                                    The [kern] keys and their values; one key prints its value, exit 1 if unset, 3 if kern.toml does not parse
    {c}config unset{z} <key>                                             Remove a [kern] key, back to kern's default
    {c}validate{z} [path]                                                Check a kern.toml
    {c}self-update{z} [--check [--json]] [--to X.Y.Z] [--rollback]       Replace kern with a newer SIGNED release (keeps the old one for --rollback)
    {c}uninstall{z} [--yes] [--keep-images]                              Remove everything kern created (lists it first)
    {c}examples{z}                                                       Print an example kern.toml (alias: example)
    {c}volume{z} <create|rm|edit|prune> / <ls|inspect> [--json]          Manage named volumes (alias: vol)
                                                                     `create <n> --path DIR` (or --opt device=DIR) keeps one's data
                                                                     in DIR; `ls` and `inspect` say where (`path` in --json)
    {c}login{z} [registry] [--username U] [--password-stdin|--password P] / {c}logout{z} [registry]  Registry credentials (private pulls)
                                                                     The credentials are CHECKED against the registry before they are
                                                                     stored, so a bad one fails here and not at the next push

  {d}Diagnostics{z}
    {c}doctor{z} [--apparmor-profile]                                    Preflight: will boxes run here?
    {c}info{z}                                                           Runtime + host snapshot
    {c}version{z} [--json]                                               kern's version; --json adds the `kern top --json` schema
    {c}bench{z} (--image <ref>|--rootfs <dir>) [--bind-rootfs] [-n N] [--compare docker|podman] [--json]  Time box start→exit latency
                                                                     with the floor and an A/A noise interval; a comparison paired run by run
    {c}completions{z} <bash|zsh|fish>                                    Print a shell-completion script

{b}OPTIONS for box and run:{z}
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
                         `--entrypoint \"\"` clears it). Discards the image's CMD too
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

{b}OPTIONS:{z}
    -V, --version  Print version (`--version --json`: the version and the schema of `kern top --json`)
    -h, --help     Print this help

{d}Docs & issues: {z}{c}https://github.com/getkern/kern{z}",
        ver = kern_common::VERSION,
        tag = kern_common::TAGLINE
    )
}

/// Does this line of the command reference declare `verb`?
///
/// Matching the FIRST token was not enough, and the three it missed are the three that are documented
/// as the second half of a pair: `kill <name>... | killall`, `up … / down`, and
/// `login [registry] … / logout [registry]`. Each of those is a real verb the parser accepts, and
/// each answered `kern <verb> --help` with the entire 184-line reference, because nothing matched and
/// the caller falls back to printing everything.
///
/// So the head of the line is read instead: the part before the description column, with `<…>`, `[…]`
/// and `(…)` removed so a placeholder or an option list cannot supply a false match. `volume
/// <create|rm|edit|prune>` therefore declares `volume` and not `rm`, which is a different verb with
/// its own line.
fn line_declares_verb(trimmed: &str, verb: &str) -> bool {
    // The description is separated by two or more spaces; everything before it names the command.
    let head = match trimmed.find("  ") {
        Some(i) => &trimmed[..i],
        None => trimmed,
    };
    let mut depth = 0i32;
    let mut token = String::new();
    let mut found = false;
    for ch in head.chars().chain(std::iter::once(' ')) {
        match ch {
            '<' | '[' | '(' => depth += 1,
            '>' | ']' | ')' => depth = (depth - 1).max(0),
            c if depth == 0 && (c.is_ascii_alphanumeric() || c == '-') => token.push(c),
            _ if depth == 0 => {
                if token == verb {
                    found = true;
                }
                token.clear();
            }
            _ => {}
        }
    }
    found
}

/// `kern <verb> --help`: the lines of the full reference that describe THAT verb.
///
/// What it selects, in order:
///   1. every `COMMANDS:` line whose first coloured token is the verb, so `box <name> …` and
///      `box <name> … --plan` both come out for `box` while `ps` does not match `push`;
///   2. the verb's own `OPTIONS for <verb>:` block, if the reference carries one;
///   3. a pointer to `kern --help`, because a filtered page must say it is filtered.
///
/// Falls back to the whole reference when nothing matched. A verb this cannot find is a verb the
/// COMMANDS section does not document, and answering that with an empty page would hide the real
/// defect; `every_verb_has_its_own_help` fails on it instead.
pub fn help_for(verb: &str) -> Result<(), Error> {
    let p = crate::ui::Palette::detect();
    let full = help_text(&p);
    // Colour codes sit between the indent and the verb, so matching is done on the line with the
    // escapes REMOVED. Comparing against the raw line would silently stop matching the day the
    // palette changes, and it would stop matching in the direction that looks like success.
    //
    // This is `strip_ansi` and NOT `scrub`-then-`replace`, which is what it was and which was broken
    // in exactly the configuration nobody tests in: `scrub` deletes the ESC byte first, so the
    // `[1m` tail survives and the subsequent `replace(p.b, …)` searches for a sequence that is no
    // longer there. Every match then failed and the filter fell back to the whole reference. With
    // stdout captured the palette is empty and the bug is invisible, which is why the test that
    // covers this saw 75 lines while a terminal saw 161. It is also five allocations per line
    // against one.
    let plain = |s: &str| -> String { strip_ansi(s) };
    let mut out: Vec<String> = Vec::new();
    let mut in_commands = false;
    let mut in_verb_options = false;
    // Set while the last COMMANDS line emitted was the asked-for verb, so its continuations follow.
    let mut carry = false;
    for line in full.lines() {
        let flat = plain(line);
        let trimmed = flat.trim_start();
        if flat.contains("COMMANDS:") {
            in_commands = true;
            continue;
        }
        if trimmed.starts_with("OPTIONS for ") {
            // "OPTIONS for box:" → "box"
            let which = trimmed
                .trim_start_matches("OPTIONS for ")
                .trim_end_matches(':')
                .trim();
            // "box and run" is one block for both verbs.
            in_verb_options = which.split(" and ").any(|w| w.trim() == verb);
            in_commands = false;
            if in_verb_options {
                out.push(line.to_string());
            }
            continue;
        }
        if trimmed.starts_with("OPTIONS:") {
            in_commands = false;
            in_verb_options = false;
            continue;
        }
        if in_verb_options {
            out.push(line.to_string());
            continue;
        }
        // INDENTATION DECIDES WHAT A LINE IS, and it has to decide FIRST. The continuation rule
        // below already said so, but it was consulted second, so a continuation whose first word
        // happens to be the verb was read as a signature: `kern compose --help` ended with
        //
        //     compose file names with `external: true`. Services of
        //     DIFFERENT files on one resolve and reach each other by name (alias: net)
        //
        // which is the tail of `network create` in the reference, printed under `compose ps` as if
        // it described it. Being pushed also set `carry`, which then dragged the line after it in.
        // A signature sits at four spaces; anything out at the description column is prose.
        // NOT `!is_continuation(..)`: that helper answers false for a blank line, so the negation
        // would call a line of spaces a signature. The two are the same question only on lines that
        // have content, and this one is asked before that is known.
        let is_signature = flat.len() - trimmed.len() <= 8;
        if in_commands && is_signature && line_declares_verb(trimmed, verb) {
            out.push(line.to_string());
            carry = true;
            continue;
        }
        // A CONTINUATION BELONGS TO THE VERB ABOVE IT, and this filter used to drop every one of
        // them. The reference explains several verbs on the lines UNDER their signature - `up` has
        // five, on when a namespace is shared and when relays are built - and none of it reached
        // `kern up --help`, which is where a reader looks for exactly that. The full reference had
        // it, the per-verb view silently did not, and the two are supposed to be one text.
        //
        // A continuation is recognised by INDENTATION and by nothing else. Every signature in this
        // reference sits at four spaces; a continuation sits out at the description column. Trying to
        // tell them apart by content does not work and was tried: the first thing a continuation
        // says is a word, exactly like a verb, so "starts with a letter" excluded all five of `up`'s
        // lines while letting nothing useful through. `carry` is cleared by any line that declares a
        // verb, so a continuation can never attach to a verb other than the one it follows.
        if in_commands && carry && is_continuation(&flat, trimmed) {
            out.push(line.to_string());
            continue;
        }
        if in_commands && !trimmed.is_empty() {
            carry = false;
        }
    }
    if out.is_empty() {
        println!("{}", crate::ui::logo(&p));
        println!("{full}");
        return Ok(());
    }
    println!(
        "{b}kern {verb}{z}{d} - from the full reference ({z}{c}kern --help{z}{d} for everything){z}",
        b = p.b,
        z = p.z,
        d = p.d,
        c = p.c
    );
    for line in &out {
        println!("{line}");
    }
    Ok(())
}

/// `kern prune` - garbage-collect leftover `logs/` and `health/` sidecar files from boxes that are
/// no longer running (a detached box's captured log outlives it). Live boxes are never touched.
/// Reports what it reclaimed (feedback-first: an explicit "nothing to prune" rather than silence).
pub fn prune() -> Result<(), Error> {
    let (removed, freed) = registry::prune();
    let p = crate::ui::Palette::detect();
    if removed == 0 {
        println!("{}nothing to prune{}", p.d, p.z);
    } else {
        let files = if removed == 1 { "file" } else { "files" };
        println!(
            "{}pruned{} {removed} {files}, freed {}",
            p.g,
            p.z,
            human_bytes(freed)
        );
    }
    Ok(())
}

/// Delete the whole cache: renamed first and `starts` let go, so a container that starts meanwhile finds
/// an empty cache and does not wait. In place, still held, where the cache is a link or a mount.
fn clear_cache(cache: &std::path::Path, starts: Option<std::fs::File>) -> std::io::Result<()> {
    let aside = super::imagecache::aside_of(cache);
    if cache.is_symlink() || std::fs::rename(cache, &aside).is_err() {
        return crate::commands::remove_tree_mapped(cache);
    }
    drop(starts);
    crate::commands::remove_tree_mapped(&aside)
}

pub fn gc(images: bool) -> Result<(), Error> {
    prune()?;
    // Sweep orphaned build layers: a `kern build` that changes a RUN/COPY leaves its old layer dirs
    // in `L/`, referenced by no image. Delete any `L/<key>` (+ `.ok`) not named in a `<tag>.layers`
    // manifest - bounds the layer cache without nuking the shared, still-referenced layers.
    // One look for all that `gc` takes from the cache: 100 containers' mounts are read once.
    let cache = cache_dir();
    let hold = registry::hold_builds(&cache);
    let mut used = InUse::read(&cache);
    drop(used.last_look(&cache));
    let swept = super::imagecache::sweep_layers(&cache, None, &used, hold);
    if swept.removed > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}swept{} {} orphaned build layer{}, freed {}",
            p.g,
            p.z,
            swept.removed,
            if swept.removed == 1 { "" } else { "s" },
            human_bytes(swept.freed)
        );
    }
    // WHAT COULD NOT BE RECLAIMED IS SAID OUT LOUD, with the bytes and the reason. Before this the
    // sweep dropped a failed removal silently, so `gc` reported only what had worked and the rest
    // stayed on disk with nothing to point at it - the same shape as `gc --images` printing success
    // over an untouched cache, which is a defect this file already carries a comment about.
    //
    // A NOTE AND NOT AN ERROR, which is the one difference from that case: `gc --images` clears the
    // whole cache, so a failure there means nothing happened at all, while this sweep removed every
    // layer it could and is reporting the remainder. The exit code stays 0 because the command did
    // its job; the bytes are named so nobody has to go looking for them. Their sentinels are gone,
    // so none of them can be read as a build-cache hit.
    if let Some(note) = swept.stuck_note("build layer") {
        eprintln!("{note}");
    }
    // Reclaim orphaned box scratch too (the piece `recover` used to own alone) so `gc` is the single
    // full local cleanup and crashed-box overlay dirs don't accumulate unnoticed.
    let (rec, rfreed) = sweep_orphan_scratch();
    if rec > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}recovered{} {rec} orphaned box scratch dir{}, freed {}",
            p.g,
            p.z,
            if rec == 1 { "" } else { "s" },
            human_bytes(rfreed)
        );
    }
    // Retired/staging image dirs left by `--pull always` (`<ref>.old-*` / `<ref>.pull-*`). Removed
    // ONLY when no box is running: a live box may still hold a retired dir's inodes via its overlay
    // mount (overlayfs opens lower files on demand), so deleting one under a running box would yank it.
    // Entries no ref can reach: a key written by an older `sanitize_ref` is a directory nothing
    // resolves, nothing refreshes and no other sweep collects. Found by a later pass with
    // `alpine` under two keys, listed as two `alpine:latest`.
    let (unreach, ufreed) = crate::commands::imagecache::sweep_unreachable_images(&cache, &used);
    if unreach > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}removed{} {unreach} image entr{} no reference can reach, freed {}",
            p.g,
            p.z,
            if unreach == 1 { "y" } else { "ies" },
            human_bytes(ufreed)
        );
    }
    let retired = sweep_retired_images(&cache, &used);
    if retired > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}removed{} {retired} stale --pull-always image dir{}",
            p.g,
            p.z,
            if retired == 1 { "" } else { "s" }
        );
    }
    // Reap NATs whose namespace is gone. A `pasta` started without its netns watch - the fallback a
    // host that refuses the netns-directory open forces - lives until teardown signals it, so a
    // stack that was killed rather than taken down leaves one per service running for the life of
    // the session. MEASURED before this existed: 27 of them, hours old. See `sweep_orphan_nats` for
    // the two conditions that decide a victim.
    let nats = crate::pod::sweep_orphan_nats();
    if nats > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}terminated{} {nats} NAT{} whose namespace is gone",
            p.g,
            p.z,
            if nats == 1 { "" } else { "s" }
        );
    }
    // Reap `kern wait` exit sidecars of boxes whose supervisor is gone and were never waited on.
    let waited = registry::sweep_waitexit_dead();
    if waited > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}removed{} {waited} stale wait-exit record{}",
            p.g,
            p.z,
            if waited == 1 { "" } else { "s" }
        );
    }
    // Reap ORPHANED boxes: a detached box whose SUPERVISOR was SIGKILL'd/OOM'd, but whose PID 1 and
    // `-p` forwarder outlived it - still running, still holding the host port. `list()` now surfaces
    // these as `orphaned` (they used to vanish from the registry while alive); `gc` SIGKILLs each one's
    // recorded cgroup at once (`cgroup.kill`) and drops its record, so a burst of crashed supervisors
    // does not leak ports and processes until the next explicit `kern stop`.
    let orphans = registry::list()
        .into_iter()
        .filter(|b| b.orphaned)
        .filter(registry::reap_orphan)
        .count();
    if orphans > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}reaped{} {orphans} orphaned box{} (supervisor died, cgroup still live)",
            p.g,
            p.z,
            if orphans == 1 { "" } else { "es" }
        );
    }
    // Reap orphaned box CGROUP dirs under kern.slice too (the direct-cap path leaves an empty
    // `kern-box-*` cgroup when a box is SIGKILL'd; normally the next box start sweeps it, but `gc`
    // should too so they don't linger between bursts).
    let boxc = kern_isolation::gc_orphan_box_cgroups();
    if boxc > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}reaped{} {boxc} orphaned box cgroup{}",
            p.g,
            p.z,
            if boxc == 1 { "" } else { "s" }
        );
    }
    if images {
        let p = crate::ui::Palette::detect();
        let cache = cache_dir();
        let freed = dir_size(&cache);
        // A clearing that was killed left the cache under this name.
        if let Ok(rd) = std::fs::read_dir(cache.parent().unwrap_or(&cache)) {
            for e in rd.flatten() {
                let name = e.file_name();
                let pid = name.to_str().and_then(|n| n.strip_prefix("images.old-"));
                let pid = pid.and_then(|p| p.split('.').next()?.parse::<i32>().ok());
                if pid.is_some_and(|p| p > 0 && !kern_isolation::signal::alive(p)) {
                    let _ = crate::commands::remove_tree_mapped(&e.path());
                }
            }
        }
        let hold = registry::hold_builds(&cache);
        let mut used = InUse::read(&cache);
        let starts = used.last_look(&cache);
        if !used.nobody() {
            drop(starts);
            let freed = super::images::remove_unused(&cache, &mut used, hold);
            println!(
                "{}removed{} the images no container uses, freed {}",
                p.g,
                p.z,
                human_bytes(freed)
            );
        } else if freed == 0 {
            println!("{}no cached images{}", p.d, p.z);
        // `remove_tree_mapped`, not `remove_tree_forced`: the cache now holds layers unpacked with the
        // image's own ownership, so it contains directories this process does not own and cannot
        // chmod. MEASURED before this line changed: `kern gc --images` failed with "Permission
        // denied ... is owned by uid 100041, not you" and cleared nothing. `rmi` and `volume rm` take
        // the same path, for the same reason.
        } else if let Err(e) = clear_cache(&cache, starts) {
            // A FAILURE, not a note. This printed to stderr and returned Ok, so `kern gc --images &&
            // echo cleaned` printed "cleaned" over an untouched cache: the caller had no way to tell.
            return Err(Error::Sandbox(format!(
                "could not clear the image cache: {e}"
            )));
        } else {
            println!(
                "{}reclaimed{} the image cache, freed {}",
                p.g,
                p.z,
                human_bytes(freed)
            );
        }
    }
    // LAST, AFTER EVERY REAPER. The health sidecars are the one artefact nothing swept: measured,
    // SIGKILL a detached box's supervisor and both its entry and its health record survive; the
    // reapers above remove the entry and used to leave the record, so a host accumulated one file per
    // abnormally-terminated box, forever. Placed here and not earlier for a measured reason: an
    // orphaned box is still LIVE in the registry until the reaper above collects it, so a sweep that
    // ran first saw it as live and kept its record.
    let live: Vec<(String, i32)> = registry::list()
        .into_iter()
        .map(|b| (b.name, b.pid))
        .collect();
    let swept_health = registry::sweep_health(&live);
    if swept_health > 0 {
        let p = crate::ui::Palette::detect();
        println!(
            "{}swept{} {swept_health} stale health record{}",
            p.g,
            p.z,
            if swept_health == 1 { "" } else { "s" }
        );
    }

    Ok(())
}

/// `kern bench [--rootfs R] [-n N]` - measure end-to-end box start→exit latency by running N throwaway
/// boxes (each `/bin/true`, foreground) and timing them, then reporting min/median/avg/max +
/// boxes/sec. This is the real user-facing number (it spawns `kern box` just like you would), so it's
/// the honest figure to quote. Needs a `--rootfs` with a `/bin/true` (any busybox/distro rootfs).
pub fn bench(
    rootfs: Option<&str>,
    image: Option<&str>,
    bind_rootfs: bool,
    count: u32,
    compare: Option<&str>,
    json: bool,
) -> Result<(), Error> {
    // `--image` resolves through the SAME cache path `kern box --image` uses, so benching an image
    // measures the box a user would actually run, and a second copy of the pull logic never appears
    // here. Before this, bench was the only verb needing a filesystem that did not accept an image:
    // the one command the README asks a newcomer to run was the one needing two commands first.
    // Bench measures the box a user would actually run, so it spawns the SAME command they would:
    // `--rootfs <dir>` or `--image <ref>`, passed through verbatim. Resolving an image to a directory
    // here would have been wrong twice: a locally built image resolves to a COLON-JOINED layer chain
    // that `--rootfs` does not accept, and the timing would stop describing the command being quoted.
    let (flag, value) = match (rootfs, image) {
        (Some(_), Some(_)) => {
            return Err(Error::Usage(
                "bench takes --rootfs <dir> OR --image <ref>, not both",
            ))
        }
        (Some(r), None) => {
            if !std::path::Path::new(r).is_dir() {
                return Err(Error::Sandbox(format!("--rootfs '{r}' is not a directory")));
            }
            ("--rootfs", r)
        }
        (None, Some(img)) => {
            // Warm the cache BEFORE timing: a first-run pull is network time, not box-start time,
            // and folding it into the first sample would inflate max and slander the number.
            resolve_image(img)?;
            ("--image", img)
        }
        (None, None) => {
            return Err(Error::Usage(
                "bench needs --image <ref> (e.g. kern bench --image alpine) or --rootfs <dir>",
            ))
        }
    };
    // THE MEASUREMENT IS `crate::bench`'s: the floor, an A/A interval, and a comparison only when
    // asked and paired run by run, around the same box this verb always timed.
    crate::bench::run(&crate::bench::BenchArgs {
        flag,
        value,
        bind_rootfs,
        runs: count as usize,
        compare,
        json,
    })
}

/// `kern update <box> [--memory M] [--cpus N] [--pids-limit P]` - change a RUNNING box's cgroup v2
/// caps in place (Docker `update`), no restart. Writes `memory.max`/`cpu.max`/`pids.max` straight into
/// the box's delegated cgroup and records the memory/pids caps back in the registry; each knob is
/// best-effort where its controller isn't delegated (the same policy as box start). At least one knob
/// is required. Note: lowering `--memory` below live usage can trigger the OOM killer inside the box,
/// exactly as `docker update` does.
///
/// Across a RESTART: an in-process-supervised box (`--restart on-failure`, or an `always` pod member)
/// re-reads the recorded **memory/pids** caps on each restart and re-applies them, so those PERSIST
/// (Docker parity). `--cpus` is applied live but is NOT recorded (the `Instance` has no cpu field), so a
/// cpu change does NOT survive an in-process restart - the box comes back on the spec's cpu quota. A
/// systemd-managed box (a standalone `--restart always`/`unless-stopped`) is instead rebuilt from its
/// original spec by the unit's re-exec, and its OUTER scope also caps it: RAISING a cap above the outer
/// one takes effect only after that rebuild, LOWERING always bites.
/// The systemd scope kern made for a box (`kern-box-<pid>.scope`, its cgroup's parent), by unit name.
fn box_scope_unit(cg: &std::path::Path) -> Option<&str> {
    cg.parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| n.starts_with("kern-box-") && n.ends_with(".scope"))
}

/// THE SCOPE FOLLOWS THE UPDATE, to the ceilings a start with these caps would have given it.
///
/// A box on the scope path is capped twice: by its own cgroup, at what was asked for, and by the
/// scope kern created for it, a little above (`scope_memory_max`, `CPUQuota=`). An update wrote only
/// the box's own, so raising a cap changed nothing. MEASURED on a Jetson: a box started with `--cpus
/// 0.5 --memory 64m`, then `update --cpus 2 --memory 256m`: the box's `cpu.max` read 200000 and the
/// scope's still 50000, the box's `memory.max` 256 MiB and the scope's 68 MiB, so the old caps held.
///
/// ⛔ WRITTEN TO THE SCOPE'S OWN FILES, NEVER THROUGH `systemctl set-property`. That was tried and
/// measured: systemd realised the scope again and rewrote its `cgroup.subtree_control` to what it
/// knew, so the box's cgroup lost its `memory` and `pids` controllers and with them every cap (the
/// files were gone). The scope's directory is the user's, so the write needs nothing. A controller
/// the scope does not have is skipped here; the box's own write then says so.
fn scope_follow(cg: &std::path::Path, memory: Option<u64>, cpus: Option<f64>, pids: Option<u64>) {
    let Some(scope_dir) = cg.parent().filter(|_| box_scope_unit(cg).is_some()) else {
        return;
    };
    if let Some(m) = memory {
        let _ = std::fs::write(
            scope_dir.join("memory.max"),
            super::scope_memory_max(Some(m)).to_string(),
        );
    }
    if let Some(c) = cpus {
        let quota = (c * CPU_PERIOD_US as f64).round().max(1.0) as u64;
        let _ = std::fs::write(
            scope_dir.join("cpu.max"),
            format!("{quota} {CPU_PERIOD_US}"),
        );
    }
    if let Some(p) = pids {
        let v = if p == 0 {
            "max".to_string()
        } else {
            p.to_string()
        };
        let _ = std::fs::write(scope_dir.join("pids.max"), v);
    }
}

/// Move a running box's deadline to `secs` from now (0: none), and say what it is now.
///
/// A box with a deadline watchdog (`kern box -d --timeout`, or an earlier `update --timeout`) gets
/// the new deadline written to its sidecar and the watchdog woken, after the watchdog is proved to be
/// that very process (pid AND start-time: SIGUSR1's default action ends whatever it reaches). A box
/// without one gets one. A foreground box's own `--timeout` is a different timer and still applies.
fn move_deadline(name: &str, pid: i32, secs: u64) -> Result<String, Error> {
    let at = if secs == 0 {
        0
    } else {
        registry::unix_ms().saturating_add(secs.saturating_mul(1000))
    };
    let said = if secs == 0 {
        "no deadline".to_string()
    } else {
        format!("ends in {secs}s")
    };
    match registry::box_deadline(name, pid) {
        Some(d) if d.watchdog_alive() => {
            registry::set_box_deadline(
                name,
                pid,
                registry::Deadline {
                    at_unix_ms: at,
                    ..d
                },
            )
            .map_err(|e| Error::Sandbox(format!("update {name}: writing the deadline: {e}")))?;
            // SAFETY: kill takes plain integers; the target was proved to be the watchdog above.
            if unsafe { libc::kill(d.watchdog, libc::SIGUSR1) } != 0 {
                return Err(Error::Sandbox(format!(
                    "update {name}: the deadline is written but its watchdog could not be woken: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(said)
        }
        _ if secs == 0 => Ok(said),
        _ => {
            if crate::commands::spawn_timeout_stop(name.to_string(), pid, secs).is_none() {
                return Err(Error::Sandbox(format!(
                    "update {name}: could not start the watchdog that ends it"
                )));
            }
            Ok(said)
        }
    }
}

pub fn update(
    name: &str,
    memory: Option<u64>,
    cpus: Option<f64>,
    pids: Option<u64>,
    timeout: Option<u64>,
) -> Result<(), Error> {
    if memory.is_none() && cpus.is_none() && pids.is_none() && timeout.is_none() {
        return Err(Error::Usage(
            "update <box> [--memory M] [--cpus N] [--pids-limit P] [--timeout S] (at least one)",
        ));
    }
    if let Some(secs) = timeout {
        let Some(inst) = registry::find_ref(name) else {
            return Err(Error::NotRunning(format!(
                "no running box named '{name}': --timeout moves the deadline of a running box"
            )));
        };
        let said = move_deadline(&inst.name, inst.pid, secs)?;
        let pal = crate::ui::Palette::detect();
        println!("{}updated{} {}: {said}", pal.g, pal.z, inst.name);
        if memory.is_none() && cpus.is_none() && pids.is_none() {
            return Ok(());
        }
    }
    // THE KNOBS AS `kern box` SPELLS THEM, for a kept box's record (see `keepbox::set_flags`): what
    // Docker's `update` does to a container's configuration, which the next start keeps.
    let as_flags = |mem: Option<u64>, cpu: Option<f64>, pid: Option<u64>| -> Vec<(&str, String)> {
        let mut f = Vec::new();
        if let Some(m) = mem {
            f.push(("--memory", m.to_string()));
        }
        if let Some(c) = cpu {
            f.push(("--cpus", c.to_string()));
        }
        if let Some(p) = pid {
            f.push(("--pids-limit", p.to_string()));
        }
        f
    };
    let Some(inst) = registry::find_ref(name) else {
        // A KEPT BOX THAT IS NOT RUNNING takes the caps into its record, as Docker's `update` on a
        // created or stopped container does; the tutorial's `create`, `update --cpus`, `start`.
        if let Some(dir) = crate::keepbox::dir_of(name) {
            if crate::keepbox::set_flags(&dir, &as_flags(memory, cpus, pids))
                .map_err(|e| Error::Sandbox(format!("update {name}: {e}")))?
            {
                println!("{name}");
                return Ok(());
            }
        }
        return Err(Error::NotRunning(format!(
            "no running box named '{name}' and no kept box by that name"
        )));
    };
    let Some(cg) = registry::box_cgroup(inst.cgroup_pid()) else {
        return Err(Error::Sandbox(format!(
            "box '{}' has no dedicated cgroup - caps are not enforced on this host, nothing to update",
            inst.name
        )));
    };
    scope_follow(&cg, memory, cpus, pids);
    // Best-effort PER KNOB: apply each independently so one controller that isn't delegated doesn't
    // discard the knobs that DID take effect. Collect what applied vs what failed, and record back
    // ONLY the caps that actually stuck (so `ps`/`inspect` never show a cap that silently failed).
    let mut applied: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let (mut mem_ok, mut pids_ok) = (None, None);
    if let Some(m) = memory {
        match write_cgroup(&cg, "memory.max", &m.to_string()) {
            Ok(()) => {
                applied.push(format!("memory={}", human_bytes(m)));
                mem_ok = Some(m);
            }
            Err(why) => failed.push(why),
        }
    }
    if let Some(c) = cpus {
        // cores → quota µs (clamped to ≥1); period fixed. Matches the box-start rendering.
        let quota = (c * CPU_PERIOD_US as f64).round().max(1.0) as u64;
        let line = format!("{quota} {CPU_PERIOD_US}");
        // A BOX STARTED WITHOUT `--cpus` HAS NO CPU CONTROLLER to write: kern asks the systemd scope
        // for one only when a cap is given at start (`CPUQuota=`), and adding it later goes through
        // systemd, which drops the box's other controllers (see `scope_follow`). Said, with the way
        // that works: a kept box takes the cap into its record below, and its next start has it.
        let wrote = write_cgroup(&cg, "cpu.max", &line).map_err(|first| {
            if cg.join("cpu.max").exists() {
                first
            } else {
                format!(
                    "{first}; this box was started without --cpus, so it has no cpu controller to \
                     update live: start it with --cpus (a kept box: this update is recorded, and \
                     `kern restart {}` applies it)",
                    inst.name
                )
            }
        });
        match wrote {
            Ok(()) => applied.push(format!("cpus={c}")),
            Err(why) => failed.push(why),
        }
    }
    if let Some(p) = pids {
        // Docker parity: `--pids-limit 0` means UNLIMITED (`pids.max = max`), NOT "forbid every fork".
        let (val, label) = if p == 0 {
            ("max".to_string(), "pids=unlimited".to_string())
        } else {
            (p.to_string(), format!("pids={p}"))
        };
        match write_cgroup(&cg, "pids.max", &val) {
            Ok(()) => {
                applied.push(label);
                // Record a real cap; "unlimited" (0) isn't stored, so `ps`/`inspect` don't show a `0`.
                if p != 0 {
                    pids_ok = Some(p);
                }
            }
            Err(why) => failed.push(why),
        }
    }
    if mem_ok.is_some() || pids_ok.is_some() {
        registry::update_caps(&inst.name, inst.pid, mem_ok, pids_ok);
    }
    // A RUNNING KEPT BOX keeps the caps for its next start too, as Docker's `update` keeps them in
    // the container's configuration: what was asked, since the start validates it again and a cap
    // that could not be applied live (no cpu controller, see above) is applied there.
    if let Some(dir) = crate::keepbox::dir_of(&inst.name) {
        if let Err(e) = crate::keepbox::set_flags(&dir, &as_flags(memory, cpus, pids)) {
            eprintln!(
                "kern: update {}: the kept record was not updated: {e}",
                inst.name
            );
        }
    }
    if !applied.is_empty() {
        let pal = crate::ui::Palette::detect();
        println!(
            "{}updated{} {}: {}",
            pal.g,
            pal.z,
            inst.name,
            applied.join(", ")
        );
    }
    for why in &failed {
        eprintln!("kern: update {}: {why}", inst.name);
    }
    if applied.is_empty() {
        // Every requested knob failed - surface an error, not a silent success.
        return Err(Error::Sandbox(format!(
            "update {}: no cap could be applied",
            inst.name
        )));
    }
    Ok(())
}

/// `kern events` - stream box lifecycle events (Docker `events`), best-effort. kern is DAEMONLESS, so
/// there is no authoritative event bus: this OBSERVES the registry by polling `list()` every 500 ms
/// and emits `start` when a box appears, `die` when it leaves, and `rename` when a live box's name
/// changes. A box that both starts AND ends inside one 500 ms gap can be missed - it is a convenience
/// monitor, not a guaranteed audit log. Boxes already running when `events` starts are NOT replayed
/// (only NEW transitions are shown), matching `docker events`. Runs until interrupted (Ctrl-C).
pub fn events() -> Result<(), Error> {
    events_filtered(None)
}

/// [`events`], restricted to boxes whose name starts with `prefix`.
///
/// `kern compose <file> events` is the same stream narrowed to one stack. The filter is the NAME
/// PREFIX and not the pod, for the reason `compose ps` documents: a `--no-pod` member carries an
/// empty `pod` field, so a pod filter would stream nothing for exactly the stacks whose members are
/// most separated. Box names are `<pod>-<service>` under both wirings.
///
/// Filtering at the SNAPSHOT means a box outside the stack can never produce an event here, not even
/// a `die`: the unfiltered set was never recorded, so there is nothing to miss from it.
pub fn events_filtered(prefix: Option<&str>) -> Result<(), Error> {
    use std::collections::HashMap;
    // Key on (pid, starttime), NOT pid alone: if a box dies and a NEW box reuses its pid within one
    // poll gap, the differing start-time makes them distinct keys -> a correct `die`+`start`, never a
    // fabricated `rename`. A genuine rename keeps (pid, starttime) and only the name changes.
    let snapshot = || -> HashMap<(i32, u64), String> {
        registry::list()
            .into_iter()
            .filter(|b| prefix.is_none_or(|p| b.name.starts_with(p)))
            .map(|b| ((b.pid, b.starttime), b.name))
            .collect()
    };
    let mut seen = snapshot();
    loop {
        unsafe { libc::usleep(500_000) }; // 500 ms poll - no daemon, negligible cost
        let now = snapshot();
        for (key, name) in &now {
            match seen.get(key) {
                None => emit_event("start", name, key.0, None),
                Some(old) if old != name => emit_event("rename", name, key.0, Some(old)),
                _ => {}
            }
        }
        for (key, name) in &seen {
            if !now.contains_key(key) {
                emit_event("die", name, key.0, None);
            }
        }
        seen = now;
    }
}

/// `kern uninstall [--yes] [--keep-images]` - remove everything kern created on this host.
///
/// A **dry run by default**: it prints the exact paths, their sizes, and which of them are data the
/// user made, then stops. `--yes` performs it. There was no uninstall at all before this, on any
/// platform, and the paths involved held 5.5 GB on the machine where that was noticed - so the verb
/// that removes them has to say what it is about to do before it does it.
///
/// It only touches paths kern OWNS, each taken from the function that creates it rather than written
/// out here, so a future change to a location cannot leave this deleting the wrong tree. Notably it
/// does **not** touch `/var/lib/kern`: kern-public never creates it (the only mentions in the source
/// are a synthetic path in `--plan` output and an example inside the generated starter config), and a
/// `[[disk]]` a user pointed there is their data in their location.
pub fn uninstall(yes: bool, keep_images: bool) -> Result<(), Error> {
    let p = crate::ui::Palette::detect();

    // A running box means live processes, mounts and cgroups. Removing the tree under them would leave
    // a box whose rootfs is gone: refuse and name the fix rather than half-succeeding.
    let live = registry::list();
    if !live.is_empty() {
        let names: Vec<&str> = live.iter().map(|i| i.name.as_str()).collect();
        return Err(Error::Sandbox(format!(
            "{} still running ({}) - stop first: kern stop --all",
            crate::ui::containers(live.len()),
            names.join(", ")
        )));
    }
    let mut items: Vec<Removable> = Vec::new();
    let mut push = |path: PathBuf, what: &'static str, is_user_data: bool| {
        if path.exists() {
            let bytes = dir_bytes(&path);
            let is_symlink = std::fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            items.push(Removable {
                path,
                what,
                is_user_data,
                is_symlink,
                bytes,
            });
        }
    };

    // The image cache, and the build layer cache inside it. Refetchable, so `--keep-images` can spare
    // it: reinstalling with a warm cache is the common case and re-downloading gigabytes is not.
    if !keep_images {
        if let Some(dir) = cache_dir().parent() {
            push(dir.to_path_buf(), "image + layer cache", false);
        }
    }
    // Named volumes are user DATA: whatever a `-v name:/dst` wrote lives here.
    let vols = crate::volume::volumes_dir();
    let vol_count = std::fs::read_dir(&vols)
        .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
        .unwrap_or(0);
    push(vols, "named volumes (YOUR DATA)", true);
    // THE KEPT BOXES ARE DATA TOO, and this verb's contract is "remove everything kern created,
    // lists it first". MEASURED before this line existed: a kept box holding 21 MB was absent from
    // the inventory, and the summary said "0 B is data you made" - about a directory kern made, in
    // the user's own data home, holding the layer of a box they can still start. `kern gc` says
    // "nothing to prune" for it and `kern recover` "nothing to recover", so nothing reported it.
    let kept_dir = crate::keepbox::boxes_dir();
    let kept_count = std::fs::read_dir(&kept_dir)
        .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
        .unwrap_or(0);
    push(kept_dir, "`box --keep` layers (YOUR DATA)", true);
    // The config, and the backup `config setup --force` leaves next to it - but ONLY the one at kern's
    // OWN default location.
    //
    // `active_path()` returns the `KERN_CONFIG` override when set, and that path is a file the USER chose,
    // in a directory kern does not own: uninstall listed `/some/shared/dir/my-own-kern.toml` as
    // "kern.toml (YOUR DATA)" and would have deleted it. Owning a path because its name matches is the
    // inference this verb exists to avoid, and here it reached outside kern entirely. Measured with
    // KERN_CONFIG pointing at a hand-written file.
    let owned_cfg = crate::config::default_path();
    let active_cfg = crate::config::active_path();
    let overridden = match (&owned_cfg, &active_cfg) {
        (Some(o), Some(a)) => o != a,
        _ => active_cfg.is_some(),
    };
    if let Some(cfg) = owned_cfg {
        push(cfg.with_extension("toml.bak"), "config backup", true);
        push(cfg, "kern.toml (YOUR DATA)", true);
    }
    // Runtime state: the registry, logs, claims. Skipped when EMPTY, because any kern invocation
    // recreates the tree - including this one, which reads the registry to check for running boxes.
    // Listing a 0 B directory made "nothing to remove" unreachable on a clean host, which is the one
    // case where that sentence is the whole answer.
    if let Ok(rt) = registry::dir() {
        if let Some(parent) = rt.parent() {
            if dir_bytes(parent) > 0 {
                push(
                    parent.to_path_buf(),
                    "runtime state (registry, logs)",
                    false,
                );
            }
        }
    }
    // Units generated by `--restart always`. Left behind, they would try to start a box whose binary
    // is gone at the next login.
    // THE DIRECTORY THE UNITS ARE WRITTEN TO (`user_systemd_dir`), not `~/.config` spelled again:
    // with `XDG_CONFIG_HOME` set, the writer put them there and this looked elsewhere, so
    // `uninstall` left every `--restart` unit behind.
    if let Ok(unitdir) = user_systemd_dir() {
        if let Ok(rd) = std::fs::read_dir(&unitdir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with("kern-") && n.ends_with(".service") {
                    push(e.path(), "systemd unit from --restart", false);
                }
            }
        }
    }
    // The binary itself, only when it is the one running AND sits in a known install location. In
    // /usr/bin it is a package's (the kern .deb or .rpm installs there): removed by hand, the package
    // manager would still list a kern whose file is gone, so it is named with that tool's command.
    // ONE ANYWHERE ELSE IS NAMED, NOT REMOVED: it may be a build in a source tree, and it may be where
    // the installer put it (`KERN_INSTALL_DIR`). MEASURED (14/12, the pre-release install round on a
    // Jetson): installed with KERN_INSTALL_DIR, `kern uninstall --yes` left the binary and ended
    // "nothing else is left".
    let mut packaged = None;
    let mut binary_left = None;
    if let (Some(exe), Some(h)) = (std::env::current_exe().ok(), crate::global_env("HOME")) {
        if is_installed_binary(&exe, std::path::Path::new(&h)) {
            if exe.parent() == Some(std::path::Path::new("/usr/bin")) {
                packaged = Some(exe);
            } else {
                push(exe, "the kern binary", false);
            }
        } else {
            binary_left = Some(exe);
        }
    }
    if let Some(exe) = &packaged {
        println!(
            "{} belongs to a package and is left to it: `sudo apt remove kern` or `sudo dnf remove kern`.",
            exe.display()
        );
    }

    // The SELinux file-context rules the installer adds for kern as root (see `install.sh`). Not a
    // file this process can remove: a rule in the policy store, which `semanage` changes and only root
    // may. Listed with everything else, removed by `--yes` as root, and named with its command as
    // anyone else, so "nothing else is left" stays true.
    let selinux_rules = installer_selinux_rules();
    if items.is_empty() && selinux_rules.is_empty() {
        println!("nothing to remove - kern has created no state on this host.");
        return Ok(());
    }

    let total: u64 = items.iter().map(|i| i.bytes).sum();
    let data: u64 = items
        .iter()
        .filter(|i| i.is_user_data)
        .map(|i| i.bytes)
        .sum();
    println!(
        "{b}{}{z}",
        // MEASURED: the `--yes` header read "removing would be removed:".
        if yes {
            "removing:"
        } else {
            "this would be removed:"
        },
        b = p.b,
        z = p.z
    );
    for i in &items {
        let mark = if i.is_user_data { p.y } else { p.d };
        // A symlink prints "symlink" where the size goes. Printing 0 B was worse than printing nothing:
        // it answered the reader's question ("is there anything there?") with a confident no.
        let size = if i.is_symlink {
            "symlink".to_string()
        } else {
            human_bytes(i.bytes)
        };
        println!(
            "  {mark}{:>9}{z}  {}  {d}{}{z}",
            size,
            i.path.display(),
            i.what,
            z = p.z,
            d = p.d
        );
        if i.is_symlink {
            println!(
                "  {d}           the link is removed; whatever it points at is left alone{z}",
                d = p.d,
                z = p.z
            );
        }
    }
    println!(
        "  {d}{:>9}   total, of which {} is data you made{z}",
        human_bytes(total),
        human_bytes(data),
        d = p.d,
        z = p.z
    );
    if vol_count > 0 {
        println!(
            "  {y}{vol_count} named volume(s) will be destroyed - `kern volume ls` lists them{z}",
            y = p.y,
            z = p.z
        );
    }
    if kept_count > 0 {
        println!(
            "  {y}{kept_count} `box --keep` layer(s) will be destroyed - `kern ps -a --filter \
             status=kept` lists them{z}",
            y = p.y,
            z = p.z
        );
    }
    for spec in &selinux_rules {
        println!(
            "  {mark:>9}  {spec}  {d}SELinux file-context rule (container_runtime_exec_t){z}",
            mark = "rule",
            d = p.d,
            z = p.z
        );
    }
    if keep_images {
        println!(
            "  {d}the image cache is kept (--keep-images){z}",
            d = p.d,
            z = p.z
        );
    }

    if !yes {
        println!();
        println!(
            "{d}nothing was removed. pass --yes to do it{z}",
            d = p.d,
            z = p.z
        );
        if in_wsl() && items.iter().any(|i| i.what == "the kern binary") {
            println!(
                "{d}inside WSL: this removes kern from the distro only. kern.exe and your PATH entry are on the Windows side - uninstall.ps1 removes those.{z}",
                d = p.d,
                z = p.z
            );
        }
        if overridden {
            if let Some(a) = &active_cfg {
                println!(
                    "{d}KERN_CONFIG points at {} - that is your file in your location, so it is NOT removed{z}",
                    a.display(),
                    d = p.d,
                    z = p.z
                );
            }
        }
        println!(
            "{d}not touched: /var/lib/kern and any [[disk]] path in your config - kern never created those{z}",
            d = p.d,
            z = p.z
        );
        return Ok(());
    }

    // The networks prepared ahead for the next box: nothing will claim them now, and their holders
    // run this binary. Here, once the removal is decided, not before the question.
    crate::netpool::discard_ready();
    // Remove the binary LAST: on Linux an unlinked running executable keeps working, but doing it
    // first would leave the rest behind if anything after it failed.
    items.sort_by_key(|i| i.what == "the kern binary");
    let (mut done, mut failed) = (0usize, Vec::new());
    for i in &items {
        // THROUGH THE ID-MAPPED NAMESPACE WHEN NEEDED, as `kern rmi` removes an image: an image's
        // layers keep their own owners (redis's /data, node's /home/node), subuids this user cannot
        // unlink as itself. MEASURED on 0.63.2 (a Jetson, 14/12): `--yes` left the 3.9 GB image
        // cache and the runtime directory with "Operation not permitted" and still ended "nothing
        // else is left", exit 0.
        let r = if i.path.is_dir() && !i.is_symlink {
            super::remove_tree_mapped(&i.path)
        } else {
            std::fs::remove_file(&i.path)
        };
        match r {
            Ok(()) => done += 1,
            Err(e) => failed.push(format!("{}: {e}", i.path.display())),
        }
    }
    println!();
    if failed.is_empty() {
        println!(
            "{g}removed {done} item(s), {}{z}",
            human_bytes(total),
            g = p.g,
            z = p.z
        );
    } else {
        println!(
            "{y}removed {done} item(s); {} could not be removed:{z}",
            failed.len(),
            y = p.y,
            z = p.z
        );
        for f in &failed {
            println!("  {f}");
        }
    }
    // THE BOXES' DELEGATED UNIT (`kern-boxes.service`, see `kern_isolation::cgroup`) holds one
    // waiting process for as long as the user manager runs: stopped here when no box is running,
    // since stopping it ends whatever it contains.
    // ROOT HAS NO `kern-boxes.service`: its `kern.slice` is a transient system slice, not a user
    // unit (see the CHANGELOG entry on `kern-boxes.service`). MEASURED: root's `--yes` with no box
    // running said "a box is still running", because being root fell through to that branch.
    // EVERY BOX OF THIS USER, NOT ONLY THIS DIRECTORY'S. The unit holds the boxes of every
    // XDG_RUNTIME_DIR the user runs kern from (a systemd unit, a test world, a script with its own
    // runtime dir), and stopping it ends all of them: systemd sends SIGTERM to each, then SIGKILL.
    // MEASURED on 2026-11-17: `readme-blocks.py` runs `kern uninstall --yes` from docs/INSTALL.md in
    // a world of its own, with an empty registry, and it ended a compose stack, a GPU box and two
    // more boxes running in another world (postgres got SIGTERM, the rest SIGKILL 90 s later). So the
    // boxes found by cgroup and by process, the way `kern ps` finds a box with no record, count too.
    let others = kern_isolation::live_box_cgroups()
        .len()
        .max(kern_isolation::live_box_supervisors_via_proc().len());
    let anchor_note = if kern_isolation::is_initial_root() {
        "the transient kern.slice cgroup disappears on its own"
    } else if registry::list().is_empty() && others == 0 {
        let stopped = std::process::Command::new("systemctl")
            .envs(kern_isolation::manager_envs())
            .args(["--user", "stop", "kern-boxes.service"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|st| st.success());
        if stopped {
            "the boxes' unit kern-boxes.service is stopped, and the transient kern.slice goes with it"
        } else {
            "the transient kern.slice cgroup disappears on its own"
        }
    } else {
        "a box is still running (`kern ps` lists it, also one started from another runtime \
         directory), so the boxes' unit kern-boxes.service is left running; stop the boxes, then \
         `systemctl --user stop kern-boxes.service` ends it"
    };
    let mut rules_left: Vec<&str> = Vec::new();
    for spec in &selinux_rules {
        if kern_isolation::is_initial_root() && remove_selinux_rule(spec) {
            println!(
                "{d}SELinux file-context rule for {spec} removed{z}",
                d = p.d,
                z = p.z
            );
        } else {
            rules_left.push(spec);
        }
    }
    if let Some(exe) = binary_left.as_ref().filter(|_| rules_left.is_empty()) {
        println!("{d}{anchor_note}.{z}", d = p.d, z = p.z);
        println!(
            "{y}left: the kern binary running this, {}, which is outside the places kern installs to \
             (~/.local/bin, /usr/local/bin), so it is not removed: `rm {}`{z}",
            exe.display(),
            exe.display(),
            y = p.y,
            z = p.z
        );
    } else if rules_left.is_empty() && failed.is_empty() {
        println!(
            "{d}{anchor_note}; nothing else is left.{z}",
            d = p.d,
            z = p.z
        );
    } else {
        println!("{d}{anchor_note}.{z}", d = p.d, z = p.z);
        for spec in rules_left {
            println!(
                "{y}left: the SELinux file-context rule for {spec}, which only root can remove: \
                 sudo semanage fcontext -d '{spec}'{z}",
                y = p.y,
                z = p.z
            );
        }
        if let Some(exe) = &binary_left {
            println!(
                "{y}left: the kern binary running this, {}, outside the places kern installs to: \
                 `rm {}`{z}",
                exe.display(),
                exe.display(),
                y = p.y,
                z = p.z
            );
        }
    }
    // What could not be removed is an error, so `kern uninstall --yes && echo done` does not say
    // done over a cache still on disk.
    if !failed.is_empty() {
        return Err(Error::Sandbox(format!(
            "uninstall incomplete: {} item(s) could not be removed (listed above)",
            failed.len()
        )));
    }
    Ok(())
}

/// The SELinux file-context rules naming a file called `kern` as `container_runtime_exec_t`, from
/// the active policy's local customizations: what `install.sh` adds as root. Empty without SELinux.
fn installer_selinux_rules() -> Vec<String> {
    let policy = std::fs::read_to_string("/etc/selinux/config")
        .ok()
        .and_then(|c| {
            c.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("SELINUXTYPE=")
                    .map(|v| v.trim().to_string())
            })
        })
        .filter(|v| !v.is_empty() && !v.contains('/'))
        .unwrap_or_else(|| "targeted".to_string());
    std::fs::read_to_string(format!(
        "/etc/selinux/{policy}/contexts/files/file_contexts.local"
    ))
    .map(|t| kern_rules_in(&t))
    .unwrap_or_default()
}

/// [`installer_selinux_rules`]'s parse, pure: a line is `<spec> [<file type>] <context>`.
fn kern_rules_in(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let spec = words.next()?;
            if spec.starts_with('#') {
                return None;
            }
            let context = words.last()?;
            (context.contains(":container_runtime_exec_t:")
                && std::path::Path::new(spec)
                    .file_name()
                    .is_some_and(|n| n == "kern"))
            .then(|| spec.to_string())
        })
        .collect()
}

/// `semanage fcontext -d <spec>`, found on PATH or where the SELinux tools live.
fn remove_selinux_rule(spec: &str) -> bool {
    let bin = ["/usr/sbin/semanage", "/sbin/semanage"]
        .into_iter()
        .map(std::path::PathBuf::from)
        .find(|p| p.is_file())
        .unwrap_or_else(|| std::path::PathBuf::from("semanage"));
    std::process::Command::new(bin)
        .args(["fcontext", "-d", spec])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|st| st.success())
}

/// `kern examples` - print a commented example `kern.toml` to stdout (redirect it into
/// `~/.config/kern/kern.toml` to get started).
pub fn examples() -> Result<(), Error> {
    print!("{EXAMPLE_KERN_TOML}");
    Ok(())
}

#[cfg(test)]
mod help_filter_tests {
    use super::*;

    /// The installer's rule is found in `file_contexts.local` in both forms semanage writes (with and
    /// without a file-type column), and nothing else is: another type, another file name, a comment.
    #[test]
    fn uninstall_finds_the_installers_selinux_rule_and_only_it() {
        let text = "# This file is auto-generated by libsemanage\n\
                    # Do not edit directly.\n\
                    /usr/bin/kern    system_u:object_r:container_runtime_exec_t:s0\n\
                    /home/alex/.local/bin/kern -- system_u:object_r:container_runtime_exec_t:s0\n\
                    /usr/bin/kernel-tool    system_u:object_r:container_runtime_exec_t:s0\n\
                    /opt/kern    system_u:object_r:bin_t:s0\n\
                    #/usr/bin/kern    system_u:object_r:container_runtime_exec_t:s0\n";
        assert_eq!(
            kern_rules_in(text),
            vec![
                "/usr/bin/kern".to_string(),
                "/home/alex/.local/bin/kern".to_string()
            ]
        );
        assert!(kern_rules_in("").is_empty());
    }

    /// NO LINE OF THE REFERENCE MAY DECLARE A VERB FROM ITS DESCRIPTION.
    ///
    /// [`line_declares_verb`] reads the HEAD of a line - everything before the first double space -
    /// precisely so a verb named in the prose does not pull the line into that verb's `--help`. When
    /// a line has no double space at all, the whole of it is the head and the rule is off: measured,
    /// `compose <file> cp <service>:<path> <dst> | <src> <service>:<path> Copy a file in or out,
    /// naming the SERVICE rather than the box` had one space before `Copy`, so it was printed under
    /// `kern box --help`, where nothing about it belongs.
    ///
    /// Asserted as the property rather than as a formatting rule, so the prose notes at the end of
    /// the reference - which are not signatures and have no description column - are not dragged in
    /// by a check they were never meant to satisfy. What must hold is only this: whatever verbs a
    /// line declares, it declares them with its command spelling and not with its English.
    #[test]
    fn no_reference_line_declares_a_verb_from_its_prose() {
        // `Palette::plain` reads the process-global `NO_COLOR`.
        let _g = crate::env_guard();
        let full = help_text(&crate::ui::Palette::plain());
        let verbs: Vec<&str> = vec![
            "box", "run", "exec", "ps", "logs", "compose", "build", "pull", "push", "images",
            "volume", "pod", "network", "top", "doctor", "config", "stop", "start", "attach",
            "inspect", "prune", "gc", "recover", "commit", "save", "load", "rmi", "wait", "events",
            "update", "builds", "cp", "login",
        ];
        let mut checked = 0usize;
        // The same two states the filter keeps. An `OPTIONS for <verb>:` block is claimed WHOLE by
        // its verb and never matched line by line, so its lines are not this rule's business - and
        // they do not all keep a description column (`-w, --workdir <dir> Working directory ...`).
        let mut in_commands = false;
        for line in full.lines() {
            let flat = strip_ansi(line);
            let trimmed = flat.trim_start();
            if flat.contains("COMMANDS:") {
                in_commands = true;
                continue;
            }
            if trimmed.starts_with("OPTIONS") {
                in_commands = false;
                continue;
            }
            if !in_commands {
                continue;
            }
            // Signature lines only: four spaces in. A continuation sits out at the description
            // column and is claimed by the verb above it, never by its own words.
            if trimmed.is_empty() || flat.len() - trimmed.len() != 4 {
                continue;
            }
            let Some(head_end) = trimmed.find("  ") else {
                // No description column. Then the line must not name a verb at all, or that verb
                // gets it for free. The prose notes at the end of the reference are the case this
                // allows through only when they name nothing.
                for v in &verbs {
                    assert!(
                        !line_declares_verb(trimmed, v),
                        "this line has no double space, so `{v}` is taken from its description and \
                         the line lands in `kern {v} --help`:\n    {trimmed}"
                    );
                }
                continue;
            };
            checked += 1;
            let head = &trimmed[..head_end];
            for v in &verbs {
                assert_eq!(
                    line_declares_verb(trimmed, v),
                    line_declares_verb(head, v),
                    "`{v}` is read out of the DESCRIPTION of this line, not its command:\n    \
                     {trimmed}"
                );
            }
        }
        assert!(
            checked > 20,
            "only {checked} signatures found: the slicing broke"
        );
    }
}
