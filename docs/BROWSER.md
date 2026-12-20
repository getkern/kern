# Kern Browser: a sandbox for the web

**A browser in a sandbox, for you and for the AI you choose.** Like OpenAI's Skydive, but for the web and in a sandbox: **talk to it and it talks back**, or type, and the AI you choose works in an isolated browser instead of on your computer. Runs on Linux, Windows and macOS, with local models on your own GPU, in eight languages.

<a href="https://getkern.dev/img/kern-browser-highlights-v2.mp4"><img src="https://raw.githubusercontent.com/getkern/kern/main/assets/kern-browser-tour-v9.gif" width="880" alt="A real run of Kern Browser 0.63.7: in one window, the isolated browser and the chat on the right. The AI (Claude Code) guesses Times Square on WorldGuessr, draws a clock with the time in Rome on Excalidraw, plays checkers and finds a flight from Rome to Paris."></a>

<b>▶ <a href="https://getkern.dev/img/kern-browser-highlights-v2.mp4">Watch it in HD</a></b> (33 s, with sound)<br><sub>A real run of Kern Browser 0.63.7, with Claude Code (Opus 5.5) and a Claude plan.</sub>

```sh
curl -fsSL https://getkern.dev/install.sh | sh
```

```sh
kern browser
```

**Which AI**: Claude Code with your Claude subscription (no key), or Anthropic, OpenAI, Gemini or OpenRouter with your key, or a model on this computer (Ollama, LM Studio, llama-server). You pick it in the window's Settings, with the voice: who hears you and who reads the answers aloud.

**How it is isolated**

- **Two boundaries for a page**: Chromium runs with its own sandbox on, inside a rootless kern container with every capability dropped, a read-only root and caps on memory and tasks.
- **Nothing of yours inside**: no folder of this computer, no cookies or logins from your own browser. Each start is a new session on a blank page.
- **Only the sites you allow**, if you want: `kern browser --egress-allow wikipedia.org` refuses every other host.
- **What it is not**: the boundary is the Linux kernel, not a VM; the browser's sound and clipboard reach this computer; there is no GPU, so pages render in software (fine for the web, not for heavy 3D). Details in [What it is made of](#what-it-is-made-of).

**Two ways to use it**

| | `kern browser` | `kern browser NAME` |
|---|---|---|
| **What opens** | one window: the isolated browser and a chat | the isolated browser alone |
| **Who drives it** | you, or the AI you pick in its Settings (Claude Code with your plan, a key, or a model on this computer) | your own agent or code, over CDP (Playwright MCP, Playwright, Puppeteer) |
| **How you see it** | in its window, the chat floating on it | with `--desktop`: a page to watch it or take over |
| **For** | browsing safely, and asking the AI to do things for you | agents, scripts, tests and CI |

## 1. In one window: you, or the AI you choose

`kern browser` opens one window: the isolated browser, with a chat floating on it. Use the browser
yourself, or type or say what you want and the AI does it, every step shown in the chat; take over
with a click at any time.

- **Closing the window ends it**, its isolated browser with it (so do ⏻ in its panel and
  `kern browser stop`). Nothing of the session is kept: no tabs, cookies or logins.
- **Already open?** `kern browser` again, or its icon, brings its page back at once (measured: 2 ms
  on Linux, 0.2 s from the Mac's app).
- **On a Mac** it runs in kern's small Linux VM, in a window of its own; **on Windows** in kern's WSL
  distro. `--foreground` keeps it in the terminal instead, until Ctrl-C.

📎 in the chat gives the AI images and text files (up to 100 KB each). Downloads land in your
downloads folder, under Kern Browser. To give a site a file, the 🔒 beside that folder's path shows
it to the isolated browser, read-only, as `/tmp/Kern Browser` (off by default).

<img src="https://raw.githubusercontent.com/getkern/kern/main/assets/kern-browser-tasks-v4.png" width="880" alt="Six tasks, each with the chat on the right: WorldGuessr (Times Square, correct), a clock with the time in Rome on Excalidraw, Alan Turing on Wikipedia, checkers, a drawing of a house and a sun, a flight from Rome to Paris.">

<img src="https://raw.githubusercontent.com/getkern/kern/main/assets/kern-browser-mac-v2.png" width="880" alt="Kern Browser on a Mac, in a window of its own with the Mac's menu bar and Dock: the AI (Claude Code, Opus 5.5) plays checkers against the computer, step by step in the chat.">

<sub>On a Mac, in a window of its own: [a few of the tasks on a Mac](https://getkern.dev/img/kern-browser-mac-v2.mp4) (1 min, sped up).</sub>

## 2. For your agent: Chromium over CDP

<a href="https://raw.githubusercontent.com/getkern/kern/main/assets/kern-browser-clip-v2.gif"><img src="https://raw.githubusercontent.com/getkern/kern/main/assets/kern-browser-clip-v2.gif" width="880" alt="A real run of Kern Browser 0.63.5, waits cut: a local model (Qwen2.5-7B, llama.cpp, no cloud LLM) drives Chromium in a kern container over CDP. On Wikipedia it finds Alan Turing's birth year (1912), opens the Turing machine article, finds a Wikimedia Commons video and plays it; then it plays 2048 and an open-source Klondike solitaire."></a>

**Any agent, any model, local or in the cloud**: Claude Code, Codex, or your own code with any LLM. The agent in this clip is Qwen2.5-7B running locally (llama.cpp), no cloud.

```sh
curl -fsSL https://getkern.dev/install.sh | sh
```

```sh
kern browser web --open --egress-allow wikipedia.org,wikimedia.org
```

The browser's screen opens in your own browser (watch, or click in to take over). The output also has a **View only** link and the line your agent needs, its address filled in. With Claude Code or Codex, through Playwright MCP:

```sh
claude mcp add kern-browser -- npx -y @playwright/mcp --cdp-endpoint "<DEVTOOLS_ADDRESS>"
```

Then ask Claude in plain words ("open the solitaire site and play"), and watch it on that screen.

`--egress-allow` takes a comma list, subdomains included; everything else is refused. Linux runs it natively; macOS and Windows through a small Linux VM the installer sets up. The first start downloads the browser image once (about 293 MB) and shows its progress.

**Tell an agent what to do, in one window**: [examples/14-browser-agent.py](../examples/14-browser-agent.py) opens a page with the agent's browser on the left and a chat on the right. It finds a model by itself (Ollama, llama-server or LM Studio on your machine, else OpenAI with `OPENAI_API_KEY`):

```sh
uv run https://raw.githubusercontent.com/getkern/kern/main/examples/14-browser-agent.py
```

## The details


`kern browser NAME` starts Chromium in a box of its own and prints where to drive it from: the
DevTools protocol (CDP) on a port of this host's loopback, which Playwright, Puppeteer and any CDP
client connect to. With `--desktop` it is also a visible browser, shown in a web page.

```sh
kern browser web https://example.com
```

```text
kern browser 'web' is up in 151 ms
  DevTools   http://127.0.0.1:38437
  WebSocket  ws://127.0.0.1:38437/devtools/browser/7f06581e-...
  Playwright chromium.connectOverCDP("http://127.0.0.1:38437")
  Claude     claude mcp add kern-browser -- npx -y @playwright/mcp --cdp-endpoint http://127.0.0.1:38437
  Stop       kern browser rm web
```

`kern browser ls` says it again for every browser running (`--json` for a program), the desktop's
password included, which is kept nowhere a box can read. A browser whose start ended before it
answered (the command was killed) is listed too, as not ready (`"state": "incomplete"`, the others
`"ready"`), with `kern browser rm NAME` to end it: its name stays taken until then. `kern top` lists a browser in its Boxes tab with a
`browser` badge and the yellow `nested-userns` flag (the one relaxation it runs with), and its JSON
says `"kind": "browser"`; `kern doctor` and `kern info` say whether one can run on this host.

## From Playwright, Puppeteer or the SDKs

```python
from playwright.sync_api import sync_playwright
import kern_sandbox

with kern_sandbox.browser(url="https://example.com") as b, sync_playwright() as p:
    page = p.chromium.connect_over_cdp(b.cdp_url).contexts[0].pages[0]
    print(page.title())
```

```js
const kern = require("kern-sandbox");
const puppeteer = require("puppeteer-core");

(async () => {
  const b = await kern.browser();
  const browser = await puppeteer.connect({ browserURL: b.cdpUrl });
  const page = await browser.newPage();
  await page.goto("https://example.com");
  console.log(await page.title());
  await browser.disconnect();
  await b.close();
})();
```

`browser()` (Python and Node, kern sandbox 0.5.0) takes `name`, `url`, `desktop`, `image`,
`memory_mb`, `pids_limit`, `network`, `egress_allow`, `size`, `profile`, `profile_readonly`, `ca`,
`desktop_ttl_s` and `timeout_s`, which bounds the start, an image pull included (300 s by default;
Node: the same in camelCase), and returns the DevTools URL, its WebSocket and, with the desktop, the
desktop's pages (the full one and the view-only one) and when they expire. `close()` is `kern browser
rm`, and a browser the program did not close is removed when it ends, however it ends: an
exception, `process.exit()`, a SIGTERM or a SIGKILL (the SDKs start it with `--close-with` their own
process id, and kern removes it within a second of that process's end, measured 0.2 s); a browser
meant to stay is `kern browser` from a shell. On a Mac kern runs in a Linux VM, where a macOS process
id names nothing, so `--close-with` there takes a process of that VM, and the SDKs watch their own
process from macOS instead (measured on a Mac mini: removed 0.6 s after a SIGTERM or a SIGKILL). Both examples above were run as written
here, with Playwright 1.65.3 and puppeteer-core 26.0.0; a page, its title and a screenshot took
420-513 ms.

## Files

An upload works as with a local browser: Playwright's `set_input_files` hands the page a file of
this host (measured: name and content arrived). A download is written inside the box, where the
browser is: Playwright's `download.path()` names that path, and `save_as` cannot reach it (it looks
for the path on this host). Copy it out instead; the copy is a file of yours:

```python
with page.expect_download() as d:
    page.click("#export")
b.copy_out(d.value.path(), "report.csv")   # kern cp NAME:PATH report.csv
```

A download made by hand on the desktop lands in `/tmp/Downloads` in the box, and `kern cp
NAME:/tmp/Downloads/FILE .` copies it out. Everything under `/tmp` goes with the box.

## Sessions, logins and pages

Measured with Playwright, headless and with `--desktop`, on public test sites:

- **Cookies and logins last as long as the box**, and with `--profile` beyond it (below). A cookie a
  site set was there on its next page, a form login reached its secure area, and a second client that
  connected after the first had left found the same session still logged in: so a person can log in
  on the desktop and the agent goes on from there. Without `--profile`, `kern restart` or `kern rm`
  ends them: the profile lives in the box's `/tmp`.
- **Navigation works as in a browser of your own:** `location.href`, `location.replace`,
  `location.reload`, back and forward, three HTTP redirects, a meta refresh, a form `POST`, a link with
  `target=_blank`, `alert`/`confirm`/`prompt` (they reach the agent), a page's `beforeunload`, and a
  cross-site iframe the agent can read. A popup opened by a click opens and `window.close()` closes
  it; one opened with no click is blocked, as Chrome's popup blocker does.
- **HTTPS is Chromium's:** a valid certificate loads, an expired or self-signed one is refused
  (`ERR_CERT_DATE_INVALID`, `ERR_CERT_AUTHORITY_INVALID`). An authority of your own is trusted with
  `--ca` (below).
- **What a site can tell:** headless, the user agent says `HeadlessChrome`, which some sites refuse;
  with `--desktop` it says `Chrome`. `navigator.webdriver` is `false` in both.

## Ending a browser: `kern browser rm`

```sh
kern browser rm web
```

One verb, whatever the browser was started with: one that writes a kept profile is stopped first, so
Chromium writes its cookies, then removed (measured: a cookie set a moment before was in the profile
afterwards, 196 ms in all), and one without a profile is removed at once. Several names end in one
command. A box that is not a browser is refused and left running; `kern rm` is for those.

A browser that ended by itself (its task cap, a part that stopped answering) keeps its name and its
log until then: `kern browser ls` lists it as ended, with the reason's exit code, `kern logs NAME`
says why, and `kern browser rm NAME` removes it and frees the name.

## A profile that stays: `--profile`

```sh
kern browser web --profile work
```

Cookies and logins are kept in the volume `kern-browser-profile-work`, and the next browser started
with `--profile work` finds them: measured, a login made on a test site, then `kern stop` and
`kern rm`, then a new browser with the same profile, was still logged in; after `kern restart` too;
a browser on another profile was not. Chromium keeps it as "Continue where you left off" does, so a
site's session cookies are kept too.

- **End it with `kern browser rm`, do not only kill it.** Chromium writes its cookies when it closes
  and about every 30 seconds before that. `kern browser rm` (and `kern stop`) lets it close: the box
  asks Chromium to, over DevTools. `kern rm -f` kills it, and what it had not written is lost.
- **One browser writes a profile at a time:** a second one is refused by name while the first runs.
  Ten started at once on one profile: one ran, nine were refused by name.
- **Many can read it: `--profile-readonly`.** The browser starts from a copy of the profile in its own
  `/tmp` (caches left out) and writes nothing back, so any number of them can run on one profile,
  each with its own copy of the cookies and logins. Measured: two readers started with the cookie a
  writer had set, a file one of them made was not in the profile afterwards, and a writer could start
  while they ran. A reader is refused while a browser writes the profile, since the copy would be of
  files being written, and on a profile that does not exist yet.
- **It is a secret.** The volume holds the sessions of every site logged into with it; any box you
  start with `-v kern-browser-profile-work:/x` can read it. A box that writes into it as root leaves
  files the browser (uid 1000) cannot replace; the next start says so and names them.

```sh
kern browser profile ls              # every kept profile, the browser writing it and those reading it
kern browser profile copy work test  # a new profile holding what `work` holds (refused while written)
kern browser profile rm test         # forget it, cookies and logins included (refused while in use)
```

## Your certificate authority: `--ca`

```sh
kern browser web --ca company-ca.pem
```

Chromium trusts the certificates in the file besides its own, for a company network or a test
authority: measured, a site signed by a test authority loaded with `--ca` and was refused without it
(`ERR_CERT_AUTHORITY_INVALID`). Certificates only: a file that holds a private key, a device or a FIFO is refused
before anything starts. A system's whole bundle works (Ubuntu's, 112 authorities: ready in 872 ms). They are imported at every start and never kept in a profile. On a Mac the file must be
under your home, the folder kern's VM shares with the Mac; one elsewhere is refused by name.

## The desktop

```sh
kern browser web --desktop
```

The desktop line is a page on this host's loopback with the password in it, made from
`/dev/urandom` for this box. It shows the same browser the agent drives, so a person can watch, or
take over a step a model cannot do. After `kern proxy trust` (once, see
[CONFIG.md](CONFIG.md#https-for-the-local-names-kern-proxy-trust)) it also has an HTTPS name,
`https://6080.web.kern.localhost:8443/`, through kern's local router: measured, the page and its VNC
WebSocket over `wss://` with the certificate verified. Nothing of it listens on another interface: the VNC server
listens on the box's loopback and asks for the password, and the page relays to it only for the
whole password: the VNC protocol itself reads just its first 8 characters, so the relay checks all
24 before a connection reaches it (measured: cut to 8, the connection ends there). The password is
in the URL, as a token is in other browser services' URLs, so it is in your terminal's scrollback
and in `kern browser ls`, and whoever reads those can open the desktop.

**To watch only.** With the desktop comes a second page, `View only` in what `kern browser` prints
(`desktop_view` in its JSON), behind a password of its own: it shows the same screen and takes no
input, refused by the box's VNC server rather than by the page. Measured with Playwright: keys typed
through it did not reach the browser, and through the full page they did.

**Links that expire: `--desktop-ttl 30m`** (or `2h`, `90s`, seconds). After that, the desktop's
pages open nothing and one already open is closed; the browser keeps running and the agent keeps
driving it. Measured: with 45 s, a new connection was refused and one held open was closed at the
mark, and `kern browser ls` says the desktop expired instead of printing its links.

**Light on this computer.** The desktop has no GPU, so Chromium composites its frames on the CPU
(measured on a news site full of ads at 1920x1152: 1.03 cores, 10.2 with SwiftShader's emulated GPU;
WebGL still draws). A browser box gets a fifth of a normal box's CPU share when the CPU is contended
(`cpu.weight` 20), and Kern Browser's own at most 2 cores unless `--cpus` says otherwise.

A part of the browser that ends, Chromium or the display, the VNC server or a relay, ends the box
and says which (measured: under a second), so `kern browser ls` never lists a browser that no
longer answers.

## What it is made of

- **Chromium's own sandbox is on.** Each renderer runs in a user, pid and network namespace of its
  own under Chromium's seccomp filter, inside the box: a page has two boundaries to cross. A default
  box refuses those namespaces; `kern browser` runs with `--security-opt nested-userns`, which allows
  them and still refuses `mount`, `setns` and `pivot_root` (see [SECURITY.md](../SECURITY.md)).
- **The box**: no new privileges, every capability dropped, a read-only root with a 512 MiB `/tmp`
  for the profile, 2 GiB of memory unless `--memory`, 8192 tasks unless `--pids-limit` (threads
  count: a tab is about 11, so memory is the limit met first). Reaching either ends the browser, and
  its log names the cap. The network is on, as a
  browser's is; `--network none` turns it off and `--egress-allow HOST` keeps it to those hosts.
- **The ports** are on 127.0.0.1 only. Whoever reaches the DevTools port drives the browser, as with
  Chrome's own `--remote-debugging-port`; the WebSocket accepts the published port's own origins and
  no other, so a page open in another browser cannot connect to it, and a `Host` header that is not
  an address or `localhost` is refused. Measured: another box with kern's default network does not
  reach the port (through its gateway or the host's LAN address), and neither does another machine
  on the LAN; a box with `--network host`, which shares this host's loopback by definition, does.
- **The image** is kern's, built from `images/browser`: Chromium, Xvfb, x11vnc and noVNC from
  Debian's archive (Chromium, not Google Chrome), with the fonts a screenshot of a Chinese,
  Japanese, Korean or Thai page needs, and colour emoji (measured: without them those pages were
  boxes). It is rebuilt at every kern release, which is how Chromium's security fixes reach it.
  `--image` or `KERN_BROWSER_IMAGE` runs another.

A browser that runs out of memory says so: the entry point reads the box's `oom_kill` count and
names `--memory`, rather than leaving Chromium's last log line as the only words.

**No GPU, and WebGL and video work.** `kern browser` gives the box no card, so Chromium renders in
software (SwiftShader), headless and with `--desktop` alike. Measured, with no network: WebGL 1 and 2
drew and read back the right pixel, and on the desktop the WebGL drawing showed through its page;
`canPlayType` said "probably" for VP8, VP9, AV1, H.264, Opus and AAC; a WebM the page recorded from a
canvas played back, 30 frames in 1.2 s. Software rendering is slower than a card: heavy 3D is not what
it is for.

## Measured

Each host opened a real page (`https://example.com`) over CDP, every renderer ran in a user
namespace of its own under seccomp, and the desktop's page answered. Ready is the time
`kern browser` took to print its URLs, warm, five starts.

| host | ready | with `--desktop` |
|---|---|---|
| Linux 7.0, i7-14700KF, rootless | 149-173 ms | 224-231 ms |
| WSL2, kernel 6.18, i7-9700, root | 219-226 ms | 405 ms |
| WSL2, same, rootless | 240-247 ms | 391 ms |
| Mac mini (Apple silicon), Lima VM of the installer, rootless | 110-166 ms | 185 ms |
| Jetson Orin Nano, kernel 5.15, rootless and root | 468-533 ms | 699-703 ms |
| VPS, 4 vCPU, Ubuntu 24.04, root (shared) | 638-945 ms | 887-1080 ms |
| Windows 10, from PowerShell through `kern.exe` | 246 ms | |

The VPS's range is two days' five starts each: it shares its CPUs, and one day was about 100 ms
slower than the other. The first start after the image is pulled or built takes longer (1.3 s here). One page with the
desktop: 214-240 MB of memory. A page, a DOM read and a PNG screenshot over CDP from the host:
328 ms. On the Mac the DevTools port and the desktop are reached from macOS itself, and the Python
and Node SDKs' `browser()` run there (Node: start, DevTools, the desktop, `copyOut`, a profile, `close()`); on Windows from Windows itself, `localhost` and `[::1]` included. The
ports are published on `127.0.0.1` and, where the host has one, on `[::1]`, so a client that writes
`localhost` reaches them however it resolves it.

Thirty minutes, 1191 tabs opened and closed, each building 20,000 elements: the box's memory stayed
between 190 and 218 MiB and its tasks at 185, with no growth. A host whose boxes have no network (no `passt`) gets the browser
without one, and `kern browser` repeats kern's warning.

## Ubuntu 23.10 and later

`kernel.apparmor_restrict_unprivileged_userns=1` makes the browser's namespaces with no
capabilities, and Chromium's sandbox cannot start. The kern binary needs its AppArmor profile, as
root too; the box says so and stops rather than falling back to `--no-sandbox`:

```sh
kern doctor --apparmor-profile | sudo tee /etc/apparmor.d/kern >/dev/null && sudo apparmor_parser -r /etc/apparmor.d/kern
```
