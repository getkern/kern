#!/usr/bin/env python3
"""Render the `docs/` markdown into standalone HTML pages for getkern.dev.

WHY THIS EXISTS. Everything kern documents lives in this repository, and the site served exactly one
indexable page: `getkern.dev/docs` is a redirect to GitHub, so every search that reaches the project
lands on someone else's domain. Measured on 2026-09-09: the sitemap contained one URL.

WHAT IT IS NOT. Not a static site generator and not a theme. One file, no dependencies beyond
`python-markdown`, and the output is deliberately plain: the page's own stylesheet inlined, no
scripts, so it satisfies the site's Content-Security-Policy without an exception.

The pages go under `/guide/` rather than `/docs/`, because a Cloudflare rule redirects every
`/docs/*` to GitHub and it cannot be removed from the server side. If that rule is ever dropped,
change BASE below and regenerate; nothing else assumes the path.

Usage:
    python3 scripts/build-guide.py <out-dir> [analytics-token]
"""

import hashlib
import html
import pathlib
import posixpath
import re
import sys
import urllib.request

import markdown

BASE = "/guide"
SITE = "https://getkern.dev"
REPO = "https://github.com/getkern/kern"
ROOT = pathlib.Path(__file__).resolve().parent.parent

# GitHub's mark (Octicons `mark-github`, 16px), in `currentColor` so it follows the theme. The home's
# nav carries the same markup, because the two headers are meant to be identical.
GH_MARK = (
    '<svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path fill="currentColor" '
    'd="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 '
    "0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 "
    "0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 "
    "1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61"
    ".55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 "
    '0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"></path></svg>'
)

# ONE SOURCE FOR THE SANDBOX PAGE, and it is the package README. Until 2026-09-23 the site rendered
# `docs/SANDBOX.md`, a condensed second copy of the same page, and the two had already drifted: the
# `rm -rf` correction and the fault table had to be made twice, and the table still stood at four rows
# on one and six on the other. A page that is rendered from the README cannot disagree with it.
SOURCE = {"SANDBOX.md": "bindings/python/README.md"}

# The README is written for GitHub, which shows one logo on both themes; the site has a pair.
README_LOGO = '<img src="https://raw.githubusercontent.com/getkern/kern/main/assets/brand/kern-logo.png" width="220" alt="kern">'
SITE_LOGOS = ('<img class="onlight" src="/img/kern-logo.png" width="220" alt="kern">'
              '<img class="ondark" src="/img/kern-logo-ondark.png" width="220" alt="">')

# The documents worth a page of their own, in the order a reader meets them. `title` is what goes in
# `<title>` and in the nav; the file's own H1 stays as the page heading.
PAGES = [
    ("INSTALL.md", "Install Kern on Linux, Windows and macOS"),
    ("SANDBOX.md", "Kern Sandbox: run a model's code from Python or Node"),
    ("RESOURCES.md", "Resources: CPU, memory, disk and devices"),
    ("EGRESS.md", "Egress control: what a box can reach"),
    ("CONFIG.md", "kern.toml: configuration reference"),
    ("MCP.md", "Kern MCP: a code interpreter for any MCP client"),
    ("BROWSER.md", "Kern Browser: a sandbox for the web"),
    ("DOCKER-COMPAT.md", "Docker compatibility: what maps and what does not"),
    ("THREAT_MODEL.md", "Threat model: what the boundary is, and what it is not"),
    ("FAQ.md", "Kern FAQ: the questions people ask"),
    ("CLI.md", "Kern CLI reference: every command"),
    ("BENCHMARKS.md", "Benchmarks: how kern was measured"),
    ("ARCHITECTURE.md", "Architecture: how kern is built"),
    ("ROADMAP.md", "Roadmap: what is shipped, in development and planned"),
]

CSS = """
:root{--ink:#17202a;--dim:#4a5866;--line:#e1e6eb;--brand:#0b7285;--codebg:#f3f6f9;--codeink:#1d5f8a;
--mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
html{scroll-behavior:smooth;scroll-padding-top:76px}
body{margin:0;color:var(--ink);font:16px/1.7 var(--sans);background:#fff}
a{color:var(--brand);text-decoration:none}
a:hover{text-decoration:underline}
header{position:sticky;top:0;z-index:10;background:#f6f7f9;border-bottom:1px solid var(--line)}
header .in{display:flex;align-items:center;gap:22px;height:58px;padding:0 26px}
.logo img{height:30px;width:auto;display:block}
header nav{display:flex;gap:18px;flex:1;align-items:center}
header nav a{color:var(--ink);font-weight:600;font-size:15px;white-space:nowrap}
header nav a.here{color:var(--brand)}
header nav .new{display:inline-block;margin-left:5px;padding:0 7px;border-radius:999px;background:var(--brand);color:#fff;font-size:11px;font-weight:700;line-height:18px;vertical-align:2px}
header nav a.gh{display:inline-flex;align-items:center}
header nav a.gh svg{width:18px;height:18px}
.layout{display:grid;grid-template-columns:250px minmax(0,1fr);width:100%}
.pagebody{display:flex;justify-content:center;gap:24px;min-width:0}
.side{position:sticky;top:58px;align-self:start;height:calc(100vh - 58px);overflow-y:auto;
border-right:1px solid var(--line);padding:18px 14px 40px 18px;font-size:15px}
.side details{margin:0 0 6px}
.side summary{list-style:none;cursor:pointer;display:flex;justify-content:space-between;align-items:center;
color:var(--ink);padding:5px 6px;border-radius:6px}
.side summary::-webkit-details-marker{display:none}
.side summary::after{content:"";width:7px;height:7px;border-right:1.5px solid var(--dim);
border-bottom:1.5px solid var(--dim);transform:rotate(-45deg);margin-right:6px;transition:transform .15s}
.side details[open] summary::after{transform:rotate(45deg)}
.side summary:hover{background:#f3f5f7}
.side .grp{margin:2px 0 8px 8px;padding-left:8px;border-left:1px solid var(--line)}
.side a{display:block;color:#3d4852;padding:4px 8px;border-radius:5px;font-size:14.5px}
.side a:hover{background:#f3f5f7;text-decoration:none;color:var(--ink)}
.side a.here{background:#eef1f4;color:var(--brand)}
.toc{position:sticky;top:58px;align-self:start;max-height:calc(100vh - 58px);overflow-y:auto;
padding:28px 18px;font-size:13.5px}
.toc:empty{border:0}
.toc b{display:block;font-size:16px;margin-bottom:10px}
.toc a{display:block;color:#3d4852;padding:3px 0 3px 6px}
.toc a.l3{padding-left:20px;font-size:13px}
.toc a:first-of-type{color:var(--brand)}
.toc a:hover{color:var(--brand)}
main{max-width:780px;width:100%;min-width:0;padding:34px 40px 60px}
.toc{flex:none;width:250px}
@media(max-width:1180px){.toc{display:none}}
@media(max-width:820px){.layout{display:block}.side{display:none}
header .in{padding:0 14px;gap:14px}header nav{overflow-x:auto;scrollbar-width:none;gap:14px}
header nav::-webkit-scrollbar{display:none}header nav a{font-size:14px}
main{padding:24px 20px 50px}}
main img{max-width:100%;height:auto}
main img.dark{display:none}
h1{font-size:2.3rem;line-height:1.2;letter-spacing:-.015em;margin:.1rem 0 1.4rem;padding-bottom:1rem;
border-bottom:1px solid var(--line)}
h2{font-size:1.6rem;line-height:1.25;margin:2.6rem 0 .8rem}
h3{font-size:1.2rem;margin:1.8rem 0 .5rem}
p,li{color:#2b3742}
code{font-family:var(--mono);font-size:.86em;background:var(--codebg);color:var(--codeink);
border:1px solid var(--line);padding:.06em .35em;border-radius:5px;overflow-wrap:anywhere}
pre{background:var(--codebg);padding:14px 16px;border-radius:6px;overflow-x:auto;border:1px solid var(--line);
font-size:14px;line-height:1.65}
pre code{background:none;border:0;padding:0;color:var(--codeink)}
.codewrap{position:relative}
.codewrap>button{position:absolute;top:8px;right:8px;font:12px var(--sans);padding:2px 9px;
border:1px solid var(--line);border-radius:5px;background:#fff;color:var(--dim);cursor:pointer}
.codewrap>button:hover{color:var(--ink)}
table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.93rem;display:block;overflow-x:auto}
th,td{border:1px solid var(--line);padding:.5rem .7rem;text-align:left;vertical-align:top}
th{background:var(--codebg)}
blockquote{margin:1rem 0;padding:.5rem 1rem;border-left:3px solid var(--brand);background:#f3f9fa;color:var(--dim);border-radius:0 6px 6px 0}
footer{border-top:1px solid var(--line);margin-top:2rem;padding:20px 0 0;color:var(--dim);font-size:.85rem}
footer a{color:var(--dim)}
footer .disc{margin:10px 0 0;font-size:.8rem;color:var(--dim)}
.win{margin:1rem 0;border-radius:8px;overflow:hidden;background:var(--codebg);border:1px solid var(--line)}
.win-bar{display:flex;align-items:center;gap:.8rem;min-height:2.3rem;padding:0 .8rem;background:#fff;
border-bottom:1px solid var(--line)}
.win-dots{display:none}
.win-title{display:inline-flex;align-items:center;gap:.45rem;font-size:.82rem;font-weight:600;color:var(--dim)}
.win-title svg{width:15px;height:15px;color:var(--brand)}
.win-bar>button{margin-left:auto;font:12px var(--sans);padding:2px 9px;border:1px solid var(--line);
border-radius:5px;background:#fff;color:var(--dim);cursor:pointer}
.win-bar>button:hover{color:var(--ink)}
.win pre{margin:0;border:0;border-radius:0;background:transparent;color:var(--codeink)}
.win pre code{color:inherit}
.win .k,.win .kd,.win .kr,.win .kt,.win .kc,.win .kn,.win .ow{color:#b0315a}
.win .s,.win .s1,.win .s2,.win .sa,.win .sb,.win .sd,.win .se,.win .sh,.win .si,.win .sx{color:#2f7a2f}
.win .c,.win .c1,.win .cm,.win .ch,.win .cs,.win .cp{color:#7b8794;font-style:italic}
.win .m,.win .mi,.win .mf,.win .mh,.win .mo,.win .il{color:#9a6a00}
.win .nf,.win .fm,.win .nb,.win .bp{color:#7a3fb0}
.win .nc,.win .nn{color:#0b7285}
.win .nv,.win .na,.win .nt{color:#1d5f8a}
.win-tabs{display:flex;align-self:stretch;overflow-x:auto;scrollbar-width:none;min-width:0;gap:2px}
.win-tabs::-webkit-scrollbar{display:none}
.win-tab{font:600 14px var(--sans);color:var(--dim);background:transparent;border:0;
border-bottom:2px solid transparent;padding:0 .8rem;cursor:pointer;white-space:nowrap}
.win-tab:hover{color:var(--ink)}
.win-tab[aria-selected=true]{color:var(--ink);border-bottom-color:var(--brand)}
.win-tabbed.js .win-title{display:none}
.win-panel{padding-top:.9rem}
.win-panel+.win-panel{border-top:1px solid var(--line)}
.win-tabbed.js .win-panel+.win-panel{border-top:0}
.win-panel[hidden]{display:none}
.win-panel p{margin:0 1rem;color:var(--dim);font-size:.93rem}
.win-panel pre{padding-top:.6rem}
.theme{flex:none;display:inline-grid;place-items:center;width:34px;height:34px;border:0;border-radius:8px;
background:none;color:var(--ink);cursor:pointer}
.theme:hover{background:rgba(127,127,127,.14)}
.theme .sun,:root[data-theme=dark] .theme .moon{display:none}
:root[data-theme=dark] .theme .sun{display:block}
:root:not([data-theme=dark]) .ondark,:root[data-theme=dark] .onlight{display:none!important}
:root[data-theme=dark]{color-scheme:dark;--ink:#e6edf3;--dim:#9ba9b6;--line:#28323d;--brand:#4fcfdf;
--codebg:#141b23;--codeink:#8cc8f2}
:root[data-theme=dark] body{background:#0d1117}
:root[data-theme=dark] header{background:#11161d}
:root[data-theme=dark] header nav .new{background:#0f8a9c}
:root[data-theme=dark] p,:root[data-theme=dark] li{color:#c9d3dc}
:root[data-theme=dark] .side a,:root[data-theme=dark] .toc a{color:#aab6c2}
:root[data-theme=dark] .side summary:hover,:root[data-theme=dark] .side a:hover{background:#1a212a}
:root[data-theme=dark] .side a.here{background:#18232c;color:var(--brand)}
:root[data-theme=dark] .toc a:first-of-type,:root[data-theme=dark] .toc a:hover{color:var(--brand)}
:root[data-theme=dark] .codewrap>button,:root[data-theme=dark] .win-bar,:root[data-theme=dark] .win-bar>button{background:#1a222c}
:root[data-theme=dark] blockquote{background:#122127}
:root[data-theme=dark] .win .k,:root[data-theme=dark] .win .kd,:root[data-theme=dark] .win .kr,:root[data-theme=dark] .win .kt,:root[data-theme=dark] .win .kc,:root[data-theme=dark] .win .kn,:root[data-theme=dark] .win .ow{color:#ff8fab}
:root[data-theme=dark] .win .s,:root[data-theme=dark] .win .s1,:root[data-theme=dark] .win .s2,:root[data-theme=dark] .win .sa,:root[data-theme=dark] .win .sb,:root[data-theme=dark] .win .sd,:root[data-theme=dark] .win .se,:root[data-theme=dark] .win .sh,:root[data-theme=dark] .win .si,:root[data-theme=dark] .win .sx{color:#7ee08a}
:root[data-theme=dark] .win .c,:root[data-theme=dark] .win .c1,:root[data-theme=dark] .win .cm,:root[data-theme=dark] .win .ch,:root[data-theme=dark] .win .cs,:root[data-theme=dark] .win .cp{color:#7d8996}
:root[data-theme=dark] .win .m,:root[data-theme=dark] .win .mi,:root[data-theme=dark] .win .mf,:root[data-theme=dark] .win .mh,:root[data-theme=dark] .win .mo,:root[data-theme=dark] .win .il{color:#f2c75c}
:root[data-theme=dark] .win .nf,:root[data-theme=dark] .win .fm,:root[data-theme=dark] .win .nb,:root[data-theme=dark] .win .bp{color:#cfa3f2}
:root[data-theme=dark] .win .nc,:root[data-theme=dark] .win .nn{color:#4fcfdf}
:root[data-theme=dark] .win .nv,:root[data-theme=dark] .win .na,:root[data-theme=dark] .win .nt{color:#8cc8f2}
"""

# THE THEME. The home and every guide page share it: the system's light/dark choice unless the moon
# button picked one, kept in localStorage under the same key. The attribute is set in <head>, before
# the first paint, so a dark reader never sees a white flash.
THEME_INIT = ('<script>(function(){try{var t=localStorage.getItem("kern-theme");if(t!=="dark"&&t!=="light")'
              't=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";'
              'document.documentElement.setAttribute("data-theme",t)}catch(e){}})()</script>')
THEME_BUTTON = (
    '<button class="theme" type="button" aria-label="Switch between light and dark theme" title="Light / dark">'
    '<svg class="moon" viewBox="0 0 24 24" width="19" height="19" aria-hidden="true"><path fill="none" '
    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" '
    'd="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg>'
    '<svg class="sun" viewBox="0 0 24 24" width="19" height="19" aria-hidden="true"><g fill="none" '
    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/>'
    '<path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'
    '</g></svg></button>')
THEME_JS = ('document.querySelectorAll(".theme").forEach(function (b) { b.addEventListener("click", function () {'
            ' var t = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";'
            ' document.documentElement.setAttribute("data-theme", t);'
            ' try { localStorage.setItem("kern-theme", t); } catch (e) {} }); });')

# Code blocks are drawn as windows, the way the demo GIF on the Sandbox page draws its terminal: a bar
# with three dots, an icon and the language, and colours from Pygments at BUILD time, so the page
# needs no highlighter script. Only a block that declares its language gets the frame: an undeclared
# one is a diagram or a transcript, and a label on it would be a guess. Without Pygments the frame
# still draws and the code stays plain.
try:
    from pygments import highlight as _highlight
    from pygments.formatters import HtmlFormatter as _HtmlFormatter
    from pygments.lexers import get_lexer_by_name as _get_lexer
    from pygments.util import ClassNotFound as _ClassNotFound
except ImportError:
    _highlight = None

_SVG = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="{}" fill="none" stroke="currentColor" ' \
    'stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>'
ICON_TERMINAL = _SVG.format("M3 4.5 6.5 8 3 11.5M8.5 12H13")
ICON_CODE = _SVG.format("M5.5 4.5 2 8l3.5 3.5M10.5 4.5 14 8l-3.5 3.5")
ICON_DATA = _SVG.format("M6 2.5C4.5 2.5 4 3.2 4 4.5V6c0 1-.6 1.5-1.5 2 .9.5 1.5 1 1.5 2v1.5c0 1.3.5 2 2 2"
                        "M10 2.5c1.5 0 2 .7 2 2V6c0 1 .6 1.5 1.5 2-.9.5-1.5 1-1.5 2v1.5c0 1.3-.5 2-2 2")
WINDOW_LANGS = {
    "bash": ("Terminal", ICON_TERMINAL), "sh": ("Terminal", ICON_TERMINAL),
    "shell": ("Terminal", ICON_TERMINAL), "console": ("Terminal", ICON_TERMINAL),
    "powershell": ("PowerShell", ICON_TERMINAL), "ps1": ("PowerShell", ICON_TERMINAL),
    "python": ("Python", ICON_CODE), "py": ("Python", ICON_CODE),
    "javascript": ("JavaScript", ICON_CODE), "js": ("JavaScript", ICON_CODE),
    "typescript": ("TypeScript", ICON_CODE), "ts": ("TypeScript", ICON_CODE),
    "rust": ("Rust", ICON_CODE), "go": ("Go", ICON_CODE),
    "json": ("JSON", ICON_DATA), "toml": ("TOML", ICON_DATA), "yaml": ("YAML", ICON_DATA),
    "yml": ("YAML", ICON_DATA),
}


def code_windows(body: str) -> str:
    def frame(m: "re.Match[str]") -> str:
        lang, code = m.group(1).lower(), m.group(2)
        known = WINDOW_LANGS.get(lang)
        if known is None:
            return m.group(0)
        if _highlight is not None:
            try:
                code = _highlight(html.unescape(code), _get_lexer(lang), _HtmlFormatter(nowrap=True))
            except _ClassNotFound:
                pass
        name, icon = known
        return (
            f'<div class="win" data-lang="{lang}"><div class="win-bar"><span class="win-dots">'
            f'<i></i><i></i><i></i></span><span class="win-title">{icon}{name}</span></div>'
            f'<pre><code class="language-{lang}">{code}</code></pre></div>'
        )

    return re.sub(r'<pre><code class="language-([\w+-]+)">(.*?)</code></pre>', frame, body, flags=re.S)


# A run of short examples reads as ONE window with a tab per example, the way an editor holds
# several files. The source marks it with HTML comments (`<!-- tabs -->`, `<!-- tab: name -->`,
# `<!-- /tabs -->`), which GitHub and PyPI do not render, so the README reads as a plain list there.
# Each tab keeps its paragraph and loses its own window frame. The page script turns the panels into
# tabs; without it every panel stays visible, one under the other, inside the one window.
def code_tabs(body: str) -> str:
    def group(m: "re.Match[str]") -> str:
        parts = re.split(r"<!-- tab: ([\w.-]+) -->", m.group(1))[1:]
        panels = []
        for name, content in zip(parts[0::2], parts[1::2]):
            content = re.sub(
                r'<div class="win" data-lang="[^"]+"><div class="win-bar">.*?</div>(<pre>.*?</pre>)</div>',
                r"\1", content.strip(), flags=re.S,
            )
            panels.append(f'<div class="win-panel" data-tab="{name}">{content}</div>')
        return (
            '<div class="win win-tabbed" data-lang="python"><div class="win-bar"><span class="win-dots">'
            f'<i></i><i></i><i></i></span><span class="win-title">{ICON_CODE}Python</span></div>'
            + "".join(panels) + "</div>"
        )

    return re.sub(r"<!-- tabs -->(.*?)<!-- /tabs -->", group, body, flags=re.S)


def out_name(md: str) -> str:
    return md.replace(".md", "").lower().replace("_", "-") + ".html"


def rewrite_links(body: str, src_dir: str = "docs") -> str:
    """Point relative markdown links at the rendered page, or at the repo when there is none.

    A doc links to its siblings (`RESOURCES.md`), to repo files (`../SECURITY.md`) and to
    directories (`../pentest/`). Only a page of this guide has an HTML page here; the rest must reach
    GitHub, or the reader gets a 404 on a link that worked before.

    RESOLVED FROM THE FILE'S OWN DIRECTORY (`src_dir`, repo-relative). The first version stripped
    `./` and `../` and joined what was left to the repo root, which is right for `../SECURITY.md`
    from `docs/` by coincidence and wrong for a sibling that is not a guide page: MEASURED on the
    served docker-compat page, `RUNTIME-PARITY.md` (a file in `docs/`) became
    `blob/main/RUNTIME-PARITY.md`, a 404 on GitHub.
    """
    have = {md for md, _ in PAGES}

    def fix(m):
        href = m.group(1)
        if href.startswith(("http", "#", "mailto:", "/")):
            return m.group(0)
        target, _, frag = href.partition("#")
        tail = "#" + frag if frag else ""
        resolved = posixpath.normpath(posixpath.join(src_dir, target))
        if resolved.startswith("docs/") and resolved[len("docs/"):] in have:
            return f'href="{out_name(resolved[len("docs/"):])}{tail}"'
        kind = "tree" if target.endswith("/") else "blob"
        return f'href="{REPO}/{kind}/main/{resolved}{tail}"'

    return re.sub(r'href="([^"]+)"', fix, body)


RAW = "https://raw.githubusercontent.com/getkern/kern/main/"


def localize_images(page: str, out: pathlib.Path) -> str:
    """Serve every image from getkern.dev itself, because the site's policy allows nothing else.

    The Content-Security-Policy says `img-src 'self' data:`. The README the Sandbox page is built
    from loads its demo and its chart from raw.githubusercontent and its badges from shields.io,
    which GitHub shows and the site blocks: MEASURED 2026-09-23, the served page printed the demo's
    alt text where the animation should be. A local preview without that header showed everything,
    which is how it shipped. Repository images are copied from the checkout on every build, so this
    copy cannot go stale the way the home's hand-copied chart did; badges are fetched once per build,
    and one that cannot be fetched is replaced by its label rather than left as a broken image.
    """
    def fix(m):
        tag, raw = m.group(0), m.group(1)
        src = html.unescape(raw)
        if src.startswith(RAW):
            rel = src[len(RAW):]
            dst = out / "assets" / pathlib.Path(rel).name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes((ROOT / rel).read_bytes())
            return tag.replace(raw, f"{BASE}/assets/{dst.name}")
        # the CI badge comes from github.com rather than shields.io, and the policy blocks it the same
        # way: MEASURED 2026-09-27, the only badge left pointing off-site when the README gained one
        if src.startswith("https://img.shields.io/") or (
            src.startswith("https://github.com/") and src.endswith("/badge.svg")
        ):
            name = "badge-" + hashlib.sha1(src.encode()).hexdigest()[:10] + ".svg"
            try:
                req = urllib.request.Request(src, headers={"User-Agent": "curl/8"})
                with urllib.request.urlopen(req, timeout=15) as r:
                    data = r.read()
            except OSError as e:
                print(f"badge not fetched, shown as text: {src} ({e})", file=sys.stderr)
                alt = re.search(r'alt="([^"]*)"', tag)
                return alt.group(1) if alt else ""
            (out / "assets").mkdir(parents=True, exist_ok=True)
            (out / "assets" / name).write_bytes(data)
            return tag.replace(raw, f"{BASE}/assets/{name}")
        return tag

    return re.sub(r'<img\b[^>]*\bsrc="([^"]+)"[^>]*>', fix, page)


# THE NOTE THAT SAYS WHAT THE COUNTING IS, on every page the beacon is on and only there: no cookie
# is set, and Cloudflare Web Analytics sets none either. Closing it is remembered in the visitor's
# own localStorage, nowhere else. The home page carries the same block, by hand.
PRIVACY_NOTICE = '<div id="kn-notice" role="region" aria-label="Privacy" style="display:none;position:fixed;left:16px;right:16px;bottom:16px;max-width:600px;margin:0 auto;z-index:50;background:#111827;color:#e5e7eb;border-radius:12px;padding:14px 16px;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;box-shadow:0 8px 30px rgba(0,0,0,.25);gap:14px;align-items:center"><span>No cookies on this site. Visits are counted with Cloudflare Web Analytics, which sets no cookie and does not track you from site to site.</span><button type="button" style="flex:none;background:#2ea078;color:#fff;border:0;border-radius:8px;padding:7px 16px;font:600 14px system-ui,sans-serif;cursor:pointer">OK</button></div>\n<script>(function(){var n=document.getElementById(\'kn-notice\');try{if(localStorage.getItem(\'kn-notice\')===\'ok\')return}catch(e){}n.style.display=\'flex\';n.querySelector(\'button\').onclick=function(){n.style.display=\'none\';try{localStorage.setItem(\'kn-notice\',\'ok\')}catch(e){}}})();</script>\n'


def beacon(token: str) -> str:
    """The analytics snippet, inlined at build time so regenerating the pages cannot drop it.

    It went missing exactly that way once: the beacon was inserted into the published HTML by hand,
    and the next build would have overwritten every page with a copy that had none. The token is
    public, it ships in the HTML of every visitor, but it is passed in rather than written here so
    this file carries no value belonging to an account.
    """
    if not token:
        return ""
    return (
        PRIVACY_NOTICE
        + "<!-- Cloudflare Web Analytics --><script type='module' "
        "src='https://static.cloudflareinsights.com/beacon.min.js' "
        f'data-cf-beacon=\'{{"token": "{token}"}}\'></script>'
        "<!-- End Cloudflare Web Analytics -->\n"
    )


def render(
    md_path: pathlib.Path, title: str, nav: str, token: str = "", page: str = "", source: str = "",
    side: str = "",
) -> str:
    """One guide page. `page` is its file name under /guide/ and `source` the repo-relative path its
    "this page on GitHub" link names; both default to what `md_path` says, which is wrong only for a
    page generated from a temporary file (the index).

    THE BODY IS WRAPPED IN `<!--email_off-->`, WHICH IS NOT ABOUT EMAIL. Cloudflare's Email Address
    Obfuscation rewrites anything shaped like an address, and our pages carry such shapes inside CODE:
    measured 2026-10-13 on the served resources page, the cgroup path `user@1000.service` in a
    `kern inspect` sample was replaced by `[email protected]` plus a link to
    `/cdn-cgi/l/email-protection`, which is a 404 on this domain. So a reader was shown a path that does
    not exist, in the one place a path has to be copied exactly. The marker is Cloudflare's documented
    opt-out and costs nothing on a page with no address in it."""
    page = page or out_name(md_path.name)
    # Where the page's source lives, for "this page on GitHub" and for resolving its relative links:
    # the README for the Sandbox page, `docs/` for the rest, and `docs/` itself for the index.
    src = md_path.resolve()
    src_rel = source or (
        src.relative_to(ROOT).as_posix() if src.is_relative_to(ROOT) else f"docs/{md_path.name}"
    )
    text = md_path.read_text(encoding="utf-8")
    # The package README centres its header in a raw `<div align="center">`, which Markdown passes
    # through untouched, so its title, slogan and badges would print as literal `#` and `**`.
    # `md_in_html` renders inside a block marked `markdown="1"`, and no other page has one.
    text = text.replace('<div align="center">', '<div align="center" markdown="1">')
    text = text.replace(README_LOGO, SITE_LOGOS)
    body = markdown.markdown(
        text, extensions=["tables", "fenced_code", "toc", "attr_list", "md_in_html"]
    )
    # A DIRECTORY source (the index's `docs/`) is where its links start; a file's links start beside it.
    src_dir = src_rel.rstrip("/") if src_rel.endswith("/") else (posixpath.dirname(src_rel) or ".")
    body = code_tabs(code_windows(rewrite_links(body, src_dir)))
    # The description is the first paragraph WITH TEXT, flattened. Better than a constant: it is what
    # the document itself opens with, so it cannot drift from the page. With text, because the
    # README's first paragraph is its logo, which flattens to nothing.
    paras = (re.sub(r"<[^>]+>", "", m) for m in re.findall(r"<p[^>]*>(.*?)</p>", body, re.S))
    desc = next((d for d in paras if d.strip()), title)
    # Cut on a WORD boundary. A flat [:157] took eight of the ten pages mid-word ("what is
    # supporte", "How m"), and that string is the search snippet and the social card, which is
    # exactly where a half word reads as a broken page.
    desc = " ".join(desc.split())
    if len(desc) > 157:
        desc = desc[:157].rsplit(" ", 1)[0].rstrip(",;:") + "…"
    desc = html.escape(desc, quote=True)
    src_kind = "tree" if src_rel.endswith("/") else "blob"
    # "On this page": the page's own h2 and h3, by the ids the toc extension gave them.
    heads = re.findall(r'<h([23]) id="([^"]+)">(.*?)</h\1>', body, re.S)
    toc = "".join(
        f'<a class="l{lvl}" href="#{hid}">{re.sub(r"<[^>]+>", "", txt)}</a>' for lvl, hid, txt in heads
    )
    toc_html = f'<aside class="toc"><b>On this page</b>{toc}</aside>' if toc else '<aside class="toc"></aside>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} | Kern</title>
<meta name="description" content="{desc}">
<link rel="canonical" href="{SITE}{BASE}/{page}">
<meta name="robots" content="index, follow, max-snippet:-1">
<meta name="color-scheme" content="light">
<link rel="icon" href="/img/kern-icon.png">
<meta property="og:type" content="article">
<meta property="og:site_name" content="kern">
<meta property="og:url" content="{SITE}{BASE}/{page}">
<meta property="og:title" content="{html.escape(title)}">
<meta property="og:description" content="{desc}">
<meta property="og:image" content="{SITE}/og-image-v8.png">
{THEME_INIT}
<style>{CSS}</style>
</head>
<body>
<header>
  <div class="in">
    <a class="logo" href="/" aria-label="kern"><img class="onlight" src="/img/kern-logo-nav.png" alt="kern" width="294" height="96"><img class="ondark" src="/img/kern-logo-nav-dark.png" alt="kern" width="294" height="96"></a>
    <nav>{nav}</nav>
    {THEME_BUTTON}
  </div>
</header>
<div class="layout">
<aside class="side">{side}</aside>
<div class="pagebody">
<!--email_off--><main>
{body}
<footer>
<a href="{SITE}/">getkern.dev</a> &middot;
<a href="{REPO}/{src_kind}/main/{src_rel.rstrip("/")}">this page on GitHub</a> &middot;
<a href="{REPO}">source</a>
<p class="disc">Other names and logos mentioned here (such as OpenAI, Skydive, Docker, Claude, Anthropic, Google, NVIDIA and the sites shown in the videos) belong to their owners. kern is an independent open-source project, not affiliated with, sponsored or endorsed by them.</p>
</footer>
</main><!--/email_off-->
{toc_html}
</div>
</div>
<script>
{THEME_JS}
// THE COMMAND IS THE FIRST THING A READER DOES WITH THIS PAGE, and until 2026-09-26 the only way to
// take it was to select it by hand: the home page had a copy button and the guide did not. The
// site's CSP is `script-src 'self' 'unsafe-inline'`, so this needs no exception, and it is the same
// handler the home page uses, bound to every block rather than to four hand-written ones. A block
// drawn as a window already has a bar, and the button goes in it. A tabbed window has ONE button,
// and it copies the tab that is open.
function copyButton(bar, source) {{
  var b = document.createElement('button');
  b.type = 'button';
  b.textContent = 'copy';
  b.addEventListener('click', function () {{
    navigator.clipboard.writeText(source().textContent).then(function () {{
      b.textContent = 'copied';
      setTimeout(function () {{ b.textContent = 'copy'; }}, 1500);
    }});
  }});
  bar.appendChild(b);
}}
document.querySelectorAll('main .win-tabbed').forEach(function (win) {{
  var bar = win.querySelector('.win-bar'), panels = win.querySelectorAll('.win-panel');
  var strip = document.createElement('div'), current = panels[0];
  strip.className = 'win-tabs';
  strip.setAttribute('role', 'tablist');
  panels.forEach(function (panel, i) {{
    var t = document.createElement('button');
    t.type = 'button';
    t.className = 'win-tab';
    t.setAttribute('role', 'tab');
    t.textContent = panel.dataset.tab;
    t.setAttribute('aria-selected', i === 0 ? 'true' : 'false');
    panel.setAttribute('role', 'tabpanel');
    panel.hidden = i !== 0;
    t.addEventListener('click', function () {{
      strip.querySelectorAll('.win-tab').forEach(function (o) {{ o.setAttribute('aria-selected', 'false'); }});
      t.setAttribute('aria-selected', 'true');
      panels.forEach(function (p) {{ p.hidden = p !== panel; }});
      current = panel;
    }});
    strip.appendChild(t);
  }});
  bar.appendChild(strip);
  win.classList.add('js');
  copyButton(bar, function () {{ return current.querySelector('pre'); }});
}});
document.querySelectorAll('main pre').forEach(function (pre) {{
  if (pre.closest('.win-tabbed')) return;
  var w = pre.parentNode.classList.contains('win') ? pre.parentNode.querySelector('.win-bar') : null;
  if (!w) {{
    w = document.createElement('div');
    w.className = 'codewrap';
    pre.parentNode.insertBefore(w, pre);
    w.appendChild(pre);
  }}
  copyButton(w, function () {{ return pre; }});
}});
</script>
{beacon(token)}</body>
</html>
"""


def main(argv: list[str]) -> int:
    usage = __doc__.strip().splitlines()[-1]
    if len(argv) not in (2, 3):
        print(usage, file=sys.stderr)
        return 2
    # `--help` USED TO BUILD A DIRECTORY CALLED `--help`. The out-dir is argv[1] and nothing looked
    # at it, so asking this script for its usage created `./--help/` with nine HTML pages in it,
    # which a later `git add -A` committed and pushed. A script whose first argument is a path it
    # will `mkdir` must refuse an argument that is obviously a flag, and must answer the one flag
    # every reader tries first.
    if argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv[1].startswith("-"):
        print(f"refusing to treat {argv[1]!r} as an output directory\n{usage}", file=sys.stderr)
        return 2
    token = argv[2] if len(argv) > 2 else ""
    repo = pathlib.Path(__file__).resolve().parent.parent
    out = pathlib.Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)

    # THE LABEL IS NOT THE FILENAME. Title-casing `MCP.md` gave "Mcp" and `FAQ.md` gave "Faq",
    # which is a product's own name spelled wrong in its own navigation, on every page.
    LABELS = {
        "INSTALL.md": "Install",
        "SANDBOX.md": "Sandbox",
        "RESOURCES.md": "Resources",
        "EGRESS.md": "Egress",
        "CONFIG.md": "Config",
        "MCP.md": "MCP",
        "BROWSER.md": "Browser",
        "DOCKER-COMPAT.md": "Docker",
        "THREAT_MODEL.md": "Threat model",
        "FAQ.md": "FAQ",
    }
    # NOT EVERY PAGE BELONGS IN THE BAR. Nine links is a menu to read rather than a way to move,
    # and these three answer a question a reader arrives with rather than one they browse for: they
    # are reached from the sentence that raises them (SANDBOX links the threat model and the egress
    # page, FAQ links Docker compatibility) and from the guide index, which lists all of them.
    NAV_HIDDEN = {"EGRESS.md", "THREAT_MODEL.md", "DOCKER-COMPAT.md"}

    # ONE BAR FOR THE WHOLE SITE, the home's and every guide page's alike (its owner, 19/12: "why does
    # it change every time"): the same links in the same order, by absolute address so each works from
    # any page; the page you are on is marked. The home writes the same list (index.html's <nav>).
    SITE_NAV = [
        ("Guides", "/guide/", "_INDEX"),
        ("Reference", "/guide/cli.html", "CLI.md"),
        ("Browser", "/guide/browser.html", "BROWSER.md"),
        ("Sandbox", "/guide/sandbox.html", "SANDBOX.md"),
        ("MCP", "/guide/mcp.html", "MCP.md"),
        ("Benchmarks", "/guide/benchmarks.html", "BENCHMARKS.md"),
        ("Releases", f"{REPO}/releases", None),
        ("FAQ", "/guide/faq.html", "FAQ.md"),
    ]

    def build_nav(current: str | None = None) -> str:
        """The site's one bar, with the page you are on marked."""
        out_links = []
        for label, href, md in SITE_NAV:
            here = ' class="here" aria-current="page"' if md and md == current else ""
            new = ' <span class="new">New</span>' if md == "BROWSER.md" else ""
            out_links.append(f'<a href="{href}"{here}>{label}{new}</a>')
        out_links.append(f'<a class="gh" href="{REPO}" aria-label="GitHub" title="GitHub">{GH_MARK}</a>')
        return " ".join(out_links)

    # THE SIDEBAR, every guide page in three groups, the page you are on marked.
    SIDE = [
        ("Quick start", [("_INDEX", "Overview"), ("INSTALL.md", "Install"), ("BROWSER.md", "Kern Browser"),
                   ("SANDBOX.md", "Kern Sandbox"), ("MCP.md", "Kern MCP")]),
        ("Reference", [("CLI.md", "CLI: every command"), ("CONFIG.md", "Configuration (kern.toml)"),
                       ("RESOURCES.md", "Resources"), ("EGRESS.md", "Egress"),
                       ("DOCKER-COMPAT.md", "Docker compatibility")]),
        ("Concepts", [("ARCHITECTURE.md", "Architecture"), ("THREAT_MODEL.md", "Threat model"),
                      ("BENCHMARKS.md", "Benchmarks")]),
        ("Help", [("FAQ.md", "FAQ"), ("ROADMAP.md", "Roadmap")]),
    ]

    def build_side(current: str) -> str:
        parts = []
        for group, items in SIDE:
            links = []
            for md, label in items:
                href = f"{BASE}/" if md == "_INDEX" else f"{BASE}/{out_name(md)}"
                here = ' class="here" aria-current="page"' if md == current else ""
                links.append(f'<a href="{href}"{here}>{label}</a>')
            parts.append(f'<details open><summary>{group}</summary><div class="grp">{"".join(links)}</div></details>')
        return "".join(parts)

    written = []
    for md, title in PAGES:
        src = repo / SOURCE.get(md, "docs/" + md)
        if not src.exists():
            print(f"MISSING: docs/{md}", file=sys.stderr)
            return 1
        (out / out_name(md)).write_text(
            localize_images(render(src, title, build_nav(md), token, out_name(md), side=build_side(md)), out),
            encoding="utf-8",
        )
        written.append(out_name(md))

    # AN INDEX, BECAUSE A DIRECTORY WITHOUT ONE IS A 403. Measured on 2026-09-22: the home links
    # straight to /guide/install.html, so nothing pointed at /guide/ itself and nobody noticed that
    # trimming the URL, which is what a reader does to look for the contents, hit nginx refusing to
    # list a directory. Built from PAGES through the same `render` as everything else, so a page
    # added there cannot go missing from here and the index cannot drift into its own style.
    # The index is the sidebar, written out: each group with its pages and their titles.
    titles = dict(PAGES)
    body = (
        "# Kern documentation\n\n"
        "kern runs your images as containers and your agents' code in sandboxes, with no daemon and "
        "no root, on Linux, Windows (WSL2) and macOS. Start with the install, then the part you came "
        "for; the reference has every command as `kern --help` lists it.\n\n"
    )
    for group, items in SIDE:
        rows = [f"- [{titles[md]}]({md})" for md, _ in items if md in titles]
        if rows:
            body += f"## {group}\n\n" + "\n".join(rows) + "\n\n"
    body += (
        "These pages are rendered from `docs/` in the "
        "[repository](https://github.com/getkern/kern), which is where the same material lives.\n"
    )
    tmp = out / "_index.md"
    tmp.write_text(body, encoding="utf-8")
    # The page name and its source are GIVEN, not derived from the temporary file: derived, the index
    # named itself `-index.html` in its canonical link and sent "this page on GitHub" to a
    # `docs/_index.md` that does not exist, two 404s measured on the served page.
    (out / "index.html").write_text(
        render(tmp, "Kern documentation", build_nav("_INDEX"), token,
               page="index.html", source="docs/", side=build_side("_INDEX")),
        encoding="utf-8",
    )
    tmp.unlink()
    written.append("index.html")

    urls = "\n".join(
        f"  <url><loc>{SITE}{BASE}/{p}</loc></url>" for p in written
    )
    (out / "sitemap-guide.xml").write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}\n</urlset>\n',
        encoding="utf-8",
    )
    print(f"{len(written)} pages + sitemap-guide.xml in {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
