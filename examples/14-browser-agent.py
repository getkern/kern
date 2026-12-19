# /// script
# dependencies = ["kern-sandbox", "playwright"]
# ///
"""Tell an agent what to do and watch it do it, in one window: an AI model drives a Kern Browser.

    uv run 14-browser-agent.py

A page opens in your browser: the agent's browser on the left, a chat on the right. Type what you
want ("find the year Alan Turing was born on Wikipedia"), watch the agent work, read its answer,
type the next thing. Click into the left side to take over with your own mouse and keyboard.

The model is found by itself: a local Ollama (`ollama pull qwen2.5:7b`), a llama-server or LM Studio
on this machine, else OpenAI with OPENAI_API_KEY. Any other OpenAI-compatible one, local or cloud:
KERN_AGENT_URL=http://host:port/v1 [KERN_AGENT_MODEL=name] [KERN_AGENT_KEY=key].

The agent's browser runs in a kern container. KERN_AGENT_ALLOW=wikipedia.org,wikimedia.org limits it
to those sites (and their subdomains); by default it can reach any public site.
"""
import http.server
import json
import os
import queue
import re
import shutil
import signal
import threading
import urllib.request
import webbrowser

from kern_sandbox import browser
from playwright.sync_api import sync_playwright

# THE kern YOU INSTALLED, when there is one: it already has its browser image. Without this the
# package's own kern (the one its wheel carries) runs, and may fetch an image of another version.
if shutil.which("kern"):
    os.environ.setdefault("KERN_BIN", shutil.which("kern"))

ALLOW = [h for h in os.environ.get("KERN_AGENT_ALLOW", "*").split(",") if h]

SYSTEM = """You control a web browser to reach the user's goal. Reply with ONE JSON object only:
{"action": "...", "arg": "...", "text": "..."}
Actions:
- goto: arg = a full URL
- click: arg = the visible text of a link or button on the page
- type: arg = the label or placeholder of a text field, text = what to type (Enter is pressed after)
- read: no arg; returns the page's visible text
- done: arg = your final answer, in the user's language
One step at a time; use the observation you get back. As soon as an observation answers the goal,
reply with done."""


def get_json(url, key="", body=None, timeout=3):
    headers = {"content-type": "application/json"}
    if key:
        headers["authorization"] = f"Bearer {key}"
    data = json.dumps(body).encode() if body is not None else None
    return json.load(urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=timeout))


def find_model():
    """(base URL, model, key): the one named in the environment, else the first that answers."""
    key = os.environ.get("KERN_AGENT_KEY", "")
    named = os.environ.get("KERN_AGENT_URL")
    tries = [named] if named else [
        "http://127.0.0.1:11434/v1",  # Ollama
        "http://127.0.0.1:8080/v1",   # llama-server
        "http://127.0.0.1:1234/v1",   # LM Studio
    ]
    for url in tries:
        try:
            ids = [m["id"] for m in get_json(f"{url.rstrip('/')}/models", key)["data"]]
            # A llama-server names its model by the file's path: the file's name is enough.
            name = os.environ.get("KERN_AGENT_MODEL") or ids[0]
            return url.rstrip("/"), name, key
        except Exception:
            continue
    if os.environ.get("OPENAI_API_KEY") and not named:
        return ("https://api.openai.com/v1", os.environ.get("KERN_AGENT_MODEL", "gpt-4.1-mini"),
                os.environ["OPENAI_API_KEY"])
    raise SystemExit("No model found. Start one on this machine (for example: ollama pull qwen2.5:7b, "
                     "then run this again), or set OPENAI_API_KEY, or KERN_AGENT_URL.")


URL, MODEL, KEY = find_model()


def ask(messages):
    r = get_json(f"{URL}/chat/completions", KEY,
                 {"model": MODEL, "messages": messages, "temperature": 0}, timeout=300)
    text = r["choices"][0]["message"]["content"]
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return {"action": "done", "arg": text}
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:  # a small model's slip: it is told so and asked again
        return {"action": "invalid", "arg": m.group(0)[:200]}


def act(page, step):
    a, arg = step.get("action", ""), str(step.get("arg", ""))
    if a == "goto":
        page.goto(arg if "://" in arg else f"https://{arg}", wait_until="load")
    elif a == "click":
        page.get_by_text(arg, exact=False).first.click(timeout=8000)
        page.wait_for_load_state("load")
    elif a == "type":
        field = page.get_by_label(arg).or_(page.get_by_placeholder(arg)).first
        field.fill(str(step.get("text", "")), timeout=8000)
        field.press("Enter")
        page.wait_for_load_state("load")
    elif a == "read":  # the page's own words: headings and paragraphs, not its menus
        parts = page.locator("main h1, main h2, main p, main li, article p").all_inner_texts()
        text = " ".join(t.strip() for t in parts if len(t.strip()) > 2)
        return (text or page.locator("body").inner_text())[:3000]
    elif a == "invalid":
        return "that reply was not valid JSON; reply with one JSON object, double quotes"
    else:
        return f"unknown action {a!r}"
    return f"now at {page.url} ({page.title()})"


LOG = []  # (kind, text) shown in the chat: "you", "step", "answer"


def run(page, goal):
    LOG.append(("you", goal))
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"Goal: {goal}\nThe browser shows {page.url}"}]
    last = None
    for _ in range(15):
        step = ask(msgs)
        if step.get("action") == "done":
            LOG.append(("answer", str(step.get("arg", ""))))
            return
        if step.get("action") != "invalid":
            LOG.append(("step", f"{step.get('action')} {step.get('arg', '')}".strip()))
        try:
            obs = act(page, step)
        except Exception as e:  # the model sees its mistake and tries another step
            obs = f"error: {str(e)[:200]}"
        if step == last:
            obs += " (you already did exactly this step; try something else, or answer with done)"
        last = step
        msgs += [{"role": "assistant", "content": json.dumps(step)},
                 {"role": "user", "content": f"Observation: {obs}"}]
    LOG.append(("answer", "I stopped after 15 steps without an answer. Try saying it another way."))


# The Kern Browser icon (assets/brand/browser-icon/kern-browser-32.png) for the page's tab.
ICON = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAEyklEQVR42sWXTWhcVRTHf+e+NzOZzEw+TT9IS2q/ggipC2stZKPYihGEKkg31kWl1IWLikuxCLpw4UakKDZiwY3QIiKIoG2lFoqJUPuxqUnFppAmbZpMM5lkMjPvHhfvzmQyzaSTYOmFy3vv3vPu+fifc+45ghuq6olIoKoCPAfsBFrdtrC6oe45BQwCZ0VES7yoZO6efao6oA9vDKhqXyXPSuZHKgitqhZVtVgMtFiomIFbr5zVNDVobcX5R6qF2Os2SsRqq/6oHLZiI7ArskD5fFXdCyCqGnH49AAW8CpB/PzaNFenCsR9wSq839NCR8yg6ogFfh6d49SNLKmIwSqIQNHCe0820ZXwsQpmwYsCwACXgZ0G6AV2uE3POrf55voMH15OE/eEqCf4IqQihh9vzvLun5MUVPEEzo7lOHYtE9IZwTdCzAg3s0U+vnKP6YJFZMEbKxTcAfT6wG7nrRbwSoTDmQIXJ/McfX7tIrc+PjTD+dvzeCIUrPLRlTTNEcNnz7QvontnYJLBu/MYCUNIF0eHdVbYbYCWpcKswRMSzuxFhbyFQMEXaPQFT+D0WI6h6SIHt6WwCrlACRQG787zw81Z3tqaJOkbAl0yjgVo8e8XrhSalLETR+1JKLoABaucuD7DE80R9qxvQAQiRjAC3/6TZW3c8GpXAliE/31szEozi1Ul6Rv+mMhz+tYcb25JEjVC0YY+MTobcPLGLK93JWiL1tS+PPzajMJZndIgNHVno8exXe30dTaigCfCXKDcyQV8+nQre9fH0eW1X16AWvk3UMgWLV0Jn8eTfllYI/DJ1XucGctx7sV1ZaEflMNrQmAkjOclpTaQt6HDBS7uR+cCTo1kebYjRrG0Xgekfr3Ye+60/ZsS9G2IE/MEYYHRd/9myQVwcGsSXxbD978IUNKmOWpojpqyiT2B8VxA/1CGPesb6G6KVGe+1UGgy6yXtFP3vJOzdDdFOLw9ha4wqvzlBFBd2hIl3ygpGTPQ3RxhbdxbcfFgltsQqa/aUODE9Rn6h2aWSrurE6Cun52zbW+KsH9TglMjWSbmLUbqF6JuAQJ34ldDGfadvU06b8Nk5fYPbEmSzltO3siWc8NDsUBgoaCKSGgBzzHb0Rqld00D/cMZ5gOt2wp+vVFQCquXOuP0tEXxBEayRTYm/DLxBz0tXJ7K44nU7QumHierhOCn0TmO/jXFwESeF34Z5/fxHEagaJUtKZ+XO+Ps++0234/MlhPVqgSQqnAqvTcYQUR4qi3KurhH//CMs5AQuNohUOXLvzPk7YOhMA8K29KtWHk7zgVKW9RwYHOCc+M5Lk7mwdUIcV843J3iajrPmbEcsrxDigHSS8FlZGF6AhETvvsiRJxWr3UlaIkajg9lMBJWUQK8sqGRXY/F+KLCCjUQTvvABWeFRXDMFJVcoBy7Ns3g3TwxExalcU/IBUo+UFqjhkPbUnw9nOHQhQkiJoTBNzCZt/hGuFewdMS86qu5ZPkLPnAeuOTK8kAkrFp3tsfY2OiT9IX2qEfMg0bfsK0pXPNNqMLb3Sk2JX1+vTVHo6shRaB3TQNvbE7QEfNqleWXHO+lG5N6x8r6kvsbk5qtWdG1XNVtV+m7rtYsqL81e2TNqTzq9vw/QF5457i/w1EAAAAASUVORK5CYII="

PAGE = """<!doctype html><meta charset=utf-8><title>Kern Browser agent</title>
<link rel=icon type=image/png href="ICON">
<style>body{margin:0;display:flex;height:100vh;font:15px system-ui,sans-serif;background:#111;color:#eee}
iframe{flex:1;border:0;background:#000}#side{width:380px;display:flex;flex-direction:column;border-left:1px solid #333}
#head{padding:12px 14px;border-bottom:1px solid #333;font-size:13px;color:#aaa}#head b{color:#fff;font-size:15px}
#log{flex:1;overflow:auto;padding:10px 14px}.you{background:#2b4c7e;padding:8px 10px;border-radius:8px;margin:10px 0 6px}
.step{color:#9a9;font:12px ui-monospace,monospace;margin:2px 0}.answer{background:#22352a;padding:8px 10px;border-radius:8px;margin:6px 0 10px}
form{display:flex;border-top:1px solid #333}input{flex:1;padding:14px;border:0;background:#1c1c1c;color:#fff;font-size:15px;outline:0}
button{padding:0 16px;border:0;background:#2f6feb;color:#fff;font-size:15px}</style>
<iframe src="DESKTOP"></iframe><div id=side><div id=head><b>Kern Browser agent</b><br>model: MODEL<br>
can reach: ALLOW<br>click the left side to take over</div><div id=log></div>
<form id=f><input id=q placeholder="What should the agent do?" autofocus><button>Go</button></form></div>
<script>let n=0;const log=document.getElementById('log');
async function poll(){try{const r=await fetch('/log?since='+n);const d=await r.json();for(const [k,t] of d){const e=document.createElement('div');
e.className=k;e.textContent=(k=='step'?'› ':'')+t;log.appendChild(e);n++}if(d.length)log.scrollTop=log.scrollHeight}catch(e){}setTimeout(poll,600)}
poll();document.getElementById('f').onsubmit=async e=>{e.preventDefault();const q=document.getElementById('q');
if(!q.value.trim())return;await fetch('/goal',{method:'POST',body:q.value});q.value=''}</script>"""

GOALS = queue.Queue()
b = browser("ex-agent", desktop=True, egress_allow=ALLOW)
page_html = (PAGE.replace("DESKTOP", b.desktop_url).replace("MODEL", os.path.basename(MODEL).removesuffix(".gguf"))
             .replace("ALLOW", "any public site" if ALLOW == ["*"] else ", ".join(ALLOW))
             .replace("ICON", ICON))


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, body, kind):
        self.send_response(200)
        self.send_header("content-type", kind)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if self.path.startswith("/log"):
            since = int(self.path.partition("since=")[2] or 0)
            self.reply(json.dumps(LOG[since:]), "application/json")
        else:
            self.reply(page_html, "text/html")

    def do_POST(self):
        GOALS.put(self.rfile.read(int(self.headers.get("content-length", 0))).decode())
        self.reply("{}", "application/json")


# A plain `kill` stops it as Ctrl-C does, the browser removed on the way out.
signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
here = f"http://127.0.0.1:{server.server_port}/"
print(f"Kern Browser agent: {here}\nmodel: {MODEL} at {URL}\nCtrl-C to stop.", flush=True)
try:
    with sync_playwright() as pw:
        page = pw.chromium.connect_over_cdp(b.cdp_url).contexts[0].pages[0]
        page.goto("https://en.wikipedia.org/wiki/Main_Page", wait_until="load")
        if not os.environ.get("KERN_AGENT_NO_OPEN"):
            webbrowser.open(here)
        while True:
            try:  # short waits, so Ctrl-C is heard between them
                goal = GOALS.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                run(page, goal)
            except Exception as e:
                LOG.append(("answer", f"Something went wrong: {str(e)[:200]}"))
except KeyboardInterrupt:
    pass
finally:
    server.shutdown()
    b.close()
