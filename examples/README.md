# Examples

Eleven examples, one per thing kern is for. Each runs as it is, cleans up after itself, and prints what
it shows. `KERN=/path/to/kern` picks another binary for the shell examples, `KERN_BIN=/path/to/kern`
for the Python, Node and MCP ones.

| example | what it shows |
|---|---|
| [01-run-a-container.sh](01-run-a-container.sh) | `kern run` a one-off command and a web server with a published port; `ps`, `logs`, `exec`, `rm` |
| [02-compose/](02-compose/) | a web app and postgres from a `compose.yaml`: the app starts once the database is healthy and reaches it by name |
| [03-sandbox-from-the-shell.sh](03-sandbox-from-the-shell.sh) | `kern sandbox run`, and one sandbox kept up between calls with `create`, `exec`, `rm`; `sandbox history` |
| [04-sandbox-python.py](04-sandbox-python.py) | the Python SDK: one-off code, files in and out of a workspace, which fault stopped a run (timeout, memory), one host allowed |
| [05-sandbox-node.mjs](05-sandbox-node.mjs) | the same from Node |
| [06-mcp-server.py](06-mcp-server.py) | `kern-mcp` driven as an MCP client drives it: initialize, list the tools, run code |
| [07-gpu.sh](07-gpu.sh) | an NVIDIA card in a container, a sandbox and a compose service, and no card without the grant |
| [08-untrusted-code.sh](08-untrusted-code.sh) | code you did not write: read-only root, no network, a refused syscall, memory and process caps, one host allowed |
| [09-precompiled-image/](09-precompiled-image/) | `kern build` an image whose standard library is compiled once, for faster sandbox calls |
| [10-docker-tools.sh](10-docker-tools.sh) | the `docker` CLI running its containers on kern, through `kern compat docker` |
| [11-browser.sh](11-browser.sh) | `kern browser`: Chromium with its own sandbox on, a page opened over CDP, its renderers checked, `browser ls` |
| [12-browser-egress.sh](12-browser-egress.sh) | `kern browser --egress-allow wikipedia.org,wikimedia.org`: one flag, a comma list, subdomains included; Wikipedia opens, google.com is refused |
| [13-browser-playwright.py](13-browser-playwright.py) | `uv run 13-browser-playwright.py`: a Kern Browser driven by Playwright over CDP, reading the first sentence of a Wikipedia article |
| [14-browser-agent.py](14-browser-agent.py) | `uv run 14-browser-agent.py`: one page opens with the agent's browser and a chat; type what you want, watch any model (Ollama, llama-server, LM Studio, OpenAI) do it, take over with your mouse |

```sh
sh examples/01-run-a-container.sh
python3 examples/04-sandbox-python.py      # pip install kern-sandbox
```

The Python and Node examples need the SDK (`pip install kern-sandbox`, `npm i kern-sandbox`), which
brings `kern` with it on Linux. 07 needs an NVIDIA card and 10 a `docker` CLI; without them they say so
and exit.

[benchmark.py](benchmark.py) measures kern against the other runtimes on your machine:
[BENCHMARKS.md](../docs/BENCHMARKS.md).
