# Claude Code inside a kern box

Claude Code runs commands and edits files. In a kern box it does that inside the box: it sees the
folder you give it and nothing else of your machine, it reaches only the hosts you allow, and the
API key stays outside the box.

## Run it

```sh
export ANTHROPIC_API_KEY=sk-ant-...        # in your shell, not in the box
cd ~/my-project
kern run --rm -it -v "$PWD:/work" -w /work \
  --egress-allow registry.npmjs.org --egress-allow api.anthropic.com \
  --egress-secret host=api.anthropic.com,header=x-api-key,env=ANTHROPIC_API_KEY \
  -e ANTHROPIC_BASE_URL=http://api.anthropic.com -e ANTHROPIC_API_KEY=unused \
  node:22 bash -c 'npm i -g @anthropic-ai/claude-code && claude'
```

What each part does:

- `-v "$PWD:/work" -w /work`: the project folder, and only it, is the box's `/work`. What Claude Code
  writes there is in your folder; anything else it writes goes with the box.
- `--egress-allow`: the box reaches npm (to install Claude Code) and the Anthropic API, and no other
  host. A command it runs that tries another one is refused. See [EGRESS.md](EGRESS.md).
- `--egress-secret ... env=ANTHROPIC_API_KEY`: the key is read from YOUR shell when the box starts.
  The box sends its requests to `http://api.anthropic.com` without the key; kern's proxy adds the
  `x-api-key` header and sends them on over HTTPS. The box's environment holds `unused`, so code
  running in it cannot print, log or send the key anywhere.

## Leave it running and come back

```sh
kern run -dit --name agent -v "$PWD:/work" -w /work \
  --egress-allow registry.npmjs.org --egress-allow api.anthropic.com \
  --egress-secret host=api.anthropic.com,header=x-api-key,env=ANTHROPIC_API_KEY \
  -e ANTHROPIC_BASE_URL=http://api.anthropic.com -e ANTHROPIC_API_KEY=unused \
  node:22 bash
kern attach agent            # its shell; Ctrl-P Ctrl-Q leaves it running
kern logs agent              # what it printed meanwhile
kern rm -f agent             # done
```

`kern attach` enters the box's terminal at your window's size, as `docker attach` does. The box keeps
running when you detach and when you close the terminal.

## On a Mac

kern runs the box in its Linux VM, and a folder you mount has to be inside your home folder, which
the VM shares.

## What was measured

On Linux, with kern 0.57 and Claude Code 2.1.332 in `node:22`, a deliberately invalid key in the
shell: the install from npm succeeded in the box (with `-it` too), `claude --version` answered,
`claude -p` reached the API and came back with Anthropic's own "Invalid API key", and the box's
environment held no copy of the key. The proxy adding the header itself is measured against an echo
server in [EGRESS.md](EGRESS.md). The detached form: `ls /work` through `kern attach` listed the
project's file, and Ctrl-P Ctrl-Q left the box running.
