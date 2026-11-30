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
  node:22 bash -c 'npm i -g @anthropic-ai/claude-code &&
    echo "{\"hasCompletedOnboarding\":true}" > ~/.claude.json && claude'
```

- `-v "$PWD:/work" -w /work`: the project folder, and only it, is the box's `/work`. Anything Claude
  Code writes elsewhere goes with the box.
- `--egress-allow`: the box reaches npm and the Anthropic API, and no other host. See
  [EGRESS.md](EGRESS.md).
- `--egress-secret ... env=ANTHROPIC_API_KEY`: the key is read from YOUR shell when the box starts.
  The box sends its requests to `http://api.anthropic.com` without the key; kern's proxy adds the
  `x-api-key` header and sends them on over HTTPS. The box's environment holds `unused`, so code in it
  cannot leak the key.
- `hasCompletedOnboarding`: Claude Code's first-run check opens its own HTTPS connection, ignoring
  `ANTHROPIC_BASE_URL`, and kern's proxy does not tunnel to a host it adds a key to, so the check
  would fail. Marking setup as done skips it.

When it starts, Claude Code asks whether to trust `/work` and whether to use the `ANTHROPIC_API_KEY`
it found (`unused`): answer Yes to both. The key it then sends is the one kern adds.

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

In its shell, install and start Claude Code with the same line as above. The box keeps running when
you detach or close the terminal.

## On a Mac

kern runs the box in its Linux VM, and a folder you mount has to be inside your home folder, which
the VM shares.

## What was measured

On Linux with kern 0.61 and a deliberately invalid key in the shell: Claude Code installed from npm in
the box, `claude -p` and the interactive interface reached the API and got Anthropic's own "Invalid
API key", and the box's environment held no copy of the key. The detached form kept running after
Ctrl-P Ctrl-Q. The proxy adding the header is measured in [EGRESS.md](EGRESS.md).
