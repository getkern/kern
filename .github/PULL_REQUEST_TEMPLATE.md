## What & why


## Checklist

What CI checks, as commands to run first. `sh scripts/gate.sh` runs what CI runs, with CI's flags;
`sh scripts/fast-check.sh` is the quicker check sized to what the change touches, documentation
gates included. Read either one's exit code bare, never through a pipe.

- [ ] `sh scripts/fast-check.sh` green (or `sh scripts/gate.sh` for the full run)
- [ ] `cargo test --all` green (HW-gated tests skip gracefully, with the reason)
- [ ] `python3 scripts/stale-numbers.py` (a re-measured figure has to be updated in EVERY file)
- [ ] `cargo deny check` and `cargo audit`
- [ ] No em-dash (U+2014) anywhere. Check under `LC_ALL=C.UTF-8`: under `LC_ALL=C` the grep errors
      to stderr and reports zero, which is a false green
- [ ] Sandbox/OCI change? characterization stays green + real-syscall test added/kept
- [ ] Security fixtures are synthetic, minimal, self-contained (no private paths/payloads)
- [ ] CHANGELOG updated
- [ ] I agree to the CLA ([CLA.md](../docs/CLA.md))
