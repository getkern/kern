# A precompiled Python image

The Python SDK already compiles an image's standard library once and mounts the bytecode read-only
into every later box (`pyc_cache=True`, the default since kern v0.25.0). This example is the other
way to the same end: an image whose standard library is compiled when it is built, two lines that
need no cache.

`python:3.12-slim` ships **567 `.py` files** of standard library and **no `.pyc`**. A box mounts its
root read-only, so without either, every box recompiles from source whatever it imports. That cost
is paid at every call, and it is also what limits the prewarm pool: refilling one slot was measured
at 74 ms, of which about 70 is the interpreter starting inside the box.

```sh
kern build -t kern-py-precompiled .
```

```python
import kern_sandbox as kern

with kern.Sandbox(image="kern-py-precompiled", prewarm=8) as s:
    print(s.run_code("import json; print(sum(range(100)))").stdout)
```

## What it is worth

Measured 2026-09-22 on an Intel i7-14700KF, Linux 7.0.0, with kern 0.20.0 and `kern-sandbox` 0.2.34,
before the SDK had its standard-library cache (kern v0.25.0): the `python:3.12-slim` row is the
stock image with no cache, and it has not been measured again with the cache on. Sixty calls of
`import json; print(i)`, a **fresh container each time**, after letting the pool fill:

| image | `prewarm=0` | `prewarm=8` |
|---|---:|---:|
| `python:3.12-slim` | 45.33 ms | 22.83 ms |
| this one | 16.49 ms | **7.87 ms** |

The pool is worth twice as much here, and that is the point rather than a coincidence: a slot that
refills faster keeps up with a loop that the stock image could not.

**When to use it.** With the SDK's cache on, the stock tag no longer recompiles its standard library
at every call. This image does the same work at build time instead: for an image you build anyway,
or for a sandbox run with `pyc_cache=False`.
