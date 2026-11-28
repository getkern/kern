#!/usr/bin/env python3
"""The Docker API that kern answers, against Docker's own, request by request.

The same requests go to two sockets: kern's (`kern compat docker serve` on a temporary runtime
directory, started here) and Docker's (`/var/run/docker.sock`, or `--docker`). For each answer the
SHAPE is compared, not the values: every key path with the JSON type at it. A key Docker gives and
kern does not is what a client may read and not find; a type that differs is what a client may
read wrongly. Values differ by nature (IDs, times, sizes) and are not compared.

Docker is only asked to make one container, one volume and one network of its own, all named
`kapidiff-docker`, which this script removes by name; nothing else of Docker's is touched (no prune,
no image removed). Lists are filtered to those, so both sides list the same things.

    python3 scripts/docker-api-diff.py [--kern target/release/kern] [--docker /var/run/docker.sock]

Exit status: 0 when every request was answered by both, 1 when a request failed on either side.
The differences are printed; they are a list to read, not a verdict.
"""

import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

IMAGE = "alpine:3.19"
# How many differences of one answer are printed (`KERN_APIDIFF_ALL=1`: all of them).
LIMIT = 100000 if os.environ.get("KERN_APIDIFF_ALL") == "1" else 40


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=60):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.path)
        self.sock = s


def call(sock, method, path, body=None):
    c = UnixHTTP(sock)
    headers = {"Host": "docker"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=headers)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        parsed = json.loads(raw) if raw.strip() else None
    except ValueError:
        parsed = None
    return r.status, parsed, raw


def shape(v, prefix="", out=None):
    """Every key path of `v` with its JSON type; a list contributes the shape of its items."""
    if out is None:
        out = {}
    kind = type(v).__name__
    kind = {"dict": "object", "list": "array", "str": "string", "int": "number",
            "float": "number", "bool": "bool", "NoneType": "null"}.get(kind, kind)
    out[prefix or "."] = kind
    if isinstance(v, dict):
        for k, x in v.items():
            # Map keys that are data, not schema (labels, env-like maps, port bindings by port).
            if prefix.split(".")[-1] in ("Labels", "Options", "Ports", "ExposedPorts", "Volumes",
                                         "Networks", "PortBindings", "Data", "Subnets", "Runtimes"):
                shape(x, f"{prefix}.*", out)
            else:
                shape(x, f"{prefix}.{k}" if prefix else k, out)
    elif isinstance(v, list):
        for x in v:
            shape(x, f"{prefix}[]", out)
    return out


def compare(name, d, k):
    if d is None and k is None:
        return []
    sd, sk = shape(d), shape(k)
    lines = []
    for p in sorted(sd):
        if p not in sk:
            lines.append(f"  - {p} ({sd[p]}): Docker gives it, kern does not")
        elif sk[p] != sd[p] and "null" not in (sk[p], sd[p]):
            lines.append(f"  ~ {p}: Docker {sd[p]}, kern {sk[p]}")
    for p in sorted(sk):
        if p not in sd:
            lines.append(f"  + {p} ({sk[p]}): kern gives it, Docker does not")
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kern", default="target/release/kern")
    ap.add_argument("--docker", default="/var/run/docker.sock")
    a = ap.parse_args()
    kern = os.path.abspath(a.kern)
    tmp = tempfile.mkdtemp(prefix="kern-apidiff-")
    rt = os.path.join(tmp, "rt")
    os.makedirs(rt, mode=0o700)
    # Its own image cache too, so what an image carries is what a pull of this kern writes, not what
    # an older one wrote into the user's cache.
    env = dict(os.environ, XDG_RUNTIME_DIR=rt, XDG_DATA_HOME=os.path.join(tmp, "data"),
               XDG_CACHE_HOME=os.path.join(tmp, "cache"))
    srv = subprocess.Popen([kern, "compat", "docker", "serve"], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ksock = os.path.join(rt, "kern", "compat-docker.sock")
    for _ in range(100):
        if os.path.exists(ksock):
            break
        time.sleep(0.05)
    dsock = a.docker
    failed = 0
    total_diff = 0
    names = {dsock: "kapidiff-docker", ksock: "kapidiff-kern"}
    try:
        # The image on both sides first.
        subprocess.run([kern, "pull", "-q", IMAGE], env=env, stdout=subprocess.DEVNULL)
        call(dsock, "POST", f"/images/create?fromImage={IMAGE.split(':')[0]}&tag={IMAGE.split(':')[1]}")
        for sock in (dsock, ksock):
            call(sock, "DELETE", f"/containers/{names[sock]}?force=1")
            call(sock, "DELETE", f"/volumes/{names[sock]}")
            call(sock, "DELETE", f"/networks/{names[sock]}")
        # THE SAME FIXTURES ON BOTH SIDES, so a list compares like with like: a Docker with volumes
        # and a kern with none differ in data, not in shape. Lists are filtered to them.
        only = "%7B%22label%22%3A%5B%22kapidiff%3D1%22%5D%7D"
        steps = [
            ("POST /volumes/create", "POST", "/volumes/create",
             {"Name": "{name}", "Labels": {"kapidiff": "1"}}),
            ("POST /networks/create", "POST", "/networks/create",
             {"Name": "{name}", "Labels": {"kapidiff": "1"}}),
            ("GET /volumes (fixture)", "GET", f"/volumes?filters={only}", None),
            ("GET /volumes/{name}", "GET", "/volumes/{name}", None),
            ("GET /networks (fixture)", "GET", f"/networks?filters={only}", None),
            ("GET /networks/{id}", "GET", "/networks/{name}", None),
            ("DELETE /volumes/{name}", "DELETE", "/volumes/{name}", None),
            ("DELETE /networks/{id}", "DELETE", "/networks/{name}", None),
            ("GET /version", "GET", "/version", None),
            ("GET /info", "GET", "/info", None),
            ("GET /images/json", "GET", "/images/json?filters=%7B%22reference%22%3A%5B%22alpine%3A3.19%22%5D%7D", None),
            ("GET /images/{img}/json", "GET", f"/images/{IMAGE}/json", None),
            ("GET /networks (builtins)", "GET", "/networks?filters=%7B%22name%22%3A%5B%22none%22%5D%7D", None),
            ("POST /containers/create", "POST", "/containers/create?name={name}",
             {"Image": IMAGE, "Cmd": ["sh", "-c", "echo out; echo err >&2; sleep 30"],
              "Labels": {"kapidiff": "1"}}),
            ("POST /containers/{id}/start", "POST", "/containers/{name}/start", None),
            ("GET /containers/json", "GET", "/containers/json?filters=%7B%22label%22%3A%5B%22kapidiff%3D1%22%5D%7D", None),
            ("GET /containers/{id}/json", "GET", "/containers/{name}/json", None),
            ("GET /containers/{id}/top", "GET", "/containers/{name}/top", None),
            ("POST /containers/{id}/exec", "POST", "/containers/{name}/exec",
             {"Cmd": ["echo", "hi"], "AttachStdout": True}),
            ("POST /containers/{id}/stop", "POST", "/containers/{name}/stop?t=1", None),
            ("POST /containers/{id}/wait", "POST", "/containers/{name}/wait", None),
            ("GET /containers/{id}/json (exited)", "GET", "/containers/{name}/json", None),
            ("DELETE /containers/{id}", "DELETE", "/containers/{name}?force=1", None),
        ]
        for title, method, path, body in steps:
            got = {}
            for sock in (dsock, ksock):
                p = path.replace("{name}", names[sock])
                b = json.loads(json.dumps(body).replace("{name}", names[sock])) if body else body
                try:
                    got[sock] = call(sock, method, p, b)
                except OSError as e:
                    got[sock] = (0, None, str(e).encode())
            (ds, dj, draw), (ks, kj, kraw) = got[dsock], got[ksock]
            status = "same status" if ds == ks else f"status Docker {ds}, kern {ks}"
            if ds >= 400 or ks >= 400 or ds == 0 or ks == 0:
                if ds != ks:
                    failed += 1
            diff = compare(title, dj, kj)
            total_diff += len(diff)
            print(f"{title}: {status}, {len(diff)} shape difference(s)")
            for line in diff[:LIMIT]:
                print(line)
            if len(diff) > LIMIT:
                print(f"  ... {len(diff) - LIMIT} more")
    finally:
        for sock in (dsock, ksock):
            try:
                call(sock, "DELETE", f"/containers/{names[sock]}?force=1")
                call(sock, "DELETE", f"/volumes/{names[sock]}")
                call(sock, "DELETE", f"/networks/{names[sock]}")
            except OSError:
                pass
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{total_diff} shape difference(s) in all; {failed} request(s) answered differently")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
