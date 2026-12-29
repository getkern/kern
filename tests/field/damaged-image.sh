#!/bin/sh
# A damaged image is never taken for a good one: `kern load` of an archive with one byte changed in a layer (plain and gzip),
# in its config, cut, or with a layer missing; `kern pull` of a layer that is not what its digest says, or that comes cut.
# Each is refused with a reason, the image is not in `kern images`, and one of the same name that was there still works.
# KERN=kern sh tests/field/damaged-image.sh     (exit 1 = a damaged image was taken)
[ -n "${BASH_VERSION:-}" ] || exec bash --posix "$0" "$@"; set -o pipefail
N=damaged$$:1; K=${KERN:-kern}; I=${IMAGE:-busybox:1.36}; bad=0; D=$(mktemp -d "$HOME/kern-damaged.XXXXXX") || exit 1; S=""
"$K" pull "$I" >/dev/null 2>&1; "$K" tag "$I" $N >/dev/null 2>&1; "$K" save $N -o "$D/good.tar" >/dev/null 2>&1; "$K" rmi $N >/dev/null 2>&1
mkdir "$D/cache"; export XDG_CACHE_HOME="$D/cache"
cleanup() { [ -z "$S" ] || kill "$S" 2>/dev/null; chmod -R u+w "${D:?}"; rm -rf "${D:?}"; }; trap cleanup EXIT
cd "$D" || exit 1; [ -s good.tar ] || { echo "SKIP: no $I here"; exit 77; }
cat >make.py <<'P'
import gzip, hashlib, http.server, io, json, os, sys, tarfile
def read(name):
    with tarfile.open(name) as t: return [(m, t.extractfile(m).read() if m.isfile() else None) for m in t.getmembers()]
def write(name, members):
    with tarfile.open(name, "w") as t:
        for m, b in members:
            if b is not None: m.size = len(b)
            t.addfile(m, io.BytesIO(b) if b is not None else None)
def flip(b, at): b = bytearray(b); b[at] ^= 0xFF; return bytes(b)
def inside(layer):  # the middle of its biggest file: the tar around it stays a good tar
    with tarfile.open(fileobj=io.BytesIO(layer)) as t:
        m = max((m for m in t.getmembers() if m.isfile()), key=lambda m: m.size); return m.offset_data + m.size // 2
data = {os.path.normpath(m.name): b for m, b in read("good.tar")}
manifest = json.loads(data["manifest.json"])[0]; conf, layer = manifest["Config"], manifest["Layers"][0]; L = data[layer]
def variant(name, **swap):
    out = []
    for m, b in read("good.tar"):
        k = {layer: "layer", conf: "conf"}.get(os.path.normpath(m.name))
        if k in swap:
            if swap[k] is None: continue
            b = swap[k]
        out.append((m, b))
    write(name, out)
variant("layer-byte.tar", layer=flip(L, inside(L))); G = gzip.compress(L, 1)
variant("gzip-good.tar", layer=G); variant("gzip-byte.tar", layer=gzip.compress(flip(L, inside(L)), 1)); variant("gzip-damaged.tar", layer=flip(G, len(G) // 2))
variant("gzip-cut.tar", layer=G[: len(G) // 2]); variant("layer-cut.tar", layer=L[: len(L) // 2]); variant("layer-missing.tar", layer=None)
variant("config-byte.tar", conf=data[conf].replace(b'"/bin/', b'"/bon/').replace(b'"PATH=', b'"PATX='))
whole = open("good.tar", "rb").read(); open("cut.tar", "wb").write(whole[: len(whole) // 2])
sha = lambda b: "sha256:" + hashlib.sha256(b).hexdigest(); C = data[conf]
man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
    "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(C), "digest": sha(C)},
    "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(G), "digest": sha(G)}]}).encode()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_HEAD(self): self.do_GET()
    def do_GET(self):
        how = (self.path.split("/") + ["", "", ""])[2]; kind = "application/octet-stream"; b = b"{}"; cut = 0
        if "/manifests/" in self.path: b, kind = man, "application/vnd.docker.distribution.manifest.v2+json"
        elif self.path.endswith(sha(C)): b = flip(C, len(C) // 2) if how == "config" else C
        elif self.path.endswith(sha(G)): b = flip(G, len(G) // 2) if how == "byte" else G; cut = len(G) // 2 if how == "short" else 0
        self.send_response(200); self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(b))); self.send_header("Docker-Content-Digest", sha(man)); self.end_headers()
        if self.command == "GET":
            try: self.wfile.write(b[:cut] if cut else b)
            except OSError: pass
            if cut: self.close_connection = True
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); open("port.new", "w").write(str(s.server_address[1])); os.rename("port.new", "port"); s.serve_forever()
P
python3 -I make.py 2>make.err & S=$!
n=0; until [ -s port ]; do n=$((n + 1)); [ $n -lt 100 ] || { echo "FAIL the test's own registry: $(tail -1 make.err)"; exit 1; }; sleep .1; done; P=127.0.0.1:$(cat port)
works() { [ "$(timeout 30 "$K" run --rm --pull never "$1" echo works 2>&1)" = works ]; }
refused() { # WHAT IMAGE COMMAND...: it fails, says why, and what is named IMAGE is as it was: not there, or there and at work
  what=$1; image=$2; shift 2; there=0; works "$image" && there=1; "$@" >log 2>&1 </dev/null; rc=$?
  if [ $rc = 0 ] || [ $rc = 124 ]; then echo "FAIL $what: exit $rc"; bad=1; elif grep -q panicked log; then echo "FAIL $what: $(grep panicked log)"; bad=1
  elif [ "$there" = 0 ] && works "$image"; then echo "FAIL $what: refused, and the image is there"; bad=1
  elif [ "$there" != 0 ] && ! works "$image"; then echo "FAIL $what: the image that was there is broken"; bad=1
  else echo "ok   $what: $(grep -m1 '^error' log | cut -c1-150)"; fi; }
DAMAGED="layer-byte gzip-byte gzip-damaged gzip-cut layer-cut layer-missing config-byte cut"
for a in $DAMAGED; do refused "load $a" $N timeout 60 "$K" load -i $a.tar; done
for a in gzip-good good; do timeout 60 "$K" load -i $a.tar >log 2>&1 && works $N && echo "ok   load $a: it is taken, and works" || { echo "FAIL load $a: $(tail -1 log)"; bad=1; }; done
for a in $DAMAGED; do refused "load $a over a good one" $N timeout 60 "$K" load -i $a.tar; done
for a in byte short config; do refused "pull, $a" "$P/$a/x:1" timeout 100 "$K" pull "$P/$a/x:1"; done
timeout 60 "$K" pull "$P/good/x:1" >log 2>&1 && works "$P/good/x:1" && echo "ok   pull of the good one: it works" || { echo "FAIL pull of the good one: $(tail -1 log)"; bad=1; }
exit $bad
