#!/usr/bin/env python3
"""What a COPY or ADD puts in an image, file by file: names, kinds, modes, owners, links and bytes.

An ignore file is about the build context and nothing else; what comes from a stage or an image is that stage's, whatever the
context or another stage calls the same; --exclude and --parents do what they say; a COPY of nothing fails.

Usage: KERN=kern [DOCKER=docker] [OLD=an-older-kern] [FLAT=1] copy-takes-what-it-says.py [CASE...]     (exit 1 = an image is not what its file says)
With DOCKER every image is compared with docker's. With OLD each file is built by that kern first, on the same cache.
"""
import concurrent.futures as cf
import os
import re
import shutil
import subprocess as sp
import sys
import tempfile

KERN, DOCKER, OLD = os.environ.get("KERN", "kern"), os.environ.get("DOCKER"), os.environ.get("OLD")
I = os.environ.get("IMAGE", "busybox:1.36")
ENV = dict(os.environ, DOCKER_BUILDKIT="1", **({"KERN_BUILD_FLAT": "1"} if os.environ.get("FLAT") else {}))
CONTEXT = {"app": "the context's", "dist/local": "local", "build/local": "local", "node_modules/m/i.js": "local", "x": "x", "keep.js": "keep",
           "main.js": "main", ".env": "SECRET", "src/a.go": "a", "src/a.log": "log", "src/deep/x": "x", "src/deep/b.log": "log", "src/deep/er/c.go": "c",
           "src/secret/key": "SECRET", "with space.txt": "sp", "conf/a.txt": "a", "conf/b.md": "b"}
# A stage with the names a context has too.
MADE = f"FROM {I} AS made\nRUN mkdir -p /w/dist/in/x /w/build /w/node_modules/m && cd /w && echo 1 >dist/f && echo 2 >dist/in/main.js && echo 3 >dist/in/x/y" \
       " && echo 4 >build/f && echo 5 >node_modules/m/i.js && echo 6 >x && echo 7 >main.js && echo 8 >app && echo 9 >.env && chmod 750 dist/in && ln -s f dist/l" \
       " && chown 1000:1000 build/f\n"
OWNED = f"FROM {I} AS o\nRUN mkdir -p /h/in && echo 1 >/h/f && echo 2 >/h/in/x && echo 3 >/h/s && ln -s f /h/l && ln -s in /h/dl && chown -hR 5:6 /h && chmod 4755 /h/s && chmod 700 /h/in\n" \
        "RUN echo 4 >/h/in/y && chown 9 /h/in/y\n"
FROM, LS = f"FROM {I}\n", "RUN true\n"
EVERY = "".join(f"COPY --from=made /w/{n} /o/{n}\n" for n in ("dist", "build", "node_modules", "x", "main.js", ".env", "dist/in/main.js"))
#        name: (.dockerignore, Dockerfile, None for an image or a word of the error, lines the image must and must not have)
CASES = {}
for name, rules in {"dist": "dist", "build": "build/", "node_modules": "node_modules", "star": "*.js", "deep": "**/x", "all": "*\n!app", "all-but": "*\n!app\n!src",
                    "not": "**/*.js\n!**/main.js\n!dist/in", "nested": "dist/in\nnode_modules/m/*.js", "env": ".env"}.items():
    CASES[f"stage-{name}"] = (rules, MADE + FROM + "COPY app /o/ctx\n" + EVERY, None, ["/o/dist/in/x/y", "/o/x", "/o/node_modules/m/i.js"], [])
CASES |= {
    "stage-by-number": ("dist\n**/x", MADE + FROM + "COPY app /o/ctx\nCOPY --from=0 /w/dist /o/dist\nCOPY --from=0 /w/x /o/x\n", None, ["/o/dist/f", "/o/x"], []),
    "stage-only": ("dist", MADE + FROM + "COPY --from=made /w/dist /o/dist\n", None, ["/o/dist/f"], []),
    "stage-many": ("dist", MADE + FROM + "COPY app /o/ctx\nCOPY --from=made /w/dist /w/app /w/x /o/\n", None, ["/o/f", "/o/app"], []),
    "stage-root": ("*\n!app", MADE + FROM + f"COPY app /o/ctx\nCOPY --from=made /w /o/w\nCOPY --from=made /w/. /o/dot\n", None, ["/o/w/dist/f", "/o/dot/dist/f"], []),
    "image": ("etc\n**/passwd", FROM + f"COPY app /o/ctx\nCOPY --from={I} /etc/passwd /o/passwd\n", None, ["/o/passwd"], []),
    "two-stages-one-name": ("", f"FROM {I} AS a\nRUN mkdir /out && echo a >/out/app\nFROM {I} AS b\nRUN mkdir /out && echo b >/out/app\n" + FROM
                            + "COPY --from=a /out/app /o/a\nCOPY --from=b /out/app /o/b\nCOPY app /o/c\nCOPY --from=a /out /o/da\nCOPY --from=b /out /o/db\n", None, ["/o/a", "/o/b"], []),
    "stage-and-context": ("", MADE + FROM + "COPY app /o/ctx\nCOPY --from=made /w/app /o/made\nCOPY app dist /o/both/\n", None, ["/o/both/local"], []),
    "stage-of-stage": ("dist", MADE + f"FROM {I} AS two\nCOPY app /ctx\nCOPY --from=made /w/dist /dist\n" + FROM + "COPY app /o/ctx\nCOPY --from=two /dist /o/dist\n", None, ["/o/dist/f"], []),
    "from-a-stage": ("dist", MADE + "FROM made\nCOPY app /o/ctx\nCOPY --from=made /w/dist /o/dist\n", None, ["/o/dist/f"], []),
    "mount-from": ("dist\nx", MADE + FROM + "COPY app /o/ctx\nRUN --mount=type=bind,from=made,source=/w,target=/m cp -r /m/dist /m/x /o/\n", None, ["/o/dist/f", "/o/x"], []),
    "mount-context": ("", MADE + FROM + "COPY --from=made /w/app /o/app\nRUN --mount=type=bind,source=src,target=/m cp /m/a.go /o/\n", None, ["/o/a.go"], []),
    "chmod-there": ("", FROM + "RUN mkdir -m 711 /o /o/a && mkdir -m 1777 /o/t\nCOPY --chmod=640 conf /o/a\nCOPY --chmod=a+w conf /o/t/\nCOPY --chmod=600 src /o\nCOPY --chmod=640 --chown=5:6 conf /o/own/er/\nCOPY --chmod=a+w --chown=5:6 conf /o/own2/er\nCOPY --chmod=u=rw,go= <<E /o/e\nE\n", None, ["/o/a/a.txt", "/o/t/b.md"], []),
    "chmod-bad": ("", FROM + "COPY --chmod=u+q app /o/\n", "u+q", [], []),
    "mount-ignored": (".env\ndist\n**/*.log\nsrc/secret", FROM + "RUN --mount=type=bind,target=/m cp -r /m/. /o\nRUN --mount=type=bind,source=src,target=/m,rw touch /m/new && cp -r /m /o/two\n"
                      "RUN --mount=target=/m ls /m >/o/l; ls -ld /m/src/deep | cut -c1-10 >>/o/l\n", None, ["/o/src/a.go", "/o/two/new"], ["/o/.env", "/o/dist/local", "/o/src/a.log", "/o/two/secret/key"]),
    "mount-ignored-not": ("src\n!src/deep/er", FROM + "RUN --mount=type=bind,target=/m cp -r /m/. /o\n", None, ["/o/src/deep/er/c.go"], ["/o/src/a.go"]),
    "mount-ignored-file": (".env", FROM + "RUN --mount=type=bind,source=.env,target=/m cp /m /o\n", ".env", [], []),
    "mount-ignored-dir": ("dist", FROM + "RUN --mount=type=bind,source=dist,target=/m cp -r /m /o\n", "dist", [], []),
    "context-dir": ("dist\n**/*.log\nsrc/secret", FROM + "COPY . /o/\n", None, ["/o/src/a.go"], ["/o/dist/local", "/o/src/a.log", "/o/src/secret/key"]),
    "context-glob": (".env\nmain.js\nnode_modules", FROM + "COPY * /o/\n", None, ["/o/keep.js"], ["/o/.env", "/o/main.js", "/o/m"]),
    "context-glob-js": ("*.js\n!keep.js", FROM + "COPY *.js /o/\n", None, ["/o/keep.js"], ["/o/main.js"]),
    "context-class": ("[.]env\n[m-n]ode_modules\nmai[^x].js", FROM + "COPY . /o/\n", None, ["/o/keep.js"], ["/o/.env", "/o/main.js", "/o/node_modules/m/i.js"]),
    "context-not": ("src\n!src/deep/er", FROM + "COPY src /o/src\n", None, ["/o/src/deep/er/c.go"], ["/o/src/a.go"]),
    "add-dir": ("dist", FROM + "ADD . /o/\n", None, ["/o/app"], ["/o/dist/local"]),
    "exclude": ("", FROM + "COPY --exclude=.env --exclude=**/*.log --exclude=src/secret . /o/\n", None, ["/o/src/a.go"], ["/o/.env", "/o/src/a.log", "/o/src/deep/b.log", "/o/src/secret/key"]),
    "exclude-in-dir": ("", FROM + "COPY --exclude=*.log --exclude=secret src /o/src/\n", None, ["/o/src/deep/b.log"], ["/o/src/a.log", "/o/src/secret/key"]),
    "exclude-add": ("", FROM + "ADD --exclude=*.log src /o/src/\n", None, ["/o/src/a.go"], ["/o/src/a.log"]),
    "exclude-not": ("dist", FROM + "COPY --exclude=* --exclude=!src --exclude=!dist . /o/\n", None, ["/o/src/a.go"], ["/o/app", "/o/dist/local"]),
    "exclude-stage": ("", MADE + FROM + "COPY app /o/ctx\nCOPY --from=made --exclude=in /w/dist /o/dist\n", None, ["/o/dist/f"], ["/o/dist/in/x/y"]),
    "parents": ("", FROM + "COPY --parents src/a.go src/deep/er /o/\n", None, ["/o/src/a.go", "/o/src/deep/er/c.go"], []),
    "parents-pivot": ("", FROM + "COPY --parents src/./deep/x /o/\n", None, ["/o/deep/x"], []),
    "parents-glob": ("src/secret", FROM + "COPY --parents src/*.go conf/*.txt /o/\n", None, ["/o/src/a.go", "/o/conf/a.txt"], []),
    "parents-deep": ("", FROM + "COPY --parents --exclude=**/a.go **/*.go /o/\n", None, ["/o/src/deep/er/c.go"], ["/o/src/a.go"]),
    "parents-stage": ("dist", MADE + FROM + "COPY app /o/ctx\nCOPY --from=made --parents /w/dist/in /w/./build/f /o/\n", None, ["/o/w/dist/in/main.js", "/o/build/f"], []),
    "chown-stage": ("dist", MADE + FROM + "COPY app /o/ctx\nCOPY --from=made --chown=5:6 /w/dist /o/dist\n", None, ["/o/dist/f"], []),
    "dir-mode": ("", FROM + "COPY src/deep /o/d\nCOPY src /o/s\n", None, ["/o/d/x"], []),
    "dir-mode-ignored": ("*.md", FROM + "COPY src/deep /o/d\nCOPY src /o/s\n", None, ["/o/d/x"], []),
    "chown-later": ("", FROM + "COPY --chown=5:6 app /o/a\nADD --chown=7 x /o/x\nCOPY --chown=8:9 <<E /o/e\nhi\nE\n", None, ["/o/a", "/o/x", "/o/e"], []),
    "name-later": ("", FROM + "COPY src/deep/x /o/\n", None, ["/o/x"], ["/o/y"]),
    "owner-kept": ("", OWNED + FROM + "COPY --from=o /h /o/h\nCOPY --from=o /h/f /h/l /h/s /o/\nCOPY --from=o --chmod=700 /h/in /o/m\nCOPY --from=o --exclude=x /h /o/e\n", None, ["/o/h/in/x", "/o/f"], []),
    "owner-parents": ("", OWNED + FROM + "COPY --from=o --parents /h/in/x /o/\n", None, ["/o/h/in/x"], []),
    "owner-of-home": ("", FROM + "RUN mkdir -p /o/home && chown 5:6 /o/home && chmod 750 /o/home\nCOPY src /o/home\nCOPY conf /o/home/new/\nCOPY app /o/home/\nCOPY --chown=7:8 x /o/home/two/er/x\nCOPY --chown=7:8 x /o/home/deep/er/z\nCOPY --chown=7:8 src /o/home/c/d\nCOPY --chown=7:8 conf /o/home\n", None, ["/o/home/a.go"], []),
    "owner-private": ("", OWNED + FROM + "COPY --from=o /h/f /h/in /h/s /o/\nCOPY --from=o --chown=7 /h/in /o/c\n", None, ["/o/f", "/o/x", "/o/s"], []),
    "link-named": ("", FROM + "COPY al /o/\nCOPY al /o/as\nCOPY dist/../al x /o/two/\n", None, ["/o/al", "/o/as", "/o/two/al"], []),
    "owner-run-as": ("", OWNED + FROM + "COPY --from=o /h /o\nUSER 5:6\nRUN echo more >>/o/f && touch /o/in/new\n", None, ["/o/in/new"], []),
    "link-of-stage": ("", OWNED + FROM + "COPY --from=o /h/l /o/file\nCOPY --from=o /h/dl /o/dir\n", None, ["/o/file", "/o/dir/x"], []),
    "inline": ("", FROM + "ARG V=vv\nENV E=ee\nCOPY <<E /o/a\nv $V ${E} \"$V\" '$V' \\$V ${N:-def} \\\\ \\n $PATH end\n  two\n\nE\nCOPY <<\"E\" /o/b\nv $V \\$V\nE\n"
               "COPY <<-E /o/c\n\t\ttab $V\n\tE\nCOPY <<E /o/e\nE\n", None, ["/o/a", "/o/b", "/o/c", "/o/e"], []),
    "inline-run": ("", FROM + "ARG V=vv\nENV E=ee\nRUN mkdir /o && cat <<E >/o/a\nv $V $E \\$V $(echo x)\nE\nRUN cat <<'E' >/o/b\nv $V $E \\$V\nE\nRUN <<E\necho \"$V $E\" >/o/c\nE\n",
                   None, ["/o/a", "/o/b", "/o/c"], []),
    "arg-in-run": ("", FROM + "ARG V=vv\nARG W\nENV E=ee\nARG E=lost\nRUN mkdir /o && echo \"[$V] $(printenv V) $(sh -c 'echo $V') [$W] $E [$TARGETARCH]\" >/o/a\nRUN echo '$V' \"\\$V\" >/o/b\n"
                   "ARG V=later\nRUN printenv V >/o/c\nRUN [\"sh\", \"-c\", \"echo $V >/o/d\"]\n" + FROM + "RUN mkdir /o && echo \"[$V]\" >/o/e\n", None, ["/o/e"], []),
    "arg-in-run-of-one": ("", FROM + "ARG V=vv\nARG W\nENV E=ee\nARG E=lost\nRUN mkdir /o && echo \"[$V] $(printenv V) $(sh -c 'echo $V') [$W] $E [$TARGETARCH]\" >/o/a\nRUN echo '$V' \"\\$V\" >/o/b\n"
                          "ARG V=later\nRUN printenv V >/o/c\nRUN [\"sh\", \"-c\", \"echo $V >/o/d\"]\n", None, ["/o/a", "/o/b", "/o/c", "/o/d"], []),
    "pattern-of-nothing": ("*.md", FROM + "COPY app yarn.lock* conf/*.md /o/\nCOPY gone* x /o/two/\n", None, ["/o/app", "/o/two/x"], []),
    "pattern-of-stage": ("", OWNED + FROM + "COPY --from=o /h/[f-s] /o/a/\nCOPY --from=o /h/i* /o/b/\nCOPY --from=o /h/gone* /h/?? /h/f /o/c/\nCOPY --from=o --parents /h/*/x /o/d/\n"
                         f"COPY --from={I} /etc/pass* /etc/gr?up /o/e/\n", None, ["/o/a/f", "/o/b/x", "/o/c/f", "/o/d/h/in/x", "/o/e/passwd"], []),
    "pattern-of-layers": ("", f"FROM {I} AS o\nRUN mkdir -p /h/d && touch /h/a.t /h/b.t /h/d/c.t && ln -s /etc /h/e\nRUN rm /h/b.t && rm -r /h/d && mkdir /h/d && touch /h/d/n.t\n" + FROM
                          + "COPY --from=o /h/*.t /o/\nCOPY --from=o /h/d/* /o/d/\nCOPY --from=o /h/e/pass* /o/e/\nCOPY --from=o /h/e/group /o/g\n", None, ["/o/a.t", "/o/d/n.t", "/o/g"], ["/o/b.t", "/o/d/c.t"]),
    "same-name-of-stage": ("", OWNED + FROM + "RUN mkdir /o\nCOPY --from=o /h/f /h/in/x /h/in /o/\n", None, ["/o/f", "/o/x"], []),
    "nothing-stage-glob": ("", MADE + FROM + "COPY --from=made /w/gone* /o/\n", "gone", [], []),
    "env-line": ("", FROM + "ENV A=1 C=${A}x\nENV A=2 D=${A}y P=/p:$PATH Q=$PATH\nENV E=$D F=${E}z\nRUN mkdir /o && echo \"$A $C $D $E $F $P $Q\" >/o/f\n", None, ["/o/f"], []),
    "json": ("", OWNED + "RUN echo 5 >'/h/a b'\n" + FROM + "ARG V=conf\nCOPY [\"with space.txt\", \"/o/\"]\nCOPY --chmod=600 --chown=5 [ \"with space.txt\",\"app\" , \"/o/new dir/\" ]\n"
             "ADD [\"$V\", \"/o/$V\"]\nCOPY --from=o [\"/h/a b\", \"/o/b c\"]\n", None, ["/o/with space.txt", "/o/new dir/app", "/o/conf/a.txt", "/o/b c"], []),
    "above": ("dist", OWNED + FROM + "WORKDIR /o/w/two\nCOPY ../app ./\nCOPY ../../src/../conf/*.txt ../\nCOPY dist/../x ../../../../../o/x\nCOPY --from=o ../../h/f /o/in/../f\nCOPY --parents src/deep/../a.go ./src/x/.././deep/er /o/p/\n"
              "RUN --mount=type=bind,source=../src,target=/m cp /m/a.go /o/\nCOPY .. ../all\n", None, ["/o/w/two/app", "/o/w/a.txt", "/o/x", "/o/f", "/o/a.go"], ["/o/w/all/dist/local"]),
    "nothing-above": ("", FROM + "COPY ../../etc/passwd /o/\n", "etc/passwd", [], []),
    "nothing-named": ("", FROM + "COPY gone /o/\n", "gone", [], []),
    "nothing-glob": ("", FROM + "COPY gone* /o/\n", "gone", [], []),
    "nothing-ignored": (".env", FROM + "COPY .env /o/\n", ".env", [], []),
    "nothing-ignored-dir": ("dist", FROM + "COPY dist /o/dist\n", "dist", [], []),
    "nothing-ignored-glob": ("*.js", FROM + "COPY *.js /o/\n", "js", [], []),
    "nothing-stage": ("", MADE + FROM + "COPY --from=made /w/gone /o/\n", "gone", [], []),
    "nothing-add": ("", FROM + "ADD gone.tar /o/\n", "gone", [], []),
}
for i, m in enumerate(("+x", "+w", "u=rwX,go=rX", "a+X", "g-w,o=", "u+s", "go=u", "+t", "u=rw,g+w-r", "o=g", "4755", "ug+rw=x", "u+", "775", "0640", "1777")):
    CASES[f"chmod-{i}"] = ("", OWNED + FROM + f"COPY --chmod={m} app conf/a.txt /o/\nCOPY --chmod={m} src /o/d\nCOPY --from=o --chmod={m} /h/s /h/in /o/h/\n", None, ["/o/app", "/o/d/deep/x"], [])
# Where docker does another thing, and why kern does not follow. Printed, not hidden.
UNLIKE = {n: "docker makes the image without the files; kern stops, and names the pattern" for n in ("nothing-glob", "nothing-ignored-glob", "nothing-stage-glob")}
LOOK = "cd /o && find . | sort | while read -r f; do if [ -L \"$f\" ]; then echo \"/o${f#.} link $(readlink \"$f\") $(stat -c %u:%g \"$f\")\"; elif [ -d \"$f\" ]; then " \
       "echo \"/o${f#.} dir $(stat -c '%a %u:%g' \"$f\")\"; else echo \"/o${f#.} file $(stat -c '%a %u:%g' \"$f\") $(md5sum <\"$f\" | cut -c1-32)\"; fi; done"


def build(tool, name, d):
    tag = f"copysays{os.getpid()}-{name}:1"
    b = sp.run([tool, "build", "-t", tag, d], capture_output=True, text=True, env=ENV, timeout=300)
    if b.returncode:
        return None, b.stdout + b.stderr
    r = sp.run([tool, "run", "--rm", *([] if tool == DOCKER else ["--pull", "never"]), "--network", "none", tag, "sh", "-c", LOOK], capture_output=True, text=True, stdin=sp.DEVNULL, timeout=120)
    made.append((tool, tag))
    return r.stdout.splitlines() if r.returncode == 0 else [f"it does not run: {r.stderr[-300:]}"], b.stdout + b.stderr


def one(name):
    ignore, dockerfile, fails, has, hasnt = CASES[name]
    d, bad = f"{base}/{name}", []
    for f, text in CONTEXT.items():
        os.makedirs(os.path.dirname(f"{d}/{f}"), exist_ok=True)
        with open(f"{d}/{f}", "w") as o:
            o.write(text + "\n")
        os.chmod(f"{d}/{f}", 0o644)
    for r, _, _ in os.walk(d):
        os.chmod(r, 0o755)
    os.chmod(f"{d}/src/deep", 0o711)
    if name == "link-named":
        os.symlink("app", f"{d}/al")
    if ignore:
        with open(f"{d}/.dockerignore", "w") as o:
            o.write(ignore + "\n")
    with open(f"{d}/Dockerfile", "w") as o:
        o.write(("# syntax=docker/dockerfile:1\n" if DOCKER else "") + dockerfile)
    if name.endswith("-later"):  # the same without --chown, or of a file alike with another name, is in the cache already
        shutil.copy2(f"{d}/src/deep/x", f"{d}/y")
        with open(f"{d}/Dockerfile.0", "w") as o:
            o.write(re.sub(r"--chown=\S+ ", "", dockerfile).replace("src/deep/x", "y"))
        sp.run([KERN, "build", "-t", f"copysays{os.getpid()}-{name}:1", "-f", f"{d}/Dockerfile.0", d], capture_output=True, env=ENV, timeout=300)
    if OLD:
        build(OLD, name, d)
    got, said = build(KERN, name, d)
    if (got is None) != bool(fails):
        bad.append(f"it built: {got}" if got is not None else f"it did not build: {said[-400:]}")
    elif got is None:
        if fails not in said:
            bad.append(f"the error does not name {fails}: {said[-300:]}")
    else:
        there = {re.split(" (?:dir|file|link) ", l)[0] for l in got}
        bad += [f"{f} is not there" for f in has if f not in there] + [f"{f} is there" for f in hasnt if f in there]
        bad += [l for l in got if l.startswith("it does")]
    if DOCKER:
        want, theirs = build(DOCKER, name, d)
        if want is not None and got is None and name in UNLIKE:
            print("unlike", name, UNLIKE[name], flush=True)
        elif (want is None) != (got is None):
            bad.append(f"docker {'did not build it: ' + theirs[-300:] if want is None else 'built it'}")
        elif want is not None:
            bad += [f"kern:   {l}" for l in got if l not in want] + [f"docker: {l}" for l in want if l not in got]
    return name, bad


names, made = sys.argv[1:] or list(CASES), []
base = tempfile.mkdtemp(prefix="kern-copy-", dir=os.path.expanduser("~"))
bad = 0
try:
    sp.run([KERN, "pull", I], capture_output=True)
    with cf.ThreadPoolExecutor(6) as ex:
        for name, wrong in ex.map(one, names):
            bad += bool(wrong)
            print("FAIL" if wrong else "ok  ", name, *[f"\n       {w}" for w in wrong], flush=True)
finally:
    # Together and last: an image taken away beside a build is another test's (build-beside-rmi.py).
    for tool in {t for t, _ in made}:
        sp.run([tool, "rmi", *(["-f"] if tool == DOCKER else []), *{g for t, g in made if t == tool}], capture_output=True)
    shutil.rmtree(base)
print(f"{len(names) - bad} of {len(names)}{' and as docker' if DOCKER else ''}")
sys.exit(bool(bad))
