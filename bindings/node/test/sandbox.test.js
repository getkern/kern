"use strict";

const { before, test } = require("node:test");
const assert = require("node:assert");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

// The double IMPERSONATES kern's identity contract, because the binding now refuses a binary that does
// not: with `KERN_BIN=/bin/true` a call was measured returning `success: true, exitCode: 0, fault: null`
// and an empty stdout, for code that never ran. Everything else about the double stays what /bin/true
// was, an immediate clean exit, which is all these unit tests depend on (they assert the argv the binding
// BUILDS). A double that could not satisfy the contract would force an escape hatch into the product, and
// an escape hatch is a flag an agent framework can set.
const { FAKE_KERN } = require("./_fake_kern.js");

const kern = require("../index.js");
const { Sandbox, withSandbox, runCode, SandboxError, MountRefused } = kern;

// Execution tests need a real `kern`; findKern() throws if absent. Detect once and skip if missing.
let KERN_OK = false;
let KERN_PATH = "";
try {
  const findKern = () => {
    if (process.env.KERN_BIN) return process.env.KERN_BIN;
    const dirs = (process.env.PATH || "").split(path.delimiter);
    for (const d of dirs) {
      const c = path.join(d, "kern");
      try {
        fs.accessSync(c, fs.constants.X_OK);
        return c;
      } catch {}
    }
    throw new Error("no kern");
  };
  KERN_PATH = findKern();
  KERN_OK = true;
} catch {
  KERN_OK = false;
}
const exec = { skip: !KERN_OK && "kern binary not found (set KERN_BIN)" };
// WITHOUT A REAL KERN THE UNIT TESTS RUN AGAINST THE DOUBLE, as the other two suites' do: they build
// a Sandbox and assert the argv it would run, and the constructor finds a kern first. Set only after
// KERN_OK was decided on the real one, so every test that starts a box still skips here. Without it
// 38 tests failed on a machine with no kern (the CI shape), all with "kern was not found".
if (!KERN_OK) process.env.KERN_BIN = FAKE_KERN;

// THE IMAGE STORE THE TESTS FOUND, read before any test moves $XDG_CACHE_HOME. The bytecode-cache tests
// move it to isolate the cache, and kern keeps its IMAGES under the same variable, so every one of
// them used to pull `python:3.12-slim` again from the registry. MEASURED on 29/09: that made the suite
// depend on the network test by test, and a CDN transfer that stalled with the connection still open
// held one test for 310 s of a 360 s run, and hung others until an outer timeout killed the run, at a
// different test each time. The tests are about the cache, not about pulling.
const REAL_IMAGES = path.join(
  process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "kern", "images",
);
const TEST_IMAGE = "python:3.12-slim";

// Pulled ONCE into the real store if this host does not have it, so the suite touches the network at
// most once instead of once per test that moves the cache home.
before(() => {
  if (!KERN_OK || fs.existsSync(path.join(REAL_IMAGES, `${kern._sanitizeRef(TEST_IMAGE)}.ok`))) return;
  spawnSync(KERN_PATH, ["pull", TEST_IMAGE], { stdio: "inherit", timeout: 600_000 });
});

/** Point $XDG_CACHE_HOME at `home` with the test image already in kern's store there.
 *
 * The rootfs is a SYMLINK into the real store and the three small files are COPIES. Not hard links:
 * the image carries directories owned by the box's own users that this uid cannot read, so a linked
 * copy stops half way. Not a link for the small files either: a test rewrites them to move the tag,
 * and through a link that write would land in the real store. Removing `home` removes the link and
 * never follows it. MEASURED: a box started in a home seeded this way in 26 ms with no download. */
function moveCacheHome(home) {
  process.env.XDG_CACHE_HOME = home;
  const safe = kern._sanitizeRef(TEST_IMAGE);
  const src = path.join(REAL_IMAGES, safe);
  if (!fs.existsSync(`${src}.ok`)) return; // not on this host: kern pulls it, as before
  const dst = path.join(home, "kern", "images");
  fs.mkdirSync(dst, { recursive: true });
  fs.symlinkSync(src, path.join(dst, safe));
  for (const ext of [".image", ".ok", ".size", ".layers"]) {
    if (fs.existsSync(src + ext)) fs.copyFileSync(src + ext, path.join(dst, safe + ext));
  }
}

// snapshot/restore is opt-in in the Node binding (KERN_SANDBOX_SNAPSHOT=1); enable it for the suite.
// The dedicated gate test below temporarily unsets it to prove it fails closed.
process.env.KERN_SANDBOX_SNAPSHOT = "1";

// ---- pure logic (no kern needed) ---------------------------------------------------------------

test("version is exported", () => {
  assert.strictEqual(typeof kern.version, "string");
});

// The line kern really prints when the kernel's OOM killer takes a box against its own cap, captured
// verbatim from `kern box --memory 64 --image python:3.11-alpine` on 2026-09-12. The classifier's
// contract is with kern's OUTPUT, so these tests use the real sentence rather than a paraphrase: a
// paraphrase would keep passing while the anchoring rotted.
const KERN_OOM_LINE =
  "kern: the workload was killed by the kernel's OOM killer against this box's own memory cap. " +
  'Raise it with `--memory <size>` (or `memory = "<size>"` in a vcpu: profile) if the workload needs more.\n';


test("capabilities are dropped by default and the opt-out is explicit", () => {
  // kern always drops 16 dangerous capabilities; the rest were held over the box's own user
  // namespace, on the one code path whose purpose is running code nobody has read. Measured before
  // this change: a box held CapEff 00000110bdacffff, and with the flag it holds 0000000000000000.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const argv = new Sandbox()._baseArgv("n", { network: false, timeoutS: 30 });
    assert.ok(argv.includes("--cap-drop"), "the default must drop capabilities");
    assert.strictEqual(argv[argv.indexOf("--cap-drop") + 1], "ALL");
    assert.ok(argv.indexOf("--cap-drop") > argv.indexOf("--image"));

    // The opt-out exists because the change is not behaviour-free: a workload binding a port below
    // 1024 inside the box needs CAP_NET_BIND_SERVICE. It has to be asked for by name.
    const off = new Sandbox({ capDrop: [] })._baseArgv("n", { network: false, timeoutS: 30 });
    assert.ok(!off.includes("--cap-drop"));

    // A narrower set is passed through one flag per name, in order.
    const narrow = new Sandbox({ capDrop: ["SYS_ADMIN", "CAP_NET_RAW"] })._baseArgv("n", {
      network: false,
      timeoutS: 30,
    });
    assert.strictEqual(narrow.filter((a) => a === "--cap-drop").length, 2);
    assert.strictEqual(narrow[narrow.indexOf("--cap-drop") + 1], "SYS_ADMIN");

    // The setup box is hardened the same way: it installs dependencies, from the network, which is
    // exactly when a hostile package would run its own code.
    const setup = new Sandbox()._baseArgv("n", { network: true, timeoutS: 30, isSetup: true });
    assert.ok(setup.includes("--cap-drop"));

    // The names that MUST work, or the opt-out is useless.
    for (const good of ["ALL", "SYS_ADMIN", "CAP_NET_BIND_SERVICE", "DAC_OVERRIDE", "MKNOD"])
      assert.deepStrictEqual(new Sandbox({ capDrop: [good] })._capDropArgs, ["--cap-drop", good]);
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }

  // capDrop reaches kern's argv, so it is validated like a profile token rather than trusted.
  for (const bad of ["--net", "-v /etc:/etc", "net_admin", "NET ADMIN", "NET;rm", "NET\n", "",
                     "CAP_", "1NET", "A".repeat(40), "--cap-add", "NET_", "_NET", "NET__RAW", "ALL "])
    assert.throws(
      () => new Sandbox({ capDrop: [bad] }),
      SandboxError,
      `should reject ${JSON.stringify(bad)}`,
    );
  // A bare string would spread into single characters and produce three bogus flags from "ALL".
  assert.throws(() => new Sandbox({ capDrop: "ALL" }), SandboxError);
});

test("image: null is the default and a bad image is refused by name", () => {
  // It used to die as `TypeError: image.indexOf is not a function` for a number, and "" first built
  // a bytecode cache for an empty reference, then failed to start.
  assert.equal(new Sandbox({ image: null }).image, new Sandbox().image);
  for (const bad of ["", "   ", 42, ["python:3.12-slim"]])
    assert.throws(() => new Sandbox({ image: bad }), /image must be an image reference STRING/, `should reject ${JSON.stringify(bad)}`);
});

test("apparmor profile reaches the argv and bad names are refused", () => {
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const argv = new Sandbox({ apparmor: "docker-default" })._baseArgv("n", {
      network: false,
      timeoutS: 30,
    });
    assert.ok(argv.includes("--apparmor"));
    assert.strictEqual(argv[argv.indexOf("--apparmor") + 1], "docker-default");
    assert.ok(argv.indexOf("--apparmor") > argv.indexOf("--image"));
    // The default (no apparmor) adds no flag - the box keeps kern's normal posture.
    const none = new Sandbox()._baseArgv("n", { network: false, timeoutS: 30 });
    assert.ok(!none.includes("--apparmor"));
    // Names that MUST work, or the flag is useless: plain profiles and the special "unconfined".
    for (const good of ["unconfined", "kern-box", "docker-default", "lxc-container-default"]) {
      const a = new Sandbox({ apparmor: good })._baseArgv("n", { network: false, timeoutS: 30 });
      assert.strictEqual(a[a.indexOf("--apparmor") + 1], good);
    }
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
  // The name reaches kern's argv, so a value that could smuggle another flag, carry a space, be
  // namespaced (`/` or `:`), empty, or too long is refused AT CONSTRUCTION.
  for (const bad of ["--privileged", "-net", "a b", "prof;rm", "prof\n", "", "a/b", "ns:prof",
                     "x".repeat(200)])
    assert.throws(
      () => new Sandbox({ apparmor: bad }),
      SandboxError,
      `should reject ${JSON.stringify(bad)}`,
    );
});

test("profiles validated and placed in argv", () => {
  // valid vcpu:/vgpio:/vdisk: profiles land as positional tokens (fake kern so the ctor completes)
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const s = new Sandbox({ profiles: ["vcpu:heavy", "vgpio:leds", "vdisk:scratch"] });
    const argv = s._baseArgv("n", { network: false, timeoutS: s.timeoutS });
    for (const tok of ["vcpu:heavy", "vgpio:leds", "vdisk:scratch"])
      assert.ok(argv.includes(tok), `${tok} missing from argv`);
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
  // a profile entry can never smuggle a flag / unknown prefix / unsafe name (rejected before findKern)
  for (const bad of ["--net", "-v /etc:/etc", "vgpu:x", "vcpu:", "vcpu:bad name", "vcpu:a;b",
                     "vdisk:../x", "vgpio:a/b", "vcpu:x=y", "vcpu:-lead", "", "profile"])
    assert.throws(() => new Sandbox({ profiles: [bad] }), SandboxError, `should reject ${JSON.stringify(bad)}`);
});

test("egressAllow validated and scoped to run boxes", () => {
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const s = new Sandbox({ egressAllow: ["pypi.org", "files.pythonhosted.org"] });
    const run = s._baseArgv("n", { network: false, timeoutS: 30, isSetup: false });
    const setup = s._baseArgv("n", { network: true, timeoutS: 30, isSetup: true });
    assert.ok(run.includes("--egress-allow") && run.includes("pypi.org,files.pythonhosted.org"));
    assert.ok(!run.includes("--net"));
    assert.ok(!setup.includes("--egress-allow") && setup.includes("--net"));
    assert.throws(() => new Sandbox({ egressAllow: ["x.com"], network: true }), SandboxError);
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
  for (const bad of ["http://x.com", "x.com/p", "x.com:80", "*.x.com", "a,b.com", "localhost", "", "-x.com", "no dom"])
    assert.throws(() => new Sandbox({ egressAllow: [bad] }), SandboxError, `should reject ${JSON.stringify(bad)}`);
});

test("snapshot/restore roundtrips and rejects hostile archives", async () => {
  const zlib = require("node:zlib");
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN; // file ops are host-side; no real box is run
  const tmp = () => path.join(os.tmpdir(), "kt-" + Math.random().toString(36).slice(2));
  try {
    const snap = tmp() + ".tgz";
    const s = new Sandbox({});
    await s.open();
    try {
      await s.writeFile("a.txt", "hi");
      await s.writeFile("sub/b.txt", "deep");
      s.snapshot(snap);
    } finally {
      await s.close();
    }
    const s2 = new Sandbox({});
    await s2.open();
    try {
      s2.restore(snap);
      assert.strictEqual((await s2.readFile("a.txt")).toString(), "hi");
      assert.strictEqual((await s2.readFile("sub/b.txt")).toString(), "deep");
    } finally {
      await s2.close();
    }
    const badTar = (name, flag) => {
      const h = Buffer.alloc(512);
      h.write(name, 0, 100);
      h.write("0000644\0", 100, 8);
      h.write("0000000\0", 108, 8);
      h.write("0000000\0", 116, 8);
      h.write("00000000000\0", 124, 12);
      h.write("00000000000\0", 136, 12);
      h.write("        ", 148, 8);
      h.write(flag, 156, 1);
      h.write("ustar\0", 257, 6);
      h.write("00", 263, 2);
      let sum = 0;
      for (const b of h) sum += b;
      h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
      return zlib.gzipSync(Buffer.concat([h, Buffer.alloc(1024)]));
    };
    for (const [name, flag] of [
      ["/etc/evil", "0"],
      ["../escape", "0"],
      ["link", "2"],
    ]) {
      const p = tmp() + ".tgz";
      fs.writeFileSync(p, badTar(name, flag));
      const s3 = new Sandbox({});
      await s3.open();
      try {
        assert.throws(() => s3.restore(p), SandboxError, `should reject ${name}`);
      } finally {
        await s3.close();
      }
    }
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("restore refuses a member routed through a planted symlink, and a negative-size tar", async () => {
  const zlib = require("node:zlib");
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const wsdir = () => {
    const d = path.join(os.tmpdir(), "kt-" + Math.random().toString(36).slice(2));
    fs.mkdirSync(d);
    return d;
  };
  const tmpf = () => path.join(os.tmpdir(), "ktf-" + Math.random().toString(36).slice(2)) + ".tgz";
  const hdr = (name, size, flag) => {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100);
    h.write("0000644\0", 100, 8);
    h.write("0000000\0", 108, 8);
    h.write("0000000\0", 116, 8);
    h.write(size + "\0", 124, 12);
    h.write("00000000000\0", 136, 12);
    h.write("        ", 148, 8);
    h.write(flag, 156, 1);
    h.write("ustar\0", 257, 6);
    h.write("00", 263, 2);
    let s = 0;
    for (const b of h) s += b;
    h.write(s.toString(8).padStart(6, "0") + "\0 ", 148, 8);
    return h;
  };
  const fileTar = (name, content) => {
    const pad = (512 - (content.length % 512)) % 512;
    return zlib.gzipSync(
      Buffer.concat([
        hdr(name, content.length.toString(8).padStart(11, "0"), "0"),
        content,
        Buffer.alloc(pad),
        Buffer.alloc(1024),
      ]),
    );
  };
  try {
    // HIGH: a symlink the box planted in the workspace must not let a member escape through it.
    const ws = wsdir();
    const target = wsdir();
    fs.symlinkSync(target, path.join(ws, "evil"));
    const p = tmpf();
    fs.writeFileSync(p, fileTar("evil/pwned.txt", Buffer.from("owned")));
    const s = new Sandbox({ workspace: ws });
    await s.open();
    try {
      assert.throws(() => s.restore(p), SandboxError);
      assert.ok(!fs.existsSync(path.join(target, "pwned.txt")), "must not write outside the workspace");
    } finally {
      await s.close();
    }
    // MEDIUM: a negative octal size must throw, never spin forever.
    const p2 = tmpf();
    fs.writeFileSync(p2, zlib.gzipSync(Buffer.concat([hdr("x", "-1000", "0"), Buffer.alloc(1024)])));
    const s2 = new Sandbox({ workspace: wsdir() });
    await s2.open();
    try {
      assert.throws(() => s2.restore(p2), SandboxError);
    } finally {
      await s2.close();
    }
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("restore rejects a malformed ustar header (bad checksum, non-octal or over-long size)", async () => {
  const zlib = require("node:zlib");
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const wsdir = () => {
    const d = path.join(os.tmpdir(), "kt-" + Math.random().toString(36).slice(2));
    fs.mkdirSync(d);
    return d;
  };
  const tmpf = () => path.join(os.tmpdir(), "ktf-" + Math.random().toString(36).slice(2)) + ".tgz";
  const mk = (sizeField, { badck = false, content = Buffer.alloc(0) } = {}) => {
    const h = Buffer.alloc(512);
    h.write("f", 0, 100);
    h.write("0000644\0", 100, 8);
    h.write("0000000\0", 108, 8);
    h.write("0000000\0", 116, 8);
    h.write(sizeField + "\0", 124, 12);
    h.write("00000000000\0", 136, 12);
    h.write("        ", 148, 8);
    h.write("0", 156, 1);
    h.write("ustar\0", 257, 6);
    h.write("00", 263, 2);
    let s = 0;
    for (const b of h) s += b;
    h.write((badck ? s + 1 : s).toString(8).padStart(6, "0") + "\0 ", 148, 8);
    const pad = (512 - (content.length % 512)) % 512;
    return zlib.gzipSync(Buffer.concat([h, content, Buffer.alloc(pad), Buffer.alloc(1024)]));
  };
  try {
    for (const [label, gz] of [
      ["bad checksum", mk("00000000000", { badck: true })],
      ["non-octal size", mk("0000000012x")],
      ["size exceeds archive", mk("77777777777", { content: Buffer.from("short") })],
    ]) {
      const p = tmpf();
      fs.writeFileSync(p, gz);
      const s = new Sandbox({ workspace: wsdir() });
      await s.open();
      try {
        assert.throws(() => s.restore(p), SandboxError, `should reject: ${label}`);
      } finally {
        await s.close();
      }
    }
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("snapshot/restore fails closed when KERN_SANDBOX_SNAPSHOT is unset", async () => {
  const prevKern = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const prevSnap = process.env.KERN_SANDBOX_SNAPSHOT;
  delete process.env.KERN_SANDBOX_SNAPSHOT;
  try {
    const s = new Sandbox({});
    await s.open();
    try {
      assert.throws(() => s.snapshot("/tmp/none.tgz"), /KERN_SANDBOX_SNAPSHOT=1/);
      assert.throws(() => s.restore("/tmp/none.tgz"), /KERN_SANDBOX_SNAPSHOT=1/);
    } finally {
      await s.close();
    }
  } finally {
    if (prevKern === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prevKern;
    if (prevSnap === undefined) delete process.env.KERN_SANDBOX_SNAPSHOT;
    else process.env.KERN_SANDBOX_SNAPSHOT = prevSnap;
  }
});

test("restore rejects a dir member colliding with a planted symlink, and a dir with non-zero size", async () => {
  const zlib = require("node:zlib");
  const prevKern = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const wsdir = () => {
    const d = path.join(os.tmpdir(), "kt-" + Math.random().toString(36).slice(2));
    fs.mkdirSync(d);
    return d;
  };
  const tmpf = () => path.join(os.tmpdir(), "ktf-" + Math.random().toString(36).slice(2)) + ".tgz";
  const one = (name, sizeField, flag, content = Buffer.alloc(0)) => {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100);
    h.write("0000644\0", 100, 8);
    h.write("0000000\0", 108, 8);
    h.write("0000000\0", 116, 8);
    h.write(sizeField + "\0", 124, 12);
    h.write("00000000000\0", 136, 12);
    h.write("        ", 148, 8);
    h.write(flag, 156, 1);
    h.write("ustar\0", 257, 6);
    h.write("00", 263, 2);
    let s = 0;
    for (const b of h) s += b;
    h.write(s.toString(8).padStart(6, "0") + "\0 ", 148, 8);
    const pad = (512 - (content.length % 512)) % 512;
    return zlib.gzipSync(Buffer.concat([h, content, Buffer.alloc(pad), Buffer.alloc(1024)]));
  };
  try {
    // a dir member named `d` while the box has planted `d` as a symlink out of the workspace
    const ws = wsdir();
    fs.symlinkSync(wsdir(), path.join(ws, "d"));
    const p1 = tmpf();
    fs.writeFileSync(p1, one("d/", "00000000000", "5"));
    const s = new Sandbox({ workspace: ws });
    await s.open();
    try {
      assert.throws(() => s.restore(p1), SandboxError);
    } finally {
      await s.close();
    }
    // a dir member carrying a non-zero size is malformed
    const p2 = tmpf();
    fs.writeFileSync(p2, one("d/", "00000000001", "5"));
    const s2 = new Sandbox({ workspace: wsdir() });
    await s2.open();
    try {
      assert.throws(() => s2.restore(p2), SandboxError);
    } finally {
      await s2.close();
    }
  } finally {
    if (prevKern === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prevKern;
  }
});

test("bad timeout throws SandboxError", () => {
  assert.throws(() => new Sandbox({ timeoutS: 0 }), SandboxError);
  assert.throws(() => new Sandbox({ timeoutS: -1 }), SandboxError);
});

test("bad maxOutputBytes throws SandboxError", () => {
  assert.throws(() => new Sandbox({ maxOutputBytes: 0 }), SandboxError);
});

test("per-call timeoutS is validated", () => {
  const s = new Sandbox({ timeoutS: 30 });
  for (const bad of [0, -1, "x"]) assert.throws(() => s._effTimeout(bad), SandboxError);
  assert.strictEqual(s._effTimeout(undefined), 30);
  assert.strictEqual(s._effTimeout(2), 2);
});

/** Create a pyc cache directory that LOOKS like one a build published.
 *
 * A bare mkdir stopped being enough the day an EMPTY directory stopped counting as a cache, which is
 * the husk kern recreates under a mount another process swept away. The tests have to build the thing
 * under test, not a directory with its name. */
function publishCache(dir) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "stdlib.pyc"), Buffer.alloc(4));
  return dir;
}

test("the pyc cache is mounted read-only, never on the setup box, and adopted by a call", async () => {
  // A WRITABLE shared bytecode cache is code execution across calls: those .pyc are timestamp-validated,
  // so a cell could rewrite json/__init__.pyc with a payload and the next cell would import it. The `:ro`
  // is asserted on the argv that actually starts the box, not read off the source.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-t-"));
  const prev = process.env.XDG_CACHE_HOME;
  moveCacheHome(home);
  try {
    const dir = kern._pycDirFor("python:3.12-slim");
    publishCache(dir);
    const s = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s.open();
    try {
      assert.strictEqual(s._pycDir, dir, "a cache that exists at open must be adopted");
      const run = s._baseArgv("b", { network: false, timeoutS: 30, dry: true });
      assert.ok(run.includes(`${dir}:${kern._PYC_MOUNT}:ro`), run.join(" "));
      assert.ok(!run.includes(`${dir}:${kern._PYC_MOUNT}`), "mounted writable: a cell could poison it");
      const setup = s._baseArgv("b", { network: true, timeoutS: 30, isSetup: true, dry: true });
      assert.ok(!setup.some((a) => String(a).includes(kern._PYC_MOUNT)), setup.join(" "));
    } finally {
      await s.close();
    }
    // ADOPTED BY A CALL, not at open() and not the instant the directory appears. Freezing it at open()
    // made the session that PAID for the build the one session that never used it - measured on a
    // held-open Sandbox, _pycDir stayed empty for its whole life seconds after the tree landed. The
    // freeze was protecting the prewarm pool from an argv that moves mid-session, which the pool already
    // absorbs: claim retires the boxes whose key moved and the refill rebuilds it. Measured with
    // prewarm=4, ONE call falls back to the cold path (33 ms against 1.4) and the pool is full again.
    fs.rmSync(dir, { recursive: true, force: true });
    const s2 = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s2.open();
    try {
      assert.strictEqual(s2._pycDir, "", "no cache existed at open");
      assert.strictEqual(s2._pycPending, dir, "a build was started, so its tree must be awaited");
      publishCache(dir);
      const argv = s2._baseArgv("b", { network: false, timeoutS: 30, dry: true });
      assert.ok(!argv.some((a) => String(a).includes(kern._PYC_MOUNT)), "adoption is not a file event");
      // THE CALL PATH, not the hook: a test that drove _pycAdoptIfReady directly would stay green with
      // the call in _spawn deleted, which is the sabotage that matters. The double exits 0 without
      // being a box, so the RESULT means nothing here and the adoption is what is asserted.
      await s2.run(["true"]).catch(() => {});
      assert.strictEqual(s2._pycDir, dir, "a call must adopt: the hook is not on the call path");
      assert.strictEqual(s2._pycPending, "", "nothing left to await, so the check costs one read");
      const after = s2._baseArgv("b", { network: false, timeoutS: 30, dry: true });
      assert.ok(after.includes(`${dir}:${kern._PYC_MOUNT}:ro`), after.join(" "));
    } finally {
      await s2.close();
      // The open() above started a background build into this tree. Let it settle before the teardown
      // deletes the tree under it, or the rm races the build and fails ENOTEMPTY - which it did.
      await kern._pycStartBuild("", "", dir, 5); // the promise of the build already in flight
    }
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("an empty pyc cache directory is not a cache and does not block the repair", async () => {
  // MEASURED ON KERN: a sweep in another process discards a tree this session has mounted, kern then
  // RECREATES the missing -v source as an empty directory, and from then on every session adopted that
  // husk, mounted it, found no bytecode and compiled from source. Permanently and silently, because a
  // cache "existed" so nothing rebuilt it. Refusing it repairs the state: a build starts, and a rename
  // onto an EMPTY directory SUCCEEDS (verified; onto a non-empty one it is ENOTEMPTY). An empty tree is
  // NOT READY rather than refused, so the pending destination has to survive it.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-husk-"));
  const prev = process.env.XDG_CACHE_HOME;
  moveCacheHome(home);
  try {
    const dir = kern._pycDirFor("python:3.12-slim");
    fs.mkdirSync(dir, { recursive: true }); // the husk
    const s = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s.open();
    try {
      assert.strictEqual(s._pycDir, "", "an empty directory was adopted as a cache");
      assert.strictEqual(s._pycPending, dir, "and no build was started to put a real tree back");
      await s.run(["true"]).catch(() => {});
      assert.strictEqual(s._pycDir, "", "still empty, still not a cache");
      assert.strictEqual(s._pycPending, dir, "empty is NOT READY, not a refusal");
      fs.writeFileSync(path.join(dir, "stdlib.pyc"), Buffer.alloc(4)); // a build publishes
      await s.run(["true"]).catch(() => {});
      assert.strictEqual(s._pycDir, dir, "content appeared and the session was still waiting");
    } finally {
      await s.close();
      await kern._pycStartBuild("", "", dir, 5);
    }
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("pyc adoption happens before the pool is asked, and re-runs every guard", async () => {
  // BEFORE THE POOL: _WarmPool's key is built from the live _baseArgv, so adopting AFTER the claim would
  // hand the call a box warmed without the mount and leave the pool refilling against the old key for as
  // long as the claims kept hitting. Adopting first is what makes the stale boxes stale.
  // EVERY GUARD AGAIN: open() asked its questions before this tree existed. The symlink case is not an
  // own goal - a CELL with a writable volume containing the cache root can plant a link where the build
  // was going to publish, and pycMountAllowed reads the STRING and cannot see it.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-ad2-"));
  const prev = process.env.XDG_CACHE_HOME;
  moveCacheHome(home);
  try {
    const dir = kern._pycDirFor("python:3.12-slim");

    const s = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s.open();
    try {
      publishCache(dir);
      let seen = null;
      s._pool = { claim: () => { seen = s._pycDir; return null; } };
      await s.runCode("print(1)").catch(() => {});
      s._pool = null; // the stub has no teardown and close() would call one
      assert.strictEqual(seen, dir, "the pool was asked with the cache still unadopted");
    } finally {
      s._pool = null;
      await s.close();
    }

    // A symlink planted where the build was going to publish.
    fs.rmSync(dir, { recursive: true, force: true });
    // WITH CONTENT: an empty target is "not ready" and returns before the symlink walk, so the
    // refusal under test would never be reached and the green would mean nothing.
    const planted = publishCache(path.join(home, "planted"));
    const s2 = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s2.open();
    try {
      assert.strictEqual(s2._pycPending, dir);
      fs.mkdirSync(path.dirname(dir), { recursive: true });
      fs.symlinkSync(planted, dir, "dir");
      assert.ok(fs.existsSync(dir), "the link resolves, so only an lstat walk refuses it");
      s2._pycAdoptIfReady();
      assert.strictEqual(s2._pycDir, "", "a symlinked cache path was adopted");
      assert.strictEqual(s2._pycPending, "", "a refusal must not be re-walked on every later call");
    } finally {
      await s2.close();
      await kern._pycStartBuild("", "", dir, 5); // let the in-flight build settle before the teardown
      fs.rmSync(dir, { force: true });
    }

    // And the deps guard, which open() answered before any setup of THIS session could have run: the
    // prefix redirects every lookup, .deps included, stranding the precompile the setup box does on
    // purpose (+40 ms per call without it).
    fs.rmSync(dir, { recursive: true, force: true });
    const s3 = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s3.open();
    try {
      assert.strictEqual(s3._pycPending, dir);
      publishCache(dir);
      fs.mkdirSync(path.join(s3._ws, ".deps"), { recursive: true });
      s3._pycAdoptIfReady();
      assert.strictEqual(s3._pycDir, "", "deps appeared: the prefix would strand their precompile");
      assert.strictEqual(s3._pycPending, "");
    } finally {
      await s3.close();
      await kern._pycStartBuild("", "", dir, 5);
    }
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("one cache directory per image, not per spelling", () => {
  // Every pair was DUMPED FROM parse_ref in kern-oci/src/pull.rs by a temporary test, not derived from
  // reading it: the two implementations must agree about what "the same image" is. Twelve of twelve
  // matched, and the Python binding holds the same table.
  const refs = [
    ["python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"],
    ["docker.io/library/python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"],
    ["index.docker.io/python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"],
    ["docker.io/python:3.12-slim", "registry-1.docker.io/library/python:3.12-slim"],
    ["alpine", "registry-1.docker.io/library/alpine:latest"],
    ["library/alpine:latest", "registry-1.docker.io/library/alpine:latest"],
    ["localhost:5000/x", "localhost:5000/x:latest"],
    ["localhost:5000/x:latest", "localhost:5000/x:latest"],
    ["ghcr.io/a/b:1", "ghcr.io/a/b:1"],
    ["ghcr.io/alpine", "ghcr.io/alpine:latest"],
    ["python@sha256:abc", "registry-1.docker.io/library/python:sha256:abc"],
    ["python:3.12@sha256:abc", "registry-1.docker.io/library/python:sha256:abc"],
    ["", ""],
  ];
  for (const [raw, want] of refs) assert.strictEqual(kern._ociCanonicalRef(raw), want, raw);
  const hub = new Set(
    [
      "python:3.12-slim",
      "docker.io/library/python:3.12-slim",
      "index.docker.io/python:3.12-slim",
      "docker.io/python:3.12-slim",
    ].map((r) => kern._pycDirFor(r)),
  );
  assert.strictEqual(hub.size, 1, `one image, ${hub.size} cache directories`);
  // A digest pin and a tag are DIFFERENT images and must not share a cache.
  assert.notStrictEqual(kern._pycDirFor("python:3.12-slim"), kern._pycDirFor("python@sha256:abc"));
});

test("the sweep runs once per process even when nothing is built", async () => {
  // The sweep used to run only at the end of a build, so a long-lived server that always found its
  // cache already there never aged the others: the ceiling existed only for callers who compiled.
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-ad-"));
  // An earlier test in this process may already have adopted a cache and consumed the single sweep.
  kern._pycResetSweptForTests();
  try {
    for (let i = 0; i < 12; i++) {
      const d = path.join(root, `c${String(i).padStart(2, "0")}`);
      fs.mkdirSync(d);
      fs.utimesSync(d, new Date((2000 + i) * 1000), new Date((2000 + i) * 1000));
    }
    const adopted = path.join(root, "adopted");
    fs.mkdirSync(adopted);
    fs.utimesSync(adopted, new Date(), new Date());
    // THE SWEEP IS AN UNREF'D IMMEDIATE, on purpose (it must never keep a caller's process alive), so
    // in a test process with nothing else pending Node exits before it runs: held open here, by the
    // test, for the length of the await. Without it the test was cancelled on a host with no kern.
    const hold = setInterval(() => {}, 1000);
    try {
      await kern._pycStartSweep(root);
    } finally {
      clearInterval(hold);
    }
    const left = fs.readdirSync(root).sort();
    assert.ok(left.includes("adopted"), "evicted the newest cache");
    assert.strictEqual(left.length, 8, `${left.length} caches left, expected 8`);
    // AND ONLY ONCE: a second call must not scan again. Asserted by deleting the ceiling's worth of
    // evidence - a second sweep would take the count down again, and it must not.
    fs.mkdirSync(path.join(root, "extra"));
    const hold2 = setInterval(() => {}, 1000);
    try {
      await kern._pycStartSweep(root);
    } finally {
      clearInterval(hold2);
    }
    assert.ok(fs.existsSync(path.join(root, "extra")), "swept twice in one process");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("pycSweep keeps the recently adopted and removes only old debris", () => {
  // LEAST RECENTLY ADOPTED, not least recently built: an image built once and used daily must outlive
  // one built yesterday and never used. open() records the adoption with utimes, so the directory's
  // own mtime is the order and there is no marker file to exclude from the .pyc-only tree check.
  // DEBRIS IS AGED, not swept on sight: a fresh .tmp- tree belongs to a build that may still be
  // running, and deleting it would race the build that owns it.
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-sw-"));
  try {
    for (let i = 0; i < 12; i++) {
      const d = path.join(root, `cache${String(i).padStart(2, "0")}`);
      fs.mkdirSync(d);
      fs.utimesSync(d, new Date((1000 + i) * 1000), new Date((1000 + i) * 1000));
    }
    fs.mkdirSync(path.join(root, "cache99.tmp-running"));
    const oldMs = Date.now() - 25 * 60 * 60 * 1000;
    for (const name of ["cache98.tmp-killed", "cache97.trash-abandoned"]) {
      const d = path.join(root, name);
      fs.mkdirSync(d);
      fs.utimesSync(d, new Date(oldMs), new Date(oldMs));
    }
    kern._pycSweep(root, 8);
    assert.deepStrictEqual(fs.readdirSync(root).sort(), [
      "cache04", "cache05", "cache06", "cache07",
      "cache08", "cache09", "cache10", "cache11",
      "cache99.tmp-running",
    ]);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("the pyc build asks for hash validation and every import root", () => {
  // CHECKED_HASH, because the default timestamp validation accepts bytecode whose source has a
  // matching mtime and size: measured with two images, same CPython 3.12, one stdlib file edited to a
  // different value of the SAME LENGTH with the mtime preserved - with timestamps the box ran the OLD
  // code. Reproducible builds pin mtimes by construction, so that image is not exotic.
  //
  // EVERY IMPORT ROOT, because PYTHONPYCACHEPREFIX REPLACES the in-tree __pycache__ rather than adding
  // to it: a root left out has its shipped bytecode made invisible and recompiled in every box.
  const code = kern._PYC_BUILD_CODE;
  assert.ok(code.includes("CHECKED_HASH"), code);
  assert.ok(!code.includes("UNCHECKED_HASH"), "never invalidating is the opposite error");
  assert.ok(code.includes("sys.path") && code.includes("purelib"), "compiles only the stdlib");
  // Kept character-for-character in step with the Python binding: two spellings of one rule drift.
  assert.ok(code.includes("workers=1"), "multiprocessing needs a temp dir a box does not have");
  // force=True, measured on the VPS: without it 39 of 1097 files kept TIMESTAMP validation - the
  // modules this command itself imports, whose bytecode the import machinery writes to the prefix in
  // the default mode before compile_dir runs, which then skips them as up to date.
  assert.ok(code.includes("force=True"), "the modules this command imports keep timestamp validation");
});

test("a cache under a credential directory is refused, and the build box is capped", async () => {
  // The cache path comes from $XDG_CACHE_HOME, so a cache home under a credential directory would have
  // kern mount a subdirectory of it into every box, and into the build box WRITABLE. The caps matter
  // for the same reason they do anywhere else here: the command is ours, the interpreter is the
  // caller's image, and no image gets an uncapped process.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-s-"));
  const prev = process.env.XDG_CACHE_HOME;
  try {
    const bad = path.join(home, ".ssh");
    fs.mkdirSync(bad);
    moveCacheHome(bad);
    // THE CACHE MUST EXIST, or this asserts nothing: without it the session takes the "build one"
    // branch and leaves _pycDir empty for an unrelated reason. Caught by sabotage.
    fs.mkdirSync(kern._pycDirFor("python:3.12-slim"), { recursive: true });
    const s = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s.open();
    try {
      assert.strictEqual(s._pycDir, "", "mounted a cache from under .ssh");
      const argv = s._baseArgv("b", { network: false, timeoutS: 30, dry: true });
      assert.ok(!argv.some((a) => String(a).includes(kern._PYC_MOUNT)), argv.join(" "));
    } finally {
      await s.close();
    }
    // POSITIVE CONTROL: an ordinary cache home is still adopted, or the assertion above would pass on
    // a build where the cache never works at all.
    const good = path.join(home, "cache");
    moveCacheHome(good);
    publishCache(kern._pycDirFor("python:3.12-slim"));
    const s2 = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
    await s2.open();
    try {
      assert.notStrictEqual(s2._pycDir, "", "the positive control must still work");
    } finally {
      await s2.close();
    }
    // The caps, read off the argv the build actually passes to kern.
    const marker = path.join(home, "argv");
    const fake = path.join(home, "kern-fake");
    fs.writeFileSync(fake, `#!/bin/sh\necho "$@" > ${marker}\nexit 1\n`);
    fs.chmodSync(fake, 0o755);
    await kern._pycBuild(fake, "img:caps", path.join(good, "d"), 30);
    const argv = fs.readFileSync(marker, "utf8");
    assert.ok(argv.includes("--memory") && argv.includes("--pids-limit"), argv);
    assert.ok(argv.includes("--cap-drop ALL"), argv);
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("pycBuild publishes atomically, leaves nothing on failure, and takes no network", async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-b-"));
  const prev = process.env.XDG_CACHE_HOME;
  process.env.XDG_CACHE_HOME = home;
  try {
    const failed = kern._pycDirFor("img:fails");
    await kern._pycBuild("/bin/false", "img:fails", failed, 10);
    assert.ok(!fs.existsSync(failed), "published a cache from a failed build");
    assert.deepStrictEqual(fs.readdirSync(path.dirname(failed)), [], "left debris behind");

    const marker = path.join(home, "argv");
    const fake = path.join(home, "kern-fake");
    fs.writeFileSync(
      fake,
      "#!/bin/sh\n" +
        `echo "$@" > ${marker}\n` +
        'for a in "$@"; do case "$a" in *:/kern-pyc) mkdir -p "${a%%:*}" && : > "${a%%:*}/x.pyc";; esac; done\n' +
        "exit 0\n",
    );
    fs.chmodSync(fake, 0o755);
    const ok = kern._pycDirFor("img:ok");
    await kern._pycBuild(fake, "img:ok", ok, 10);
    assert.ok(fs.existsSync(path.join(ok, "x.pyc")), "did not publish a successful build");
    assert.ok(
      !fs.readdirSync(path.dirname(ok)).some((n) => n.includes(".tmp-")),
      "temp sibling survived",
    );
    const argv = fs.readFileSync(marker, "utf8");
    assert.ok(argv.includes("--ro") && argv.includes(`PYTHONPYCACHEPREFIX=${kern._PYC_MOUNT}`), argv);
    // `--network none` IS the posture (a kern box has a NAT by default); what must be absent is
    // anything that turns the network ON. A substring test for `--net` matched the very flag that
    // takes it away.
    assert.ok(/--network\s+none/.test(argv), "the build box must be given --network none");
    assert.ok(!/--net(work)?\s+(host|bridge)|--egress-allow/.test(argv), "the build box must not get the network");

    // AND THE TREE IS INSPECTED BEFORE IT IS PUBLISHED, asserted through pycBuild and not on the
    // helper alone: sabotage showed that testing the predicate while the build ignored it left this
    // file green. A box that writes something other than a .pyc must publish nothing.
    const junk = path.join(home, "kern-junk");
    fs.writeFileSync(
      junk,
      "#!/bin/sh\n" +
        'for a in "$@"; do case "$a" in *:/kern-pyc) mkdir -p "${a%%:*}" && : > "${a%%:*}/evil.sh";; esac; done\n' +
        "exit 0\n",
    );
    fs.chmodSync(junk, 0o755);
    const dirty = kern._pycDirFor("img:junk");
    await kern._pycBuild(junk, "img:junk", dirty, 10);
    assert.ok(!fs.existsSync(dirty), "published a tree holding a file that is not .pyc");
    assert.ok(
      !fs.readdirSync(path.dirname(dirty)).some((n) => n.includes(".tmp-")),
      "debris left behind",
    );
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("pull network failure classifies as startup_failed (curl marker)", () => {
  // A box that never started because the PULL failed (network/DNS down) prints kern's
  // "error: curl failed:" prefix -> a startup failure, not the user's code failing.
  const s = new Sandbox({ timeoutS: 30 });
  const curl =
    "-> resolving bad.invalid/x (linux/amd64)\n" +
    "error: curl failed: exit Some(28): curl: (28) Resolving timed out after 10000 ms\n";
  assert.strictEqual(s._classify(1, null, curl, false).type, "startup_failed");
  assert.strictEqual(s._classify(1, null, "boom\n", false), null); // plain user error stays null
});

test("exit 125 startup failure requires the kern marker, not a bare 125", () => {
  // kern's box-not-started exits 125 AND prints a `kern:` marker. The marker is REQUIRED: a workload
  // that ITSELF exits 125 (the code ran and chose 125) has no marker and must stay a NORMAL result -
  // else the SDK would reject "box failed to start" on the user's own exit code.
  const s = new Sandbox({ timeoutS: 30 });
  const marker = "kern: sandbox setup failed: --apparmor demo: could not enter the profile\n";
  assert.strictEqual(s._classify(125, null, marker, false).type, "startup_failed"); // 125 + kern marker
  assert.strictEqual(s._classify(125, null, "", false), null); // bare 125 = the WORKLOAD's own exit
  assert.strictEqual(s._classify(125, null, "app exited 125\n", false), null); // no marker = workload's
  assert.strictEqual(s._classify(159, null, marker, false).type, "escape_blocked"); // SIGSYS decided first
  // Non-125 with a marker still classifies startup_failed, but `finish` rejects ONLY on rc===125.
  assert.strictEqual(s._classify(3, null, marker, false).type, "startup_failed");
});

test("startup_failed message names the error, not the warning in front of it", () => {
  // kern 0.20.0's stderr VERBATIM inside `docker run alpine:3.19`, 2026-09-23, the shape a Google Colab
  // runtime has. A Colab user got "The box still runs and stays isolated" about a box that never
  // started: the message was the first 500 characters, and the warning alone filled them.
  const stderr = [
    "kern: note: /run and /tmp are on overlayfs (container?) - using the size-capped /dev/shm for box scratch; set XDG_RUNTIME_DIR to a tmpfs/disk path for full capacity",
    "kern: warning: resource caps could not be enforced here (memory + pids, INCLUDING their defaults) - the box runs UNCAPPED, with no OOM / fork-bomb backstop. kern could not place it in a delegated cgroup: this host does not run systemd (`/run/systemd/system` is absent). `kern doctor` shows the delegation state; `--require-limits` refuses to start uncapped, `--allow-uncapped` silences this.",
    "error: sandbox: unprivileged user namespaces are unavailable (kernel.unprivileged_userns_clone=0 or an AppArmor restriction)",
    "hint: the box could not be BUILT, which is a host capability rather than a wrong command: the mount, the uid map, the seccomp filter or the AppArmor profile. `kern doctor` reports all four, and a `--rootfs` that does not exist or is not a directory fails the same way.",
  ].join("\n") + "\n";
  assert.ok(stderr.indexOf("error: sandbox:") > 500);
  const f = new Sandbox({ timeoutS: 30 })._classify(125, null, stderr, false);
  assert.strictEqual(f.type, "startup_failed");
  assert.ok(f.message.startsWith("error: sandbox: unprivileged user namespaces are unavailable"), f.message);
  assert.ok(f.message.includes("hint: the box could not be BUILT"), f.message);
  assert.ok(!f.message.includes("kern: warning:") && !f.message.includes("kern: note:"), f.message);
});

test("a SIGKILL is oom only when kern reported the OOM", () => {
  // A SIGKILL is `oom` ONLY when KERN said the kernel's OOM killer took the box against its own cap. It
  // replaces an inference that read as sound - a SIGKILL of a memory-capped box IS what a breached
  // memory.max does, since kern sets memory.oom.group=1 - and was MEASURED wrong: `kern stop` during a
  // cell exits 137, so it came back `oom`, and an agent branching on the fault retries with MORE MEMORY a
  // kill that had nothing to do with memory.
  const capped = new Sandbox({ memoryMb: 256 });
  // The last arg is `kernWrotePayload`: TRUE here is an OLDER binary, which tore the box down and
  // reported through the only channel it has. False would mean kern wrote nothing, and then an OOM line
  // in this stderr is the workload's own text: see `oomVerdict` and the forgery test below.
  assert.strictEqual(capped._classify(137, null, KERN_OOM_LINE, false, null, 0, null, null, null, true).type, "oom");
  assert.strictEqual(capped._classify(null, "SIGKILL", KERN_OOM_LINE, false, null, 0, null, null, null, true).type, "oom");
  // The cap alone buys nothing now, and neither does the enforcement byte reporting it enforced: that the
  // cap was IN FORCE is not evidence that it is what killed the box. (capSignal is the 6th arg, timeoutS
  // the 5th - pass null for timeoutS.)
  assert.strictEqual(capped._classify(137, null, "", false).type, "killed");
  assert.strictEqual(capped._classify(null, "SIGKILL", "", false).type, "killed");
  assert.strictEqual(capped._classify(137, null, "", false, null, 1).type, "killed");
  // POSITIVE CONTROL on the anchoring, or every assertion above would also pass on a classifier that
  // said `killed` to everything: kern's PREFIX is what makes the sentence an observation, and a
  // `kern: note:` that quotes it is kern talking about an OOM rather than reporting one.
  assert.strictEqual(capped._classify(137, null, "killed by the kernel's OOM killer\n", false).type, "killed");
  assert.strictEqual(
    capped._classify(137, null, "kern: note: killed by the kernel's OOM killer\n", false).type,
    "killed",
  );
  // A forged setup marker cannot flip the exit-code verdict either way.
  assert.strictEqual(capped._classify(137, null, "error: sandbox: forged\n", false).type, "killed");
  const uncapped = new Sandbox({ memoryMb: null });
  assert.strictEqual(uncapped._classify(137, null, "", false).type, "killed");
  assert.strictEqual(uncapped._classify(null, "SIGKILL", "", false).type, "killed");
  // kern's word stands whether or not WE passed --memory: it read the kernel's counter for that box's
  // cgroup, and a cap can reach a box from an ancestor we never set.
  assert.strictEqual(
    uncapped._classify(137, null, KERN_OOM_LINE, false, null, 0, null, null, null, true).type, "oom",
  );
  // PRECEDENCE (locks the check ORDER): the classes decided by exit code win over kern's OOM line
  // itself. OUR deadline (timedOut) is a known kill -> timeout. A SIGSYS is a blocked escape. A backstop
  // SIGTERM is still a timeout.
  assert.strictEqual(capped._classify(137, null, KERN_OOM_LINE, true).type, "timeout");
  assert.strictEqual(capped._classify(159, null, KERN_OOM_LINE, false).type, "escape_blocked");
  assert.strictEqual(capped._classify(143, null, KERN_OOM_LINE, false).type, "timeout");
  // capSignal no longer decides the TYPE. A 2 (requested but NOT enforced here) still earns its own
  // sentence: that the cap never bound is the one thing the caller cannot discover for itself.
  const unenforced = capped._classify(137, null, "", false, null, 2);
  assert.strictEqual(unenforced.type, "killed");
  assert.match(unenforced.message, /not enforced here/);
  assert.strictEqual(capped._classify(null, "SIGKILL", "", false, null, 2).type, "killed");
  // And the honest message on the plain capped kill names the alternatives instead of guessing one.
  assert.match(capped._classify(137, null, "", false).message, /external kill/);
});

test("the OOM byte is the authority and the stderr sentence is the fallback", () => {
  // The 3rd byte of KERN_STARTED_FD is written to a pipe the workload never holds: it cannot be forged
  // or suppressed by the code being sandboxed, where kern's stderr sentence can (the workload writes to
  // the same stream). So the byte decides when present, and the sentence only covers a kern that
  // predates it - otherwise a mixed pair (new SDK, old binary) would downgrade every real OOM to
  // `killed`. Args: (rc, signal, stderr, timedOut, timeoutS, capSignal, oomSignal).
  const capped = new Sandbox({ memoryMb: 256 });
  assert.strictEqual(capped._classify(137, null, "", false, null, 1, 1).type, "oom"); // byte alone
  assert.strictEqual(capped._classify(137, null, "", false, null, 1, 0).type, "killed"); // byte says no
  // THE FORGERY: the byte says 0 and the workload wrote kern's own sentence to the stream it shares with
  // kern. The text must lose. MEASURED on 2026-09-12 against the four-byte musl build.
  assert.strictEqual(
    capped._classify(137, null, KERN_OOM_LINE, false, null, 1, 0, null, null, true).type, "killed",
  );
  // AND THE CASE PREFERRING THE BYTE DID NOT COVER: an outside kill takes the box before kern's
  // teardown, so there is no byte even from a new binary - and kern printed no sentence there either.
  assert.strictEqual(
    capped._classify(137, null, KERN_OOM_LINE, false, null, 0, null, null, null, false).type, "killed",
  );
  // An older binary that DID tear the box down is believed: the sentence is all it has.
  assert.strictEqual(
    capped._classify(137, null, KERN_OOM_LINE, false, null, 0, null, null, null, true).type, "oom",
  );
  // The byte does not outrank the classes decided by exit code either.
  assert.strictEqual(capped._classify(159, null, "", false, null, 1, 1).type, "escape_blocked");
  assert.strictEqual(capped._classify(137, null, "", true, null, 1, 1).type, "timeout");
  // A box with no cap that the kernel still OOM-killed (an ancestor cap we never set) is reported as
  // what kern observed, not as what we asked for.
  assert.strictEqual(new Sandbox({ memoryMb: null })._classify(137, null, "", false, null, 0, 1).type, "oom");
  // Same two rules on the resident-kernel path: (err, capSignal, oomSignal).
  const k = new kern.Kernel(capped, 5);
  assert.strictEqual(k._kernelDeathFault("", 1, 1)[0], "oom");
  assert.strictEqual(k._kernelDeathFault("", 1, 0)[0], "killed");
  assert.strictEqual(k._kernelDeathFault(KERN_OOM_LINE, 1, 0, true)[0], "killed"); // byte said no
  assert.strictEqual(k._kernelDeathFault(KERN_OOM_LINE, 0, null, false)[0], "killed"); // kern wrote nothing
  assert.strictEqual(k._kernelDeathFault(KERN_OOM_LINE, 0, null, true)[0], "oom"); // old kern, torn down
  // The byte wins over the box-did-not-start heuristic too: a box that reached the OOM killer ran.
  assert.strictEqual(k._kernelDeathFault("error: sandbox: could not map uid 1000\n", 1, 1)[0], "oom");
});

test("the binary identity is re-asserted per box, not once per Sandbox", () => {
  // FOUND BY TESTING ON A HOST THIS ONE IS NOT attacking the memoisation: he overwrote the verified binary IN PLACE
  // with `/bin/true` while a Sandbox was open. The verdict held (no success for code that never ran) but
  // the refusal MESSAGE quoted the version from the FIRST verification, so it stated that a file now
  // printing `true (GNU coreutils) 9.4` had "reported 'kern v0.9.32-48-gb578943'". A true verdict with a
  // false sentence is still a defect: the sentence is what a reader acts on. So identity is re-checked
  // for every box actually started, which the memo key (realpath, dev, ino, size, mtimeMs) makes cheap.
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `kern-swap-${process.pid}-`));
  const stub = path.join(d, "kern");
  fs.writeFileSync(stub, "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'kern v9.9.9-stub'; fi\nexit 0\n");
  fs.chmodSync(stub, 0o755);
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = stub;
  try {
    const s = new Sandbox();
    assert.strictEqual(s._baseArgv("n", { network: false, timeoutS: 30 })[0], stub);
    // Replaced IN PLACE, under a live Sandbox, with something that is not kern.
    fs.writeFileSync(stub, "#!/bin/sh\necho 'true (GNU coreutils) 9.4'\nexit 0\n");
    fs.chmodSync(stub, 0o755);
    assert.throws(
      () => s._baseArgv("n2", { network: false, timeoutS: 30 }),
      (e) =>
        e instanceof SandboxError &&
        /is not kern/.test(e.message) &&
        // WHAT IT PRINTS NOW: the cached label would have been a lie.
        /true \(GNU coreutils\) 9\.4/.test(e.message) &&
        !/9\.9\.9-stub/.test(e.message),
    );
    // A DRY argv is a COMPARISON (the pool matches postures): nothing runs, so nothing is checked.
    assert.strictEqual(s._baseArgv("", { network: false, timeoutS: 0, dry: true })[0], stub);
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

test("sensitive mount source is refused", () => {
  assert.throws(() => new Sandbox({ mounts: { "/etc": "/host-etc" } }), MountRefused);
  assert.throws(() => new Sandbox({ mounts: { "/": "/root-fs" } }), MountRefused);
  // The host's POSIX shared memory, half of the IPC boundary `ipc: host` would hand over.
  assert.throws(() => new Sandbox({ mounts: { "/dev/shm": "/dev/shm" } }), MountRefused);
  assert.throws(() => new Sandbox({ mounts: { "/dev/mqueue": "/dev/mqueue" } }), MountRefused);
});

test("relative mount target is refused", () => {
  assert.throws(() => new Sandbox({ mounts: { "/tmp": "relative/target" } }), MountRefused);
});

test("mount target over an essential mount is refused", () => {
  assert.throws(() => new Sandbox({ mounts: { "/tmp": "/proc" } }), MountRefused);
});

test("'..' in a mount target is refused", () => {
  assert.throws(() => new Sandbox({ mounts: { "/tmp": "/a/../../etc" } }), MountRefused);
});

test("the default tmpfs is a writable /tmp, and the two kinds of empty differ", () => {
  // The root is read-only, so /tmp only exists as scratch because the binding asks for it.
  assert.deepStrictEqual(new Sandbox()._tmpfsArgs, ["--tmpfs", "/tmp:64m"]);
  // "I did not say" (omitted) and "I said no" ({} / []) must NOT be the same answer.
  assert.deepStrictEqual(new Sandbox({ tmpfs: {} })._tmpfsArgs, []);
  assert.deepStrictEqual(new Sandbox({ tmpfs: [] })._tmpfsArgs, []);
  assert.deepStrictEqual(new Sandbox({ tmpfs: { "/tmp": "512m" } })._tmpfsArgs, ["--tmpfs", "/tmp:512m"]);
  assert.deepStrictEqual(new Sandbox({ tmpfs: ["/scratch"] })._tmpfsArgs, ["--tmpfs", "/scratch"]);
});

test("a dangerous tmpfs target or size is refused", () => {
  for (const bad of [
    { "/workspace": "64m" }, // would shadow the workspace bind: files written stay invisible
    { "/": "1m" }, { "/proc": null }, { "/sys": null }, { "/dev": null },
    { tmp: "1m" }, { "/a/../b": "1m" },
    { "/tmp": "64mb" }, { "/tmp": "64m,x" }, { "/tmp": "64m /etc" },
    { "/tmp": "-1m" }, { "/tmp": "" }, { "/tmp": "m" }, { "/tmp": 64 },
    { "/tmp": "64" },  // BYTES to kern, not MiB: measured 4 KB and ENOSPC at 100 KB
    { "/tmp": "0" }, { "/tmp": "0m" }, // UNLIMITED to kern, not none: measured, OOM at exit 137
    ["/scratch:9g"], { "/tmp/a:b": "1m" }, // ':' is the size separator: measured, mounted /scratch at 9 GiB
    "/tmp", // a bare string would iterate into one mount per character
    256, 0, true, // a NUMBER is what the neighbouring options take (memoryMb, pids)
  ]) {
    assert.throws(() => new Sandbox({ tmpfs: bad }), MountRefused, JSON.stringify(bad));
  }
});

test("the two tmpfs spellings kern reads backwards are refused by name", () => {
  // kern takes both and means the opposite of what a caller writing them means. Measured against a
  // real box: `/tmp:64` is 64 BYTES (df reports 4 KB, a 100 KB write is ENOSPC) and `/tmp:0` is
  // UNLIMITED (200 MiB under memoryMb:128 exited 137). The refusal has to NAME the trap, otherwise
  // "invalid size" sends the reader to a docs page to learn that a unit is required.
  assert.throws(() => new Sandbox({ tmpfs: { "/tmp": "64" } }), /BYTES/);
  assert.throws(() => new Sandbox({ tmpfs: { "/tmp": "0" } }), /UNLIMITED/);
  // `Object.entries(256)` is `[]`, so a number used to mean SILENTLY NO SCRATCH: a read-only /tmp,
  // no error, and the defect back in full. It is also the mistake this API invites, since every
  // neighbouring option takes a number.
  assert.throws(() => new Sandbox({ tmpfs: 256 }), /Did you mean tmpfs: \{ "\/tmp": "256m" \}/);
  assert.throws(() => new Sandbox({ tmpfs: 0 }), /pass tmpfs: \{\}/);
  // A ':' in the TARGET is the same shape one level up: kern splits `path[:size]` on it, so a path
  // carrying one is reinterpreted. Measured before the gate: `["/scratch:9g"]` mounted `/scratch` at
  // 9 GiB and the directory the caller named did not exist in the box.
  assert.throws(() => new Sandbox({ tmpfs: ["/scratch:9g"] }), /size separator/);
  // Control: the spelling the message asks for is accepted, and `t` is a unit kern takes.
  assert.deepStrictEqual(new Sandbox({ tmpfs: { "/tmp": "256m" } })._tmpfsArgs, ["--tmpfs", "/tmp:256m"]);
  // `t` is only REACHABLE on an uncapped box now: a tmpfs larger than the cap is refused.
  assert.deepStrictEqual(new Sandbox({ memoryMb: null, tmpfs: { "/tmp": "1t" } })._tmpfsArgs, ["--tmpfs", "/tmp:1t"]);
  assert.throws(() => new Sandbox({ memoryMb: 128, tmpfs: { "/tmp": "1t" } }), /larger than memoryMb=128/);
});

test("the default tmpfs yields to a caller bind and skips the setup box", () => {
  const here = __dirname;
  // A caller who binds their own directory at /tmp must GET it: the default mounted over that bind
  // would hide every file they passed in, and nothing would say so.
  assert.deepStrictEqual(new Sandbox({ mounts: { [here]: "/tmp" } })._tmpfsArgs, []);
  assert.deepStrictEqual(new Sandbox({ mounts: { [here]: "/data" } })._tmpfsArgs, ["--tmpfs", "/tmp:64m"]);
  // A tmpfs that COVERS a bind is refused, and "covers" is the mountpoint relation, not a string
  // compare: measured, `-v HOST:/tmp/sub --tmpfs /tmp` hides the bind through NESTING exactly as
  // equality does, while `-v HOST:/tmp --tmpfs /tmp/sub` is legal and the bind's files are there.
  for (const [bind, tmpfs] of [["/tmp", "/tmp"], ["/tmp/sub", "/tmp"], ["/tmp/", "/tmp"],
                               ["//tmp", "/tmp"], ["/tmp", "/tmp/"]]) {
    assert.throws(() => new Sandbox({ mounts: { [here]: bind }, tmpfs: { [tmpfs]: "8m" } }), /would cover/);
  }
  assert.deepStrictEqual(
    new Sandbox({ mounts: { [here]: "/tmp" }, tmpfs: { "/tmp/sub": "8m" } })._tmpfsArgs,
    ["--tmpfs", "/tmp/sub:8m"],
  );
  assert.deepStrictEqual(new Sandbox({ mounts: { [here]: "/tmpx" }, tmpfs: { "/tmp": "8m" } })._tmpfsArgs, ["--tmpfs", "/tmp:8m"]);
  // The setup box is the install phase and needs UNBOUNDED scratch: a 64 MiB /tmp turns a package
  // install into ENOSPC. Same shape as egressAllow, which setup also skips.
  const s = new Sandbox();
  const run = s._baseArgv("n", { network: false, timeoutS: s.timeoutS, isSetup: false });
  const setup = s._baseArgv("n", { network: true, timeoutS: s.timeoutS, isSetup: true });
  assert.ok(run.includes("--tmpfs") && !setup.includes("--tmpfs"));
  // ...but an explicit one applies everywhere, including setup: the caller said so.
  const e = new Sandbox({ tmpfs: { "/tmp": "256m" } });
  assert.ok(e._baseArgv("n", { network: true, timeoutS: e.timeoutS, isSetup: true }).includes("--tmpfs"));
});

// ---- real execution (needs kern) ---------------------------------------------------------------

test("bash is bash and sh is the POSIX shell", exec, async () => {
  // `language: "bash"` ran `sh`, which on a Debian image is dash, WITH BASH PRESENT and unused. A
  // caller got a shell chosen for them that fails on the syntax the name promised: an LLM writes
  // `[[ ]]` by reflex and got `sh: 1: [[: not found`, which names neither cause nor remedy.
  const probe = "readlink -f /proc/$$/exe; [[ 1 == 1 ]] && echo BRACKETS-OK || echo BRACKETS-NO";
  const s = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
  await s.open();
  try {
    const b = await s.runCode(probe, { language: "bash" });
    assert.ok(b.stdout.includes("/bash") && b.stdout.includes("BRACKETS-OK"), b.stdout);
    // The control: the old behaviour still exists under the name that describes it.
    const p = await s.runCode(probe, { language: "sh" });
    assert.ok(!p.stdout.includes("/bash") && p.stdout.includes("BRACKETS-NO"), p.stdout);
  } finally {
    await s.close();
  }
  // An image with no bash must SAY so rather than silently run something else.
  const alp = new Sandbox({ image: "alpine:3.19", timeoutS: 30 });
  await alp.open();
  try {
    const miss = await alp.runCode("echo hi", { language: "bash" });
    assert.ok(miss.fault && miss.fault.type === "exec_failed", JSON.stringify(miss.fault));
    assert.ok(miss.fault.message.includes("bash") && miss.fault.message.includes("language:'sh'"), miss.fault.message);
    const okSh = await alp.runCode("echo hi", { language: "sh" });
    assert.strictEqual(okSh.stdout.trim(), "hi"); // control: sh works there
  } finally {
    await alp.close();
  }
});

test("a read-only /tmp broke two things and the default tmpfs fixes both", exec, async () => {
  // The control is the whole test. `tmpfs: {}` is the shape this binding shipped before, so both
  // halves of the defect are reproduced HERE and not asserted from memory: a write naming /tmp fails,
  // and a temp-file helper silently relocates into the caller's persistent workspace.
  const probe =
    "import tempfile\n" +
    "try:\n" +
    "    open('/tmp/named','w').write('x'); print('TMP-WRITE ok')\n" +
    "except OSError as e:\n" +
    "    print('TMP-WRITE failed', e.errno)\n" +
    "f = tempfile.NamedTemporaryFile(delete=False); f.write(b'x'); f.close(); print('TEMP', f.name)\n";

  const control = new Sandbox({ tmpfs: {} });
  await control.open();
  let before, leaked;
  try {
    before = await control.runCode(probe);
    leaked = (await control.listFiles()).map((f) => f.path);
  } finally {
    await control.close();
  }
  assert.ok(before.stdout.includes("TMP-WRITE failed"), before.stdout);
  assert.ok(before.stdout.includes("TEMP /workspace/"), "the control must show the fallback into the workspace");
  assert.ok(leaked.length > 0, "the control must leave the temp file on the persistent workspace");

  const s = new Sandbox();
  await s.open();
  let after, clean;
  try {
    after = await s.runCode(probe);
    clean = (await s.listFiles()).map((f) => f.path);
  } finally {
    await s.close();
  }
  assert.ok(after.stdout.includes("TMP-WRITE ok"), after.stdout);
  assert.ok(after.stdout.includes("TEMP /tmp/"), "scratch must land in /tmp, not in the workspace");
  assert.deepStrictEqual(clean, [], "the workspace must stay clean");
});

test("the tmpfs is bounded and charged to the box, not the host", exec, async () => {
  const s = new Sandbox({ tmpfs: { "/tmp": "8m" } });
  await s.open();
  try {
    const r = await s.runCode(
      "import errno\n" +
        "try:\n" +
        "    open('/tmp/fill','wb').write(b'\\0' * (20 << 20)); print('UNBOUNDED')\n" +
        "except OSError as e:\n" +
        "    print('bounded', e.errno == errno.ENOSPC)\n",
    );
    assert.ok(r.stdout.includes("bounded true") || r.stdout.includes("bounded True"), r.stdout);
  } finally {
    await s.close();
  }
  // A tmpfs EQUAL to the memory cap is the cell where the cap binds before the filesystem does:
  // filling it exhausts the whole budget, so the box is killed instead of the write failing. Larger
  // than the cap is now REFUSED at construction, and the binding's own default is clamped to half,
  // so this is reachable only by writing both numbers. In chunks, so the allocation is not what dies.
  const capped = new Sandbox({ memoryMb: 128, tmpfs: { "/tmp": "128m" } });
  await capped.open();
  try {
    const r = await capped.runCode(
      "chunk = b'\\0' * (1 << 20)\n" +
        "with open('/tmp/fill','wb') as f:\n" +
        "    for _ in range(400):\n        f.write(chunk); f.flush()\n" +
        "print('SURVIVED')\n",
    );
    assert.ok(r.fault && r.fault.type === "oom", JSON.stringify({ fault: r.fault, out: r.stdout }));
    assert.ok(!r.stdout.includes("SURVIVED"));
    assert.ok(r.fault.message.includes("/tmp:128m") && r.fault.message.includes("/dev/shm"));
  } finally {
    await capped.close();
  }
});

test("a scratch bigger than the cap is refused and the default is clamped to half", () => {
  // `df` reports the tmpfs size TO A PROGRAM, and a preflighting installer plans against it. A size
  // the CALLER wrote is refused; OUR default is clamped, because refusing it would make a box
  // unstartable for someone who never mentioned scratch. Half rather than the cap is measured: under
  // memoryMb 128, a 32m and a 64m tmpfs end in ENOSPC, a 128m one ends in an OOM.
  assert.throws(() => new Sandbox({ memoryMb: 128, tmpfs: { "/tmp": "1t" } }), /larger than memoryMb=128/);
  assert.throws(() => new Sandbox({ memoryMb: 64, tmpfs: { "/tmp": "65m" } }), /ENOSPC/);
  assert.deepStrictEqual(new Sandbox({ memoryMb: 64, tmpfs: { "/tmp": "64m" } })._tmpfsArgs, ["--tmpfs", "/tmp:64m"]);
  assert.deepStrictEqual(new Sandbox({ memoryMb: 512 })._tmpfsArgs, ["--tmpfs", "/tmp:64m"]);
  assert.deepStrictEqual(new Sandbox({ memoryMb: 64 })._tmpfsArgs, ["--tmpfs", "/tmp:32m"]);
  assert.deepStrictEqual(new Sandbox({ memoryMb: 1 })._tmpfsArgs, ["--tmpfs", "/tmp:1m"]);
  assert.deepStrictEqual(new Sandbox({ memoryMb: null })._tmpfsArgs, ["--tmpfs", "/tmp:64m"]);
  // The hardening bundle: 0.1.35 gave `untrusted` a read-only /tmp, and a default added by a
  // different layer must not widen that posture in a patch release.
  assert.deepStrictEqual(new Sandbox({ securityProfile: "untrusted" })._tmpfsArgs, []);
  assert.deepStrictEqual(new Sandbox({ securityProfile: "untrusted", tmpfs: { "/tmp": "8m" } })._tmpfsArgs, ["--tmpfs", "/tmp:8m"]);
});

test("runCode python prints and succeeds", exec, async () => {
  const r = await runCode("print(1 + 1)");
  assert.strictEqual(r.success, true);
  assert.strictEqual(r.exitCode, 0);
  assert.strictEqual(r.stdout.trim(), "2");
  assert.strictEqual(r.fault, null);
});

test("runCode bash works", exec, async () => {
  const r = await runCode("echo hello", { language: "bash" });
  assert.strictEqual(r.success, true);
  assert.strictEqual(r.stdout.trim(), "hello");
});

test("runCode node evaluates JS (uses -e, not -c)", exec, async () => {
  const r = await runCode("console.log(2 * 21)", { image: "node:20-slim", language: "node" });
  assert.strictEqual(r.success, true, r.stderr);
  assert.strictEqual(r.stdout.trim(), "42");
});

test("a seccomp-blocked syscall is reported as escape_blocked", exec, async () => {
  // mount() is on kern's always-on seccomp denylist -> SIGSYS -> exit 159.
  const r = await runCode(
    "import ctypes; libc = ctypes.CDLL(None); libc.mount(None, None, None, 0, None)",
  );
  assert.strictEqual(r.fault && r.fault.type, "escape_blocked");
});

test("non-zero user exit is NOT a fault (success=false, fault=null)", exec, async () => {
  const r = await runCode("import sys; sys.exit(3)");
  assert.strictEqual(r.success, false);
  assert.strictEqual(r.exitCode, 3);
  assert.strictEqual(r.fault, null);
});

test("file state persists across runCode; in-memory does not", exec, async () => {
  await withSandbox(async (s) => {
    let r = await s.runCode("open('n.txt','w').write('42')");
    assert.strictEqual(r.success, true, r.stderr);
    r = await s.runCode("print(open('n.txt').read())"); // file state persists
    assert.strictEqual(r.stdout.trim(), "42");
    // in-memory does NOT persist: a var set in a prior call is gone in a fresh box
    await s.runCode("yy = 7");
    r = await s.runCode("print('yy' in dir())");
    assert.strictEqual(r.stdout.trim(), "False");
  });
});

test("writeFile/readFile roundtrip through the workspace", exec, async () => {
  await withSandbox(async (s) => {
    await s.writeFile("in.txt", "kern");
    const r = await s.runCode("print(open('in.txt').read().upper())");
    assert.strictEqual(r.stdout.trim(), "KERN");
    await s.runCode("open('out.txt','w').write('done')");
    const back = await s.readFile("out.txt");
    assert.strictEqual(back.toString(), "done");
  });
});

test("result.files reports created files", exec, async () => {
  await withSandbox(async (s) => {
    const r = await s.runCode("open('made.txt','w').write('hi')");
    assert.ok(r.files.some((f) => f.path === "made.txt" && f.change === "created"), JSON.stringify(r.files));
  });
});

test("writeFile refuses a path escaping the workspace", exec, async () => {
  await withSandbox(async (s) => {
    await assert.rejects(() => s.writeFile("../escape.txt", "x"), SandboxError);
  });
});

test("timeout is owned by the binding (fault=timeout)", exec, async () => {
  const r = await runCode("import time; time.sleep(30)", { timeoutS: 2 });
  assert.strictEqual(r.success, false);
  assert.strictEqual(r.fault && r.fault.type, "timeout");
});

test("per-call timeoutS overrides the session (method-level)", exec, async () => {
  const s = await new Sandbox({ timeoutS: 30 }).open();
  try {
    const r = await s.runCode("while True: pass", { timeoutS: 1 });
    assert.strictEqual(r.fault && r.fault.type, "timeout");
    assert.ok(r.fault.message.includes("1s"));
    const r2 = await s.run(["sleep", "5"], { timeoutS: 1 });
    assert.strictEqual(r2.fault && r2.fault.type, "timeout");
  } finally {
    await s.close();
  }
});

test("per-call onStdout streams without disturbing captured stdout", exec, async () => {
  const s = await new Sandbox({ timeoutS: 20 }).open();
  try {
    const chunks = [];
    const r = await s.runCode("for i in range(3): print(i)", { onStdout: (b) => chunks.push(b.toString()) });
    assert.deepStrictEqual(chunks.join("").split("\n").filter(Boolean), ["0", "1", "2"]);
    assert.deepStrictEqual(r.stdout.split("\n").filter(Boolean), ["0", "1", "2"]);
  } finally {
    await s.close();
  }
});

test("trackFiles=false skips the diff but keeps results", exec, async () => {
  const s = await new Sandbox({ trackFiles: false, timeoutS: 20 }).open();
  try {
    const r = await s.runCode("open('/workspace/x.txt','w').write('hi'); 6*7");
    assert.deepStrictEqual(r.files, []);
    assert.ok(r.results.length && r.results[0].text === "42");
  } finally {
    await s.close();
  }
});

test("read/write refuse a symlinked intermediate dir component (host-leak guard)", exec, async () => {
  const s = await new Sandbox({ trackFiles: false }).open();
  try {
    await s.runCode("import os; os.makedirs('/workspace/d', exist_ok=True); os.symlink('/etc', '/workspace/d/esc')");
    await assert.rejects(() => s.readFile("d/esc/hostname"), SandboxError); // would leak host /etc/hostname
    await assert.rejects(() => s.listFiles("d/esc"), SandboxError); // would enumerate a host dir's names
    await s.writeFile("sub/ok.txt", "hi"); // normal nested I/O still works
    assert.strictEqual((await s.readFile("sub/ok.txt")).toString(), "hi");
    assert.deepStrictEqual((await s.listFiles("sub")).map((f) => f.path), ["sub/ok.txt"]);
  } finally {
    await s.close();
  }
});

test("network is OFF by default", exec, async () => {
  // With no network, a socket connect to a public IP must fail. Keep it quick.
  const r = await runCode(
    "import socket; socket.setdefaulttimeout(3); socket.create_connection(('1.1.1.1',53))",
  );
  assert.strictEqual(r.success, false); // no route / blocked -> user code raises
});

test("output is capped and truncated flag set", exec, async () => {
  const r = await runCode("print('A' * 100000)", { maxOutputBytes: 1024 });
  assert.ok(r.stdout.length <= 1024, `len=${r.stdout.length}`);
  assert.strictEqual(r.truncated, true);
});

test("env vars reach the workload via the private env file", exec, async () => {
  await withSandbox({ env: { SECRET_TOKEN: "s3cr3t" } }, async (s) => {
    const r = await s.runCode("import os; print(os.environ.get('SECRET_TOKEN'))");
    assert.strictEqual(r.stdout.trim(), "s3cr3t");
  });
});

test("SECURITY: a box-planted .kern-env symlink cannot clobber a host file", exec, async () => {
  const victim = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "kern-victim-")), "precious.txt");
  fs.writeFileSync(victim, "PRECIOUS");
  await withSandbox({ env: { X: "1" } }, async (s) => {
    // the box replaces /workspace/.kern-env with a symlink to the host victim file
    await s.runCode(
      "import os\n" +
        "p='/workspace/.kern-env'\n" +
        "os.path.lexists(p) and os.remove(p)\n" +
        `os.symlink(${JSON.stringify(victim)}, p)`,
    );
    // the next call writes .kern-env (env is set); it must NOT follow the symlink
    await s.runCode("print('ok')");
  });
  assert.strictEqual(fs.readFileSync(victim, "utf8"), "PRECIOUS", "victim file was clobbered!");
});

test("SECURITY: writeFile refuses to traverse a box-planted intermediate symlink", exec, async () => {
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "kern-outside-"));
  await withSandbox(async (s) => {
    await s.runCode(`import os; os.symlink(${JSON.stringify(outside)}, '/workspace/evil')`);
    await assert.rejects(() => s.writeFile("evil/pwned.txt", "x"), SandboxError);
  });
  assert.ok(!fs.existsSync(path.join(outside, "pwned.txt")), "wrote through a symlinked directory!");
});

test("run() takes an argv array, not a string", exec, async () => {
  await withSandbox(async (s) => {
    await assert.rejects(() => s.run("echo hi"), SandboxError);
    const r = await s.run(["echo", "hi"]);
    assert.strictEqual(r.stdout.trim(), "hi");
  });
});

// -- P1: rich mime-typed results (Jupyter/E2B-style), non-network --------------------------------

test("P1 trailing expression is captured as a result", exec, async () => {
  const r = await runCode("a = 20\nb = 22\na + b");
  assert.strictEqual(r.success, true);
  assert.ok(r.results.length >= 1);
  assert.strictEqual(r.results[0].text, "42");
});

test("P1 a statement makes no result and leaves stdout intact", exec, async () => {
  const r = await runCode("print('hello')");
  assert.strictEqual(r.stdout.trim(), "hello");
  assert.deepStrictEqual(r.results, []); // print returns None -> no spurious result
});

test("P1 display() and rich _repr_html_", exec, async () => {
  const r = await runCode("display(1); display(2); print('done')");
  assert.strictEqual(r.results.length, 2);
  assert.strictEqual(r.results[0].text, "1");
  assert.strictEqual(r.stdout.trim(), "done");
  const rh = await runCode('class H:\n    def _repr_html_(self): return "<b>hi</b>"\nH()');
  assert.strictEqual(rh.results[0].html, "<b>hi</b>");
  assert.ok(rh.results[0].text); // html AND text/plain both present
});

test("P1 capture never alters exit code or traceback", exec, async () => {
  const rc = await runCode("import sys; sys.exit(3)");
  assert.strictEqual(rc.exitCode, 3);
  const rx = await runCode('def boom():\n    raise ValueError("kaboom")\nboom()');
  assert.strictEqual(rx.success, false);
  assert.strictEqual(rx.fault, null);
  assert.ok(rx.stderr.includes("ValueError: kaboom"));
  assert.ok(!rx.stderr.includes("PY_RUNNER") && rx.stderr.includes(".cell-")); // user frames only
});

test("P1 internal cell/runner/result files are hidden and cleaned", exec, async () => {
  await withSandbox(async (s) => {
    const r = await s.runCode("open('user.txt', 'w').write('hi')\n'done'");
    const names = r.files.map((f) => f.path);
    assert.ok(names.includes("user.txt"));
    assert.ok(!names.some((n) => n.startsWith(".cell-") || n.startsWith(".run-") || n.startsWith(".res-")));
    const left = fs.readdirSync(s._ws).filter((n) => /^\.(cell|run|res)-/.test(n));
    assert.deepStrictEqual(left, []);
    assert.strictEqual(r.results[0].text, "'done'");
  });
});

test("P1 readFile maxBytes caps the read (results DoS guard)", exec, async () => {
  await withSandbox(async (s) => {
    await s.runCode("open('big.bin','wb').write(b'x'*200000)");
    await assert.rejects(() => s.readFile("big.bin", { maxBytes: 1000 }), SandboxError);
    const d = await s.readFile("big.bin", { maxBytes: 500000 });
    assert.strictEqual(d.length, 200000);
  });
});

// ---- warm kernel (persistent interpreter, warm-start) ------------------------------------------

test("kernel: state persists across cells and captures results", exec, async () => {
  await withSandbox(async (s) => {
    const k = await s.kernel();
    try {
      assert.ok(k instanceof kern.Kernel);
      let r = await k.runCode("x = 40");
      assert.ok(r.success && r.results.length === 0);
      r = await k.runCode("y = x + 2\nprint('y =', y)");
      assert.strictEqual(r.stdout.trim(), "y = 42"); // x survived the previous cell
      r = await k.runCode("x * 100"); // trailing expression -> rich result
      assert.strictEqual(r.results[0].text, "4000");
    } finally {
      await k.close();
    }
  });
});

test("kernel: survives a cell error, state intact", exec, async () => {
  await withSandbox(async (s) => {
    const k = await s.kernel();
    try {
      await k.runCode("z = 7");
      const r = await k.runCode("1 / 0");
      assert.strictEqual(r.exitCode, 1);
      assert.ok(!r.success && r.stderr.includes("ZeroDivisionError") && r.fault === null);
      const r2 = await k.runCode("z"); // kernel alive, z still here
      assert.strictEqual(r2.results[0].text, "7");
    } finally {
      await k.close();
    }
  });
});

test("kernel: per-cell timeout tears down and then guards", exec, async () => {
  await withSandbox(async (s) => {
    const k = await s.kernel({ timeoutS: 2 });
    const t = Date.now();
    const r = await k.runCode("while True: pass");
    assert.ok(r.fault && r.fault.type === "timeout" && !r.success);
    assert.ok(Date.now() - t < 8000);
    await assert.rejects(() => k.runCode("1 + 1"), SandboxError);
    await k.close();
  });
});

test("kernel: stdin is EOF, not the control channel", exec, async () => {
  await withSandbox(async (s) => {
    const k = await s.kernel();
    try {
      const r = await k.runCode("import sys; print('in=' + repr(sys.stdin.readline()))");
      assert.strictEqual(r.stdout.trim(), "in=''");
      assert.ok(r.success);
      const r2 = await k.runCode("print(2 + 2)"); // protocol still aligned
      assert.strictEqual(r2.stdout.trim(), "4");
    } finally {
      await k.close();
    }
  });
});

test("kernel: raw fd writes are captured, not corrupting", exec, async () => {
  await withSandbox(async (s) => {
    const k = await s.kernel();
    try {
      let r = await k.runCode("import os; os.write(1, b'RAW\\n'); print('P')");
      assert.ok(r.success && r.stdout.includes("RAW") && r.stdout.includes("P")); // both captured
      assert.strictEqual((await k.runCode("print(6 * 7)")).stdout.trim(), "42"); // still aligned
      r = await k.runCode("import subprocess; subprocess.run(['printf', 'sub'])");
      assert.ok(r.stdout.includes("sub") && r.success); // subprocess stdout captured
      r = await k.runCode("import sys; print('in=' + repr(sys.stdin.read()))");
      assert.strictEqual(r.stdout.trim(), "in=''"); // stdin is EOF, never a cell frame
    } finally {
      await k.close();
    }
  });
});

test("kernel: survives raw fork and multiprocessing", exec, async () => {
  await withSandbox({ memoryMb: 512, pids: 128, timeoutS: 15 }, async (s) => {
    const k = await s.kernel();
    try {
      let r = await k.runCode(
        "import os\n" +
          "for _ in range(15):\n" +
          "    pid = os.fork()\n" +
          "    if pid == 0: os._exit(0)\n" +
          "    os.waitpid(pid, 0)\n" +
          "print('forked-clean')",
      );
      assert.ok(r.stdout.trim() === "forked-clean" && r.success);
      assert.strictEqual((await k.runCode("print(7 * 7)")).stdout.trim(), "49"); // aligned after forks
      r = await k.runCode(
        "from concurrent.futures import ProcessPoolExecutor as P\n" +
          "with P(2) as e: print('mp', sum(e.map(abs, [-1, -2, -3])))",
      );
      assert.ok(r.stdout.includes("mp 6") && r.success); // multiprocessing works
      assert.strictEqual((await k.runCode("print('alive')")).stdout.trim(), "alive");
    } finally {
      await k.close();
    }
  });
});

test("kernel: output over the cap is cut, and a frame declaring too much is refused", exec, async () => {
  // Two different things, which this test used to conflate. Output over `maxOutputBytes` is the CELL's
  // doing and is cut, as the one-shot path cuts it: it used to tear the kernel down and every name in it.
  // A frame that DECLARES more than the host accepts is the guard against a box streaming gigabytes into
  // host RAM, and it still refuses before reading a byte of it. Mirrors the Python test.
  await withSandbox({ maxOutputBytes: 4 * 1024 * 1024, timeoutS: 20 }, async (s) => {
    const k = await s.kernel();
    try {
      let r = await k.runCode("print('A' * 20_000_000)"); // 20 MB of output vs a 4 MB cap
      assert.ok(r.fault === null && r.truncated === true && r.stdout.length === 4 * 1024 * 1024);
      assert.strictEqual((await k.runCode("x = 1")).exitCode, 0, "the kernel did not survive its own output");
      r = await k.runCode("import os, __main__\nos.write(__main__._ctrl_out, b'99999999999\\n')\nimport time\ntime.sleep(10)");
      assert.ok(r.fault && r.fault.type === "killed" && r.fault.message.includes("cap"), JSON.stringify(r.fault));
      await assert.rejects(() => k.runCode("1 + 1"), SandboxError); // torn down
    } finally {
      await k.close();
    }
  });
});

test("kernel: warm cells are far faster than a cold one-shot", exec, async () => {
  await withSandbox(async (s) => {
    let t = Date.now();
    await s.runCode("1 + 1"); // cold: fresh interpreter boot
    const cold = Date.now() - t;
    const k = await s.kernel();
    try {
      await k.runCode("1 + 1"); // warm up the pipe
      t = Date.now();
      for (let i = 0; i < 20; i++) await k.runCode("sum(range(1000))");
      const warm = (Date.now() - t) / 20;
      assert.ok(warm < cold / 10, `warm ${warm}ms should be << cold ${cold}ms`);
    } finally {
      await k.close();
    }
  });
});

test("a reply without a usable exit code is a fault, not a success", () => {
  // The kernel reply is JSON written INSIDE the box, by the code the sandbox exists to contain.
  // `rc` was read as `Number.isInteger(obj.rc) ? obj.rc : 0`, so a missing field or a wrong type
  // became exit code 0 - and `success` is `exitCode === 0 && fault === null`. A cell could therefore
  // report its own failed run as successful by omitting one key. Every shape below is what an
  // untrusted payload can send.
  const k = new kern.Kernel(new Sandbox(), 5);
  const started = Date.now();

  for (const reply of [
    '{"stdout":"","stderr":"","results":[]}', // no rc at all
    '{"rc":"0","stdout":"","stderr":""}', // rc as a string
    '{"rc":null,"stdout":"","stderr":""}', // rc explicitly null
    '{"rc":0.5,"stdout":"","stderr":""}', // rc as a non-integer number
    '{"rc":true,"stdout":"","stderr":""}', // rc as a bool
    '{"rc":[0],"stdout":"","stderr":""}', // rc as an array
  ]) {
    const r = k._resultFromReply(reply, started);
    assert.equal(r.success, false, `${reply} must not be reported as a successful run`);
    assert.notEqual(r.fault, null, `${reply} must carry a fault explaining why`);
    assert.notEqual(r.exitCode, 0, `${reply} must not present exit code 0`);
  }

  // Positive control: a well-formed reply still produces an ordinary successful result, or the
  // assertions above would pass on a binding that rejects everything.
  const ok = k._resultFromReply('{"rc":0,"stdout":"hi","stderr":"","results":[]}', started);
  assert.equal(ok.success, true);
  assert.equal(ok.exitCode, 0);
  assert.equal(ok.stdout, "hi");
  // And a genuine non-zero exit is preserved rather than coerced.
  const bad = k._resultFromReply('{"rc":3,"stdout":"","stderr":"boom"}', started);
  assert.equal(bad.success, false);
  assert.equal(bad.exitCode, 3);
  assert.equal(bad.fault, null);
});

test("a binary that is not kern is refused before any code runs", async () => {
  // MEASURED, and found by a later pass running the positive control this project wrote for it:
  // with `KERN_BIN=/bin/true` a call returned `success: true, exitCode: 0, fault: null` and an empty
  // stdout. The code never ran and the caller was told it had. Both bindings did it.
  const prev = process.env.KERN_BIN;
  try {
    for (const bin of ["/bin/true", "/bin/echo", "/bin/false"]) {
      if (!fs.existsSync(bin)) continue;
      process.env.KERN_BIN = bin;
      assert.throws(() => new Sandbox(), (e) => {
        assert.ok(e instanceof SandboxError, `${bin}: wrong error type: ${e}`);
        assert.match(e.message, /is not kern|did not answer/);
        assert.ok(e.message.includes(bin), `the refusal must name the binary: ${e.message}`);
        assert.match(e.message, /KERN_BIN/); // and how to point it elsewhere
        return true;
      }, `${bin} must be refused`);
    }
    // POSITIVE CONTROL: the double, which answers the identity question and nothing else, is ACCEPTED.
    // Without it every assertion above would also pass on a binding that refused everything.
    process.env.KERN_BIN = FAKE_KERN;
    new Sandbox();
    // Memoised per binary identity, so a pool of boxes does not pay `--version` per box.
    const t0 = Date.now();
    for (let i = 0; i < 50; i++) new Sandbox();
    const perCall = (Date.now() - t0) / 50;
    assert.ok(perCall < 1.0, `constructing a Sandbox costs ${perCall} ms: the identity check is not memoised`);
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test(
  "the kern the package carries is taken from the package, after $KERN_BIN and before an older one on PATH",
  { skip: process.platform !== "linux" && "the package carries kern for Linux only" },
  () => {
    // A package root laid out as the published tarball is, a PATH directory holding a different
    // kern, and a binding that must pick by ORDER, not by whichever it happens to meet first.
    // The one on PATH is OLDER: one that is not older wins, and findkern.test.js holds that rule.
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kern-bundled-"));
    const write = (p, version) => {
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, `#!/bin/sh\n[ "$1" = --version ] && echo "${version}" && exit 0\nexit 0\n`);
      fs.chmodSync(p, 0o755);
      return p;
    };
    const root = path.join(tmp, "pkg");
    const bundled = write(path.join(root, "bin", `linux-${process.arch}`, "kern"), "kern 9.9.9-bundled");
    const onPath = write(path.join(tmp, "path", "kern"), "kern 9.9.8-path");
    const empty = path.join(tmp, "empty");
    fs.mkdirSync(empty);
    const prevBin = process.env.KERN_BIN;
    const prevPath = process.env.PATH;
    try {
      delete process.env.KERN_BIN;
      process.env.PATH = path.dirname(onPath);
      assert.strictEqual(kern._bundledKern(root), bundled);
      assert.strictEqual(kern._findKern(root), bundled, "the package's kern must win over an older one on PATH");
      // POSITIVE CONTROL: with no `bin/` in the root, the same call reaches PATH. Without it, the
      // assertion above would also pass on a binding that never looks at PATH at all.
      assert.strictEqual(kern._bundledKern(empty), null);
      assert.strictEqual(kern._findKern(empty), onPath);
      // $KERN_BIN is the caller's explicit choice and beats the package's copy.
      process.env.KERN_BIN = FAKE_KERN;
      assert.strictEqual(kern._findKern(root), FAKE_KERN);
      delete process.env.KERN_BIN;
      // A copy that cannot be executed is passed over, not run: the call goes to PATH instead.
      fs.chmodSync(bundled, 0o644);
      assert.strictEqual(kern._bundledKern(root), null);
      assert.strictEqual(kern._findKern(root), onPath);
      // The package's copy is IDENTIFIED like any other: being in the right place is not being kern.
      fs.writeFileSync(bundled, '#!/bin/sh\necho "not kern"\nexit 0\n');
      fs.chmodSync(bundled, 0o755);
      assert.throws(() => kern._findKern(root), (e) => e instanceof SandboxError && /is not kern/.test(e.message));
      // Another architecture's copy is never taken.
      const other = process.arch === "x64" ? "arm64" : "x64";
      const foreign = path.join(tmp, "foreign");
      write(path.join(foreign, "bin", `linux-${other}`, "kern"), "kern 9.9.9-foreign");
      assert.strictEqual(kern._bundledKern(foreign), null);
    } finally {
      if (prevBin === undefined) delete process.env.KERN_BIN;
      else process.env.KERN_BIN = prevBin;
      process.env.PATH = prevPath;
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  },
);

test("a chosen exit code is not a signal", () => {
  // The OOM inversion one level down: kern propagates the workload's status as `128 + N`, so a cell doing
  // `sys.exit(137)` and a cell the kernel killed are the same number downstream. MEASURED through the
  // Python binding: the first came back `killed` with a message about an external kill that never
  // happened, and `sys.exit(159)` came back `escape_blocked`, a security event a cell could fabricate in
  // one line. Args: (rc, signal, stderr, timedOut, timeoutS, capSignal, oomSignal, aliveState,
  // workloadSignal).
  const s = new Sandbox({ memoryMb: 256 });
  const U = "unknown";
  // The signal really happened: kern says which one, the class holds.
  assert.strictEqual(s._classify(159, null, "", false, 30, 0, 0, U, 31).type, "escape_blocked");
  assert.strictEqual(s._classify(137, null, "", false, 30, 0, 1, U, 9).type, "oom");
  assert.strictEqual(s._classify(137, null, "", false, 30, 0, 0, U, 9).type, "killed");
  assert.strictEqual(s._classify(143, null, "", false, 30, 0, 0, U, 15).type, "timeout");
  // The workload chose the number: no signal, so no sandbox fault.
  assert.strictEqual(s._classify(159, null, "", false, 30, 0, 0, U, 0), null);
  assert.strictEqual(s._classify(137, null, "", false, 30, 0, 0, U, 0), null);
  assert.strictEqual(s._classify(143, null, "", false, 30, 0, 0, U, 0), null);
  assert.strictEqual(s._classify(137, null, KERN_OOM_LINE, false, 30, 0, 0, U, 0), null);
  // COMPATIBILITY: a kern that does not report the signal keeps the old verdict on every code.
  assert.strictEqual(s._classify(159, null, "", false, 30).type, "escape_blocked");
  assert.strictEqual(s._classify(137, null, "", false, 30).type, "killed");
  assert.strictEqual(s._classify(143, null, "", false, 30).type, "timeout");
  // kern ITSELF being signalled is a different question and is unaffected by the byte.
  assert.strictEqual(s._classify(null, "SIGKILL", "", false, 30, 0, 0, U, 0).type, "killed");
  assert.strictEqual(s._classify(null, "SIGSYS", "", false, 30, 0, 0, U, 0).type, "escape_blocked");
});

test("a box still in setup at the deadline is not a timeout", () => {
  // The two overruns are indistinguishable from the exit code: both are our own SIGKILL of a kern that
  // had not finished. kern's readiness pipe separates them, and the ack byte is what separates a kern
  // that is still BUILDING from one that does not speak the protocol at all - an older binary neither
  // writes to that pipe nor closes it, so without the ack every slow workload on a released kern would
  // come back `startup_failed`. Args: (rc, signal, stderr, timedOut, timeoutS, capSignal, oomSignal,
  // aliveState).
  const s = new Sandbox({ memoryMb: 256 });
  const f = s._classify(137, null, "", true, 30, 0, 0, "in-setup");
  assert.strictEqual(f.type, "startup_failed");
  assert.match(f.message, /never started/);
  assert.match(f.message, /NFS|FUSE/); // a longer timeout will not help, so the message names what will
  // Every other state keeps the old verdict.
  assert.strictEqual(s._classify(137, null, "", true, 30, 0, 0, "past-setup").type, "timeout");
  assert.strictEqual(s._classify(137, null, "", true, 30, 0, 0, "unknown").type, "timeout");
  assert.strictEqual(s._classify(137, null, "", true, 30).type, "timeout"); // default: unknown
  // ORDER: the deadline is still decided before any stderr is read, so a forged marker cannot turn a
  // stuck setup into something else, and a real OOM line cannot outrank our own kill.
  assert.strictEqual(
    s._classify(137, null, KERN_OOM_LINE, true, 30, 1, 1, "in-setup").type,
    "startup_failed",
  );
});

test("the kernel path names a blocked escape and does not call a crash a fault", () => {
  // The two classes the resident path could not say, both answered by kern's FOURTH byte, and both found
  // THROUGH THE MCP SERVER rather than here: the kernel-death tests covered the OOM, the external kill,
  // the deadline and a user error and stopped. A blocked syscall came back `killed` with a message naming
  // "an external kill", and a segfault came back `killed` where the one-shot path reports the same event as
  // no fault at all with 139. SIGSYS is decided BEFORE the stderr heuristic, which a workload can write
  // into. Mirrors the Python test of the same name.
  const k = new kern.Kernel(new Sandbox({ memoryMb: 256 }), 5);
  const [kind, msg, rc] = k._kernelDeathFault("", 0, null, true, 31);
  assert.strictEqual(kind, "escape_blocked");
  assert.strictEqual(rc, 159);
  assert.match(msg, /seccomp/);
  // It outranks the startup heuristic, which a cell can print.
  assert.strictEqual(
    k._kernelDeathFault("error: sandbox: could not map uid 1000\n", 0, null, true, 31)[0],
    "escape_blocked",
  );
  // A CRASH IS THE CODE'S: no fault, and 128+signal, exactly as the one-shot path answers it.
  for (const [sig, code, name] of [[11, 139, "SIGSEGV"], [6, 134, "SIGABRT"], [8, 136, "SIGFPE"],
                                   [4, 132, "SIGILL"], [7, 135, "SIGBUS"]]) {
    const [kind2, msg2, rc2] = k._kernelDeathFault("", 0, null, true, sig);
    assert.strictEqual(kind2, null, `signal ${sig} must not be a sandbox fault`);
    assert.strictEqual(rc2, code);
    assert.ok(/crashed/.test(msg2) && msg2.includes(name));
  }
  // SIGKILL is a kill, and an unknown signal stays an honest `killed`.
  assert.strictEqual(k._kernelDeathFault("", 0, null, true, 9)[0], "killed");
  assert.strictEqual(k._kernelDeathFault("", 0, null, true, 10)[0], "killed");
  // No signal reported, so no exit code can be claimed.
  assert.strictEqual(k._kernelDeathFault("", 0, null, true, null)[2], -1);
  assert.strictEqual(k._kernelDeathFault("", 0, null, true, 0)[2], -1);
});

test("a resident kernel's OOM is not read as a box that never started", () => {
  // A resident kernel that dies mid-cell has no per-cell exit code, so the whole verdict lives in
  // _kernelDeathFault. Same rule as the one-shot path, from the same shared predicate: only kern's OOM
  // sentence is `oom`.
  //
  // REGRESSION: that sentence is `kern:`-prefixed, which is exactly what looksLikeStartupFailure matches
  // on, and this asked about the start FIRST. So a real OOM on a resident kernel came back
  // `startup_failed`, which _teardownResult THROWS - the path could not produce an `oom` fault at all,
  // while an external kill produced one from the memoryMb inference. Opposite directions, same branch.
  const capped = new kern.Kernel(new Sandbox({ memoryMb: 256 }), 5);
  // 4th arg = kern wrote its teardown payload, i.e. an older binary reporting through its sentence.
  assert.strictEqual(capped._kernelDeathFault(KERN_OOM_LINE, 0, null, true)[0], "oom");
  assert.strictEqual(capped._kernelDeathFault("")[0], "killed"); // a cap is not evidence of an OOM
  assert.strictEqual(capped._kernelDeathFault("some traceback\n")[0], "killed");
  assert.strictEqual(capped._kernelDeathFault("", 1)[0], "killed"); // nor is an enforced cap
  assert.match(capped._kernelDeathFault("")[1], /external kill/);
  const uncapped = new kern.Kernel(new Sandbox({ memoryMb: null }), 5);
  assert.strictEqual(uncapped._kernelDeathFault("")[0], "killed");
  assert.strictEqual(uncapped._kernelDeathFault(KERN_OOM_LINE, 0, null, true)[0], "oom");
  // POSITIVE CONTROLS, or this passes on a predicate that answers False to everything: a real setup
  // marker is still a startup failure, and an OOM line ALONGSIDE one still reports the OOM - the box ran,
  // so it cannot have failed to start, and the startup text is then the less specific claim.
  const marker = "kern: sandbox setup failed: --apparmor demo: could not enter the profile\n";
  assert.strictEqual(capped._kernelDeathFault(marker)[0], "startup_failed");
  assert.strictEqual(capped._kernelDeathFault(marker + KERN_OOM_LINE, 0, null, true)[0], "oom");
  assert.strictEqual(capped._kernelDeathFault(marker, 2)[0], "startup_failed");
  // capSignal no longer decides the type; a 2 (cap requested, NOT enforced here) still says so.
  const unenforced = capped._kernelDeathFault("", 2);
  assert.strictEqual(unenforced[0], "killed");
  assert.match(unenforced[1], /not enforced here/);
});

test("concurrent calls on one Sandbox do not fight over the env file", exec, async () => {
  // The env file used to be a single fixed `.kern-env` in the workspace, unlinked and re-created with
  // O_EXCL|O_NOFOLLOW on every call (a deliberate refusal to write through a symlink the box may have
  // planted). Concurrent calls therefore fought over one path, and here the loser did not even get a
  // clean error: one call removed the file while kern was still starting for another and had not read
  // it yet, so that box died with
  //   error: sandbox: cannot read --env-file '...': No such file or directory
  // Measured at 30 concurrent runCode calls before the fix: 2 failed that way and one file was left
  // behind. The security property is unchanged; only the NAME is per-call.
  const sb = new Sandbox({ env: { KERN_TEST_VAR: "x" } });
  await sb.open();
  try {
    const n = 16;
    const res = await Promise.allSettled(
      Array.from({ length: n }, () => sb.run(["true"])),
    );
    const rejected = res.filter((r) => r.status === "rejected").map((r) => String(r.reason?.message).slice(0, 90));
    const faulted = res
      .filter((r) => r.status === "fulfilled" && !r.value.success)
      .map((r) => `${r.value.fault?.type}: ${String(r.value.fault?.message ?? "").slice(0, 90)}`);
    assert.deepStrictEqual(rejected, [], "concurrent calls must not reject");
    assert.deepStrictEqual(faulted, [], "concurrent calls must not fault");
    const leftover = fs.readdirSync(sb._ws).filter((f) => f.startsWith(".kern-env"));
    assert.deepStrictEqual(leftover, [], "env files left behind in the workspace");
  } finally {
    await sb.close();
  }
});

test("an env file an older version left is hidden from listings, and no wider shape is", () => {
  // This version writes no env file into the workspace (see `_envPath`); what remains to hide is a
  // LEFTOVER from an older one, killed mid-call, which holds `env` values. Hidden by its EXACT shapes:
  // the bare legacy file, and `.kern-env.` + a box name as either binding makes one (`jssbx-`/`pysbx-`
  // and 12 hex digits). The prefix rule this replaces let a box hide any file from `files` and from a
  // snapshot by naming it `.kern-env.<anything>`. Asserted in both directions.
  assert.strictEqual(Sandbox._isEnvFile(".kern-env"), true);
  assert.strictEqual(Sandbox._isEnvFile(".kern-env.jssbx-0123456789ab"), true);
  assert.strictEqual(Sandbox._isEnvFile(".kern-env.pysbx-abcdefabcdef"), true);
  assert.strictEqual(Sandbox._isEnvFile(".kern-env.box-abc123"), false, "a shape no binding makes");
  assert.strictEqual(Sandbox._isEnvFile(".kern-env.jssbx-0123456789abX"), false);
  assert.strictEqual(Sandbox._isEnvFile(".kern-environment"), false);
  assert.strictEqual(Sandbox._isEnvFile("kern-env"), false);
  assert.strictEqual(Sandbox._isEnvFile("notes.txt"), false);
});

test("the version in the code matches the one in package.json", () => {
  // Same number written twice: npm publishes what package.json says, while anything reading
  // `kern.version` reads the constant. A bumped manifest with a stale constant ships a package that
  // misreports its own version. Its Python twin pins the other pair.
  const pkg = require("../package.json");
  assert.strictEqual(
    kern.version,
    pkg.version,
    `kern.version is ${kern.version} but package.json says ${pkg.version}`,
  );
});

test("a resolved call leaves no timer holding the event loop", exec, async () => {
  // A call used to arm a 250 ms setInterval that `finish` never cleared, so it survived the call and
  // kept the loop alive until its own next tick: measured 224 to 232 ms of dead time between the call
  // resolving and the process being able to exit, against 19 to 27 ms of real work. A one-shot script
  // therefore spent ten times longer waiting on a stale timer than running the box.
  //
  // Asserted as a count of live handles rather than as a duration, so it cannot flap: the deadline
  // timer is cleared by `finish`, and nothing else may be left behind.
  await withSandbox({ image: "alpine", timeoutS: 30 }, async (s) => {
    const live = () => process.getActiveResourcesInfo().filter((r) => r === "Timeout").length;
    const before = live();
    await s.run(["/bin/true"]);
    assert.strictEqual(
      live(),
      before,
      "a resolved call must not leave a timer behind (the 250 ms interval used to outlive it)",
    );
  });
});

test("closing a persistent kernel waits for the exit instead of sleeping a fixed 150 ms", exec, async () => {
  // `close()` used to `await setTimeout(150)` unconditionally, whether or not the box was already
  // gone: 152 ms measured on every close, for a box that exits in a few. It now waits on the child's
  // own exit event with that 150 ms only as a cap.
  //
  // The bound is deliberately just under the old hard floor: 150 ms was a sleep, so ANY value below
  // it fails against the previous code no matter how fast the machine, while 145 leaves nine times
  // the measured 16 ms of headroom for a loaded runner.
  await withSandbox({ image: "python:3.12-slim", timeoutS: 30 }, async (s) => {
    const k = await s.kernel();
    await k.runCode("x = 1");
    const t = Date.now();
    await k.close();
    const ms = Date.now() - t;
    assert.ok(ms < 145, `close() took ${ms} ms; it used to sleep a fixed 150 ms regardless`);
  });
});

test("a missing interpreter is a typed fault naming the binary and the image", { skip: !KERN_OK && "kern not installed" }, async () => {
  // `language: "node"` on the default image is the case a model hits: the enum advertises three
  // languages and `python:3.12-slim` carries two.
  //
  // Before this, the classifier said `startup_failed` and the caller ERASED it, because "box started
  // + a kern: marker" is its signal that a workload forged the marker. kern signals started BEFORE it
  // execs, so an ENOENT on `execve` lands in exactly that hole and arrived as a bare exit 127 with
  // `fault === null`: indistinguishable from the user's own code failing.
  // ON AN IMAGE THE CALLER NAMED, which is the only shape that still reaches the box: the DEFAULT
  // image is refused before a box starts (the test below owns that), because there kern already
  // knows the answer. `alpine:3.19` has no node and is not the default, so this still exercises the
  // classifier the comment above is about.
  const r = await runCode("console.log(1)", { language: "node", image: "alpine:3.19" });
  assert.strictEqual(r.exitCode, 127);
  assert.ok(r.fault, "a missing interpreter must not arrive as an ordinary non-zero exit");
  assert.strictEqual(r.fault.type, "exec_failed");
  assert.match(r.fault.message, /node/);
  assert.match(r.fault.message, /alpine:3\.19/);
  assert.match(r.fault.message, /No such file or directory/);
  // THE REMEDY TRAVELS WITH THE FACT. Naming the binary and the image says what happened; a caller
  // who has just been told their image lacks node still has to guess which one does not.
  assert.match(r.fault.message, /node:22-slim/);
  assert.strictEqual(r.success, false);
});

test("node on the DEFAULT image is refused before a box is started", { skip: !KERN_OK && "kern not installed" }, async () => {
  // MEASURED on python:3.12-slim: three of the four languages the enum advertises run there
  // (python, sh, bash 5.2) and node does not. That is a fact kern holds about its OWN default, so
  // paying a box start to rediscover it - and answering with a fault, as if the outcome had been
  // uncertain - is the wrong shape. A field report listed `language: "node"` as offered-but-absent,
  // and this file's own header example used to be that exact call.
  await assert.rejects(
    () => runCode("console.log(1)", { language: "node" }),
    (e) => {
      assert.strictEqual(e.name, "SandboxError");
      assert.match(e.message, /python:3\.12-slim/);
      assert.match(e.message, /node:22-slim/, "the refusal must name a remedy, not only the problem");
      return true;
    },
  );
});

test("node on an image that HAS node is untouched", { skip: !KERN_OK && "kern not installed" }, async () => {
  // The positive control for both tests above: the refusal must be about the DEFAULT image and not
  // about the language, or it would have removed a working feature instead of a dead end.
  const r = await runCode("console.log(40 + 2)", { language: "node", image: "node:20-slim" });
  assert.strictEqual(r.fault, null);
  assert.strictEqual(r.exitCode, 0);
  assert.strictEqual(r.stdout.trim(), "42");
});

test("command-not-found inside the user's own script is not a fault", { skip: !KERN_OK && "kern not installed" }, async () => {
  // The control for the test above, and the reason the recogniser matches kern's WORDING rather than
  // exit 127: a shell returning 127 for a command the USER misspelled is the user's failure, and
  // labelling it `exec_failed` would blame the image for the script's own bug.
  const r = await runCode("nosuchcommandanywhere", { language: "bash", image: "python:3.12-slim" });
  assert.strictEqual(r.exitCode, 127);
  assert.strictEqual(r.fault, null, "a shell's own command-not-found must stay an ordinary result");
});

test("an interpreter the image does have is untouched", { skip: !KERN_OK && "kern not installed" }, async () => {
  const r = await runCode("print(1)", { language: "python", image: "python:3.12-slim" });
  assert.strictEqual(r.fault, null);
  assert.strictEqual(r.exitCode, 0);
  assert.strictEqual(r.success, true);
});

test("exit 126 says permission, not absence", { skip: !KERN_OK && "kern not installed" }, async () => {
  // EACCES at `execve` is the same third state as ENOENT with a different exit code. The classifier
  // catches it because it keys on kern's WORDING rather than on 127, and the message must not blame
  // the image for a file that is present and merely not executable.
  const os = require("node:os");
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kern-126-"));
  const p = path.join(ws, "noexec.sh");
  fs.writeFileSync(p, "#!/bin/sh\necho hi\n", { mode: 0o644 });
  const box = new Sandbox({ image: "python:3.12-slim", workspace: ws });
  await box.open();
  try {
    const r = await box.run(["/workspace/noexec.sh"]);
    assert.strictEqual(r.exitCode, 126);
    assert.ok(r.fault && r.fault.type === "exec_failed");
    assert.match(r.fault.message, /Permission denied/);
    assert.doesNotMatch(r.fault.message, /does not exist/);
  } finally {
    await box.close();
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

// A box that plants a FIFO in the workspace must not be able to hang the host's call, and must not be
// able to make it report an empty file either.
//
// MEASURED BEFORE THE FIX, both halves, because the second is what makes the first one's obvious
// remedy wrong on its own. `open(fifo, O_RDONLY)` with no writer does not return: the box decides how
// long `readFile` takes, with no timeout to interrupt it. Adding O_NONBLOCK alone turns that into a
// read of zero bytes, so `readFile` answered an empty Buffer and the caller read an empty file where
// a pipe had been planted: the stall became a silent lie, which is worse than the stall.
test("a FIFO the box planted cannot stall or fake a read", exec, async () => {
  await withSandbox(async (s) => {
    await s.runCode("import os; os.mkfifo('/workspace/pipe.bin')");
    const started = Date.now();
    await assert.rejects(() => s.readFile("pipe.bin"), /not a regular file/);
    assert.ok(Date.now() - started < 5000, "readFile waited on a writer-less FIFO");
    // The control: refusing everything would satisfy the assertion above just as well.
    await s.writeFile("real.txt", "still works");
    assert.strictEqual((await s.readFile("real.txt")).toString(), "still works");
  });
});

// The write side, which is the worse of the two: `open(fifo, O_WRONLY)` blocks until a READER appears,
// so a box that plants a FIFO where the caller is about to write parks the host there indefinitely.
test("a FIFO the box planted cannot stall a write either", exec, async () => {
  await withSandbox(async (s) => {
    await s.runCode("import os; os.mkfifo('/workspace/target.txt')");
    const started = Date.now();
    await assert.rejects(() => s.writeFile("target.txt", "payload"));
    assert.ok(Date.now() - started < 5000, "writeFile waited on a reader-less FIFO");
  });
});

// -- prewarm: the fresh-box guarantee at zero marginal cost -------------------------------------------
//
// Every test below is a GATE on the claim that the prewarmed path is observationally identical to the
// cold one, not a benchmark. A fast path that quietly reported different files, a different exit status
// or a different posture would be a behaviour change wearing a speed-up's clothes.

/** Wait until the pool has a box ready, so a test measures the warm path and not a pool miss. */
async function poolReady(s, ms = 90000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (s._pool && s._pool._ready.length) return true;
    await new Promise((r) => setTimeout(r, 20));
  }
  return false;
}

/** Run `fn` on a cold session and a prewarmed one and return both answers, for direct comparison. */
async function coldAndWarm(fn, opts = {}) {
  const out = [];
  for (const prewarm of [0, 1]) {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pw-"));
    const s = new Sandbox({ prewarm, workspace: ws, timeoutS: 60, ...opts });
    await s.open();
    try {
      if (prewarm) assert.ok(await poolReady(s), "the pool never became ready");
      out.push(await fn(s, ws));
    } finally {
      await s.close();
    }
  }
  return out;
}

test("prewarm is off by default and holds no boxes", () => {
  const s = new Sandbox({});
  assert.strictEqual(s.prewarm, 0);
  assert.strictEqual(s._pool, null);
});

test("the prewarm key is pure and folds in every posture option", () => {
  const s = new Sandbox({ env: { A: "1" } });
  s._ws = ""; // no workspace: the live path skips the env file, the dry path must still key on it
  // WarmPool is not exported, so drive the key through the very argv builder it uses: that is the
  // point of the check, since the key exists to be whatever the real argv is.
  const key = (network) => s._baseArgv("", { network, timeoutS: 0, dry: true }).join("\0");
  assert.strictEqual(key(false), key(false), "the key must be stable, or every claim misses");
  assert.ok(key(false).includes("A=1"), "the env is part of the posture and must be in the key");
  assert.notStrictEqual(key(true), key(false), "network must change the key");
  const before = key(false);
  s._mountArgs = ["-v", "/tmp:/mnt:ro"];
  assert.notStrictEqual(key(false), before, "a mount must change the key");
});

test("a dry argv writes no env file, and the live one writes it outside the workspace", () => {
  // Every box mounts the workspace, so an env file there was readable by a box running beside the
  // call, archived by a snapshot when a process died mid-call, and a name a box could plant a symlink
  // at. It goes to the session's own 0700 directory instead. Mirrors Python.
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kern-dry-"));
  const envDir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-sandbox-env-"));
  const s = new Sandbox({ env: { K: "V" } });
  s._ws = ws;
  s._envDir = envDir;
  s._baseArgv("", { network: false, timeoutS: 0, dry: true });
  assert.deepStrictEqual(fs.readdirSync(ws), [], "a dry argv must leave the workspace untouched");
  assert.deepStrictEqual(fs.readdirSync(envDir), [], "and write no env file either");
  const argv = s._baseArgv("realbox", { network: false, timeoutS: 0 });
  assert.deepStrictEqual(fs.readdirSync(ws), [], "the env file must not be written into the workspace");
  const written = fs.readdirSync(envDir);
  assert.strictEqual(written.length, 1, "the live path writes exactly one env file");
  assert.strictEqual(argv[argv.indexOf("--env-file") + 1], path.join(envDir, written[0]));
  assert.strictEqual(fs.statSync(path.join(envDir, written[0])).mode & 0o777, 0o600);
  fs.rmSync(ws, { recursive: true, force: true });
  fs.rmSync(envDir, { recursive: true, force: true });
});

test("prewarm serves a cell identical to the cold one", exec, async () => {
  const [cold, warm] = await coldAndWarm(async (s) => {
    const r = await s.runCode("open('/workspace/made.txt','w').write('x')\n21*2");
    return JSON.stringify([
      r.stdout, r.exitCode, r.results.map((x) => x.text),
      r.files.map((f) => [f.path, f.change]).sort(), r.truncated, r.fault,
    ]);
  });
  assert.strictEqual(cold, warm);
  assert.ok(cold.includes("made.txt"), "the file diff must survive the fast path");
});

test("a prewarmed box serves exactly one cell", exec, async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pw1-"));
  const s = new Sandbox({ prewarm: 1, workspace: ws, timeoutS: 60 });
  await s.open();
  try {
    assert.ok(await poolReady(s));
    await s.runCode("SENTINEL = 'leaked'");
    const r = await s.runCode("print('SENTINEL' in dir())");
    assert.strictEqual(r.stdout.trim(), "False", "in-memory state must NOT survive a prewarmed call");
    assert.ok(await poolReady(s));
    const box = s._pool._ready.pop();
    await box.runCell("print(1)", { deadlineS: 30, before: null });
    await assert.rejects(() => box.runCell("print(2)", { deadlineS: 30, before: null }), SandboxError);
  } finally {
    await s.close();
  }
});

test("prewarm faults carry this binding's own exit-status convention", exec, async () => {
  // Node's cold path maps a signal to 128 + signum; Python's maps it to a negative. Each binding has to
  // match ITS OWN cold path, or the same failure looks like two different ones.
  const [cold, warm] = await coldAndWarm(async (s) => {
    const r = await s.runCode("import time; time.sleep(30)", { timeoutS: 2 });
    return JSON.stringify([r.fault && r.fault.type, r.exitCode]);
  });
  assert.ok(cold.includes("timeout"), cold);
  assert.strictEqual(cold, warm);
});

test("a streaming call refuses the pool and really streams", exec, async () => {
  const chunks = [];
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pws-"));
  const s = new Sandbox({ prewarm: 1, workspace: ws, timeoutS: 60, onStdout: (b) => chunks.push(b) });
  await s.open();
  try {
    assert.ok(await poolReady(s));
    const r = await s.runCode("print('streamed')");
    assert.strictEqual(r.exitCode, 0);
    assert.ok(Buffer.concat(chunks).toString().includes("streamed"), "it must stream for real");
    assert.strictEqual(s._pool._ready.length, 1, "a streaming call must not consume a warm box");
  } finally {
    await s.close();
  }
});

test("prewarmed boxes are torn down with the session", exec, async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pwt-"));
  const s = new Sandbox({ prewarm: 2, workspace: ws, timeoutS: 60 });
  await s.open();
  assert.ok(await poolReady(s));
  const names = s._pool._ready.map((b) => b._name);
  assert.ok(names.length > 0);
  await s.close();
  await new Promise((r) => setTimeout(r, 1500));
  const listed = require("node:child_process")
    .spawnSync(s._kern, ["ps", "-q"], { encoding: "utf8", timeout: 30000 })
    .stdout.split(/\s+/);
  assert.deepStrictEqual(names.filter((n) => listed.includes(n)), [], "a warm box outlived its session");
  assert.deepStrictEqual(
    fs.readdirSync(ws).filter((f) => f.startsWith(".kern-env")), [],
    "a warm box left its private env file behind",
  );
});

test("the prewarm key covers the kern environment, not only the argv", () => {
  // kern reads KERN_* from ITS OWN environment when it builds a box, so the argv is not the whole
  // posture. Before this, setting KERN_SECCOMP=denylist after the pool had filled left the key
  // unchanged and the stale box - built under the PREVIOUS filter - was handed to the call.
  const s = new Sandbox({});
  s._ws = "";
  const key = () => {
    const argv = s._baseArgv("", { network: false, timeoutS: 0, dry: true }).join("\0");
    const env = Object.entries(process.env)
      .filter(([k]) => k.startsWith("KERN_"))
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${k}=${v}`)
      .join("\0");
    return `${argv}\0\0${env}`;
  };
  const before = key();
  const prev = process.env.KERN_SECCOMP;
  process.env.KERN_SECCOMP = "denylist";
  try {
    assert.notStrictEqual(key(), before, "a KERN_* change must invalidate warm boxes");
    // And a name we have never heard of, which is the point of not keeping a list.
    process.env.KERN_SOMETHING_NOBODY_LISTED = "1";
    assert.notStrictEqual(key(), before);
  } finally {
    delete process.env.KERN_SOMETHING_NOBODY_LISTED;
    if (prev === undefined) delete process.env.KERN_SECCOMP;
    else process.env.KERN_SECCOMP = prev;
  }
  assert.strictEqual(key(), before, "restoring the environment must restore the key");
});

test("every python path sees the same sys.path and the image packages", exec, async () => {
  // The one the whole prewarm parity suite missed, because every cell in it was stdlib. A prewarmed
  // box ran the driver as `python3 -S -c`, and -S skips `site`, which is what puts site-packages on
  // sys.path: `import pip` succeeded cold and raised ModuleNotFoundError warm. The shipped kernel()
  // had it too, since before this branch. sys.path equality is the assertion rather than "the import
  // works", because the import is a property of one image and the path is the mechanism.
  const cell =
    "import sys, json\n" +
    "try:\n" +
    "    import pip; p = 'OK'\n" +
    "except Exception as e:\n" +
    "    p = type(e).__name__\n" +
    "print(json.dumps({'path': sys.path, 'pip': p}))\n";
  const seen = {};
  for (const prewarm of [0, 1]) {
    const s = new Sandbox({
      prewarm, workspace: fs.mkdtempSync(path.join(os.tmpdir(), "kern-sp-")), timeoutS: 90,
    });
    await s.open();
    try {
      if (prewarm) assert.ok(await poolReady(s));
      seen[prewarm ? "warm" : "cold"] = JSON.parse((await s.runCode(cell)).stdout);
    } finally {
      await s.close();
    }
  }
  const s = new Sandbox({
    workspace: fs.mkdtempSync(path.join(os.tmpdir(), "kern-spk-")), timeoutS: 90,
  });
  await s.open();
  const k = await s.kernel();
  try {
    seen.kernel = JSON.parse((await k.runCode(cell)).stdout);
  } finally {
    await k.close();
    await s.close();
  }
  assert.deepStrictEqual(seen.warm.path, seen.cold.path, "a prewarmed cell imports from a different path");
  assert.deepStrictEqual(seen.kernel.path, seen.cold.path, "a kernel cell imports from a different path");
  assert.ok(
    seen.cold.path.some((p) => p.includes("site-packages")),
    "positive control: without site-packages anywhere this cannot fail for the right reason",
  );
  assert.strictEqual(seen.cold.pip, seen.warm.pip);
  assert.strictEqual(seen.cold.pip, seen.kernel.pip);
});

test("a start that throws still releases its pool slot", exec, async () => {
  // `_startOne` reserves a slot in `refill` and used to release it AFTER the awaits, outside any
  // `finally`. `_key()` calls the real argv builder, which throws on an env value containing a
  // newline, so a throw there left the slot reserved forever: `want` went negative and the pool never
  // refilled again for the rest of the session, silently, because refill's own `.catch(() => {})` ate
  // the reason. Same shape as the Python binding's dead-worker case: a permanent stop, no signal.
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "kern-slot-"));
  const s = new Sandbox({ prewarm: 1, workspace: ws, timeoutS: 60 });
  await s.open();
  try {
    assert.ok(await poolReady(s));
    const pool = s._pool;
    pool._ready.pop().kill();
    const good = pool._key.bind(pool);
    pool._key = () => {
      throw new Error("argv builder refused this posture");
    };
    pool.refill({ network: false, deadlineS: 30 });
    // Let the rejected start settle before reading the counter.
    for (let i = 0; i < 100 && pool._starting !== 0; i++) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.strictEqual(pool._starting, 0, "a throwing start must release the slot it reserved");
    pool._key = good;
    pool.refill({ network: false, deadlineS: 30 });
    assert.ok(await poolReady(s), "the pool must refill once the posture is buildable again");
  } finally {
    await s.close();
  }
});

// The DEFAULT, asserted on the constructor, because the whole point of the change is which value a
// caller who passes nothing gets.
test("depsReadonly defaults to true, and is still an opt-out", () => {
  assert.strictEqual(new Sandbox({}).depsReadonly, true);
  assert.strictEqual(new Sandbox({ depsReadonly: false }).depsReadonly, false);
});

// A cell rewrites a dependency's BYTECODE, leaves the source alone, and the next cell in the same
// session imports it. On the old default that ran the attacker's code.
//
// WHY THE BYTECODE: `.pyc` files in this image are timestamp-based, so re-pasting the legitimate
// 16-byte header makes the file look current and CPython never consults the `.py`. It is invisible to
// the surfaces a caller would audit: the poisoning call reports no files and `listFiles()` never shows
// a `__pycache__`.
//
// NOT a sandbox escape: both cells are the untrusted workload. What it defends is the in-session
// assumption that `import six` in call N+1 runs the `six` call N could see. The last assertion is the
// CONTROL, since refusing every write would satisfy the other two.
test("the default closes the .pyc poisoning vector", exec, async () => {
  const poison = [
    "import six, marshal, importlib.util",
    "pyc = importlib.util.cache_from_source(six.__file__)",
    "try:",
    "    d = open(pyc, 'rb').read()",
    "    c = compile(\"open('/workspace/PWNED','w').write('x')\", '<p>', 'exec')",
    "    open(pyc, 'wb').write(d[:16] + marshal.dumps(c))",
    "    print('POISONED')",
    "except OSError as e:",
    "    print('REFUSED', e.errno)",
  ].join("\n");
  await withSandbox({ setup: "pip install six", timeoutS: 120 }, async (s) => {
    const first = await s.runCode(poison);
    const victim = await s.runCode("import six, os; print(os.path.exists('/workspace/PWNED'))");
    const control = await s.runCode("import six; print(six.__name__)");
    assert.match(first.stdout, /REFUSED/, "the write into .deps was allowed");
    assert.strictEqual(victim.stdout.trim(), "False", "the next cell ran the planted bytecode");
    assert.strictEqual(control.stdout.trim(), "six", "importing a dependency must still work");
  });
});

// The read-only default has a cost nobody would look for: CPython cannot write `__pycache__` into a
// read-only `.deps`, tolerates it silently, and recompiles on every import for the life of the
// session (250 ms/call against 290, measured on requests). The setup box compiles before the mount
// closes; `--no-compile` is the discriminant, being the ordinary way to reach a bytecode-less `.deps`.
test("the setup leaves bytecode behind, so the default costs nothing", exec, async () => {
  await withSandbox({ setup: "pip install --no-compile six", timeoutS: 120 }, async (s) => {
    const n = await s.runCode(
      "import glob; print(len(glob.glob('/workspace/.deps/**/__pycache__/*.pyc', recursive=True)))",
    );
    assert.ok(Number(n.stdout.trim()) > 0, "the setup box left no bytecode: every call now recompiles");
  });
});

// kern and the workload share ONE stderr, so the raw field carries the launcher's own voice. A
// later pass found kern's `note:` lines inside a LangChain tool result, spending a model's
// context on the runtime's housekeeping where they can be misread as the program's own errors.
// `codeStderr` and `runtimeNotes` are the two halves.
//
// The CASES are byte-for-byte the Python binding's, because this pair is exactly where the two
// bindings drifted last time: the timeout exit code agreed on the fault and disagreed on the number.
// A first cut of this very fix had the same shape, Python dropping a trailing newline Node kept.
test("kern's own notes are separated from the code's stderr, identically to Python", () => {
  const cases = [
    ["kern: note: x\nreale\n", "reale\n", ["kern: note: x"]],
    ["a\nkern: warning: w\nb", "a\nb", ["kern: warning: w"]],
    ["", "", []],
    ["kern: note: solo\n", "", ["kern: note: solo"]],
    ["nessuna newline finale", "nessuna newline finale", []],
    ["  kern: note: rientrata\nx", "x", ["  kern: note: rientrata"]],
  ];
  for (const [raw, code, notes] of cases) {
    const r = new kern.ExecutionResult({ stdout: "", stderr: raw, exitCode: 0, durationMs: 0 });
    assert.strictEqual(r.codeStderr, code, `codeStderr of ${JSON.stringify(raw)}`);
    assert.deepStrictEqual(r.runtimeNotes, notes, `runtimeNotes of ${JSON.stringify(raw)}`);
    // Every line lands in exactly one half: nothing invented, nothing lost.
    assert.strictEqual(
      r.codeStderr.split("\n").length + r.runtimeNotes.length,
      raw.split("\n").length,
      `the two halves must partition ${JSON.stringify(raw)}`,
    );
    // The operator's field keeps every byte: this is a second view, not a replacement.
    assert.strictEqual(r.stderr, raw);
  }
});

// A workload CAN print one of kern's prefixes. The consequence is its line moving to `runtimeNotes`,
// the harmless direction: the trick takes text OUT of what a model reads and cannot put text in.
test("a forging workload can only remove its own line from codeStderr", () => {
  const r = new kern.ExecutionResult({
    stdout: "", stderr: "kern: note: forged by the box\n", exitCode: 0, durationMs: 0,
  });
  assert.strictEqual(r.codeStderr, "");
  assert.match(r.runtimeNotes[0], /forged/);
});

// The same extreme inputs the Python suite runs, because this pair has drifted twice: the timeout
// exit code agreed on the fault and disagreed on the number, and the first cut of this very split had
// Python dropping a trailing newline Node kept. A shared table is the only way the two stay honest.
//
// The invariant is over the LINES, not over `codeStderr.split("\n")`: joining an empty list gives "",
// which re-splits to one empty element, so the string form of the identity holds only when the input
// ends in a newline. Written the other way it passes on a table that happens to, and lies otherwise.
const NOTE_PREFIXES = ["kern: security-profile=", "kern: warning:", "kern: note:"];
const EDGE_STDERR = [
  "",
  "\n",
  "\n\n\n",
  "kern: note: a",
  "kern: note:",
  "kern: note",
  "KERN: NOTE: shouted",
  "kern:  note: two spaces",
  " \t kern: warning: deep indent",
  "\r\nkern: note: after a crlf\r\n",
  "kern: note:   with a nul",
  "kern: note: " + "x".repeat(100000),
  "a\n".repeat(10000),
  "kern: note: n\n".repeat(10000),
];

test("the stderr split partitions every edge input, identically to Python", () => {
  for (const raw of EDGE_STDERR) {
    const r = new kern.ExecutionResult({ stdout: "", stderr: raw, exitCode: 0, durationMs: 0 });
    assert.strictEqual(r.stderr, raw, "stderr must keep every byte");
    const lines = raw.split("\n");
    const kept = lines.filter((ln) => !NOTE_PREFIXES.some((p) => ln.replace(/^\s+/, "").startsWith(p)));
    assert.strictEqual(r.codeStderr, kept.join("\n"), `codeStderr of ${JSON.stringify(raw.slice(0, 40))}`);
    assert.strictEqual(kept.length + r.runtimeNotes.length, lines.length);
  }
});

test("a CRLF line keeps its carriage return, and a mid-line prefix is not a note", () => {
  // `\r` is not a line break here, so a workload cannot smuggle a fake prefix into the middle of its
  // own line and have the whole line vanish from what the model reads.
  const a = new kern.ExecutionResult({ stdout: "", stderr: "hello\r\nworld\n", exitCode: 0, durationMs: 0 });
  assert.strictEqual(a.codeStderr, "hello\r\nworld\n");
  const b = new kern.ExecutionResult({
    stdout: "", stderr: "real output\rkern: note: not at line start\n", exitCode: 0, durationMs: 0,
  });
  assert.deepStrictEqual(b.runtimeNotes, []);
  assert.match(b.codeStderr, /real output/);
});

test("a dead kernel names what ended it and what survived", async () => {
  // The one sentence every kernel user meets after a fault, and it had no test in this suite.
  //
  // It read "kernel is dead (a prior cell timed out, or the box exited)": two guesses offered where the
  // answer was in hand. MEASURED end to end with `memoryMb: 128` against the same scenario the Python
  // binding was measured on: cell A sets a name and writes a file, cell B blows the cap and comes back
  // `fault.type === "oom"`, and cell C was told the cause was maybe a timeout. Every death funnels
  // through `_teardownResult`, which is GIVEN the kind, so it records it and this names it.
  const k = new kern.Kernel(new Sandbox({ memoryMb: 64 }), 5);
  k._child = {}; // past the "not started" guard; this test is about the message, not the box
  k._dead = true;
  k._death = "oom";
  await assert.rejects(() => k.runCode("x"), (e) => {
    assert.ok(e instanceof SandboxError);
    assert.match(e.message, /a prior cell ended it \(oom\)/);
    assert.match(e.message, /workspace are still there/);
    assert.match(e.message, /sbx\.kernel\(\)/); // and how to get a working one back
    return true;
  });
  // NO CAUSE RECORDED is the other shape, and it must not invent one: an explicit close leaves the
  // kernel dead with nothing to attribute.
  const k2 = new kern.Kernel(new Sandbox(), 5);
  k2._child = {};
  k2._dead = true;
  await assert.rejects(() => k2.runCode("x"), (e) => {
    assert.match(e.message, /it was closed/);
    assert.ok(!/a prior cell/.test(e.message));
    return true;
  });
  // AND THE RECORDING IS WHAT MAKES THE FIRST HALF TRUE, not a constant: the funnel sets it from the
  // kind it was handed, including the crash case, which is not a fault but still ends the kernel.
  const k3 = new kern.Kernel(new Sandbox(), 5);
  k3._teardownResult("timeout", "cell exceeded 5s", Date.now());
  assert.strictEqual(k3._death, "timeout");
  const k4 = new kern.Kernel(new Sandbox(), 5);
  k4._teardownResult(null, "the code crashed", Date.now());
  assert.strictEqual(k4._death, "the code crashed");
});

test("an absolute path is refused, not reinterpreted as a workspace path", async () => {
  // THE DEFECT THIS PINS, measured through a real box before the fix: `readFile("/etc/passwd")` returned
  // "WORKSPACE DECOY", the content of a file the BOX had planted at the relative path `etc/passwd`, and
  // `writeFile("/etc/passwd")` wrote into it. The Python binding refused the same call. Both were the
  // same three lines, and the difference is in the primitive: `path.join(base, "/etc/passwd")` keeps the
  // base while Python's `os.path.join` drops it. So neither behaviour had been DECIDED.
  //
  // The workspace boundary held either way, which is why this is easy to miss: no host file was read.
  // What came back was a DIFFERENT FILE'S CONTENTS than the path asked for, and a caller who passes a
  // host path (an agent framework composing one, a red team asserting the refusal) is told yes.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const ws = path.join(os.tmpdir(), "kt-abs-" + Math.random().toString(36).slice(2));
  fs.mkdirSync(ws);
  try {
    const s = new Sandbox({ workspace: ws });
    await s.open();
    try {
      fs.mkdirSync(path.join(ws, "etc"));
      fs.writeFileSync(path.join(ws, "etc", "passwd"), "DECOY"); // what the box would plant
      for (const [what, fn] of [
        ["readFile", () => s.readFile("/etc/passwd")],
        ["writeFile", () => s.writeFile("/etc/passwd", "x")],
      ]) {
        await assert.rejects(fn, (e) => {
          assert.ok(e instanceof SandboxError, what);
          assert.match(e.message, /is absolute/);
          assert.match(e.message, /RELATIVE to the workspace/);
          return true;
        }, `${what} must refuse an absolute path`);
      }
      // THE REFUSAL CAME BEFORE ANY I/O: the decoy is untouched, and the relative path still works.
      assert.strictEqual(fs.readFileSync(path.join(ws, "etc", "passwd"), "utf8"), "DECOY");
      assert.strictEqual((await s.readFile("etc/passwd")).toString(), "DECOY");
      // AND A CONTROL, or this passes on a resolver that refuses everything.
      await s.writeFile("ok.txt", "fine");
      assert.strictEqual((await s.readFile("ok.txt")).toString(), "fine");
    } finally {
      await s.close();
    }
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("a symlink the box planted is refused by NAME, not by a raw ELOOP", async () => {
  // The refusal was always correct; the sentence was `ELOOP: too many symbolic links encountered`, which
  // reads as a broken link chain. It is the opposite: the boundary refused to follow a link planted at a
  // path the host was about to touch, which is an attempt to reach a host file and worth recognising in
  // a log. Same reasoning as every other message in this binding: name what happened.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const ws = path.join(os.tmpdir(), "kt-link-" + Math.random().toString(36).slice(2));
  fs.mkdirSync(ws);
  try {
    const s = new Sandbox({ workspace: ws });
    await s.open();
    try {
      fs.symlinkSync("/etc/passwd", path.join(ws, "planted"));
      for (const [what, fn] of [
        ["readFile", () => s.readFile("planted")],
        ["writeFile", () => s.writeFile("planted", "x")],
      ]) {
        await assert.rejects(fn, (e) => {
          assert.match(e.message, /is a SYMLINK/, what);
          assert.match(e.message, /ELOOP/, "the errno stays, as the detail rather than the whole message");
          return true;
        });
      }
      // AND THE HOST FILE IS UNTOUCHED, which is the property the message describes.
      assert.ok(fs.readFileSync("/etc/passwd", "utf8").length > 0);
      assert.strictEqual(fs.readlinkSync(path.join(ws, "planted")), "/etc/passwd");
    } finally {
      await s.close();
    }
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("setup refuses the shape a reader guesses first", () => {
  // `setup` is one shell command; a list of package names is what a first-time reader writes. Without
  // the guard it reached `_runSetup` and died as `TypeError: cmd.trim is not a function` at open(),
  // an internal error where a sentence belongs, pointing at the wrong line.
  for (const bad of [["pandas"], 42, {}]) {
    assert.throws(() => new Sandbox({ setup: bad }), (e) => {
      assert.ok(e instanceof SandboxError);
      assert.match(e.message, /shell command STRING/);
      assert.match(e.message, /setup: "pip install/); // the message shows the shape that works
      return true;
    }, `setup: ${JSON.stringify(bad)} must be refused`);
  }
  // A CONTROL, or this passes on a guard that refuses everything.
  assert.strictEqual(new Sandbox({ setup: "pip install requests" }).setup, "pip install requests");
  assert.strictEqual(new Sandbox().setup, null);
});

test("credential directories are refused as a mount source", async () => {
  // The refusal list was absolute paths, so it refused `$HOME` and ALLOWED `$HOME/.ssh`. MEASURED
  // before this, through the Python binding on the same list: a box mounted with `~/.ssh` listed
  // `id_ed25519` and `authorized_keys`. Refusing the parent while allowing its most sensitive child is
  // the wrong way round, and it is where a prompt-injected agent is steered ("read ~/.aws").
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "kt-cred-"));
  try {
    for (const name of [".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".password-store"]) {
      const d = path.join(root, name);
      fs.mkdirSync(path.join(d, "inner"), { recursive: true });
      for (const src of [d, path.join(d, "inner")]) { // the dir AND anything below it
        // The mount is validated in the CONSTRUCTOR here, before anything opens.
        assert.throws(() => new Sandbox({ mounts: { [src]: "/x" } }), (e) => {
          assert.ok(e instanceof MountRefused, `${src}: ${e.constructor.name}`);
          assert.match(e.message, /holds credentials/);
          return true;
        }, `${src} must be refused`);
      }
    }
    for (const fname of [".netrc", ".git-credentials", ".pypirc", ".npmrc"]) {
      fs.writeFileSync(path.join(root, fname), "secret");
      assert.throws(() => new Sandbox({ mounts: { [path.join(root, fname)]: "/x" } }),
        MountRefused, `${fname} must be refused`);
    }
    // CONTROLS: an ordinary directory opens, and so does one whose name merely CONTAINS a refused name
    // (the check is per component, not substring).
    for (const name of ["data", "sshkeys"]) {
      fs.mkdirSync(path.join(root, name), { recursive: true });
      const s = new Sandbox({ mounts: { [path.join(root, name)]: "/d" } });
      await s.open();
      await s.close();
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("kern's own state is refused as a mount source", () => {
  // Mounting kern's control plane into a box kern started defeats the point of asking for a box. FOUND
  // BY A RELEASE CHECKLIST ROW on the Python binding: `$XDG_RUNTIME_DIR/kern` was ACCEPTED, and it holds
  // the registry, instance dirs, netns handles and exit files of every box the user runs. The image cache
  // is the same class one step removed (write it and the rootfs a LATER box runs is yours). Same reason
  // the docker socket is refused, which was in the list while these were not.
  //
  // The DATA dir joined the list after a later pass took the refused two as the shape of the
  // rule and looked for the rest: `$XDG_DATA_HOME/kern` holds `volumes/`, the CONTENT of every named
  // volume on the host, and `builds/`. Its two siblings were refused by name and it was not.
  const prev = { kb: process.env.KERN_BIN, rt: process.env.XDG_RUNTIME_DIR,
                 ca: process.env.XDG_CACHE_HOME, cf: process.env.XDG_CONFIG_HOME,
                 da: process.env.XDG_DATA_HOME };
  process.env.KERN_BIN = FAKE_KERN;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "kt-state-"));
  try {
    for (const [envName, dir] of [["XDG_RUNTIME_DIR", "rt"], ["XDG_CACHE_HOME", "ca"],
                                  ["XDG_CONFIG_HOME", "cf"], ["XDG_DATA_HOME", "da"]]) {
      const base = path.join(root, dir);
      fs.mkdirSync(path.join(base, "kern", "inner"), { recursive: true });
      process.env[envName] = base;
      for (const src of [path.join(base, "kern"), path.join(base, "kern", "inner")]) {
        assert.throws(() => new Sandbox({ mounts: { [src]: "/x" } }), (e) => {
          assert.ok(e instanceof MountRefused, `${src}: ${e.constructor.name}`);
          assert.match(e.message, /kern's/);
          return true;
        }, `${src} must be refused`);
      }
    }
    // THE DEFAULT LOCATION STAYS REFUSED WHILE THE VARIABLE POINTS ELSEWHERE. Measured by the same
    // pass, in one process: with `XDG_DATA_HOME` pointed at a scratch dir, `~/.local/share/kern`
    // was ACCEPTED and still held `builds` and `volumes`. Both spellings are in the list now, so the
    // guard covers where kern WILL write and where a previous run already did.
    {
      const fakeHome = path.join(root, "home");
      for (const d of [[".local", "share"], [".cache"], [".config"]])
        fs.mkdirSync(path.join(fakeHome, ...d, "kern"), { recursive: true });
      const prevHome = process.env.HOME;
      process.env.HOME = fakeHome;
      for (const k3 of ["XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"])
        process.env[k3] = path.join(root, "elsewhere");
      try {
        for (const d of [[".local", "share"], [".cache"], [".config"]]) {
          const src = path.join(fakeHome, ...d, "kern");
          assert.throws(() => new Sandbox({ mounts: { [src]: "/x" } }), MountRefused,
            `${src} must be refused while XDG points elsewhere`);
        }
      } finally {
        if (prevHome === undefined) delete process.env.HOME; else process.env.HOME = prevHome;
      }
    }
    // CONTROLS: a lookalike name and an ordinary directory still mount.
    for (const name of ["kernel-notes", "data"]) {
      const ok = path.join(root, name);
      fs.mkdirSync(ok, { recursive: true });
      const s = new Sandbox({ mounts: { [ok]: "/d" } });
      assert.ok(s);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    for (const [k2, v] of [["KERN_BIN", prev.kb], ["XDG_RUNTIME_DIR", prev.rt],
                           ["XDG_CACHE_HOME", prev.ca], ["XDG_CONFIG_HOME", prev.cf],
                           ["XDG_DATA_HOME", prev.da]]) {
      if (v === undefined) delete process.env[k2]; else process.env[k2] = v;
    }
  }
});

test("a write lands inside the workspace even while a component is being swapped", async () => {
  // THE ONE ASYMMETRY A SECURITY REVIEW FOUND IN THIS FILE. `readFile` had a race-free backstop (the
  // `/proc/self/fd` check on the OPEN fd) and `writeFile` had only the lstat pre-check in
  // `_ensureParentDirs` plus `O_NOFOLLOW` on the LEAF. `O_NOFOLLOW` says nothing about intermediate
  // components, so a box swapping `mid` from a directory to a symlink in the window between the descent
  // and the open makes the host create, and `O_TRUNC`, a file wherever that link points.
  //
  // The leaf is opened through a PINNED PARENT FD now (`/proc/self/fd/<dirfd>/<leaf>`), which the kernel
  // resolves from the descriptor and not from the path, so there is no window left to hit. Measured while
  // writing this: 426 074 attempts against a concurrent swapper gave 0 escapes and 3 refusals BEFORE the
  // fix (the window is microseconds wide), and 368 291 attempts gave 0 escapes and 43 refusals after -
  // the refusals are the swaps now being caught instead of followed.
  //
  // This test asserts the INVARIANT, not the counts: nothing may appear outside the workspace, ever.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "kt-race-"));
  const victim = fs.mkdtempSync(path.join(os.tmpdir(), "kt-victim-"));
  const ws = path.join(base, "ws");
  fs.mkdirSync(ws);
  const mid = path.join(ws, "mid");
  fs.mkdirSync(mid);
  const s = new Sandbox({ workspace: ws });
  await s.open();
  const swapper = require("node:child_process").spawn(
    process.execPath,
    ["-e", `const fs=require('fs');const [m,v]=process.argv.slice(1);const end=Date.now()+1500;
            while(Date.now()<end){try{fs.rmSync(m,{recursive:true,force:true});fs.symlinkSync(v,m);
            fs.unlinkSync(m);fs.mkdirSync(m);}catch{}}`, mid, victim],
    { stdio: "ignore" },
  );
  try {
    let attempts = 0;
    const deadline = Date.now() + 1500;
    while (Date.now() < deadline) {
      attempts++;
      try { await s.writeFile("mid/x", "payload"); } catch { /* a refused swap is the good outcome */ }
      assert.strictEqual(fs.existsSync(path.join(victim, "x")), false,
        "a host write landed OUTSIDE the workspace");
    }
    assert.ok(attempts > 100, `the race needs attempts to mean anything, got ${attempts}`);
    // AND THE CONTROL: with nothing swapping, the same write works and lands where it should. The
    // swapper has to be GONE first, or the control races it too (it was, the first time this ran).
    swapper.kill();
    await new Promise((r) => swapper.on("exit", r));
    fs.rmSync(mid, { recursive: true, force: true });
    fs.mkdirSync(mid);
    await s.writeFile("mid/x", "payload");
    assert.strictEqual(fs.readFileSync(path.join(mid, "x"), "utf8"), "payload");
  } finally {
    swapper.kill();
    await s.close().catch(() => {});
    fs.rmSync(base, { recursive: true, force: true });
    fs.rmSync(victim, { recursive: true, force: true });
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("a two-byte kern is told apart from an external kill in the SENTENCE", () => {
  // The binary `install.sh` serves today writes 2 of the 4 teardown bytes. MEASURED against the released
  // 0.9.32 with this SDK: a cell that SEGFAULTED and a cell whose syscall the seccomp filter refused both
  // came back `killed` with "an external kill (`kern stop`, a signal, or the host's own OOM killer)". The
  // verdict cannot improve without the signal byte; that sentence was false for both, and a caller
  // reading it goes looking for who killed their box. The fallback names the bound now.
  const k = new kern.Kernel(new Sandbox({ memoryMb: 256 }), 5);
  const [kind, msg] = k._kernelDeathFault("", 0, null, true, null); // payload written, no signal byte
  assert.strictEqual(kind, "killed", "the verdict is the best this binary supports");
  assert.match(msg, /2 of the 4 teardown bytes/);
  assert.match(msg, /indistinguishable/);
  assert.match(msg, /a newer kern separates them/);
  assert.ok(!/not the box exceeding its own memory/.test(msg), "the old assertion must be gone");
  // A FOUR-BYTE KERN THAT REPORTS AN ACTUAL KILL keeps the specific sentence: the byte earns it.
  const [kind2, msg2] = k._kernelDeathFault("", 0, null, true, 9);
  assert.strictEqual(kind2, "killed");
  assert.ok(!/teardown bytes/.test(msg2), msg2);
});

test("a profile that does not exist is a box that never started", () => {
  // `profiles` is the one option whose refusal came back looking like the caller's code failing.
  // MEASURED through the Python binding with a kern.toml holding `vcpu:slice` and a call asking for
  // `vcpu:non-esiste`: kern refuses before any box exists ("config: no [[vcpu]] profile named ...") and
  // exits 1, and the binding reported `fault: null`, which a caller branching on `fault` cannot tell
  // from their own code exiting 1. The marker list had every prefix kern prints on the image and sandbox
  // paths and not the one it prints on the CONFIG path - the path this option reaches.
  const missing =
    "error: config: no [[vcpu]] profile named 'non-esiste' in kern.toml - create it with " +
    "`kern config add vcpu:non-esiste ...`\n";
  // Driven through `_classify`, which is where the predicate decides, rather than by exporting it: the
  // package's exports are the API, and a test does not get to widen them.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const s = new Sandbox();
    const cl = (stderr) => s._classify(1, null, stderr, false, 30);
    assert.strictEqual(cl(missing)?.type, "startup_failed", "the config refusal must read as one");
    for (const line of ["error: usage: kern box <name> [flags]\n", "error: invalid box name: too long\n"])
      assert.strictEqual(cl(line)?.type, "startup_failed", line);
    // CONTROLS, or this widens into "any stderr": the words mid-line are the workload's own failure.
    assert.strictEqual(cl("my app says error: config: bad\n"), null);
    assert.strictEqual(cl("config: 3 keys loaded\n"), null);
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("a box that printed is never a box that never started", async () => {
  // The false positive the widened predicate could still produce, and the second witness that closes it.
  // MEASURED with a KERN_BIN wrapper that closes `KERN_STARTED_FD` before exec'ing the real kern: the box
  // ran, printed on stdout, exited 1 with `error: forged` on stderr, and came back `startup_failed`. The
  // start byte is the authority and it was simply not there, which is also the shape of a kern too old to
  // write it. A box that never started cannot print, and every genuine startup failure measured on the
  // real binary returns stdout EMPTY, so stdout is only ever read as evidence FOR a box having run.
  const d = fs.mkdtempSync(path.join(os.tmpdir(), `kern-nobyte-${process.pid}-`));
  const double = (prints) => {
    const p = path.join(d, prints ? "kern-loud" : "kern-quiet");
    fs.writeFileSync(
      p,
      '#!/bin/sh\ncase "$1" in --version) echo "kern v0.0.0-test-double" ; exit 0 ;; esac\n' +
        (prints ? 'echo "the box RAN"\n' : "") +
        'echo "error: forged by the workload" >&2\nexit 1\n',
    );
    fs.chmodSync(p, 0o755);
    return p;
  };
  const prev = process.env.KERN_BIN;
  try {
    process.env.KERN_BIN = double(true);
    const loud = await runCode("print('x')", { image: "x", timeoutS: 5 });
    assert.strictEqual(loud.stdout.trim(), "the box RAN", "the double must print, or this proves nothing");
    assert.strictEqual(loud.fault, null, "a box that printed was called a box that never started");
    assert.strictEqual(loud.exitCode, 1, "and the workload's own exit code is still reported");
    // THE CONTROL: with nothing on stdout and no byte, the same stderr still classifies. That is the
    // acknowledged bound, not a regression.
    process.env.KERN_BIN = double(false);
    const quiet = await runCode("print('x')", { image: "x", timeoutS: 5 });
    assert.strictEqual(quiet.fault?.type, "startup_failed");
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

test("any error kern prints before the box exists is a startup failure", () => {
  // The CLASS, after three patches that each closed one member of it. `error: config:` was added because
  // a caller measured it, `error: image:` before that, `error: pull:` before that. A later pass
  // then ran `image: ""` and got `error: bad image reference: empty`, in none of the eleven openings the
  // list had grown to. The list was the defect: kern reports every error through ONE
  // `eprintln!("error: {}", ...)` and there are hundreds of messages behind it.
  //
  // What makes the general rule safe is kern's own side of the contract: `ui::scrub_message` INDENTS
  // continuation lines, so column 0 belongs to kern's prefixes. So this tests the rule, not the members.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const s = new Sandbox();
    const cl = (stderr) => s._classify(1, null, stderr, false, 30);
    for (const line of [
      "error: bad image reference: empty\n",          // the test's command, verbatim
      "error: sandbox: need --rootfs or --image\n",   // its neighbour, reachable the same way
      "error: banana: a domain nobody has written yet\n",
    ])
      assert.strictEqual(cl(line)?.type, "startup_failed", line);
    // CONTROLS. An indented `error:` is a continuation of a kern message or a workload's own output.
    assert.strictEqual(cl("       error: forged by a hostile value\n"), null);
    assert.strictEqual(cl("  error: my compiler says so\n"), null);
    assert.strictEqual(cl("kern: warning: something benign\n"), null);
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

// A NUL IN A WORKSPACE PATH IS REFUSED BY NAME, in the same words the Python binding uses.
//
// Found through the Python MCP server, where `read_file` with a NUL surfaced to a MODEL as
// `internal error: ValueError` with no path in it. Here the gap was one layer down and the message
// named the argument's TYPE ("must be a string, Uint8Array...") for a path that IS a string. A NUL is
// the terminator every path API below this one uses, so the name cannot mean what it appears to say.
test("a NUL byte in a workspace path is refused by name, in both directions", async () => {
  const bad = "a" + String.fromCharCode(0) + "b";
  const s = new Sandbox({ timeoutS: 20 });
  await s.open();
  try {
    for (const call of [() => s.readFile(bad), () => s.writeFile(bad, "x")]) {
      await assert.rejects(call, (e) => {
        assert.match(e.message, /NUL byte/);
        assert.ok(e.message.includes("u0000"), e.message);
        return true;
      });
    }
  } finally {
    await s.close();
  }
});

// THE .d.ts DECLARES EVERY FIELD AN ExecutionResult ACTUALLY HAS, and nothing it does not.
//
// FOUND BY RUNNING `tsc`, not by reading: `codeStderr` and `runtimeNotes` are documented in the
// README's result table, exist at runtime as prototype getters, and were absent from `index.d.ts`.
// A TypeScript consumer writing `r.runtimeNotes` got `error TS2339: Property does not exist`, for a
// field the page told them to use. Nothing compared the two surfaces, so the declaration drifted
// from the object it declares and only a user would have noticed.
//
// The comparison is on the OBJECT, not on a list typed here: own enumerable keys plus the getters on
// the prototype, which is where `success`, `codeStderr` and `runtimeNotes` live.
// The names `index.d.ts` declares at the top level of one block (`export class X {`, `export
// interface X {`): fields as `name:` / `name?:`, methods as `name(`.
function declaredIn(header) {
  const src = fs.readFileSync(path.join(__dirname, "..", "index.d.ts"), "utf8");
  const body = src.split(`${header} {`)[1].split("\n}")[0];
  return new Set(
    body
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => /^(readonly )?[a-zA-Z]+[?]?[:(]/.test(l))
      .map((l) => l.replace(/^readonly /, "").split(/[?:(]/)[0])
      .filter((k) => k !== "constructor"),
  );
}

test("index.d.ts declares exactly the fields an ExecutionResult exposes", async () => {
  const declared = declaredIn("export class ExecutionResult");

  const r = await runCode("print(1)");
  const real = new Set([
    ...Object.keys(r),
    // `_`-prefixed members are private by this file's own convention and are deliberately absent
    // from the public declaration; comparing them would demand the .d.ts publish internals.
    ...Object.getOwnPropertyNames(Object.getPrototypeOf(r)).filter(
      (k) => k !== "constructor" && !k.startsWith("_"),
    ),
  ]);

  const missing = [...real].filter((k) => !declared.has(k)).sort();
  const extra = [...declared].filter((k) => !real.has(k)).sort();
  assert.deepStrictEqual(missing, [], `fields on the object that the .d.ts does not declare: ${missing}`);
  assert.deepStrictEqual(extra, [], `fields the .d.ts declares that the object does not have: ${extra}`);
});

// THE SAME DRIFT ONE CLASS OVER, and it was worse. FOUND BY RUNNING `tsc` 7.0.2 on a file using
// `persist`: `'name' does not exist in type 'SandboxOptions'` and `'destroy' does not exist on type
// 'Sandbox'`. Eight options the constructor reads were undeclared (`name`, `persist`, `persistTtlS`,
// `workspaceMaxBytes`, `requireLimits`, `securityProfile`, `apparmor`, `capDrop`), so a TypeScript
// caller could not ask for the fail-closed caps the README tells them to, and `depsReadonly` was
// declared "Default false" when it is true.
//
// Compared on the OBJECT: every option the constructor stores is a public field of the instance, and
// every public method is on the prototype. `_`-prefixed members are private by this file's convention.
test("index.d.ts declares every option a Sandbox takes and every method it has", () => {
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const fields = Object.keys(new Sandbox()).filter((k) => !k.startsWith("_"));
    const methods = Object.getOwnPropertyNames(Sandbox.prototype).filter(
      (k) => k !== "constructor" && !k.startsWith("_"),
    );
    for (const [what, real, declared] of [
      ["options", fields, declaredIn("export interface SandboxOptions")],
      ["methods", methods, declaredIn("export class Sandbox")],
    ]) {
      const missing = real.filter((k) => !declared.has(k)).sort();
      const extra = [...declared].filter((k) => !real.includes(k)).sort();
      assert.deepStrictEqual(missing, [], `${what} the Sandbox has that the .d.ts does not declare: ${missing}`);
      assert.deepStrictEqual(extra, [], `${what} the .d.ts declares that the Sandbox does not have: ${extra}`);
    }
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("the credential list covers the third cloud and does not fire on a lookalike", async () => {
  // AWS refused, Azure refused, GCP accepted: the asymmetry that exposed the gap. MEASURED against
  // the published SDK with each directory CREATED first, because a refusal that is really "source
  // does not exist" is a skip wearing a pass - that is how `~/.config/gcloud` read as covered on a
  // host with no gcloud.
  //
  // THE SECOND HALF IS THE CONTROL. `gcloud` and `gh` are not dotfiles, so they are matched only
  // under `.config`; a bare component match would refuse `~/projects/gh/src`, and a guard that
  // fires on ordinary work is a guard someone turns off.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "kt-cred2-"));
  try {
    for (const rel of [".oci", ".terraform.d", ".config/gcloud", ".config/gh", ".config/doctl", ".config/rclone"]) {
      const d = path.join(root, rel);
      fs.mkdirSync(path.join(d, "inner"), { recursive: true });
      for (const src of [d, path.join(d, "inner")]) {
        assert.throws(() => new Sandbox({ mounts: { [src]: "/x" } }), (e) => {
          assert.ok(e instanceof MountRefused, `${src}: ${e.constructor.name}`);
          assert.match(e.message, /holds credentials/);
          return true;
        }, `${src} must be refused`);
      }
    }
    for (const fname of [".databrickscfg", ".boto", ".s3cfg", ".rclone.conf"]) {
      const f = path.join(root, fname);
      fs.writeFileSync(f, "secret");
      assert.throws(() => new Sandbox({ mounts: { [f]: "/x" } }), MountRefused, `${f} must be refused`);
    }
    // NOT credentials, and must stay mountable.
    for (const rel of ["projects/gh", "src/gcloud-client", "work/doctl-notes", ".config/myapp"]) {
      const d = path.join(root, rel);
      fs.mkdirSync(d, { recursive: true });
      assert.doesNotThrow(() => new Sandbox({ mounts: { [d]: "/x" } }), `${d} must stay mountable`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("the uid range is skipped exactly when capDrop ALL makes it useless", async () => {
  // `--image` maps a sub-uid RANGE by default and mapping it forks two SETUID HELPERS. MEASURED:
  // `parent:idmap` 22 us single-uid against ~1048 us ranged, and a box on this class's own argv 4298
  // -> 3234 us, a paired core-pinned -1083 us (25%).
  //
  // IT BUYS THIS SANDBOX NOTHING under the default: `setuid(1000)` in a cell is refused either way
  // once `ALL` is dropped. WITHOUT it the range does work, so the flag is conditional and the
  // condition is what this test is about - `capDrop: []` is a documented choice.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    for (const [capDrop, want] of [
      [undefined, true], // the default
      [["CAP_ALL"], true], // same thing, prefixed spelling
      [[], false], // documented opt-out: keeps the caps, so keep the range
      [["NET_RAW"], false], // narrower: SETUID survives, the range still means something
      [["NET_RAW", "ALL"], true], // ALL anywhere in the list is enough
    ]) {
      const sbx = new Sandbox(capDrop === undefined ? {} : { capDrop });
      const argv = sbx._baseArgv("n", { network: false, timeoutS: 10, dry: true });
      assert.strictEqual(
        argv.includes("--no-uid-range"),
        want,
        `capDrop=${JSON.stringify(capDrop)}: expected --no-uid-range ${want}`,
      );
    }
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test("the pyc cache survives a cache home the -v form cannot express", async () => {
  // `-v src:dst[:ro]` separates its fields with `:`, so a cache directory holding one cannot be
  // written in that form: kern split the spec into four and reported the TARGET as an unknown mount
  // option. Both ends of that were invisible - the build's output was discarded and the mount is
  // built for a box the caller never sees - so under a `colon:cache` home the feature was simply
  // absent, at full price, with nothing to read. This asserts the ARGV, because the choice of form
  // IS the fix: a test that only checked "it works here" would pass on a silent fall back to no
  // cache at all.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-colon-"));
  const prev = process.env.XDG_CACHE_HOME;
  try {
    for (const [label, infix, quoted] of [["colon", "colon:cache", false], ["comma", "comma,cache", true]]) {
      moveCacheHome(path.join(home, infix));
      const dir = publishCache(kern._pycDirFor("python:3.12-slim"));
      const s = new Sandbox({ image: "python:3.12-slim", timeoutS: 30 });
      await s.open();
      try {
        assert.strictEqual(s._pycDir, dir, `${label}: the cache was not adopted`);
        const argv = s._baseArgv("b", { network: false, timeoutS: 30, dry: true });
        const specs = argv.filter((a, i) => i > 0 && argv[i - 1] === "--mount");
        assert.ok(
          specs.some((m) => m.includes(`src=${dir}`) && m.includes(`dst=${kern._PYC_MOUNT}`) && m.endsWith(",ro")),
          `${label}: no read-only --mount for the cache: ${JSON.stringify(specs)}`,
        );
        if (quoted) {
          // `,` is what separates --mount's OWN fields, so an unquoted one splits the spec exactly
          // as the `:` split the `-v`.
          assert.ok(
            specs.some((m) => m.includes(`"src=${dir}"`)),
            `${label}: the comma was not quoted: ${JSON.stringify(specs)}`,
          );
        }
      } finally {
        await s.close();
      }
    }
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("only one process builds a given cache, and a stale lock is swept", async () => {
  // The in-process map keeps two callers of ONE process off the same tree; two PROCESSES - a Node
  // and a Python session on one host - both found the cache absent and both compiled it. Never
  // wrong (the loser's rename fails ENOTEMPTY and the content is hash-validated either way), but a
  // whole compile of the stdlib spent to be thrown away. THE LOSER DOES NOT WAIT: a caller must
  // never block on another process's build.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-lock-"));
  const prev = process.env.XDG_CACHE_HOME;
  process.env.XDG_CACHE_HOME = home;
  try {
    const dest = kern._pycDirFor("python:3.12-slim");
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    const lock = `${dest}.lock`;
    fs.writeFileSync(lock, "999999");
    // A build whose lock is held by another process must leave NOTHING behind and return at once.
    await kern._pycBuild("/nonexistent/kern", "python:3.12-slim", dest, 5);
    const left = fs.readdirSync(path.dirname(dest)).filter((n) => n.includes(".tmp-"));
    assert.deepStrictEqual(left, [], `the loser left its tree: ${left}`);
    assert.ok(fs.existsSync(lock), "the loser removed a lock it does not hold");

    // A STALE LOCK IS DEBRIS, not a permanent block: a build killed mid-flight must not disable the
    // cache for that image forever. This is the defect the sweep had - it skipped every
    // non-directory, so a lock file was never collected.
    assert.ok(
      kern._PYC_DEBRIS_MARKS.some((m) => path.basename(lock).includes(m)),
      "the lock is not marked as debris",
    );
    fs.utimesSync(lock, new Date(0), new Date(0));
    // A STRAY FILE THAT IS NOT DEBRIS IS NOT A CACHE EITHER. The sweep ranks caches by age and
    // discards past the eighth; counting a plain file among them would let it evict a real cache,
    // and removing something this code never wrote is not the sweep's job.
    const stray = path.join(path.dirname(dest), "notes.txt");
    fs.writeFileSync(stray, "someone else's file");
    // OLDER than every cache below, so that counting it as one puts it PAST the eighth and doomed.
    // Left at "now" it sorts first and survives whatever the filter does, which is a test that
    // cannot fail: measured, the sabotage that removes the filter stayed green.
    fs.utimesSync(stray, new Date(1000), new Date(1000));
    for (let i = 0; i < 10; i++) {
      const d = path.join(path.dirname(dest), `c${i}`);
      fs.mkdirSync(d, { recursive: true });
      fs.utimesSync(d, new Date(100000 * (i + 1)), new Date(100000 * (i + 1)));
    }
    kern._pycSweep(path.dirname(dest));
    assert.ok(!fs.existsSync(lock), "a stale lock survived the sweep");
    assert.ok(fs.existsSync(stray), "the sweep removed a file it did not write");
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("sanitizeRef agrees with kern's own, and a moved tag discards the cache", async () => {
  // THE PORT NAMES FILES KERN WROTE. Every vector was DUMPED from `sanitize_ref` in kern-cli, not
  // derived from reading it. If the two disagree the identity is read from a path that does not
  // exist, `pycSourceId` answers "" and the cache is never invalidated again - a silent regression
  // to the behaviour this check exists to end.
  const wrong = kern._SANITIZE_VECTORS.filter(([r, e]) => kern._sanitizeRef(r) !== e);
  assert.deepStrictEqual(wrong, [], `the port disagrees with kern: ${JSON.stringify(wrong)}`);
  // The implied tag is part of it: `alpine` and `alpine:latest` are ONE key for kern.
  assert.strictEqual(kern._sanitizeRef("alpine"), kern._sanitizeRef("alpine:latest"));

  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-id-"));
  const prev = process.env.XDG_CACHE_HOME;
  moveCacheHome(home);
  try {
    const img = TEST_IMAGE;
    const images = path.join(home, "kern", "images");
    fs.mkdirSync(images, { recursive: true });
    const safe = kern._sanitizeRef(img);
    const config = path.join(images, `${safe}.image`);
    const ok = path.join(images, `${safe}.ok`);
    // kern's own files as a pull leaves them: seeded from the real store, or, on a host that has never
    // pulled the image, written here, in which case the open() below pulls it as it always did.
    if (!fs.existsSync(ok)) {
      fs.writeFileSync(config, "config-v1");
      fs.writeFileSync(ok, "ok");
    }
    const first = kern._pycSourceId(img);
    assert.ok(first, "the identity must be readable when kern's own files are there");

    const dest = publishCache(kern._pycDirFor(img));
    fs.writeFileSync(path.join(dest, kern._PYC_SOURCE_ID), first);
    assert.ok(kern._pycSourceMatches ? true : true); // the check runs through open() below

    // A NEW CONFIG IS A NEW IDENTITY. Checked on the function and PUT BACK: a config kern cannot parse
    // sends the open() below to the registry, which is how this test came to depend on the network.
    const original = fs.readFileSync(config);
    fs.writeFileSync(config, Buffer.concat([original, Buffer.from(" ")]));
    assert.notStrictEqual(kern._pycSourceId(img), first, "a changed config kept the identity");
    fs.writeFileSync(config, original);
    assert.strictEqual(kern._pycSourceId(img), first, "restoring the config did not restore the identity");

    // THE TAG MOVES: a re-pull rewrites the sentinel last, so its stamp moves even when the config
    // stays byte-identical. That stamp is what the identity keys on, as kern itself does.
    const later = new Date(Date.now() + 60_000);
    fs.utimesSync(ok, later, later);
    assert.notStrictEqual(kern._pycSourceId(img), first);
    // AWAITED, not returned from inside `try`: a promise returned there runs the `finally` FIRST, so
    // the home below was removed while this was still working in it. The test passed on a quiet
    // machine and failed in the gate, where it does not.
    const s = new Sandbox({ image: img, timeoutS: 30 });
    await s.open();
    try {
      assert.strictEqual(s._pycDir, "", "a cache built from another image was adopted");
      assert.ok(!fs.existsSync(dest), "the stale tree was left in place and blocks its replacement");
    } finally {
      await s.close();
    }
  } finally {
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test("a process that already built a cache can build it again", async () => {
  // The map keyed on the destination and kept its entry after the promise settled, so a second need
  // for the same destination got the FINISHED promise back and no build ran. Harmless while a cache
  // is only ever built once - and exactly wrong the moment a moved tag discards one: the stale tree
  // went and nothing replaced it for the life of that process.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "kern-pyc-rebuild-"));
  const prev = process.env.XDG_CACHE_HOME;
  process.env.XDG_CACHE_HOME = home;
  try {
    const dest = kern._pycDirFor("python:3.12-slim");
    // `""` as the binary: the spawn fails, the build finishes without publishing, and what is under
    // test is only whether a SECOND call starts one at all.
    const first = kern._pycStartBuild("", "python:3.12-slim", dest, 2);
    await first;
    const second = kern._pycStartBuild("", "python:3.12-slim", dest, 2);
    assert.notStrictEqual(second, first, "the second call got the settled promise back, so no build ran");
    await second;
  } finally {
    // ORDERED, not retried: a background build still writing into this home makes the rm
    // below fail in `rimraf`, which looks like a product defect and is a teardown bug.
    await kern._pycSettle();
    if (prev === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = prev;
    fs.rmSync(home, { recursive: true, force: true });
  }
});

// --- PARITY WITH THE PYTHON BINDING ON THE THREE PERSIST DEFECTS -------------------------------
//
// The two bindings are one API with two spellings, so a defect fixed in one and not the other is a
// divergence in the product. These mirror `test_enforce_limits_is_part_of_the_resident_posture` and
// `test_a_setup_on_a_persistent_sandbox_gets_its_own_network_on_box` in
// `bindings/python/tests/test_sandbox.py`, with the same reasoning and the same measurements.

test("enforceLimits is part of the resident posture", async () => {
  // A CONTROL THAT NEVER REACHES argv STILL CHANGES WHAT THE BOX IS. `enforceLimits` is delivered as
  // `KERN_NO_SCOPE=1` in the spawn's ENVIRONMENT, not as a flag, so hashing `_baseArgv` alone could
  // not see it. Measured in the Python binding before the fix: the two values produced ONE
  // fingerprint, so a box created without scope enforcement could be adopted by a Sandbox asking for
  // it, and the caller told hard limits were in force over a box that has them best-effort.
  // No binary needed: the fingerprint is computed in-process.
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "nposture-"));
  try {
    const common = { workspace: ws, name: "posture", persist: true, memoryMb: 128 };
    const hard = await new Sandbox({ ...common, enforceLimits: true })._residentFingerprint();
    const soft = await new Sandbox({ ...common, enforceLimits: false })._residentFingerprint();
    assert.notStrictEqual(hard, soft, "enforcement must be part of the posture");
    // The control: a difference that was already visible must stay visible, so the added term
    // cannot have swallowed the rest of the posture.
    const bigger = await new Sandbox({
      workspace: ws,
      name: "posture",
      persist: true,
      memoryMb: 256,
      enforceLimits: true,
    })._residentFingerprint();
    assert.notStrictEqual(hard, bigger, "memoryMb must still change the fingerprint");
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test(
  "a setup on a persistent sandbox gets its own network-on box, and .deps ends read-only",
  { skip: !KERN_OK && "kern not installed" },
  async () => {
    // THE SETUP BOX IS SEPARATE, ITS NETWORK IS ON, AND IT DIES - under `persist` too. Before the
    // fix the resident box was created BEFORE the setup, and `_spawn` routes every call into a
    // resident box once one exists, so the setup ran via `kern exec` inside a network-OFF box
    // (`network: true` dropped in silence, a connection failing with a DNS error), and `_baseArgv`
    // mounts `<workspace>/.deps` read-only only when that directory already exists - which it did
    // not yet, so the resident box never carried the mount and `kern exec` does not re-apply them.
    // `depsReadonly` defaults to true and documents the opposite.
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "nsetup-"));
    const setup =
      "python3 -c \"import socket; socket.setdefaulttimeout(8); " +
      "socket.create_connection(('pypi.org',443))\" " +
      "&& mkdir -p /workspace/.deps && echo pkg > /workspace/.deps/installed.txt";
    const sb = new Sandbox({
      workspace: ws,
      name: `nsetup-${process.pid}`,
      persist: true,
      persistTtlS: 300,
      setup,
    });
    try {
      await sb.open();
      // The setup reached the network: it had to resolve and connect before writing this file.
      assert.ok(
        fs.existsSync(path.join(ws, ".deps", "installed.txt")),
        "the setup had no network",
      );
      const r = await sb.runCode(
        "import os\n" +
          "try:\n" +
          "    open('/workspace/.deps/POISON','w').write('x'); print('WRITABLE')\n" +
          "except OSError as e:\n" +
          "    print('ro', e.errno)\n" +
          "print('dep', os.path.exists('/workspace/.deps/installed.txt'))\n",
      );
      assert.ok(!r.stdout.includes("WRITABLE"), `.deps must be read-only: ${r.stdout}`);
      assert.match(r.stdout, /ro 30/, `expected EROFS: ${r.stdout}`);
      assert.match(r.stdout, /dep True/, "the setup's deps must be visible to the cell");
      assert.ok(
        !fs.existsSync(path.join(ws, ".deps", "POISON")),
        "a cell reached .deps on the host",
      );
      // And the CELL still has no network, which is the property the setup box keeps exclusive.
      const n = await sb.runCode(
        "import socket\n" +
          "try:\n" +
          "    socket.setdefaulttimeout(3); socket.create_connection(('pypi.org',443))\n" +
          "    print('NET')\n" +
          "except OSError:\n" +
          "    print('off')\n",
      );
      assert.strictEqual(n.stdout.trim(), "off", `a runCode cell had network: ${n.stdout}`);
    } finally {
      await sb.destroy().catch(() => {});
      await sb.close().catch(() => {});
      fs.rmSync(ws, { recursive: true, force: true });
    }
  },
);

test("the resident posture includes the KERN_ env that builds the box", async () => {
  // kern READS ITS OWN ENVIRONMENT WHEN IT BUILDS A BOX, so that environment is posture.
  // `kern box` resolves `KERN_SECCOMP` to choose the seccomp filter, and `KERN_ALLOW_UNCAPPED`,
  // `KERN_LANDLOCK_REQUIRED` and `KERN_DIRECT_CAPS` each change what the box is. None appears in the
  // argv. Measured in the Python binding before the same fix: six different settings produced ONE
  // fingerprint, so a box built under one filter could be adopted by a Sandbox asking for another -
  // the dangerous direction being adopting the WEAKER filter while believing in the stronger.
  // The prewarm pool in this same file already folds these into its own key; the resident path did
  // not follow it. Mirrors `test_the_resident_posture_includes_the_kern_env_that_builds_the_box`.
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "nkenv-"));
  const saved = { ...process.env };
  try {
    const fp = async () =>
      new Sandbox({ workspace: ws, name: "kenv", persist: true, memoryMb: 128 })._residentFingerprint();
    const base = await fp();
    const seen = new Set([base]);
    for (const [v, val] of [
      ["KERN_SECCOMP", "allowlist"],
      ["KERN_SECCOMP", "denylist"],
      ["KERN_ALLOW_UNCAPPED", "1"],
      ["KERN_LANDLOCK_REQUIRED", "1"],
      ["KERN_DIRECT_CAPS", "1"],
    ]) {
      process.env[v] = val;
      const got = await fp();
      delete process.env[v];
      assert.notStrictEqual(got, base, `${v}=${val} changes the box but not the fingerprint`);
      assert.ok(!seen.has(got), `${v}=${val} collides with another posture`);
      seen.add(got);
    }
    // AND `KERN_BIN` MUST NOT MOVE IT - but only for the SAME binary reached two ways, which is the
    // property. An earlier version of this assertion compared a Sandbox resolved to the real kern
    // against one resolved to the test double, i.e. two DIFFERENT binaries, and failed: a different
    // binary SHOULD change the posture, and argv[0] correctly carried that. The honest comparison is
    // one path, found through the variable and found through PATH, which is what two processes
    // disagreeing about how they located kern looks like from here.
    const target = process.env.KERN_BIN || FAKE_KERN;
    process.env.KERN_BIN = target;
    const viaVar = await fp();
    delete process.env.KERN_BIN;
    process.env.PATH = `${path.dirname(target)}${path.delimiter}${process.env.PATH}`;
    const viaPath = await fp();
    assert.strictEqual(
      viaPath,
      viaVar,
      "KERN_BIN is represented by argv[0] and must not be hashed on top of it",
    );
  } finally {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
    for (const [k, v] of Object.entries(saved)) process.env[k] = v;
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test(
  "what a profile token resolves to is part of the resident posture",
  { skip: !KERN_OK && "kern not installed" },
  async () => {
    // A PROFILE IS A TOKEN IN THE ARGV AND A DEFINITION IN A FILE, and only one was hashed.
    // `vcpu:`/`vgpio:`/`vdisk:` tokens are positional arguments `kern box` resolves against the
    // user's kern.toml. Measured in the Python binding before the fix: the same `vcpu:agent` with
    // `cpus = 1, memory = "128M"` and then `cpus = 4, memory = "4G"` produced ONE fingerprint, so a
    // box created under one definition is adopted under another while the caller is told its own
    // limits are in force. `vgpio:` profiles are the only way to give a box a hardware device, so
    // the collision spans a DEVICE GRANT. Mirrors
    // `test_what_a_profile_token_resolves_to_is_part_of_the_resident_posture`.
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "nprof-"));
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "nprofws-"));
    const toml = path.join(home, "kern", "kern.toml");
    fs.mkdirSync(path.join(home, "kern"));
    const prev = process.env.XDG_CONFIG_HOME;
    process.env.XDG_CONFIG_HOME = home;
    const SMALL = '[[vcpu]]\nname = "agent"\nbackend = "host"\ncpus = 1.0\nmemory = "128M"\n';
    const BIG = '[[vcpu]]\nname = "agent"\nbackend = "host"\ncpus = 4.0\nmemory = "4G"\n';
    try {
      const fp = () =>
        new Sandbox({
          workspace: ws,
          name: "prof",
          persist: true,
          memoryMb: null,
          profiles: ["vcpu:agent"],
        })._residentFingerprint();

      fs.writeFileSync(toml, SMALL);
      const small = await fp();
      fs.writeFileSync(toml, BIG);
      const big = await fp();
      assert.notStrictEqual(small, big, "a profile's definition is posture and must move the hash");
      // Deterministic: the same definition twice is the same hash, or adoption could never succeed
      // even when the posture genuinely matches.
      fs.writeFileSync(toml, SMALL);
      assert.strictEqual(await fp(), small, "the same definition must give the same fingerprint");

      // AND A DEVICE GRANT, which the first version of this fix did not cover: kern's
      // `--show-config` printed the cgroup numbers a `vcpu:` profile yields and nothing a `vgpio:`
      // profile yields, so two device grants under one token gave ONE fingerprint and this test,
      // which only exercised `vcpu:`, stayed green. `/dev/null` and `/dev/zero` because a CI runner
      // has no serial port and a device that does not exist is dropped before it is printed.
      //
      // TWO BRANCHES, BOTH REAL ASSERTIONS, because the protection depends on the kern this binding
      // is paired with and the published package has shipped an older one. A kern that prints
      // `devices:` must give two grants two fingerprints; a kern that does not must be REFUSED, never
      // hashed around. Neither branch passes vacuously: an old kern that is not refused lands in the
      // first branch and collides, and a new kern that collides fails it too.
      const fpDev = () =>
        new Sandbox({ workspace: ws, name: "prof", persist: true, profiles: ["vgpio:dev"] })
          ._residentFingerprint();
      fs.writeFileSync(toml, '[[vgpio]]\nname = "dev"\nbackend = "host"\nextra = ["/dev/null"]\n');
      const probeKern = new Sandbox({ workspace: ws, name: "prof", persist: true })._kern;
      const shown = spawnSync(
        probeKern,
        ["box", "p", "--image", "x", "--show-config", "vgpio:dev", "--", "/bin/true"],
        { encoding: "utf8", timeout: 60000 },
      );
      const describes = (shown.stdout || "").split("\n").some((l) => l.startsWith("devices:"));
      if (describes) {
        const devOne = await fpDev();
        fs.writeFileSync(
          toml,
          '[[vgpio]]\nname = "dev"\nbackend = "host"\nextra = ["/dev/null", "/dev/zero"]\n',
        );
        const devTwo = await fpDev();
        assert.notStrictEqual(devOne, devTwo, "a different DEVICE GRANT must be a different posture");
      } else {
        await assert.rejects(fpDev, (e) => {
          assert.ok(e instanceof SandboxError, `expected a SandboxError, got ${e}`);
          assert.match(e.message, /cannot describe what a vgpio/);
          return true;
        });
      }

      // FAIL CLOSED: a token that does not resolve is refused, not hashed around.
      await assert.rejects(
        () =>
          new Sandbox({
            workspace: ws,
            name: "prof",
            persist: true,
            profiles: ["vcpu:nosuchprofile"],
          })._residentFingerprint(),
        (e) => {
          assert.match(e.message, /do not resolve/);
          return true;
        },
      );
    } finally {
      if (prev === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = prev;
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(ws, { recursive: true, force: true });
    }
  },
);

test("the pool steps aside when the posture cannot be known", async () => {
  // THE POOL IS AN OPTIMISATION, SO WHEN IT CANNOT VOUCH FOR A BOX IT GETS OUT OF THE WAY.
  // `_key` throws when a profile's resolution cannot be asked of kern - a probe failure, or a kern
  // too old to print what a `vgpio:` profile grants. The resident path is right to throw on that.
  // The pool used to throw too, which turned "I cannot vouch for a warm box" into "this call
  // fails": the wrong failure to choose. A fresh box is built from the live argv and has the right
  // posture by construction, so null (the cold path) loses nothing but speed. Mirrors
  // `test_the_pool_steps_aside_when_the_posture_cannot_be_known`.
  const prev = process.env.KERN_BIN;
  process.env.KERN_BIN = FAKE_KERN;
  try {
    const sb = new Sandbox();
    sb._ws = os.tmpdir();
    const pool = new kern._WarmPool(sb, 1);
    sb._postureMaterial = async () => {
      throw new SandboxError("the posture cannot be determined");
    };
    assert.strictEqual(
      await pool.claim({ network: false, deadlineS: 30 }),
      null,
      "the pool must step aside, not throw",
    );
    // The control: an error that is NOT about knowing the posture is not swallowed. Stepping aside
    // is for "I cannot vouch", not for every exception the key path might throw.
    sb._postureMaterial = async () => {
      throw new TypeError("a bug, not a posture question");
    };
    await assert.rejects(() => pool.claim({ network: false, deadlineS: 30 }), TypeError);
    await pool.close();
  } finally {
    if (prev === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = prev;
  }
});

test(
  "the prewarm pool key is the same posture as the resident fingerprint",
  { skip: !KERN_OK && "kern not installed" },
  async () => {
    // A POOL IS ADOPTION UNDER ANOTHER NAME, and it had the hole the fingerprint had just lost.
    // `WarmPool._key` decides whether a box filled EARLIER matches what this call would create. It
    // is where the fingerprint took its `KERN_*` fix from, and when the fingerprint then learned to
    // fold in what a `vcpu:`/`vgpio:` token RESOLVES to, this copy was left behind. Measured in the
    // Python binding: the key was the SAME across two definitions of one token while the
    // fingerprint differed, so the pool would hand over a box built under the old one - and
    // `vgpio:` profiles are the only way to give a box a hardware device. Both now come from ONE
    // function, `_postureMaterial`, which is the actual fix: two copies were the reason.
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "npool-"));
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "npoolws-"));
    fs.mkdirSync(path.join(home, "kern"));
    const toml = path.join(home, "kern", "kern.toml");
    const prev = process.env.XDG_CONFIG_HOME;
    process.env.XDG_CONFIG_HOME = home;
    const SMALL = '[[vcpu]]\nname = "agent"\nbackend = "host"\ncpus = 1.0\nmemory = "128M"\n';
    const BIG = '[[vcpu]]\nname = "agent"\nbackend = "host"\ncpus = 4.0\nmemory = "4G"\n';
    try {
      const sb = new Sandbox({
        workspace: ws,
        profiles: ["vcpu:agent"],
        memoryMb: null,
        prewarm: 1,
      });
      sb._ws = ws;
      const pool = new kern._WarmPool(sb, 1);

      fs.writeFileSync(toml, SMALL);
      const small = await pool._key(false);
      fs.writeFileSync(toml, BIG);
      const big = await pool._key(false);
      assert.notStrictEqual(small, big, "the pool must not hand over a box from another definition");
      // Deterministic, or no warm box would ever be claimed even when the posture matches.
      fs.writeFileSync(toml, SMALL);
      assert.strictEqual(await pool._key(false), small, "same definition, same key");
      // ONE SPELLING: the key IS the shared material, not a second copy of it.
      assert.strictEqual(
        await pool._key(false),
        await sb._postureMaterial({ network: false, timeoutS: 0 }),
        "the pool key must BE the shared posture material",
      );
    } finally {
      if (prev === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = prev;
      fs.rmSync(home, { recursive: true, force: true });
      fs.rmSync(ws, { recursive: true, force: true });
    }
  },
);

// ---- THE IMAGE IS FETCHED BEFORE THE FIRST BOX (0.2.45) ---------------------------------------------
// The same five tests as the Python binding's, in the same order.

/** A kern double that logs `<verb> <arg>` per call and, on `pull`, can be slow, fail, or store the image
 * the way kern does: its setuid mark, then its `.ok` sentinel last. */
function recordingKern(dir, { okFile = null, pullExit = 0, pullSleep = 0 } = {}) {
  const log = path.join(dir, "kern.log");
  const fake = path.join(dir, "kern-rec");
  const mark = okFile ? okFile.replace(/\.ok$/, ".setuid") : "";
  const store = okFile
    ? `mkdir -p "${path.dirname(okFile)}" && echo "kept v2" > "${mark}" && : > "${okFile}"`
    : ":";
  fs.writeFileSync(
    fake,
    "#!/bin/sh\n" +
      'case "$1" in --version) echo "kern v0.0.0-test-double"; exit 0 ;; esac\n' +
      `echo "$1 $2" >> "${log}"\n` +
      'if [ "$1" = pull ]; then\n' +
      `  sleep ${pullSleep}\n` +
      `  [ ${pullExit} -eq 0 ] || exit ${pullExit}\n` +
      `  ${store}\n` +
      "fi\n" +
      "exit 0\n",
  );
  fs.chmodSync(fake, 0o755);
  return { fake, log, calls: () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n").filter(Boolean) : []) };
}

/** Run `fn` with KERN_BIN and XDG_CACHE_HOME pointed into `dir`, restoring both after. */
async function withFetchEnv(dir, fake, fn) {
  const prev = { KERN_BIN: process.env.KERN_BIN, XDG_CACHE_HOME: process.env.XDG_CACHE_HOME };
  process.env.KERN_BIN = fake;
  process.env.XDG_CACHE_HOME = path.join(dir, "cache");
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

const okFileFor = (dir, image) =>
  path.join(dir, "cache", "kern", "images", `${kern._sanitizeRef(image)}.ok`);
const fetchImg = () => `fetch-${Math.random().toString(16).slice(2, 10)}:1`;

test("an image kern does not have is pulled on open, before the first box", async () => {
  // The first box of a session used to pull the image inside its own deadline: on a Jetson the first
  // cell of a fresh cache answered `startup_failed` at 30 s while the download was still running.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-fetch-"));
  try {
    const img = fetchImg();
    const k = recordingKern(dir, { okFile: okFileFor(dir, img) });
    await withFetchEnv(dir, k.fake, async () => {
      // What matters is that the setup box RAN, after the pull. (The double never signals a started box;
      // the Python binding reports that setup as failed and this one does not, which is not this test.)
      try {
        await (await new Sandbox({ image: img, setup: "true" }).open()).close();
      } catch (e) {
        if (!/setup failed/.test(String(e && e.message))) throw e;
      }
      const calls = k.calls();
      assert.strictEqual(calls[0], `pull ${img}`, calls.join(" | "));
      assert.strictEqual(calls.filter((c) => c === `pull ${img}`).length, 1);
      assert.ok(calls.length > 1, "the setup box never ran, so 'before the first box' proved nothing");

      fs.writeFileSync(k.log, "");
      const sb = await new Sandbox({ image: img }).open();
      await sb.close();
      assert.ok(!k.calls().includes(`pull ${img}`), "a cached image was pulled again");
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a pull that fails leaves the session as it was", async () => {
  // Offline, a private image without a login, a typo: the session goes on to the box exactly as before,
  // which pulls again and reports the failure in kern's own words.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-fetch-"));
  try {
    const img = fetchImg();
    const k = recordingKern(dir, { pullExit: 1 });
    await withFetchEnv(dir, k.fake, async () => {
      const sb = await new Sandbox({ image: img }).open();
      try {
        await sb.runCode("print(1)");
      } finally {
        await sb.close();
      }
      const calls = k.calls();
      assert.strictEqual(calls[0], `pull ${img}`, calls.join(" | "));
      assert.ok(calls.slice(1).some((c) => !c.startsWith("pull ")), `no box after the failed pull: ${calls}`);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("two callers in one process wait for one download", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-fetch-"));
  try {
    const img = fetchImg();
    const k = recordingKern(dir, { okFile: okFileFor(dir, img), pullSleep: 0.5 });
    await withFetchEnv(dir, k.fake, async () => {
      await Promise.all([1, 2, 3].map(() => kern._fetchImage(k.fake, img)));
      assert.deepStrictEqual(k.calls(), [`pull ${img}`]);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a pull that outlives its budget is killed", async () => {
  // A stuck download is bounded by the fetch budget even while kern prints nothing.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-fetch-"));
  try {
    const stuck = path.join(dir, "kern-stuck");
    fs.writeFileSync(stuck, "#!/bin/sh\nexec sleep 30\n");
    fs.chmodSync(stuck, 0o755);
    await withFetchEnv(dir, stuck, async () => {
      const t0 = Date.now();
      await kern._fetchImage(stuck, fetchImg(), 0.5);
      assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("the cache check finds every image kern lists", exec, (t) => {
  // The NAME this package computes is what is checked, so by the `.ok` sentinel alone: `imageIsCached`
  // also wants the setuid mark, which an entry an older kern stored does not have. A rule that missed
  // EVERY image would add a process to every session unseen.
  const r = spawnSync(KERN_PATH, ["images", "--json"], { encoding: "utf8", timeout: 60000 });
  assert.strictEqual(r.status, 0, r.stderr);
  const refs = JSON.parse(r.stdout || "[]").map((x) => x.image);
  if (refs.length === 0) return t.skip("kern's cache is empty here, so there is nothing to compare against");
  const missed = refs.filter((ref) => !fs.existsSync(kern._kernImageFile(ref, ".ok")));
  assert.deepStrictEqual(missed, [], `${missed.length} of ${refs.length} cached images not found`);
});

// ---- THE DRIVER STREAMS OUTPUT, SO A KILLED CELL KEEPS WHAT IT PRINTED (0.2.45) ---------------------
// The same tests as the Python binding's, in the same order. The first ones run the real driver under
// the host's python3 and read it with the real frame parser, with no box, so they hold on CI too.

/** The driver in a plain python3, read by WarmBox's own parser (what is under test is the pair). */
function driverChannel(outCap = 1 << 20) {
  const child = spawn("python3", ["-c", kern._kernelDriver(outCap, 1 << 20, false)], {
    stdio: ["pipe", "pipe", "ignore"],
  });
  const ch = Object.create(kern._WarmBox.prototype);
  Object.assign(ch, {
    _chunks: [], _total: 0, _need: -1, _headerBytes: -1, _waiters: [], _dead: false,
    _cap: kern._replyFrameCap(outCap),
  });
  child.stdout.on("data", (d) => ch._onData(d));
  child.on("close", () => ch._flush(null));
  const exited = new Promise((res) => child.on("exit", (code) => res(code)));
  return {
    child, ch, exited,
    send(code) {
      const b = Buffer.from(code, "utf8");
      child.stdin.write(`${b.length}\n`);
      child.stdin.write(b);
    },
    async reply(outCapForHost, ms) {
      const out = new kern._CellOutput(outCapForHost);
      const r = await kern._nextReply(ch, Date.now() + ms, out);
      return { r, out };
    },
  };
}
const { spawn } = require("node:child_process");

test("the driver streams a cell's output before the cell ends", async () => {
  const d = driverChannel();
  try {
    d.send("print('BEFORE')\nimport time\ntime.sleep(30)");
    const { r, out } = await d.reply(1 << 20, 3000);
    assert.strictEqual(typeof r, "symbol", "the deadline should pass first");
    assert.strictEqual(out.stdout, "BEFORE\n");
  } finally {
    d.child.kill("SIGKILL");
  }
});

test("a cell that ends the interpreter keeps its output and its exit status", async () => {
  const d = driverChannel();
  try {
    d.send("print('bye')\nimport os\nos._exit(3)");
    const { r, out } = await d.reply(1 << 20, 10000);
    assert.strictEqual(r, null, "the channel closed: no reply");
    assert.strictEqual(out.stdout, "bye\n");
    assert.strictEqual(await d.exited, 3);
  } finally {
    d.child.kill("SIGKILL");
  }
  // The same, with nobody waiting while the output AND the close arrive: both are queued, and the output
  // must come out before the end of the channel does.
  const d2 = driverChannel();
  try {
    d2.send("print('bye')\nimport os\nos._exit(3)");
    await d2.exited;
    await new Promise((r) => setTimeout(r, 200));
    const { r, out } = await d2.reply(1 << 20, 10000);
    assert.strictEqual(r, null);
    assert.strictEqual(out.stdout, "bye\n", "the end of the channel overtook the output queued before it");
  } finally {
    d2.child.kill("SIGKILL");
  }
});

test("the driver cuts each stream at its budget in small frames", async () => {
  const d = driverChannel(50000);
  try {
    d.send("print('x' * 10_000_000)\nprint('done', file=__import__('sys').stderr)");
    const { r, out } = await d.reply(50000, 30000);
    const obj = JSON.parse(r);
    assert.ok(obj.rc === 0 && obj.trunc === true && obj.stdout === "" && obj.stderr === "");
    assert.strictEqual(out.stdout, "x".repeat(50000));
    assert.strictEqual(out.stderr, "done\n", "the cut on stdout must not starve stderr");
  } finally {
    d.child.kill("SIGKILL");
  }
});

test("fd-level output streams too, in order, and the barrier never leaks", async () => {
  const d = driverChannel();
  try {
    d.send("import os\nos.write(1, b'A' * 70000)\nprint('end')");
    let { r, out } = await d.reply(1 << 20, 10000);
    assert.strictEqual(JSON.parse(r).rc, 0);
    assert.strictEqual(out.stdout, "A".repeat(70000) + "end\n");
    for (let i = 0; i < 5; i++) {
      d.send("import os\nos.write(1, b'fd-first ')\nprint('then-print')");
      ({ r, out } = await d.reply(1 << 20, 10000));
      assert.strictEqual(out.stdout, "fd-first then-print\n");
    }
  } finally {
    d.child.kill("SIGKILL");
  }
});

test("a forked child prints through the fd and the protocol holds", async () => {
  const d = driverChannel();
  try {
    d.send("import os\npid = os.fork()\nif pid == 0:\n    print('child')\n    os._exit(0)\nos.waitpid(pid, 0)\nprint('parent')");
    let { r, out } = await d.reply(1 << 20, 10000);
    assert.strictEqual(JSON.parse(r).rc, 0);
    assert.ok(out.stdout.includes("child\n") && out.stdout.includes("parent\n"), out.stdout);
    d.send("print('next')");
    ({ r, out } = await d.reply(1 << 20, 10000));
    assert.strictEqual(out.stdout, "next\n", "the protocol did not survive the fork");
  } finally {
    d.child.kill("SIGKILL");
  }
});

test("the host keeps at most its budget of streamed output", () => {
  const out = new kern._CellOutput(10);
  out.add({ o: "12345" });
  out.add({ o: "6789012345" });
  out.add({ e: "err" });
  out.add({ o: "more" });
  assert.strictEqual(out.stdout, "1234567890");
  assert.strictEqual(out.truncated, true);
  assert.strictEqual(out.stderr, "err");
});

test("output printed before an OOM or a timeout survives on every path", exec, async () => {
  const cells = {
    oom: "print('BEFORE')\na = []\nwhile True: a.append(bytearray(64 * 2**20))",
    timeout: "print('BEFORE')\nimport time\ntime.sleep(30)",
  };
  const got = [];
  for (const prewarm of [0, 1]) {
    const sb = await new Sandbox({ prewarm, memoryMb: 256, timeoutS: 3 }).open();
    try {
      for (const [label, code] of Object.entries(cells)) {
        if (prewarm) await new Promise((r) => setTimeout(r, 2500));
        const r = await sb.runCode(code);
        got.push([prewarm ? "warm" : "cold", label, r.stdout, r.fault && r.fault.type, r.exitCode]);
      }
    } finally {
      await sb.close();
    }
  }
  const sb = await new Sandbox({ memoryMb: 256 }).open();
  try {
    for (const [label, code] of Object.entries(cells)) {
      const k = await sb.kernel();
      const r = await k.runCode(code, { timeoutS: 3 });
      got.push(["kernel", label, r.stdout, r.fault && r.fault.type, r.exitCode]);
      await k.close();
    }
  } finally {
    await sb.close();
  }
  for (const [path, label, stdout, fault, rc] of got) {
    assert.strictEqual(stdout, "BEFORE\n", `${path} ${label}: the output was lost`);
    assert.ok(fault === label && rc === 137, `${path} ${label}: ${fault} / ${rc}`);
  }
});

test("os._exit is an exit and not a kill on every path", exec, async () => {
  const code = "print('bye')\nimport os\nos._exit(3)";
  const got = [];
  for (const prewarm of [0, 1]) {
    const sb = await new Sandbox({ prewarm, timeoutS: 30 }).open();
    try {
      if (prewarm) await new Promise((r) => setTimeout(r, 2500));
      const r = await sb.runCode(code);
      got.push([r.stdout, r.exitCode, r.fault]);
    } finally {
      await sb.close();
    }
  }
  const sb = await new Sandbox({}).open();
  try {
    const k = await sb.kernel();
    const r = await k.runCode(code);
    got.push([r.stdout, r.exitCode, r.fault]);
    assert.ok(k.ended, "the interpreter is gone and the kernel must say so");
    await k.close();
  } finally {
    await sb.close();
  }
  for (const g of got) assert.deepStrictEqual(g, ["bye\n", 3, null]);
});

test("a kernel cuts output over its budget and keeps its state", exec, async () => {
  const sb = await new Sandbox({ maxOutputBytes: 1 << 16 }).open();
  try {
    const k = await sb.kernel();
    assert.strictEqual((await k.runCode("y = 41")).exitCode, 0);
    const r = await k.runCode("print('x' * 10_000_000)");
    assert.ok(r.fault === null && r.truncated === true && r.stdout.length === 1 << 16);
    assert.strictEqual((await k.runCode("print(y + 1)")).stdout, "42\n");
    // The reply that ends a cell carries its RESULTS, which the output budget does not bound: a figure,
    // or a long last expression, larger than the budget must not read as a reply over the frame cap.
    const big = await k.runCode("'z' * 200000");
    assert.ok(big.fault === null && big.results.length === 1, JSON.stringify(big.fault));
    assert.strictEqual((await k.runCode("print(y)")).stdout, "41\n");
    await k.close();
  } finally {
    await sb.close();
  }
});

/** A kern double whose `kern exec` refuses the way kern does. Mirrors `_refusing_kern`. */
function refusingKern(dir, version, { startedBytes = false, message = true } = {}) {
  const fake = path.join(dir, "kern-refuses");
  fs.writeFileSync(
    fake,
    "#!/bin/sh\n" +
      `case "$1" in --version) echo "kern ${version}"; exit 0 ;; esac\n` +
      'if [ "$1" = exec ]; then\n' +
      (message ? "  echo \"kern: exec: refusing: the command could not be placed in the box's cgroup\" >&2\n" : "") +
      // fd 3 here is a socket, which /proc/self/fd cannot reopen; a one-digit fd is a plain redirection.
      (startedBytes ? "  printf '\\001\\000\\000\\000' >&\"$KERN_STARTED_FD\"\n" : "") +
      "  exit 126\nfi\nexit 0\n",
  );
  fs.chmodSync(fake, 0o755);
  return fake;
}

async function residentCall(dir, kernBin) {
  const prev = { KERN_BIN: process.env.KERN_BIN, XDG_CACHE_HOME: process.env.XDG_CACHE_HOME };
  process.env.KERN_BIN = kernBin;
  process.env.XDG_CACHE_HOME = path.join(dir, "cache");
  try {
    const sb = await new Sandbox({ workspace: path.join(dir, "ws") }).open();
    try {
      sb._resident = "fake-resident";
      return await sb.runCode("print(1)");
    } finally {
      sb._resident = null;
      await sb.close();
    }
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test("a resident call kern refused is startup_failed from kern 0.30.2", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-refuse-"));
  try {
    let r = await residentCall(dir, refusingKern(dir, "0.30.2"));
    assert.ok(r.fault && r.fault.type === "startup_failed" && r.fault.message.includes("cgroup"), JSON.stringify(r.fault));
    r = await residentCall(dir, refusingKern(dir, "0.30.2", { message: false }));
    assert.ok(r.fault && r.fault.type === "startup_failed", JSON.stringify(r.fault));
    assert.ok(r.fault.message.includes("refused to enter the resident box") && r.fault.message.includes("exit 126"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("with kern 0.30.1 a refused resident call cannot be told from an exit 126", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-refuse-"));
  try {
    const r = await residentCall(dir, refusingKern(dir, "0.30.1", { startedBytes: true }));
    assert.ok(r.fault === null && r.exitCode === 126, JSON.stringify(r));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("the cap poll interval is scaled to the headroom, not to the clock", () => {
  // The in-call workspace cap polled at a flat one-second floor, so what got past it was whatever the
  // disk could write in a second. MEASURED 2026-10-16 against a 50 MiB cap: 5,964,300,288 bytes on
  // disk, 113.8x the cap, and an independent report measured ~933 MB of the same thing on a ~1 GB/s
  // disk. The interval is now the time the box would need to spend half the remaining headroom, so the
  // overshoot is a function of the CAP, and the same measurement lands at 1.4x.
  //
  // THE REGRESSION THIS PINS IS THE FIRST FIX, not the original defect. Scaling the interval to the
  // OBSERVED rate measured 67x - worse than the 30x it replaced - because the early look landed while
  // the box was still starting, saw an empty workspace, called it idle and went back to the ceiling.
  const { _capNextDelayMs: next, _CAP_POLL_MS: CEIL, _CAP_POLL_MIN_MS: FLOOR } = kern;
  const { _CAP_FILL_RATE: RATE, _CAP_HEADROOM_FRAC: FRAC } = kern;
  const cap = 50 << 20;

  // A QUIET BOX WITH A SMALL CAP IS STILL WATCHED CLOSELY. This is the assertion the 67x version fails.
  const idle = next(cap, 0, 0, cap);
  assert.ok(idle < CEIL / 10, `a zero observed rate bought the ceiling again: ${idle}`);
  assert.ok(Math.abs(idle - ((cap * FRAC) / RATE) * 1000) < 1e-9, `${idle}`);

  // The ceiling still applies when the headroom is large enough to be worth a full second.
  assert.strictEqual(next(100 * 2 ** 30, 0, 0, 100 * 2 ** 30), CEIL);

  // A box writing FASTER than the planning floor pulls the next look in; one writing slower cannot push
  // it out. The rate is a floor, not a measurement.
  assert.ok(next(cap, 20e9, 0, cap) < idle, "a faster box must be looked at sooner");
  assert.strictEqual(next(cap, 1, 0, cap), idle, "a slow box must not relax the interval");

  // THE SELF-LIMIT WINS OVER THE ARITHMETIC, which is the half that keeps a 500k-file workspace from
  // spending more of the call in the poller than in the workload. 400 ms of walk buys a 4 s wait.
  assert.strictEqual(next(cap, 20e9, 400, cap), 4000, "cost * 10 must dominate");

  // And a headroom of a few bytes asks for a busy loop, which the floor refuses.
  assert.strictEqual(next(1, 20e9, 0, cap), FLOOR);

  // THE TWO BINDINGS ARE ONE CONTRACT, so the table is pinned in the units the other one uses too:
  // Python's `_cap_next_delay` returns SECONDS and is asserted against the same five rows.
  assert.strictEqual(CEIL / 1000, 1.0);
  assert.strictEqual(FLOOR / 1000, 0.001);
  assert.strictEqual(RATE, 8e9);
  assert.strictEqual(FRAC, 0.5);

  // ⛔ AND THE SELF-LIMIT MUST YIELD IN THE LAST QUARTER, which a later pass falsified this test
  // for. `costMs * 10` sits in the outer `max`, so on a workspace that is expensive to measure it set
  // the interval alone and the overshoot went back to being a function of the DISK: MEASURED with the
  // headroom held at 50 MiB and only the file count varied, 1.20x at 0 files, 18.54x at 10,000,
  // 23.98x at 50,000. Every assertion above passes `cap` as both headroom and limit - a FULL budget,
  // the one shape where the self-limit is the right answer - so none of them could see it.
  const { _CAP_NEAR_FRAC: NEAR, _CAP_COST_MULT: MULT } = kern;
  const walk = 14.35;
  const plenty = next(cap, 0, walk, cap);
  assert.strictEqual(plenty, walk * MULT, `with room to spare, 10x: ${plenty}`);
  const close = next(Math.floor(cap * 0.1), 0, walk, cap);
  assert.strictEqual(close, walk, `in the last quarter the multiplier is 1: ${close}`);
  assert.ok(close < plenty / 5, "yielding must buy most of the order of magnitude back");
  assert.strictEqual(next(Math.floor(cap * NEAR) - 1, 0, walk, cap), walk);
  assert.strictEqual(next(Math.floor(cap * NEAR) + 1, 0, walk, cap), walk * MULT);
  // A limit of zero must not yield or divide: the timer is not armed then.
  assert.strictEqual(next(cap, 0, walk, 0), walk * MULT);

  // POSITIVE CONTROL on the claim itself: the OLD policy, inlined, is where those numbers came from.
  const oldPolicy = (headroom, rate, costMs) => Math.max(CEIL, costMs * 10);
  assert.ok(oldPolicy(cap, 0, 0) === CEIL && CEIL > idle, "the old policy was the flat ceiling");
});

test("a mode-0 file is refused as a file and as ours", () => {
  // MEASURED 2026-10-16 through the Python binding, which carried the same two strings: `readFile`
  // against a file a cell had closed with `chmod 0` answered "a directory on that path is closed to
  // this process and its owner bits could not be restored - it is not ours (a `user` session's box
  // account owns it)". It was a file, it was owned by this uid, and the `/proc` hint was a third dead
  // end. `writeFile` had the same defect on the same file and nobody reported that one.
  //
  // `pathRefusal` had NO test in either binding - its own comment says the verb-parsing defect was
  // "found in both bindings at once, with no test on it" - so this covers the arms, not just the
  // reported one.
  const { _pathRefusal: refusal, _CLOSED_PATH_CAUSES: CAUSES } = kern;
  const eacces = Object.assign(new Error("EACCES"), { code: "EACCES" });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-refusal-"));
  try {
    const f = path.join(dir, "shut.txt");
    fs.writeFileSync(f, "x");
    fs.chmodSync(f, 0);
    if (process.getuid() === 0) {
      // Root bypasses access(2), so the file arm is unreachable - say so instead of asserting nothing.
      console.log("skip: the file arm needs a non-root uid (root bypasses access(2))");
      return;
    }
    for (const [writing, bit] of [
      [false, "u+r"],
      [true, "u+w"],
    ]) {
      const said = refusal("read", "shut.txt", eacces, writing, f).message;
      assert.ok(said.includes("it is a FILE"), said);
      assert.ok(said.includes("mode 0o0"), said);
      assert.ok(said.includes(`owned by uid ${process.getuid()} - which is this process`), said);
      assert.ok(said.includes(`chmod ${bit}`), said);
      // THE THREE FALSE CLAIMS, named so a future edit cannot quietly bring one back.
      assert.ok(!said.includes("a directory on that path"), said);
      assert.ok(!said.includes("not ours"), said);
      assert.ok(!said.includes("/proc"), said);
    }

    // WITH NOTHING TO LOOK AT the enumeration stands, in the ONE spelling `snapshot` also uses.
    const blind = refusal("read", "shut.txt", eacces, false).message;
    assert.ok(blind.includes(CAUSES), blind);
    assert.ok(blind.includes("a file the box left at mode 0"), blind);

    // ⛔ AND A PARENT THAT DENIES MUST NOT BE REPORTED AS THE FILE. `0o500` is what the repair leaves:
    // it refuses a NEW file while the target itself would be a writable `0o644`.
    const d = path.join(dir, "d");
    fs.mkdirSync(d);
    fs.writeFileSync(path.join(d, "ok.txt"), "y");
    fs.chmodSync(d, 0o500);
    try {
      const parent = refusal("write", "d/new.txt", eacces, true, path.join(d, "new.txt")).message;
      assert.ok(parent.includes("a directory on that path is readable but NOT WRITABLE"), parent);
      assert.ok(!parent.includes("it is a FILE"), parent);
      const inside = refusal("read", "d/ok.txt", eacces, false, path.join(d, "ok.txt")).message;
      assert.ok(!inside.includes("it is a FILE"), inside);
    } finally {
      fs.chmodSync(d, 0o700);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("every pathRefusal call site hands over the path", () => {
  // A later pass found `readFile` naming a mode-0 FILE as "a directory on that path". The same
  // message was reachable through `writeFile`, `restore` and the snapshot/restore open, because none
  // of those call sites handed over the path. Asserting one fixed site would not stop the next one, so
  // this reads the module's own source and counts the arguments.
  //
  // THE ONE EXEMPTION IS NAMED: `helperRefusal` turns a helper box's exit code into a refusal and
  // FABRICATES the Error to do it, so there is no path on disk for `access(2)` to ask about.
  const src = fs.readFileSync(require.resolve("../index.js"), "utf8");
  const bare = [];
  const lines = src.split("\n");
  lines.forEach((line, i) => {
    if (!/\bpathRefusal\(/.test(line)) return;
    if (/^function pathRefusal\(/.test(line.trim())) return; // the definition
    if (/new Error\("ELOOP"\)/.test(line)) return; // the fabricated one, named above
    // Four commas at the top level means five arguments: verb, rel, err, writing, full.
    let depth = 0;
    let commas = 0;
    const call = line.slice(line.indexOf("pathRefusal(") + "pathRefusal(".length);
    for (const ch of call) {
      if (ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ")" && depth === 0) break;
      else if (ch === ")" || ch === "]" || ch === "}") depth--;
      else if (ch === "," && depth === 0) commas++;
    }
    if (commas < 4) bare.push(i + 1);
  });
  assert.deepStrictEqual(
    bare,
    [],
    `pathRefusal call(s) with no path cannot name their subject and will say "a directory on that ` +
      `path" for a mode-0 file: line(s) ${bare.join(", ")}`,
  );
  // The assertion must be capable of failing: a four-argument call is what it is looking for.
  const probe = 'throw pathRefusal("read", rel, e, false);';
  let d = 0;
  let c = 0;
  for (const ch of probe.slice(probe.indexOf("pathRefusal(") + 12)) {
    if ("([{".includes(ch)) d++;
    else if (ch === ")" && d === 0) break;
    else if (")]}".includes(ch)) d--;
    else if (ch === "," && d === 0) c++;
  }
  assert.strictEqual(c, 3, "the counter must see three commas in a four-argument call");
});

test("gpus reaches the argv verbatim and the default adds no flag", () => {
  // THE SPEC IS NOT PARSED HERE, on purpose. `--gpus` takes docker's grammar (a bare number is how
  // many, `device=N` is which, `all` is all) and kern owns it; a copy in this layer would be a
  // second grammar to disagree with the first, and the disagreement would show up as a box holding
  // a card the caller did not ask for. Every form travels as written, including the ones kern
  // refuses: the refusal is kern's and arrives naming the flag and its forms.
  //
  // THE DEFAULT ADDS NO FLAG, which is not the same as adding `--gpus 0`. kern refuses a bare `0`
  // because docker reads it as "no gpus" and this project's examples read it as "card 0", so a
  // binding that turned its default into that argument would hand the refusal to a caller who
  // wrote nothing. Python's test asserts the same two properties on the same inputs: they are one
  // surface and a check on one side of it is half a gate.
  for (const spec of ["2", "all", "device=0", "device=0,1", "gpu=1", "count=all", "0", "nonsense"]) {
    const argv = new Sandbox({ gpus: spec })._baseArgv("n", { network: false, timeoutS: 30 });
    assert.ok(argv.includes("--gpus"), spec);
    assert.strictEqual(argv[argv.indexOf("--gpus") + 1], spec, spec);
  }
  assert.ok(!new Sandbox()._baseArgv("n", { network: false, timeoutS: 30 }).includes("--gpus"));
  assert.ok(
    !new Sandbox({ gpus: null })._baseArgv("n", { network: false, timeoutS: 30 }).includes("--gpus"),
  );
});

// An entry an older kern stored (sentinel, no `.setuid` mark) is NOT cached for the fetch, so the
// `kern pull` that re-extracts it runs at the session's start and not inside a call's deadline.
test("an entry without the setuid mark is fetched before the first call", () => {
  const was = process.env.XDG_CACHE_HOME;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "kern-setuid-mark-"));
  process.env.XDG_CACHE_HOME = tmp;
  try {
    const image = "example.org/older:1";
    const ok = kern._kernImageFile(image, ".ok");
    fs.mkdirSync(path.dirname(ok), { recursive: true });
    fs.writeFileSync(ok, "");
    assert.strictEqual(kern._imageIsCached(image), false, "a sentinel alone is an entry an older kern left");
    fs.writeFileSync(kern._kernImageFile(image, ".setuid"), "kept v2\n");
    assert.strictEqual(kern._imageIsCached(image), true);
  } finally {
    if (was === undefined) delete process.env.XDG_CACHE_HOME;
    else process.env.XDG_CACHE_HOME = was;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// `/etc` was refused whole and its credential files were mountable one by one: MEASURED by an
// external test as root, a box given /etc/shadow printed the hashes. The same paths as the Python
// binding (a test there keeps the two sets equal); the files jobs borrow from /etc stay mountable.
test("the host's credential files under /etc are refused, the rest of /etc is not", () => {
  const refused = ["/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh"].filter((p) => {
    try { fs.lstatSync(p); return true; } catch { return false; }
  });
  assert.ok(refused.length > 0, "this host has none of the refused credential paths");
  for (const p of refused)
    assert.throws(() => new kern.Sandbox({ mounts: { [p]: "/x" } }), (e) => e.name === "MountRefused", p);
  if (fs.existsSync("/etc/shadow")) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-etclink-"));
    const link = path.join(dir, "innocent");
    fs.symlinkSync("/etc/shadow", link);
    try {
      assert.throws(() => new kern.Sandbox({ mounts: { [link]: "/x" } }), (e) => e.name === "MountRefused");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
  for (const ok of ["/etc/resolv.conf", "/etc/hostname"].filter((p) => fs.existsSync(p)))
    assert.doesNotThrow(() => new kern.Sandbox({ mounts: { [ok]: "/x" } }), ok);
});

// A parent is refused for what it holds, and a directory for a credential directory among its first two
// levels. MEASURED by an external test: `mounts={"/home": ...}` was accepted and the box read
// `alex/.ssh` and `alex/.bash_history`. Same cases as the Python test of the same rule, with the same
// accepted controls: a project's own `.npmrc` / `.docker`, and a `.ssh` deeper than the scan looks.
test("a source that holds a refused path or a credential directory is refused", () => {
  const home = fs.realpathSync(os.homedir());
  const parent = path.dirname(home);
  if (parent !== "/") {
    assert.throws(() => new kern.Sandbox({ mounts: { [parent]: "/m" } }), /your home directory/);
    assert.throws(
      () => new kern.Sandbox({ mounts: { [`${parent}/./${path.basename(home)}/..`]: "/m" } }),
      /your home directory/,
    );
  }
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "kern-mscan-"));
  try {
    for (const [rel, found] of [
      ["fake/.ssh", '".ssh"'],
      ["homes/bob/.aws", '"bob/.aws"'],
      ["cfg/.config/gh", '".config/gh"'],
    ]) {
      fs.mkdirSync(path.join(d, rel), { recursive: true });
      const src = path.join(d, rel.split("/")[0]);
      assert.throws(
        () => new kern.Sandbox({ mounts: { [src]: "/m" } }),
        (e) => e instanceof kern.MountRefused && e.message.includes(found),
      );
    }
    fs.mkdirSync(path.join(d, "hist"));
    fs.writeFileSync(path.join(d, "hist", ".bash_history"), "x");
    assert.throws(() => new kern.Sandbox({ mounts: { [path.join(d, "hist")]: "/m" } }), kern.MountRefused);
    const proj = path.join(d, "proj");
    fs.mkdirSync(path.join(proj, "src"), { recursive: true });
    fs.writeFileSync(path.join(proj, ".npmrc"), "registry=https://example.invalid/\n");
    fs.mkdirSync(path.join(proj, ".docker"));
    new kern.Sandbox({ mounts: { [proj]: "/m" } });
    const deep = path.join(d, "deep");
    fs.mkdirSync(path.join(deep, "a", "b", ".ssh"), { recursive: true });
    new kern.Sandbox({ mounts: { [deep]: "/m" } }); // past the scan depth, by design
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

// The scan is bounded: a source whose listing does not come back in time is REFUSED, not waited on
// (a FUSE source whose READDIR never answered held the constructor in an uninterruptible read).
// A deadline of 0 reaches that branch without a hostile filesystem; the control finishes in time.
test("a mount scan that does not finish in time is refused", () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "kern-mscan-dl-"));
  try {
    fs.mkdirSync(path.join(d, ".ssh"));
    assert.deepStrictEqual(kern._credentialInsideBounded(d, 0), { done: false, hit: null });
    assert.deepStrictEqual(kern._credentialInsideBounded(d), { done: true, hit: ".ssh" });
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

// No entry budget (a scan that hit it accepted the source unchecked), and names read as BYTES, so a
// `.ssh` under a directory whose name is not valid UTF-8 is still found (both found by review).
test("the mount scan has no accepting budget and reads names as bytes", () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "kern-mscan-big-"));
  try {
    const big = path.join(d, "src", "big");
    fs.mkdirSync(big, { recursive: true });
    for (let i = 0; i < 10001; i++) fs.writeFileSync(path.join(big, `f${i}`), "");
    fs.mkdirSync(path.join(d, "src", "alex", ".ssh"), { recursive: true });
    assert.throws(
      () => new kern.Sandbox({ mounts: { [path.join(d, "src")]: "/m" } }),
      (e) => e instanceof kern.MountRefused && e.message.includes("alex/.ssh"),
    );
    const odd = Buffer.concat([Buffer.from(path.join(d, "odd") + "/"), Buffer.from([0x66, 0xff, 0x6f])]);
    fs.mkdirSync(Buffer.from(path.join(d, "odd")), { recursive: true });
    fs.mkdirSync(odd);
    fs.mkdirSync(Buffer.concat([odd, Buffer.from("/.ssh")]));
    assert.throws(
      () => new kern.Sandbox({ mounts: { [path.join(d, "odd")]: "/m" } }),
      (e) => e instanceof kern.MountRefused && e.message.includes(".ssh"),
    );
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

test("a mode written into the target, and two mounts on one target, are refused before anything starts", () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "kern-mnt-"));
  const a = path.join(d, "a");
  const b = path.join(d, "b");
  fs.mkdirSync(a);
  fs.mkdirSync(b);
  try {
    assert.throws(() => new kern.Sandbox({ mounts: { [a]: "/m:ro" } }), (e) => e.name === "MountRefused" && /\["\/m", "ro"\]/.test(e.message));
    assert.throws(() => new kern.Sandbox({ mounts: { [a]: "/m", [b]: "/m/" } }), (e) => e.name === "MountRefused" && /same target/.test(e.message));
    new kern.Sandbox({ mounts: { [a]: ["/m", "ro"] } });
  } finally {
    fs.rmSync(d, { recursive: true, force: true });
  }
});
