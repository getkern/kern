// `browser()`: the argv it hands `kern browser`, what it returns, and `close()`. A fake `kern`
// records every argv and answers as `kern browser --json` does, so this runs without a browser; the
// real one is exercised in the field. Mirrors bindings/python/tests/test_browser.py.
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

function fakeKern() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kern-browser-test-"));
  const log = path.join(dir, "argv.jsonl");
  const exe = path.join(dir, "kern");
  fs.writeFileSync(
    exe,
    `#!${process.execPath}
const fs = require("fs");
const a = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(a) + "\\n");
if (a.length === 1 && a[0] === "--version") { console.log("kern 0.62.0"); process.exit(0); }
if (a[0] === "browser" && a.includes("old-kern")) { process.stderr.write("error: unknown command 'browser'\\n"); process.exit(1); }
if (a[0] === "browser") {
  if (a.includes("fail-me")) { process.stderr.write("error: no such image\\n"); process.exit(125); }
  const d = a.includes("--desktop") ? "http://127.0.0.1:2/vnc.html?password=x" : null;
  console.log(JSON.stringify({ name: a[1], cdp: "http://127.0.0.1:1", ws: "ws://127.0.0.1:1/devtools/browser/id", desktop: d, ready_ms: 150 }));
}
`,
    { mode: 0o755 },
  );
  const calls = () =>
    fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  return { exe, dir, calls };
}

function withKern(fn) {
  return async () => {
    const f = fakeKern();
    const prev = process.env.KERN_BIN;
    process.env.KERN_BIN = f.exe;
    // A fresh module, so the binary identity cache keyed by path starts empty.
    delete require.cache[require.resolve("../index.js")];
    try {
      await fn(require("../index.js"), f.calls);
    } finally {
      if (prev === undefined) delete process.env.KERN_BIN;
      else process.env.KERN_BIN = prev;
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  };
}

test(
  "the flags reach kern browser and the answer comes back",
  withKern(async (kern, calls) => {
    const b = await kern.browser({
      name: "web",
      url: "https://example.com",
      desktop: true,
      memoryMb: 512,
      pidsLimit: 400,
      network: false,
      egressAllow: ["example.com"],
      size: "800x600",
    });
    const argv = calls().find((c) => c[0] === "browser");
    assert.deepStrictEqual(argv.slice(0, 3), ["browser", "web", "--json"]);
    assert.ok(argv.includes("https://example.com") && argv.includes("--desktop"));
    assert.strictEqual(argv[argv.indexOf("--memory") + 1], "512m");
    assert.strictEqual(argv[argv.indexOf("--pids-limit") + 1], "400");
    assert.strictEqual(argv[argv.indexOf("--network") + 1], "none");
    assert.strictEqual(argv[argv.indexOf("--egress-allow") + 1], "example.com");
    assert.strictEqual(argv[argv.indexOf("--size") + 1], "800x600");
    assert.strictEqual(b.name, "web");
    assert.strictEqual(b.cdpUrl, "http://127.0.0.1:1");
    assert.strictEqual(b.readyMs, 150);
    assert.ok(b.wsUrl.startsWith("ws://127.0.0.1:1/") && b.desktopUrl.startsWith("http://127.0.0.1:2/"));
  }),
);

test(
  "close removes the box once",
  withKern(async (kern, calls) => {
    const b = await kern.browser({ name: "web2" });
    assert.strictEqual(b.desktopUrl, null);
    await b.close();
    await b.close();
    assert.deepStrictEqual(
      calls().filter((c) => c[0] === "browser" && c[1] === "rm"),
      [["browser", "rm", "web2"]],
    );
  }),
);

test(
  "an unnamed browser gets a name and a failure is thrown",
  withKern(async (kern) => {
    const b = await kern.browser();
    assert.match(b.name, /^kbrowser-[0-9a-f]{12}$/);
    await assert.rejects(kern.browser({ name: "x", image: "fail-me" }), /exit 125/);
  }),
);

test(
  "a kern without the verb is named with what to do",
  withKern(async (kern) => {
    await assert.rejects(kern.browser({ name: "old-kern" }), /needs kern 0\.63\.0 or later.*kern 0\.62\.0.*self-update/);
  }),
);

test(
  "copyOut is kern cp from the box",
  withKern(async (kern, calls) => {
    const b = await kern.browser({ name: "web3" });
    await b.copyOut("/tmp/playwright-artifacts-x/1", "/tmp/out.csv");
    assert.ok(calls().some((c) => JSON.stringify(c) === JSON.stringify(["cp", "web3:/tmp/playwright-artifacts-x/1", "/tmp/out.csv"])));
  }),
);

test(
  "a profile and a ca reach kern, and close stops first",
  withKern(async (kern, calls) => {
    const b = await kern.browser({ name: "prof", profile: "work", ca: ["/tmp/ca.pem"] });
    const argv = calls().find((c) => c[0] === "browser");
    assert.strictEqual(argv[argv.indexOf("--profile") + 1], "work");
    assert.strictEqual(argv[argv.indexOf("--ca") + 1], "/tmp/ca.pem");
    await b.close();
    // One verb: `kern browser rm` stops a browser that writes a profile before removing it.
    assert.deepStrictEqual(
      calls().filter((c) => c[0] === "browser" && c[1] === "rm"),
      [["browser", "rm", "prof"]],
    );
  }),
);

test(
  "a read-only profile and a desktop ttl reach kern",
  withKern(async (kern, calls) => {
    const b = await kern.browser({ name: "ro", profile: "work", profileReadonly: true, desktop: true, desktopTtlS: 1800 });
    const argv = calls().find((c) => c[0] === "browser");
    assert.ok(argv.includes("--profile-readonly"));
    assert.strictEqual(argv[argv.indexOf("--desktop-ttl") + 1], "1800");
    assert.strictEqual(b.desktopViewUrl, null);
    assert.strictEqual(b.profileReadonly, false);
    await b.close();
  }),
);

test(
  "on a Mac no pid is handed to kern and a watcher here does its job",
  withKern(async (k, calls) => {
    // On a Mac kern runs in a VM where this process's pid names nothing (MEASURED: refused as "no such
    // process", so every browser() failed there). The SDK watches from this host instead.
    const real = Object.getOwnPropertyDescriptor(process, "platform");
    Object.defineProperty(process, "platform", { value: "darwin" });
    let b;
    try {
      b = await k.browser({ name: "macweb" });
    } finally {
      Object.defineProperty(process, "platform", real);
    }
    const argv = calls().filter((c) => c[0] === "browser")[0];
    assert.ok(!argv.includes("--close-with"));
    assert.ok(b._watcher && b._watcher.exitCode === null && b._watcher.signalCode === null);
    const w = b._watcher;
    const ended = new Promise((resolve) => w.once("exit", resolve));
    await b.close();
    await ended; // ended by close(), before it could remove a later namesake
    assert.deepStrictEqual(
      calls().filter((c) => c[0] === "browser" && c[1] === "rm"),
      [["browser", "rm", "macweb"]],
    );
  }),
);

test(
  "off a Mac kern watches the pid itself",
  withKern(async (k, calls) => {
    const b = await k.browser({ name: "linweb" });
    const argv = calls().filter((c) => c[0] === "browser")[0];
    assert.strictEqual(argv[argv.indexOf("--close-with") + 1], String(process.pid));
    assert.strictEqual(b._watcher, null);
    await b.close();
  }),
);
