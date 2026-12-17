"use strict";
// The kern this package carries and the one on PATH: the PATH one wins when it is not older.
// MEASURED (17/12): an example took the package's older kern over the user's newer one, and the
// browser fetched a second image of the older release.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { _findKern } = require("..");

function fakeKern(dir, answer) {
  fs.mkdirSync(dir, { recursive: true });
  const bin = path.join(dir, "kern");
  fs.writeFileSync(bin, `#!/bin/sh\necho '${answer}'\n`, { mode: 0o755 });
  return bin;
}

const cases = [
  ["kern 10.0.0", true], // newer than the package's 9.9.9: the user's own kern
  ["kern v9.9.9-152-g922fe1af-dirty", true], // the same release, a build of it: also theirs
  ["kern 9.9.8", false], // older: the package's
  ["kern 0.0.0", false], // a dev build that does not say its release: the package's
];

for (const [answer, wins] of cases) {
  test(`PATH kern answering ${JSON.stringify(answer)} ${wins ? "wins" : "loses"}`, { skip: process.platform !== "linux" }, () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "kd-findkern-"));
    const bundled = fakeKern(path.join(root, "bin", `linux-${process.arch}`), "kern 9.9.9");
    const mine = fakeKern(path.join(root, "path"), answer);
    const saved = { PATH: process.env.PATH, KERN_BIN: process.env.KERN_BIN };
    process.env.PATH = `${path.dirname(mine)}:/usr/bin:/bin`;
    delete process.env.KERN_BIN;
    try {
      assert.strictEqual(_findKern(root), wins ? mine : bundled);
    } finally {
      process.env.PATH = saved.PATH;
      if (saved.KERN_BIN !== undefined) process.env.KERN_BIN = saved.KERN_BIN;
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
}

test("KERN_BIN beats both", { skip: process.platform !== "linux" }, () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "kd-findkern-"));
  fakeKern(path.join(root, "bin", `linux-${process.arch}`), "kern 9.9.9");
  const mine = fakeKern(path.join(root, "path"), "kern 10.0.0");
  const forced = fakeKern(path.join(root, "forced"), "kern 1.0.0");
  const saved = { PATH: process.env.PATH, KERN_BIN: process.env.KERN_BIN };
  process.env.PATH = `${path.dirname(mine)}:/usr/bin:/bin`;
  process.env.KERN_BIN = forced;
  try {
    assert.strictEqual(_findKern(root), forced);
  } finally {
    process.env.PATH = saved.PATH;
    if (saved.KERN_BIN === undefined) delete process.env.KERN_BIN;
    else process.env.KERN_BIN = saved.KERN_BIN;
    fs.rmSync(root, { recursive: true, force: true });
  }
});
