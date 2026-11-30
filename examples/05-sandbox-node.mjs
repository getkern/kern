// Run an agent's code from Node with kern-sandbox (npm i kern-sandbox).
//   node 05-sandbox-node.mjs
import kern from "kern-sandbox";

// One call, one fresh box: no network, read-only root, caps set from outside.
const r = await kern.runCode("print(sum(range(100)))");
console.log("one-off:", r.stdout.trim(), "| fault:", r.fault);

// A sandbox you keep open shares /workspace between calls.
await kern.withSandbox(async (sb) => {
  await sb.writeFile("in.txt", "kern");
  const out = await sb.runCode("print(open('in.txt').read().upper())");
  console.log("file in, text out:", out.stdout.trim());
});

// The result says who stopped the run.
const t = await kern.runCode("while True: pass", { timeoutS: 3 });
console.log("timeout:", t.fault && t.fault.type);
const m = await kern.runCode("b = bytearray(400 << 20)", { memoryMb: 128 });
console.log("memory: ", m.fault && m.fault.type);
