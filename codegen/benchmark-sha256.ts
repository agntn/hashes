import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, hash } from "node:crypto";
import { cpus } from "node:os";
import { resolve } from "node:path";
import { gzipSync } from "node:zlib";
import { rolldown } from "vite/rolldown";
import wabt from "wabt";
import type * as sha2 from "../src/sha2.ts";
import { SHA256_BIT_VECTORS } from "../test/fixtures/sha256-bits.ts";
import { wat } from "./wat.ts";

type Algorithm = "sha224" | "sha256";
type Sha2 = Pick<
  typeof sha2,
  Algorithm | "sha256d" | "sha256Bits" | "Sha224Hasher" | "Sha256Hasher"
>;

const assembler = await wabt();
const module = assembler.parseWat("sha256.wat", wat("sha256"));
const binary = Buffer.from(module.toBinary({}).buffer).toString("base64");
module.destroy();

function candidate(source: string) {
  const anchor = "const w = W256;";
  assert.equal(source.split(anchor).length, 2);
  return `import { loadKernel } from "./wasm.ts";
    let kernel;
    function start() {
      const exports = loadKernel("${binary}");
      if (!exports) return null;
      const buffer = exports.memory.buffer;
      return { run: exports.compress, bytes: new Uint8Array(buffer), state: new Int32Array(buffer, 0, 8) };
    }
    export function active() { return !!kernel; }
    ${source.replace(
      anchor,
      `if (kernel === undefined) kernel = start();
      if (kernel) {
        const { run, bytes, state } = kernel;
        bytes.set(new Uint8Array(view.buffer, view.byteOffset + offset, 64), 128);
        state.set(s);
        run();
        s.set(state);
        bytes.fill(0, 0, 640);
        return;
      }
      ${anchor}`,
    )}`;
}

async function bundle(wasm: boolean, names: string) {
  const path = resolve("src/core/sha2.ts");
  const build = await rolldown({
    input: "consumer",
    platform: "browser",
    plugins: [
      {
        name: "sha256-benchmark",
        resolveId: (id) => (id === "consumer" ? id : null),
        load: (id) =>
          id === "consumer" ? `export { ${names} } from ${JSON.stringify(path)};` : null,
        transform: (source, id) => (wasm && id === path ? candidate(source) : null),
      },
    ],
  });
  try {
    const { output } = await build.generate({ format: "esm", minify: true });
    assert.equal(output.length, 1);
    return output[0]!.code;
  } finally {
    await build.close();
  }
}

function url(code: string) {
  return `data:text/javascript;base64,${Buffer.from(code).toString("base64")}`;
}

/** Import each freshly built consumer with its own kernel cache. */
const names = "sha224, sha256, sha256d, sha256Bits, Sha224Hasher, Sha256Hasher";
const ts = (await import(url(await bundle(false, names)))) as Sha2;
const candidateCode = await bundle(true, `${names}, active`);
type Candidate = Sha2 & { active(): boolean };
const wasm = (await import(url(candidateCode))) as Candidate;
const fallback = (await import(
  url(`const WebAssembly = undefined;\n${candidateCode}`)
)) as Candidate;

for (const api of [ts, fallback, wasm]) {
  for (const [bits, hex, expected] of SHA256_BIT_VECTORS) {
    assert.equal(api.sha256Bits(Uint8Array.fromHex(hex), bits).toHex(), expected);
  }
  for (const size of [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 4097]) {
    const input = Uint8Array.from({ length: size + 3 }, (_, i) => i).subarray(3);
    for (const algorithm of ["sha224", "sha256"] as const) {
      assert.equal(api[algorithm](input).toHex(), hash(algorithm, input));
    }
    assert.equal(api.sha256d(input).toHex(), hash("sha256", hash("sha256", input, "buffer")));
  }
}

assert.equal(fallback.active(), false);
assert.ok(wasm.active(), "WASM unavailable: refusing to time TypeScript twice");

const message = new Uint8Array(32).fill(42);
const chunk = new Uint8Array(16_384).fill(42);

function median(samples: readonly number[]) {
  const sorted = samples.toSorted((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return (sorted[middle]! + sorted[Math.floor((sorted.length - 1) / 2)]!) / 2;
}

let sink = 0;
function measure(calls: readonly (() => Uint8Array)[], count: number) {
  const samples = calls.map((): number[] => []);
  for (let round = 0; round < 12; round++) {
    for (let i = 0; i < calls.length; i++) {
      const index = (round + i) % calls.length;
      const call = calls[index]!;
      const start = performance.now();
      for (let j = 0; j < count; j++) sink += call()[0]!;
      const ns = ((performance.now() - start) * 1e6) / count;
      if (round >= 3) samples[index]!.push(ns);
    }
  }
  return samples.map(median);
}

function first(specifier: string, algorithm: Algorithm) {
  const script = `const api = await import(${JSON.stringify(specifier)});
    const input = new Uint8Array(32).fill(42);
    const start = performance.now();
    const out = ${specifier === "node:crypto" ? `api.hash("${algorithm}", input, "buffer")` : `api.${algorithm}(input)`};
    const us = (performance.now() - start) * 1000;
    if (out.toHex() !== "${hash(algorithm, message)}") process.exit(1);
    console.log(us);`;
  return Number(
    execFileSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" }),
  );
}

console.log(process.version, cpus()[0]?.model, "TypeScript / WASM / node:crypto");
for (const algorithm of ["sha256", "sha224"] as const) {
  const plain = await bundle(false, algorithm);
  const accelerated = await bundle(true, algorithm);
  const targets = [url(plain), url(accelerated), "node:crypto"];
  const cold = targets.map((target) =>
    median(Array.from({ length: 5 }, () => first(target, algorithm))),
  );
  const short = [
    () => ts[algorithm](message),
    () => wasm[algorithm](message),
    () => hash(algorithm, message, "buffer"),
  ];
  const streams = [ts, wasm, undefined, fallback].map((api) => {
    const Hasher = algorithm === "sha224" ? api?.Sha224Hasher : api?.Sha256Hasher;
    return () => {
      const h = Hasher ? new Hasher() : createHash(algorithm);
      for (let i = 0; i < 16; i++) h.update(chunk);
      return h.digest();
    };
  });
  const expected = streams[2]!().toHex();
  for (const call of streams) assert.equal(call().toHex(), expected);
  console.log(algorithm, {
    bytes: [plain, accelerated].map((code) => [Buffer.byteLength(code), gzipSync(code).length]),
    firstUs: cold,
    message32Ns: measure(short, 5000),
    stream256KiBMs: measure(streams.slice(0, 3), 4).map((ns) => ns / 1e6),
  });
}
console.log({ sink });
