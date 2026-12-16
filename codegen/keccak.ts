/** XKCP's KeccakF-1600-IntermediateValues.txt numbers lanes by x + 5y. */
const rho = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const constants = [
  0x0000000000000001n,
  0x0000000000008082n,
  0x800000000000808an,
  0x8000000080008000n,
  0x000000000000808bn,
  0x0000000080000001n,
  0x8000000080008081n,
  0x8000000000008009n,
  0x000000000000008an,
  0x0000000000000088n,
  0x0000000080008009n,
  0x000000008000000an,
  0x000000008000808bn,
  0x800000000000008bn,
  0x8000000000008089n,
  0x8000000000008003n,
  0x8000000000008002n,
  0x8000000000000080n,
  0x000000000000800an,
  0x800000008000000an,
  0x8000000080008081n,
  0x8000000000008080n,
  0x0000000080000001n,
  0x8000000080008008n,
];
const lanes = rho.map((_, i) => i);
const columns = [0, 1, 2, 3, 4];
const halves = ["l", "h"];

function rotate(name: string, bits: number) {
  const [lo, hi] = bits < 32 ? ["l", "h"] : ["h", "l"];
  const n = bits % 32;
  return [lo, hi].map((half, i) =>
    n === 0
      ? half + name
      : `(${half}${name} << ${n}) | (${i === 0 ? hi : lo}${name} >>> ${32 - n})`,
  );
}

function get(name: string) {
  return `(local.get $${name})`;
}

function xor(a: string, b: string) {
  return `(i64.xor ${a} ${b})`;
}

function rotl(name: string, bits: number) {
  return `(i64.rotl ${get(name)} (i64.const ${bits}))`;
}

/**
 * A lane gets one local in WASM. TypeScript needs two.
 * @returns {object} Both versions of Keccak-f[1600].
 */
export function keccak() {
  const ts: string[] = [];
  const wat: string[] = [];
  function assign(name: string, values: readonly string[], expression: string) {
    halves.forEach((half, i) => ts.push(`const ${half}${name} = ${values[i]};`));
    wat.push(`(local.set $${name} ${expression})`);
  }
  for (const x of columns) {
    const column = columns.map((y) => `a${x + 5 * y}`);
    assign(
      `c${x}`,
      halves.map((h) => column.map((a) => h + a).join(" ^ ")),
      column.map(get).reduce(xor),
    );
  }
  for (const x of columns) {
    const left = `c${(x + 4) % 5}`;
    const right = `c${(x + 1) % 5}`;
    assign(
      `d${x}`,
      rotate(right, 1).map((r, i) => `${halves[i]}${left} ^ (${r})`),
      xor(get(left), rotl(right, 1)),
    );
  }
  for (const i of lanes) {
    const x = i % 5;
    const y = Math.floor(i / 5);
    const dest = y + 5 * ((2 * x + 3 * y) % 5);
    for (const h of halves) ts.push(`${h}a${i} ^= ${h}d${x};`);
    wat.push(`(local.set $a${i} ${xor(get(`a${i}`), get(`d${x}`))})`);
    assign(`b${dest}`, rotate(`a${i}`, rho[i]!), rotl(`a${i}`, rho[i]!));
  }
  for (const i of lanes) {
    const row = i - (i % 5);
    const next = `b${row + ((i + 1) % 5)}`;
    const after = `b${row + ((i + 2) % 5)}`;
    for (const h of halves) ts.push(`${h}a${i} = ${h}b${i} ^ (~${h}${next} & ${h}${after});`);
    wat.push(
      `(local.set $a${i} ${xor(get(`b${i}`), `(i64.and ${xor(get(next), "(i64.const -1)")} ${get(after)})`)})`,
    );
  }
  const words = constants.flatMap((c) => [Number(c & 0xffffffffn), Number(c >> 32n)]);
  const bytes = Buffer.alloc(constants.length * 8);
  constants.forEach((c, i) => bytes.writeBigUInt64LE(c, i * 8));
  const locals = [
    ...lanes.flatMap((i) => [`a${i}`, `b${i}`]),
    ...columns.flatMap((i) => [`c${i}`, `d${i}`]),
  ];
  return {
    typescript: `const rc = /* @__PURE__ */ new Int32Array([${words.join(",")}]);
    export function permuteTS(s: Int32Array): void {
      ${lanes.map((i) => `let la${i} = s[${2 * i}]!; let ha${i} = s[${2 * i + 1}]!;`).join("\n")}
      for(let r=0; r<${words.length}; r+=2) {
        ${ts.join("\n")}
        la0 ^= rc[r]!; ha0 ^= rc[r+1]!;
      }
      ${lanes.map((i) => `s[${2 * i}] = la${i}; s[${2 * i + 1}] = ha${i};`).join("\n")}
    }`,
    wat: `(module (memory (export "memory") 1 1)
      (data (i32.const 200) "${[...bytes].map((b) => `\\${b.toString(16).padStart(2, "0")}`).join("")}")
      (func (export "permute") (local $r i32)
        ${locals.map((name) => `(local $${name} i64)`).join("\n")}
        ${lanes.map((i) => `(local.set $a${i} (i64.load (i32.const ${8 * i})))`).join("\n")}
        (local.set $r (i32.const 200))
        (loop $round
          ${wat.join("\n")}
          (local.set $a0 (i64.xor (local.get $a0) (i64.load (local.get $r))))
          (local.set $r (i32.add (local.get $r) (i32.const 8)))
          (br_if $round (i32.lt_u (local.get $r) (i32.const ${200 + bytes.length}))))
        ${lanes.map((i) => `(i64.store (i32.const ${8 * i}) (local.get $a${i}))`).join("\n")}))`,
  };
}
