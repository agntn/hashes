const iv = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];

/** Rounds 11 and 12 borrow the first two permutations (RFC 7693 §2.7). */
const sigma = [
  "0123456789abcdef",
  "ea489fd61c02b753",
  "b8c052fdae367194",
  "7931dcbe265a40f8",
  "905724afe1bc683d",
  "2c6a0b834d75fe19",
  "c51fed4a0763928b",
  "db7ec13950f4862a",
  "6fe9b308c2d714a5",
  "a2847615fb9e3cd0",
];
const schedule = [...sigma, ...sigma.slice(0, 2)]
  .join("")
  .split("")
  .map((digit) => Number.parseInt(digit, 16));
const lanes = Array.from({ length: 16 }, (_, i) => i);
const get = (lane: number) => `(local.get $v${lane})`;

function round() {
  const ts: string[] = [];
  const wat: string[] = [];
  function add(a: number, b: number | undefined) {
    const low = b === undefined ? "w" : `l${b}`;
    const high = b === undefined ? "m[i+1]!" : `h${b}`;
    ts.push(`t=(l${a}+${low})|0;
      h${a}=(h${a}+${high}+(((l${a}&${low})|((l${a}|${low})&~t))>>>31))|0;
      l${a}=t;`);
  }
  function rotate(pair: readonly [number, number], bits: number) {
    const [a, b] = pair;
    wat.push(`(local.set $v${a} (i64.rotr (i64.xor ${get(a)} ${get(b)}) (i64.const ${bits})))`);
    ts.push(`x=l${a}^l${b}; y=h${a}^h${b};`);
    const [x, y] = bits >= 32 ? ["y", "x"] : ["x", "y"];
    const n = bits % 32;
    ts.push(
      n === 0
        ? `l${a}=y; h${a}=x;`
        : `l${a}=(${x}>>>${n})|(${y}<<${32 - n}); h${a}=(${y}>>>${n})|(${x}<<${32 - n});`,
    );
  }
  for (let g = 0; g < 8; g++) {
    const column = (row: number) => 4 * row + ((g + (g < 4 ? 0 : row)) % 4);
    const a = column(0),
      b = column(1),
      c = column(2),
      d = column(3);
    for (const [half, rd, rb] of [
      [0, 32, 24],
      [1, 16, 63],
    ] as const) {
      const index = 2 * g + half;
      const word = `(i64.load offset=64 (i32.load8_u offset=${index} (local.get $s)))`;
      wat.push(`(local.set $v${a} (i64.add (i64.add ${get(a)} ${get(b)}) ${word}))`);
      add(a, b);
      ts.push(`i=schedule[s+${index}]!; w=m[i]!;`);
      add(a, undefined);
      rotate([d, a], rd);
      wat.push(`(local.set $v${c} (i64.add ${get(c)} ${get(d)}))`);
      add(c, d);
      rotate([b, c], rb);
    }
  }
  return { ts: ts.join("\n"), wat: wat.join("\n") };
}

export function blake2b() {
  const body = round();
  const halves = iv.flatMap((word) => [Number(word & 0xffffffffn), Number(word >> 32n)]);
  const initial = lanes.flatMap((i) =>
    ["l", "h"].map((part, j) => {
      const source = i < 8 ? "h" : "IV";
      return `let ${part}${i}=${source}[${2 * (i % 8) + j}]!|0;`;
    }),
  );
  const fold = lanes.map((i) => {
    const part = i % 2 ? "h" : "l";
    const n = i >> 1;
    return `h[${i}]=h[${i}]!^${part}${n}^${part}${n + 8};`;
  });
  const data = schedule.map((i) => `\\${(8 * i).toString(16).padStart(2, "0")}`).join("");
  return {
    typescript: `export const IV=/* @__PURE__ */ new Uint32Array([${halves.join(",")}]);
    const schedule=/* @__PURE__ */ new Uint8Array([${schedule.map((i) => 2 * i).join(",")}]);
    export function compressTS(h:Int32Array,m:Int32Array,progress:Readonly<{counter:number;last:boolean}>):void {
      const {counter,last}=progress;
      ${initial.join("\n")}
      l12 ^= counter; h12 ^= Math.floor(counter / 0x1_0000_0000);
      if(last){l14=~l14; h14=~h14;}
      let i=0,t=0,w=0,x=0,y=0;
      for(let s=0;s<${schedule.length};s+=16){${body.ts}}
      ${fold.join("\n")}
    }`,
    wat: `(module (memory (export "memory") 1 1)
      (data (i32.const 192) "${data}")
      (func (export "compress") (param $counter f64) (param $last i32)
        (local $s i32) ${lanes.map((i) => `(local $v${i} i64)`).join(" ")}
        ${iv
          .map(
            (word, i) => `(local.set $v${i} (i64.load (i32.const ${8 * i})))
          (local.set $v${i + 8} (i64.const ${word}))`,
          )
          .join("\n")}
        (local.set $v12 (i64.xor ${get(12)} (i64.trunc_f64_u (local.get $counter))))
        (local.set $v14 (i64.xor ${get(14)} (i64.extend_i32_s (local.get $last))))
        (local.set $s (i32.const 192))
        (loop $round ${body.wat}
          (br_if $round (i32.lt_u (local.tee $s (i32.add (local.get $s) (i32.const 16))) (i32.const ${192 + schedule.length}))))
        ${iv.map((_, i) => `(i64.store (i32.const ${8 * i}) (i64.xor (i64.load (i32.const ${8 * i})) (i64.xor ${get(i)} ${get(i + 8)})))`).join("\n")}))`,
  };
}
