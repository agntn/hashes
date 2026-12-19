import { K, sha2Core } from "./sha512.ts";

/** Two states and two blocks precede the schedule. */
const scheduleBase = 384;

/** The block uses big endian bytes, unlike the state. */
const scalarInput = `(local.set $x (i64.load offset=128 (local.get $p)))
      (local.set $x (i64.or
        (i64.shl (i64.and (local.get $x) (i64.const 0x00ff00ff00ff00ff)) (i64.const 8))
        (i64.and (i64.shr_u (local.get $x) (i64.const 8)) (i64.const 0x00ff00ff00ff00ff))))
      (local.set $x (i64.or
        (i64.and (i64.rotr (local.get $x) (i64.const 16)) (i64.const 0xffff0000ffff0000))
        (i64.and (i64.rotl (local.get $x) (i64.const 16)) (i64.const 0x0000ffff0000ffff))))`;

const input32 = `(local.set $x (i32.load offset=128 (local.get $p)))
      (local.set $x (i32.or
        (i32.and (i32.rotr (local.get $x) (i32.const 8)) (i32.const 0xff00ff00))
        (i32.and (i32.rotl (local.get $x) (i32.const 8)) (i32.const 0x00ff00ff))))`;

function roundConstants(words: readonly string[]) {
  let constants = "";
  for (const word of words) {
    for (let i = word.length; i > 2; i -= 2) constants += `\\${word.slice(i - 2, i)}`;
  }
  return constants;
}

/** SIMD doubles the schedule stride, not the input stride. */
const packedOffset = "(i32.shr_u (local.get $p) (i32.const 1))";

function iterations(mode: keyof typeof modes) {
  if (mode === "sha256") return "";
  const simd = mode === "simd";
  const size = simd ? 128 : 64;
  const word = simd ? "v128" : "i64";
  const step = simd ? 16 : 8;
  const input = simd
    ? `(i8x16.shuffle 3 2 1 0 7 6 5 4 11 10 9 8 15 14 13 12 (v128.load (local.get $i)) (v128.load (local.get $i)))`
    : `(i32.or
        (i32.and (i32.rotr (i32.load (local.get $i)) (i32.const 8)) (i32.const 0xff00ff00))
        (i32.and (i32.rotl (i32.load (local.get $i)) (i32.const 8)) (i32.const 0x00ff00ff)))`;
  const width = simd ? 16 : 4;
  return `(func $next (param $pad i32)
    (local $i i32)
    (loop $copy
      (${simd ? "v128" : "i32"}.store offset=128 (i32.add (local.get $i) (i32.and (local.get $i) (i32.const 64))) ${input})
      (local.set $i (i32.add (local.get $i) (i32.const ${width})))
      (br_if $copy (i32.lt_u (local.get $i) (i32.const ${size}))))
    (memory.copy (i32.const 0) (local.get $pad) (i32.const ${size}))
    (call $compress))
  (func (export "iterate") (param $remaining i32)
    (local $i i32)
    (memory.copy (i32.const 2560) (i32.const 0) (i32.const ${size}))
    (block $done (loop $chain
      (br_if $done (i32.eqz (local.get $remaining)))
      (call $next (i32.const 2304))
      (call $next (i32.const 2432))
      (local.set $i (i32.const 0))
      (loop $xor
        (${word}.store offset=2560 (local.get $i) (${word}.xor
          (${word}.load offset=2560 (local.get $i)) (${word}.load (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const ${step})))
        (br_if $xor (i32.lt_u (local.get $i) (i32.const ${size}))))
      (local.set $remaining (i32.sub (local.get $remaining) (i32.const 1)))
      (br $chain))))`;
}

/** SHA-256 takes the high halves of the first 64 constants. */
const modes = {
  sha256: {
    type: "i32",
    arithmetic: "i32",
    stride: 4,
    constant: "i32.load",
    size: 4,
    bits: 32,
    words: K.slice(0, 64).map((word) => word.slice(0, 10)),
    input: input32,
  },
  sha512: {
    type: "i64",
    arithmetic: "i64",
    stride: 8,
    constant: "i64.load",
    size: 8,
    bits: 64,
    words: K,
    input: scalarInput,
  },
  simd: {
    type: "v128",
    arithmetic: "i64x2",
    stride: 16,
    constant: "v128.load64_splat",
    size: 8,
    bits: 64,
    words: K,
    input: `(local.set $x (i8x16.shuffle 7 6 5 4 3 2 1 0 23 22 21 20 19 18 17 16
        (v128.load64_zero offset=128 ${packedOffset}) (v128.load64_zero offset=256 ${packedOffset})))`,
  },
} as const;

/**
 * @param mode - One SHA-256 block, one SHA-512 block or a pair.
 * @returns {string} WebAssembly text for WABT.
 */
export function wat(mode: keyof typeof modes): string {
  const simd = mode === "simd";
  const { type, arithmetic, stride, constant, size, bits, words, input } = modes[mode];
  const constantsBase = scheduleBase + words.length * stride;

  const op =
    (name: string) =>
    (...terms: readonly string[]) =>
      terms.reduce((a, b) => `(${name} ${a} ${b})`);
  const add = op(`${arithmetic}.add`);
  const shift = (x: string, n: number) =>
    `(${arithmetic}.shr_u ${x} (${simd ? "i32" : type}.const ${n}))`;
  const rounds: string[] = [];
  const core = sha2Core<string>(
    {
      xor: op(`${type}.xor`),
      and: op(`${type}.and`),
      shift,
      rotate(x, n) {
        if (!simd) return `(${type}.rotr ${x} (${type}.const ${n}))`;
        if (n === 8) return `(i8x16.shuffle 1 2 3 4 5 6 7 0 9 10 11 12 13 14 15 8 ${x} ${x})`;
        return `(v128.or ${shift(x, n)} (i64x2.shl ${x} (i32.const ${64 - n})))`;
      },
      sum(name, ...terms) {
        const sum = add(...terms);
        if (name !== "t") return sum;
        rounds.push(`(local.set $t ${sum})`);
        return "(local.get $t)";
      },
    },
    bits,
  );

  const offset = simd ? packedOffset : "(local.get $p)";
  const load = (i: number) => `(${type}.load offset=${scheduleBase + i * stride} (local.get $p))`;
  const distances = new Set<number>();
  const word = core.schedule((distance) => {
    distances.add(distance);
    return `(local.get $w${distance})`;
  });
  const locals: string[] = [];
  const loads: string[] = [];
  for (const distance of distances) {
    locals.push(`(local $w${distance} ${type})`);
    loads.push(`(local.set $w${distance} ${load(-distance)})`);
  }

  /** The state stores the high 32 bits first. */
  const halves = simd
    ? `(func $halves (param $v v128) (result v128)
    (i8x16.shuffle 4 5 6 7 0 1 2 3 12 13 14 15 8 9 10 11 (local.get $v) (local.get $v)))`
    : "";
  const start: string[] = [];
  const finish: string[] = [];
  for (let i = 0; i < 8; i++) {
    const address = `(i32.const ${size * i})`;
    const initial = simd
      ? `(call $halves (v128.load64_lane offset=64 1 ${address} (v128.load64_zero ${address})))`
      : bits === 32
        ? `(i32.load ${address})`
        : `(i64.rotr (i64.load ${address}) (i64.const 32))`;
    locals.push(`(local $r${i} ${type}) (local $s${i} ${type})`);
    start.push(`(local.set $r${i} (local.tee $s${i} ${initial}))`);
    const result = add(`(local.get $r${i})`, `(local.get $s${i})`);
    if (simd) {
      finish.push(
        `(local.set $x (call $halves ${result}))`,
        `(v128.store64_lane 0 ${address} (local.get $x))`,
        `(v128.store64_lane offset=64 1 ${address} (local.get $x))`,
      );
    } else if (bits === 32) {
      finish.push(`(i32.store ${address} ${result})`);
    } else {
      finish.push(`(i64.store ${address} (i64.rotr ${result} (i64.const 32)))`);
    }

    const register = (slot: number) => `$r${(slot + 8 - i) % 8}`;
    const get = (slot: number) => `(local.get ${register(slot)})`;
    const next = core.round({
      state: [get(0), get(1), get(2), get(3), get(4), get(5), get(6), get(7)],
      k: `(${constant} offset=${constantsBase + size * i} ${offset})`,
      w: load(i),
    });
    rounds.push(`(local.set ${register(3)} ${next[4]})`, `(local.set ${register(7)} ${next[0]})`);
  }

  return `(module
  (memory (export "memory") 1 1)
  (data (i32.const ${constantsBase}) "${roundConstants(words)}")
  ${halves}
  ${iterations(mode)}
  (func $compress (export "compress")
    (local $p i32) (local $x ${type}) (local $t ${type})
    ${locals.join("\n    ")}
    (loop $input
      ${input}
      (${type}.store offset=${scheduleBase} (local.get $p) (local.get $x))
      (local.set $p (i32.add (local.get $p) (i32.const ${stride})))
      (br_if $input (i32.lt_u (local.get $p) (i32.const ${16 * stride}))))
    (loop $expand
      ${loads.join("\n      ")}
      (${type}.store offset=${scheduleBase} (local.get $p) ${word})
      (local.set $p (i32.add (local.get $p) (i32.const ${stride})))
      (br_if $expand (i32.lt_u (local.get $p) (i32.const ${words.length * stride}))))
    ${start.join("\n    ")}
    (local.set $p (i32.const 0))
    (loop $rounds
      ${rounds.join("\n      ")}
      (local.set $p (i32.add (local.get $p) (i32.const ${8 * stride})))
      (br_if $rounds (i32.lt_u (local.get $p) (i32.const ${words.length * stride}))))
    ${finish.join("\n    ")}
  )
)`;
}
