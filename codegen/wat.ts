import { K, sha512Core } from "./sha512.ts";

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

function roundConstants() {
  let constants = "";
  for (const word of K) {
    for (let i = word.length; i > 2; i -= 2) constants += `\\${word.slice(i - 2, i)}`;
  }
  return constants;
}

const scalarWord = { type: "i64", arithmetic: "i64", stride: 8, constant: "i64.load" };
const packedWord = { type: "v128", arithmetic: "i64x2", stride: 16, constant: "v128.load64_splat" };

/**
 * Emit one SHA-512 compression module.
 * @param simd - Pack two independent blocks into i64x2 lanes.
 * @returns {string} WebAssembly text for WABT.
 */
export function wat(simd: boolean): string {
  const { type, arithmetic, stride, constant } = simd ? packedWord : scalarWord;
  const constantsBase = scheduleBase + K.length * stride;

  const op =
    (name: string) =>
    (...terms: readonly string[]) =>
      terms.reduce((a, b) => `(${name} ${a} ${b})`);
  const add = op(`${arithmetic}.add`);
  const shift = (x: string, n: number) =>
    `(${arithmetic}.shr_u ${x} (${simd ? "i32" : "i64"}.const ${n}))`;
  const rounds: string[] = [];
  const core = sha512Core<string>({
    xor: op(`${type}.xor`),
    and: op(`${type}.and`),
    shift,
    rotate(x, n) {
      if (!simd) return `(i64.rotr ${x} (i64.const ${n}))`;
      if (n === 8) return `(i8x16.shuffle 1 2 3 4 5 6 7 0 9 10 11 12 13 14 15 8 ${x} ${x})`;
      return `(v128.or ${shift(x, n)} (i64x2.shl ${x} (i32.const ${64 - n})))`;
    },
    sum(name, ...terms) {
      const sum = add(...terms);
      if (name !== "t") return sum;
      rounds.push(`(local.set $t ${sum})`);
      return "(local.get $t)";
    },
  });

  /** $p counts schedule bytes. Blocks and constants always use eight bytes per word. */
  const offset = simd ? "(i32.shr_u (local.get $p) (i32.const 1))" : "(local.get $p)";
  const input = simd
    ? `(local.set $x (i8x16.shuffle 7 6 5 4 3 2 1 0 23 22 21 20 19 18 17 16
        (v128.load64_zero offset=128 ${offset}) (v128.load64_zero offset=256 ${offset})))`
    : scalarInput;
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
    const address = `(i32.const ${8 * i})`;
    const initial = simd
      ? `(call $halves (v128.load64_lane offset=64 1 ${address} (v128.load64_zero ${address})))`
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
    } else {
      finish.push(`(i64.store ${address} (i64.rotr ${result} (i64.const 32)))`);
    }

    const register = (slot: number) => `$r${(slot + 8 - i) % 8}`;
    const get = (slot: number) => `(local.get ${register(slot)})`;
    const next = core.round({
      state: [get(0), get(1), get(2), get(3), get(4), get(5), get(6), get(7)],
      k: `(${constant} offset=${constantsBase + 8 * i} ${offset})`,
      w: load(i),
    });
    rounds.push(`(local.set ${register(3)} ${next[4]})`, `(local.set ${register(7)} ${next[0]})`);
  }

  return `(module
  (memory (export "memory") 1 1)
  (data (i32.const ${constantsBase}) "${roundConstants()}")
  ${halves}
  (func (export "compress")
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
      (br_if $expand (i32.lt_u (local.get $p) (i32.const ${K.length * stride}))))
    ${start.join("\n    ")}
    (local.set $p (i32.const 0))
    (loop $rounds
      ${rounds.join("\n      ")}
      (local.set $p (i32.add (local.get $p) (i32.const ${8 * stride})))
      (br_if $rounds (i32.lt_u (local.get $p) (i32.const ${K.length * stride}))))
    ${finish.join("\n    ")}
  )
)`;
}
