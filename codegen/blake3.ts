const iv = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const permutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const words = Array.from({ length: 16 }, (_, i) => i);
const lanes = [0, 1, 2, 3] as const;
const get = (name: string) => `(local.get $${name})`;
const set = (name: string, value: string) => `(local.set $${name} ${value})`;
const v = (i: number) => get(`v${i}`);
const put = (i: number, value: string) => set(`v${i}`, value);
const xor = (a: string, b: string) => `(v128.xor ${a} ${b})`;
const add = (a: string, b: string) => `(i32x4.add ${a} ${b})`;
const splat = (word: number) => `(i32x4.splat (i32.const ${word}))`;

function shuffle(inputs: readonly [string, string], indices: readonly number[]) {
  const mask = indices.flatMap((i) => lanes.map((j) => 4 * i + j));
  return `(i8x16.shuffle ${mask.join(" ")} ${inputs.join(" ")})`;
}

function rotate(x: string, bits: number) {
  if (bits % 8 === 0) {
    const mask = words.map((i) => (i & 12) + ((i + bits / 8) % 4));
    return `(i8x16.shuffle ${mask.join(" ")} ${x} ${x})`;
  }
  return `(v128.or (i32x4.shr_u ${x} (i32.const ${bits})) (i32x4.shl ${x} (i32.const ${32 - bits})))`;
}

function mix(state: readonly [number, number, number, number], message: readonly [string, string]) {
  const [a, b, c, d] = state;
  return message.flatMap((m, half) => [
    put(a, add(add(v(a), m), v(b))),
    put(d, rotate(xor(v(d), v(a)), half === 0 ? 16 : 8)),
    put(c, add(v(c), v(d))),
    put(b, rotate(xor(v(b), v(c)), half === 0 ? 12 : 7)),
  ]);
}

/**
 * @param source - Input row.
 * @param emit - Output column.
 * @returns {string[]} Shuffles for a four-by-four transpose.
 */
function transpose(source: (i: number) => string, emit: (i: number, x: string) => string) {
  const temp = (i: number) => get(`t${i}`);
  return [
    ...lanes.map((i) =>
      set(
        `t${i}`,
        shuffle([source(i & 2), source((i & 2) + 1)], i & 1 ? [2, 6, 3, 7] : [0, 4, 1, 5]),
      ),
    ),
    ...lanes.map((i) =>
      emit(i, shuffle([temp(i >> 1), temp(2 + (i >> 1))], i & 1 ? [2, 3, 6, 7] : [0, 1, 4, 5])),
    ),
  ];
}

/**
 * @param schedule - Message word order.
 * @returns {string[]} Four independent Gs interleaved instruction by instruction.
 */
function parallelRound(schedule: readonly number[]) {
  return [0, 1].flatMap((diagonal) => {
    const columns = lanes.map((i) => {
      const word = 8 * diagonal + 2 * i;
      const row = (j: number) => 4 * j + ((i + diagonal * j) % 4);
      return mix(
        [row(0), row(1), row(2), row(3)],
        [get(`m${schedule[word]}`), get(`m${schedule[word + 1]}`)],
      );
    });
    return columns[0]!.flatMap((_, step) => columns.map((column) => column[step]!));
  });
}

function locals(indices: readonly number[]) {
  return [
    ...indices.map((i) => `(local $v${i} v128)(local $m${i} v128)`),
    ...lanes.map((i) => `(local $t${i} v128)`),
  ];
}

/** @returns {string} A loop carrying eight chaining vectors across sixteen blocks. */
function fourChunks() {
  let schedule = words;
  const rounds: string[] = [];
  for (let r = 0; r < 7; r++) {
    rounds.push(...parallelRound(schedule));
    const previous = schedule;
    schedule = permutation.map((i) => previous[i]!);
  }
  return [
    `(func $four (param $dst i32)(param $p i32)(param $idx i32)(local $k i32)`,
    ...locals(words),
    ...iv.map((x, i) => put(i, splat(x))),
    `(loop $blocks`,
    ...lanes.map((i) => put(8 + i, splat(iv[i]!))),
    put(12, add(`(i32x4.splat (local.get $idx))`, `(v128.const i32x4 0 1 2 3)`)),
    put(13, splat(0)),
    put(14, splat(64)),
    put(
      15,
      `(i32x4.splat (i32.or (i32.eqz (local.get $k)) (i32.shl (i32.eq (local.get $k)(i32.const 960))(i32.const 1))))`,
    ),
    ...lanes.flatMap((group) =>
      transpose(
        (j) => `(v128.load offset=${1024 * j + 16 * group} (local.get $p))`,
        (i, x) => set(`m${4 * group + i}`, x),
      ),
    ),
    ...rounds,
    ...iv.map((_, i) => put(i, xor(v(i), v(i + 8)))),
    `(local.set $p (i32.add (local.get $p)(i32.const 64)))
     (br_if $blocks (i32.lt_u (local.tee $k (i32.add (local.get $k)(i32.const 64)))(i32.const 1024))))`,
    ...[0, 1].flatMap((group) =>
      transpose(
        (i) => v(4 * group + i),
        (j, x) => `(v128.store offset=${32 * j + 16 * group} (local.get $dst) ${x})`,
      ),
    ),
    `)`,
  ].join("\n");
}

/**
 * @param direction - Into diagonals or back.
 * @returns {string[]} Row shuffles that leave B alone after its rotate.
 */
function diagonalize(direction: number) {
  return [0, 2, 3].map((i) =>
    put(
      i,
      shuffle(
        [v(i), v(i)],
        lanes.map((j) => (j + direction * (i - 1)) & 3),
      ),
    ),
  );
}

/** @returns {string[]} Message permutation in column order: 0246, 1357, e8ac, f9bd. */
function permuteRows() {
  const [a, b, c, d] = [get("m0"), get("m1"), get("m2"), get("m3")];
  const reorder = (x: string, mask: readonly number[]) => shuffle([x, x], mask);
  return [
    set("t0", shuffle([a, b], [2, 1, 5, 7])),
    set("t1", shuffle([c, d], [2, 2, 7, 7])),
    set("t2", shuffle([d, b], [0, 1, 4, 5])),
    set("t3", shuffle([b, d], [2, 3, 6, 7])),
    set("m1", shuffle([reorder(a, [3, 3, 0, 0]), get("t1")], [0, 5, 2, 7])),
    set("m0", reorder(get("t0"), [1, 2, 3, 0])),
    set("t2", shuffle([get("t2"), c], [0, 1, 2, 7])),
    set("m3", reorder(shuffle([c, get("t3")], [0, 1, 4, 6]), [1, 3, 2, 0])),
    set("m2", reorder(get("t2"), [0, 2, 3, 1])),
  ];
}

/** @returns {string} Single-block compression for parents and leftover chunks. */
function singleBlock() {
  const initial = (i: number) => `(v128.const i32x4 ${iv.slice(4 * i, 4 * i + 4).join(" ")})`;
  const load = (name: string, i: number) => `(v128.load offset=${16 * i} ${get(name)})`;
  return [
    `(func $one (param $dst i32)(param $p i32)(param $idx i32)(param $len i32)(param $flags i32)(local $r i32)`,
    ...locals(lanes),
    `(if (i32.and (local.get $flags)(i32.const 5))
       (then ${put(0, initial(0))} ${put(1, initial(1))})
       (else ${put(0, load("dst", 0))} ${put(1, load("dst", 1))}))`,
    put(2, initial(0)),
    put(
      3,
      `(i32x4.replace_lane 3 (i32x4.replace_lane 2 (i32x4.replace_lane 0 ${splat(0)} (local.get $idx)) (local.get $len)) (local.get $flags))`,
    ),
    ...lanes.map((i) => set(`t${i}`, load("p", i))),
    ...lanes.map((i) => {
      const j = i & 1;
      const x = shuffle([get(`t${i & 2}`), get(`t${(i & 2) + 1}`)], [j, j + 2, j + 4, j + 6]);
      return set(`m${i}`, i < 2 ? x : shuffle([x, x], [3, 0, 1, 2]));
    }),
    `(local.set $r (i32.const 7))(block $end (loop $round`,
    ...mix(lanes, [get("m0"), get("m1")]),
    ...diagonalize(1),
    ...mix(lanes, [get("m2"), get("m3")]),
    ...diagonalize(-1),
    `(br_if $end (i32.eqz (local.tee $r (i32.sub (local.get $r)(i32.const 1)))))`,
    ...permuteRows(),
    `(br $round)))`,
    ...[0, 1].map((i) => `(v128.store offset=${16 * i} (local.get $dst) ${xor(v(i), v(i + 2))})`),
    `)`,
  ].join("\n");
}

/**
 * Each set bit in the chunk count leaves one subtree on the stack.
 *
 * @returns {string} BLAKE3 SIMD module in WAT.
 */
export function blake3() {
  return `(module (memory (export "memory") 1 1)
    ${fourChunks()}
    ${singleBlock()}
    (func $parent (param $dst i32)(param $p i32)(param $root i32)
      (call $one (local.get $dst)(local.get $p)(i32.const 0)(i32.const 64)
        (select (i32.const 12)(i32.const 4)(local.get $root))))
    (func (export "run") (param $idx i32)(param $left i32)(param $more i32)
      (local $p i32)(local $top i32)(local $step i32)(local $merges i32)
      (local $len i32)(local $k i32)(local $last i32)
      (local.set $p (i32.const 1024))
      (local.set $top (i32.mul (i32.popcnt (local.get $idx))(i32.const 32)))
      (loop $chunks
        (if (i32.ge_u (local.get $left)(i32.const 4096)) (then
          (call $four (local.get $top)(local.get $p)(local.get $idx))
          (call $parent (local.get $top)(local.get $top)(i32.const 0))
          (call $parent (i32.add (local.get $top)(i32.const 32))(i32.add (local.get $top)(i32.const 64))(i32.const 0))
          (call $parent (local.get $top)(local.get $top)
            (i32.and (i32.eqz (local.get $idx))(i32.eq (local.get $left)(i32.const 4096))))
          (local.set $step (i32.const 4))
          (local.set $left (i32.sub (local.get $left)(i32.const 4096)))
          (local.set $p (i32.add (local.get $p)(i32.const 4096))))
        (else
          (local.set $step (i32.const 1))
          (local.set $k (i32.const 0))
          (loop $blocks
            (local.set $len (select (i32.const 64)(local.get $left)(i32.gt_u (local.get $left)(i32.const 64))))
            (local.set $left (i32.sub (local.get $left)(local.get $len)))
            (local.set $last (i32.or (i32.eqz (local.get $left))(i32.eq (local.get $k)(i32.const 15))))
            (call $one (local.get $top)(local.get $p)(local.get $idx)(local.get $len)
              (i32.or (i32.eqz (local.get $k))(i32.shl (local.get $last)(i32.const 1))))
            (local.set $p (i32.add (local.get $p)(i32.const 64)))
            (local.set $k (i32.add (local.get $k)(i32.const 1)))
            (br_if $blocks (i32.eqz (local.get $last))))))
        (local.set $idx (i32.add (local.get $idx)(local.get $step)))
        (local.set $last (i32.eqz (i32.or (local.get $left)(local.get $more))))
        (local.set $merges (select (i32.const 32)
          (i32.ctz (i32.div_u (local.get $idx)(local.get $step))) (local.get $last)))
        (block $done (loop $reduce
          (br_if $done (i32.or (i32.eqz (local.get $top))(i32.eqz (local.get $merges))))
          (local.set $top (i32.sub (local.get $top)(i32.const 32)))
          (call $parent (local.get $top)(local.get $top)(i32.and (local.get $last)(i32.eqz (local.get $top))))
          (local.set $merges (i32.sub (local.get $merges)(i32.const 1)))
          (br $reduce)))
        (local.set $top (i32.add (local.get $top)(i32.const 32)))
        (br_if $chunks (local.get $left)))))`;
}
