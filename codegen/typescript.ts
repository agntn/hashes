import { K, sha2Core } from "./sha512.ts";

/** Expressions for the two halves of one SHA-512 word. */
type Word = readonly [high: string, low: string];

const pair = (name: string): Word => [`${name}H`, `${name}L`];
const bitwise =
  (operator: "^" | "&") =>
  (...words: readonly Word[]): Word => [
    `(${words.map(([high]) => high).join(` ${operator} `)})`,
    `(${words.map(([, low]) => low).join(` ${operator} `)})`,
  ];

/**
 * Emits the fallback with one reusable message schedule.
 *
 * @returns {string} TypeScript source.
 */
export function typescript(): string {
  const constants = K.map((hex) => `${hex.slice(0, 10)}, 0x${hex.slice(10)}`);
  const lines = [
    `/** SHA-512 round constants, high half first. */
const k = /* @__PURE__ */ new Int32Array([${constants.join(", ")}]);
const w = /* @__PURE__ */ new Int32Array(${2 * K.length});

/**
 * Folds one SHA-512 block into the state.
 *
 * @param state - Eight words, high half first.
 * @param block - Input bytes.
 * @param offset - First byte in the view.
 */
export function compress(state: Int32Array, block: DataView, offset: number): void {
  for (let i = 0; i < 32; i++) w[i] = block.getInt32(offset + i * 4);
  for (let i = 32; i < w.length; i += 2) {`,
  ];

  /**
   * Up to five unsigned low halves fit exactly in a number.
   *
   * @param name - Local variable prefix.
   * @param words - Terms to add.
   * @returns {Word} Sum modulo 2^64.
   */
  const sum = (name: string, ...words: readonly Word[]): Word => {
    const [high, low] = pair(name);
    const lows = words.map(([, l]) => `(${l} >>> 0)`).join(" + ");
    const highs = words.map(([h]) => h).join(" + ");
    lines.push(
      `const ${low} = ${lows};`,
      `const ${high} = (${highs} + ((${low} / 0x1_0000_0000) | 0)) | 0;`,
    );
    return [high, `(${low} | 0)`];
  };

  const core = sha2Core<Word>(
    {
      xor: bitwise("^"),
      and: bitwise("&"),
      rotate(input, bits) {
        const halves: Word = bits < 32 ? input : [input[1], input[0]];
        const n = bits % 32;
        if (n === 0) return halves;
        const [high, low] = halves;
        return [
          `((${high} >>> ${n}) | (${low} << ${32 - n}))`,
          `((${low} >>> ${n}) | (${high} << ${32 - n}))`,
        ];
      },
      shift([high, low], n) {
        return [`(${high} >>> ${n})`, `((${low} >>> ${n}) | (${high} << ${32 - n}))`];
      },
      sum,
    },
    64,
  );

  const word = core.schedule((distance) => {
    const [high, low] = pair(`w${distance}`);
    lines.push(
      `const ${high} = w[i - ${2 * distance}]!;`,
      `const ${low} = w[i - ${2 * distance - 1}]!;`,
    );
    return [high, low];
  });
  lines.push(`w[i] = ${word[0]};`, `w[i + 1] = ${word[1]};`, "}");

  const state = [
    pair("a"),
    pair("b"),
    pair("c"),
    pair("d"),
    pair("e"),
    pair("f"),
    pair("g"),
    pair("h"),
  ] as const;
  for (const [i, part] of state.flat().entries()) lines.push(`let ${part} = state[${i}]!;`);
  lines.push("for (let i = 0; i < w.length; i += 2) {");
  const next = core.round({ state, k: ["k[i]!", "k[i + 1]!"], w: ["w[i]!", "w[i + 1]!"] });
  /** Move h first so each assignment still reads the previous round. */
  const moves = next.map(([high, low], i) => {
    const [h, l] = state[i]!;
    return `${h} = ${high};\n${l} = ${low};`;
  });
  lines.push(...moves.reverse(), "}");

  for (const [i, value] of state.entries()) {
    const at = 2 * i;
    const [high, low] = sum(`out${i}`, [`state[${at}]!`, `state[${at + 1}]!`], value);
    lines.push(`state[${at}] = ${high};`, `state[${at + 1}] = ${low};`);
  }
  lines.push("}", "");
  return lines.join("\n");
}
