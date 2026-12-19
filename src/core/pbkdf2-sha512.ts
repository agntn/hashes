import { wordsToBytes } from "./hasher.ts";
import { keyHmac } from "./hmac.ts";
import { Sha512Hasher } from "./sha2.ts";
import { iterationKernel } from "./sha512-runtime.ts";

interface Input {
  readonly password: Uint8Array;
  readonly salt: Uint8Array;
}

class Chain extends Sha512Hasher {
  get words() {
    return this.state;
  }
}

function prepare({ password, salt }: Input, length: number) {
  const { inner, outer } = keyHmac(() => new Chain(), password);
  const first = new Uint8Array(salt.length + 4);
  first.set(salt);
  const counter = new DataView(first.buffer, salt.length);
  const work = new Chain();
  const tag = new Uint8Array(64);
  return {
    inner: (inner as Chain).words,
    outer: (outer as Chain).words,
    output: new Uint8Array(length),
    start(index: number) {
      counter.setUint32(0, index);
      work
        .load(inner as Chain)
        .update(first)
        .digestInto(tag);
      work
        .load(outer as Chain)
        .update(tag)
        .digestInto(tag);
      return work.words;
    },
    clear() {
      this.inner.fill(0);
      this.outer.fill(0);
      work.words.fill(0);
      tag.fill(0);
    },
  };
}

/**
 * @param options - Validated PBKDF2 costs.
 * @param inputs - One chain or two independent ones.
 * @returns {Uint8Array[] | undefined} Derived keys, or undefined to use the generic loop.
 */
export function derive512(
  options: { readonly iterations: number; readonly keyLength: number },
  ...inputs: readonly [Input] | readonly [Input, Input]
): Uint8Array[] | undefined {
  const { iterations, keyLength } = options;
  const pair = inputs.length === 2;
  const kernel = iterationKernel(pair);
  if (!kernel) return undefined;
  const { bytes, state, other, iterate } = kernel;
  const chains = inputs.map((input) => prepare(input, keyLength));
  /** Both sets of round constants end before the pads. */
  const pads = new Int32Array(bytes.buffer, 2304, 64);
  const sum = new Int32Array(bytes.buffer, 2560, 32);
  try {
    for (const [lane, chain] of chains.entries()) {
      pads.set(chain.inner, lane * 16);
      pads.set(chain.outer, 32 + lane * 16);
    }
    for (let offset = 0; offset < keyLength; offset += 64) {
      for (const [lane, chain] of chains.entries()) {
        const words = chain.start(offset / 64 + 1);
        (lane === 0 ? state : other).set(words);
        const block = 128 + lane * 128;
        bytes[block + 64] = 0x80;
        /** After U1, each hash covers a 128-byte pad and a 64-byte tag. */
        const bits = (128 + 64) * 8;
        bytes[block + 126] = bits >>> 8;
      }
      iterate(iterations - 1);
      for (const [lane, chain] of chains.entries()) {
        const out = chain.output.subarray(offset, offset + 64);
        wordsToBytes(sum.subarray(lane * 16), out, out.length, false);
      }
    }
    return chains.map((chain) => chain.output);
  } finally {
    bytes.fill(0, 0, pair ? 1664 : 1024);
    pads.fill(0);
    sum.fill(0);
    for (const chain of chains) chain.clear();
  }
}
