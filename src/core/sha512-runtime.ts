import { wordsToBytes, writeBitLength } from "./hasher.ts";
import { compress, scalar, simd } from "./sha512-generated.ts";
import { loadKernel } from "./wasm.ts";

interface Kernel {
  readonly run: () => void;
  readonly iterate: (remaining: number) => void;
  readonly state: Int32Array;
  readonly other: Int32Array;
  readonly bytes: Uint8Array;
  readonly first: (input: Uint8Array, offset: number) => void;
  readonly second: (input: Uint8Array, offset: number) => void;
}

function instantiate(encoded: string): Kernel | null {
  const kernel = loadKernel(encoded);
  if (!kernel) return null;
  const {
    memory,
    compress: run,
    iterate,
  } = kernel as {
    iterate: (remaining: number) => void;
    memory: WebAssembly.Memory;
    compress: () => void;
  };
  const { buffer } = memory;
  const bytes = new Uint8Array(buffer);
  return {
    run,
    iterate,
    state: new Int32Array(buffer, 0, 16),
    other: new Int32Array(buffer, 64, 16),
    bytes,
    first: lane(bytes, 128),
    second: lane(bytes, 256),
  };
}

let single: Kernel | null | undefined;
let paired: Kernel | null | undefined;

/**
 * Compresses a block without keeping the caller's state in WASM.
 *
 * @param state - Chaining words.
 * @param view - Input bytes.
 * @param offset - Block start.
 */
export function compress512(state: Int32Array, view: DataView, offset: number): void {
  if (single === undefined) single = instantiate(scalar);
  if (!single) {
    compress(state, view, offset);
    return;
  }
  const { bytes, state: scratch, run } = single;
  bytes.set(new Uint8Array(view.buffer, view.byteOffset + offset, 128), 128);
  scratch.set(state);
  run();
  state.set(scratch);
  bytes.fill(0, 0, 1024);
}

/**
 * @param pair - Two independent chains.
 * @returns {Kernel | null} The matching kernel, if the host accepts it.
 */
export function iterationKernel(pair: boolean) {
  if (pair) {
    if (paired === undefined) paired = instantiate(simd);
    return paired;
  }
  if (single === undefined) single = instantiate(scalar);
  return single;
}

function blockCount(length: number): number {
  return Math.ceil((length + 17) / 128);
}

function lane(bytes: Uint8Array, start: number) {
  const view = new DataView(bytes.buffer);
  return (input: Uint8Array, offset: number) => {
    const remaining = input.length - offset;
    if (remaining >= 128) {
      bytes.set(input.subarray(offset, offset + 128), start);
      return;
    }
    bytes.fill(0, start, start + 128);
    if (remaining >= 0) {
      bytes.set(input.subarray(offset), start);
      bytes[start + remaining] = 0x80;
    }
    if (remaining < 112) writeBitLength(view, start + 128, input.length, false);
  };
}

function digest(state: Int32Array): Uint8Array {
  const output = new Uint8Array(64);
  wordsToBytes(state, output, 64, false);
  return output;
}

/**
 * Runs two independent messages through the same number of rounds.
 *
 * @param initial - SHA-512 initial words.
 * @param inputs - Adjacent messages.
 * @returns {Uint8Array[] | undefined} Both digests, or neither when the pair doesn't fit.
 */
export function pair512(
  initial: Int32Array,
  inputs: readonly [Uint8Array, Uint8Array],
): [Uint8Array, Uint8Array] | undefined {
  const [a, b] = inputs;
  const blocks = blockCount(a.length);
  if (blocks !== blockCount(b.length)) return undefined;
  if (paired === undefined) paired = instantiate(simd);
  if (!paired) return undefined;
  const { state, other, run, bytes, first, second } = paired;
  const left = new Uint8Array(a.buffer, a.byteOffset, a.length);
  const right = new Uint8Array(b.buffer, b.byteOffset, b.length);
  state.set(initial);
  other.set(initial);
  for (let i = 0; i < blocks; i++) {
    first(left, i * 128);
    second(right, i * 128);
    run();
  }
  const result: [Uint8Array, Uint8Array] = [digest(state), digest(other)];
  bytes.fill(0, 0, 1664);
  return result;
}
