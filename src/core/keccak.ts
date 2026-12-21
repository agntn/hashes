/**
 * The Keccak-f[1600] sponge behind SHA3-256, SHA3-512 (FIPS 202) and the Keccak-256 Ethereum
 * kept from before FIPS 202 changed the padding. The 25 lanes are 64-bit, held as a low then a
 * high 32-bit half, so the state is fifty int32 values.
 */
import { HashError, InvalidOptionError } from "./errors.ts";
import { Hasher, assertBytes, littleEndianBytes, viewOf } from "./hasher.ts";
import { permuteTS, wasm } from "./keccak-generated.ts";
import { loadKernel } from "./wasm.ts";

/** Domain byte FIPS 202 puts after a SHA-3 message. */
export const SHA3_PADDING = 0x06;

/** Domain byte of the original Keccak submission, which Ethereum kept. */
export const KECCAK_PADDING = 0x01;

/** Domain byte FIPS 202 puts after a SHAKE message. */
export const SHAKE_PADDING = 0x1f;

function selectPermutation() {
  const kernel = loadKernel(wasm);
  if (!kernel) return permuteTS;
  const { memory, permute: run } = kernel as {
    memory: WebAssembly.Memory;
    permute: () => void;
  };
  /** Only the first 200 bytes are scratch. The round constants start right after them. */
  const scratch = new Int32Array(memory.buffer, 0, 50);
  return (state: Int32Array) => {
    scratch.set(state);
    run();
    state.set(scratch);
    scratch.fill(0);
  };
}

let permutation: ((state: Int32Array) => void) | undefined;

function permute(state: Int32Array): void {
  permutation ??= selectPermutation();
  permutation(state);
}

/**
 * Bare Keccak-f[1600], for what the sponge won't do, like the STROBE under sr25519's Merlin.
 *
 * @param state - 200 bytes, lane `x + 5y` little-endian at byte `8(x + 5y)`, permuted in place.
 * @returns {Uint8Array} The same `state`.
 */
export function keccakF1600(state: Uint8Array): Uint8Array {
  assertBytes(state, "state");
  if (state.length !== 200) throw new HashError(`state must be 200 bytes, not ${state.length}`);
  const view = viewOf(state);
  const lanes = new Int32Array(50);
  for (let i = 0; i < 50; i++) lanes[i] = view.getInt32(i << 2, true);
  permute(lanes);
  for (let i = 0; i < 50; i++) view.setInt32(i << 2, lanes[i]!, true);
  return state;
}

/** A Keccak-f[1600] sponge with a fixed output, squeezed one rate block per permutation. */
export class KeccakHasher extends Hasher {
  readonly blockLength: number;
  readonly outputLength: number;
  /** Domain byte xored in after the message: `SHA3_PADDING` or `KECCAK_PADDING`. */
  private readonly suffix: number;
  private readonly state = new Int32Array(50);
  /** Bytes absorbed into the current block. */
  private position = 0;

  /**
   * @param outputLength - Digest bytes.
   * @param suffix - `SHA3_PADDING`, `KECCAK_PADDING` or `SHAKE_PADDING`.
   * @param rate - Bytes per block, 200 minus twice the digest unless a SHAKE sets its own.
   */
  constructor(outputLength: number, suffix: number, rate = 200 - 2 * outputLength) {
    super();
    this.outputLength = outputLength;
    this.blockLength = rate;
    this.suffix = suffix;
  }

  update(data: Uint8Array): this {
    assertBytes(data, "data");
    const { state, blockLength: rate } = this;
    let offset = 0;
    while (offset < data.length) {
      if (this.position === 0 && data.length - offset >= rate) {
        const view = viewOf(data);
        for (; data.length - offset >= rate; offset += rate) {
          for (let i = 0; i < rate; i += 4)
            state[i >> 2] = state[i >> 2]! ^ view.getInt32(offset + i, true);
          permute(state);
        }
        continue;
      }
      const end = Math.min(data.length, offset + rate - this.position);
      for (; offset < end; offset++, this.position++) {
        state[this.position >> 2] =
          state[this.position >> 2]! ^ (data[offset]! << ((this.position & 3) << 3));
      }
      if (this.position === rate) {
        permute(state);
        this.position = 0;
      }
    }
    return this;
  }

  digestInto(out: Uint8Array): void {
    const { state, position } = this;
    const last = this.blockLength - 1;
    state[position >> 2] = state[position >> 2]! ^ (this.suffix << ((position & 3) << 3));
    state[last >> 2] = state[last >> 2]! ^ (0x80 << ((last & 3) << 3));
    permute(state);
    littleEndianBytes(state, out, Math.min(this.blockLength, this.outputLength));
    for (let offset = this.blockLength; offset < this.outputLength; offset++) {
      if (offset % this.blockLength === 0) permute(state);
      const i = offset % this.blockLength;
      out[offset] = state[i >> 2]! >>> ((i & 3) << 3);
    }
  }

  load(source: this): this {
    this.state.set(source.state);
    this.position = source.position;
    return this;
  }
}

/** Keccak-256 with the original padding, fed in pieces. */
export class Keccak256Hasher extends KeccakHasher {
  constructor() {
    super(32, KECCAK_PADDING);
  }
}

/** SHA3-256 (FIPS 202), fed in pieces. */
export class Sha3_256Hasher extends KeccakHasher {
  constructor() {
    super(32, SHA3_PADDING);
  }
}

/** SHA3-512 (FIPS 202), fed in pieces. */
export class Sha3_512Hasher extends KeccakHasher {
  constructor() {
    super(64, SHA3_PADDING);
  }
}

/**
 * Absorbs the whole message, pads it and squeezes as many bytes as asked, one rate block per
 * permutation.
 *
 * @param data - Bytes to hash.
 * @param rate - Bytes per block: 168 for SHAKE128, 136 for SHAKE256.
 * @param outputLength - Bytes to squeeze.
 * @returns {Uint8Array} `outputLength` bytes.
 */
function shake(data: Uint8Array, rate: number, outputLength: number): Uint8Array {
  assertBytes(data, "data");
  if (!Number.isSafeInteger(outputLength) || outputLength < 0) {
    throw new InvalidOptionError("outputLength", outputLength, "must be a whole number from 0");
  }
  return new KeccakHasher(outputLength, SHAKE_PADDING, rate).update(data).digest();
}

/**
 * Keccak-256 with the original padding, as Ethereum hashes with it. Calls `KeccakHasher` itself,
 * like `sha3_256` and `sha3_512`: going through a subclass added 44 bytes to each esbuild bundle.
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 32 bytes.
 */
export function keccak256(data: Uint8Array): Uint8Array {
  return new KeccakHasher(32, KECCAK_PADDING).update(data).digest();
}

/**
 * SHA3-256 (FIPS 202).
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 32 bytes.
 */
export function sha3_256(data: Uint8Array): Uint8Array {
  return new KeccakHasher(32, SHA3_PADDING).update(data).digest();
}

/**
 * SHA3-512 (FIPS 202).
 *
 * @param data - Bytes to hash.
 * @returns {Uint8Array} 64 bytes.
 */
export function sha3_512(data: Uint8Array): Uint8Array {
  return new KeccakHasher(64, SHA3_PADDING).update(data).digest();
}

/**
 * SHAKE128 (FIPS 202), squeezed to any length.
 *
 * @param data - Bytes to hash.
 * @param outputLength - Bytes to squeeze.
 * @returns {Uint8Array} `outputLength` bytes.
 */
export function shake128(data: Uint8Array, outputLength: number): Uint8Array {
  return shake(data, 168, outputLength);
}

/**
 * SHAKE256 (FIPS 202), squeezed to any length, such as the 114 bytes Ed448 asks for.
 *
 * @param data - Bytes to hash.
 * @param outputLength - Bytes to squeeze.
 * @returns {Uint8Array} `outputLength` bytes.
 */
export function shake256(data: Uint8Array, outputLength: number): Uint8Array {
  return shake(data, 136, outputLength);
}
