/** OpenSSL's EVP_BytesToKey, behind `openssl enc` without `-pbkdf2` and CryptoJS's EvpKDF. */
import { InvalidOptionError } from "./errors.ts";
import { type Hasher, assertBytes, assertParameterObject, createHasher } from "./hasher.ts";

/** Salt, cost and output of one EVP_BytesToKey call. */
export interface EvpBytesToKeyParameters {
  /** The salt, 8 bytes in OpenSSL, empty for none. */
  salt: Uint8Array;
  /** Hash passes per block, at least 1. */
  iterations: number;
  /** Bytes to derive, the key and then the IV. */
  length: number;
}

/**
 * Derives bytes the way OpenSSL's EVP_BytesToKey does: each block hashes the one before it, the
 * password and the salt, then hashes itself again until it has had `iterations` passes.
 *
 * @param create - Creates a fresh hasher of the digest, `Md5Hasher` for `openssl enc` before 1.1.0.
 * @param password - The password.
 * @param parameters - Salt, passes per block and bytes to derive.
 * @returns {Uint8Array} The derived bytes.
 */
export function evpBytesToKey(
  create: () => Hasher,
  password: Uint8Array,
  parameters: Readonly<EvpBytesToKeyParameters>,
): Uint8Array {
  assertParameterObject(parameters);
  const { salt, iterations, length } = parameters;
  assertBytes(password, "password");
  assertBytes(salt, "salt");
  for (const [name, value] of [
    ["iterations", iterations],
    ["length", length],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw new InvalidOptionError(name, value, "must be a positive integer");
    }
  }
  const fresh = createHasher(create);
  const hasher = createHasher(create);
  const block = new Uint8Array(hasher.outputLength);
  const out = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += block.length) {
    hasher.load(fresh);
    if (offset > 0) hasher.update(block);
    hasher.update(password).update(salt).digestInto(block);
    for (let i = 1; i < iterations; i++) hasher.load(fresh).update(block).digestInto(block);
    out.set(block.subarray(0, Math.min(block.length, length - offset)), offset);
  }
  return out;
}
