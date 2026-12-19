import { InvalidOptionError } from "./errors.ts";

/**
 * Reads decimal seeds without a detour through a double.
 * @param seed - Seed as given.
 * @returns {bigint} Exact value, zero by default.
 */
export function parseSeed(seed: unknown): bigint {
  if (seed === undefined) return 0n;
  if (typeof seed === "bigint") return seed;
  if (typeof seed === "number" && Number.isSafeInteger(seed)) return BigInt(seed);
  if (typeof seed === "string" && /^\d+$/.test(seed)) return BigInt(seed);
  throw new InvalidOptionError("seed", seed, "must be a non-negative integer");
}

/**
 * Rejects seeds that would lose bits.
 * @param seed - Numeric seed.
 * @param bits - Variant's seed width.
 * @returns {bigint} Unsigned seed.
 */
export function unsignedSeed(seed: unknown, bits: 32 | 64): bigint {
  const value = typeof seed === "number" && Number.isSafeInteger(seed) ? BigInt(seed) : seed;
  if (
    typeof value !== "bigint" ||
    value < 0n ||
    value > (bits === 32 ? 0xffffffffn : 0xffffffffffffffffn)
  ) {
    throw new InvalidOptionError("seed", seed, `must be an integer from 0 to 2^${bits}-1`);
  }
  return value;
}
