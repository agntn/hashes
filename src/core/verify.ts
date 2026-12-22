import { HashError, InvalidOptionError, MissingOptionError } from "./errors.ts";
import type { Hash } from "./hash.ts";
import { formatLine } from "./identify.ts";
import { Kdf } from "./kdf.ts";
import type { AlgorithmInfo, HashOptions, HashResult } from "./types.ts";

/**
 * Decodes an expected digest written in the result's encoding. Hex ignores case; base64 and
 * base64url are case-sensitive, so they are compared as bytes, never as lowercased text.
 *
 * @param expected - The digest to compare against, as text.
 * @param encoding - Its encoding.
 * @returns {Uint8Array | undefined} Its bytes, or undefined when it is not valid in that encoding.
 */
function decodeExpected(
  expected: string,
  encoding: HashResult["encoding"],
): Uint8Array | undefined {
  const trimmed = expected.trim();
  try {
    if (encoding === "hex") return Uint8Array.fromHex(trimmed);
    if (encoding === "base64") return Uint8Array.fromBase64(trimmed);
    if (encoding === "base64url") return Uint8Array.fromBase64(trimmed, { alphabet: "base64url" });
  } catch {
    return undefined;
  }
  throw new InvalidOptionError(
    "encoding",
    encoding,
    "compare a text digest: hex, base64 or base64url",
  );
}

/**
 * Refuses an expected digest that is not valid in its encoding. `digestMatches` answers false for
 * one, and a verify that printed that false would call a `0x`-prefixed hex digest, or a base64 one
 * checked as hex, a different digest when it is a wrong argument. A `$2b$` or PHC string gets the
 * salt, costs and digest identify reads out of it, since that's the call it wanted.
 *
 * @param expected - The digest to compare against, as text.
 * @param encoding - Its encoding.
 * @param name - The argument that carried it, for the error.
 * @returns {Uint8Array} Its bytes.
 */
export function assertExpected(
  expected: string,
  encoding: HashResult["encoding"],
  name = "expected",
): Uint8Array {
  const bytes = decodeExpected(expected, encoding);
  if (bytes !== undefined) return bytes;
  const form = encoding === "hex" ? "hex digit pairs, without a 0x prefix" : encoding;
  const format = formatLine(expected.trim(), encoding);
  const reason = format === undefined ? "" : `; its prefix reads as ${format}`;
  throw new InvalidOptionError(name, `${expected.length} characters`, `must be ${form}${reason}`);
}

/**
 * Compares a computed digest with an expected one in constant time.
 *
 * @param result - The computed hash, in the encoding the expected digest is written in.
 * @param expected - The expected digest as text.
 * @returns {boolean} Whether both name the same bytes.
 */
export function digestMatches(result: HashResult, expected: string): boolean {
  if (typeof result.digest !== "string") {
    throw new InvalidOptionError(
      "encoding",
      result.encoding,
      "compare a text digest: hex, base64 or base64url",
    );
  }
  const want = decodeExpected(expected, result.encoding);
  const have = decodeExpected(result.digest, result.encoding);
  if (want === undefined || have === undefined || want.length !== have.length) return false;
  // Or every byte's difference together, so the time does not tell where the first one is.
  let difference = 0;
  for (let i = 0; i < want.length; i++) difference |= want[i]! ^ have[i]!;
  return difference === 0;
}

/** The leading bits of a digest, as a puzzle publishes them next to a clue. */
export interface DigestPrefix {
  /** The bits, from the first byte on; those past `bits` in the last byte are ignored. */
  readonly bytes: Uint8Array;
  /** How many leading bits count, at least 1 and at most 8 per byte of `bytes`. */
  readonly bits: number;
}

/**
 * Reads the leading hex digits of a digest. An odd count is fine: the last digit is half a byte.
 *
 * @param hex - The digits, case ignored, surrounding whitespace trimmed.
 * @param name - The argument that carried them, for the error.
 * @returns {DigestPrefix} The bytes and how many bits of them count.
 */
export function digestPrefix(hex: string, name = "expected"): DigestPrefix {
  const digits = hex.trim();
  if (!/^[0-9A-Fa-f]+$/.test(digits)) {
    throw new InvalidOptionError(
      name,
      `${hex.length} characters`,
      "a prefix must be hex digits, without a 0x prefix",
    );
  }
  const even = digits.length % 2 === 0 ? digits : `${digits}0`;
  return { bytes: Uint8Array.fromHex(even), bits: digits.length * 4 };
}

/**
 * Checks a prefix's bit count against its bytes.
 *
 * @param prefix - The prefix.
 * @param name - The argument that carried it, for the error.
 */
export function assertPrefix(prefix: DigestPrefix, name = "prefix"): void {
  const { bits, bytes } = prefix;
  if (!Number.isInteger(bits) || bits < 1 || bits > bytes.length * 8) {
    throw new InvalidOptionError(
      name,
      bits,
      `bits must be a whole number from 1 to ${bytes.length * 8}`,
    );
  }
}

/**
 * Tells whether a digest starts with a prefix, in constant time. A half byte masks the next digit.
 *
 * @param digest - The digest's bytes.
 * @param prefix - The leading bits it should have.
 * @returns {boolean} False for a digest shorter than the prefix.
 */
export function prefixMatches(digest: Uint8Array, prefix: DigestPrefix): boolean {
  assertPrefix(prefix);
  const whole = Math.floor(prefix.bits / 8);
  const rest = prefix.bits % 8;
  const length = whole + (rest > 0 ? 1 : 0);
  if (digest.length < length) return false;
  let difference = 0;
  for (let i = 0; i < whole; i++) difference |= digest[i]! ^ prefix.bytes[i]!;
  if (rest > 0) difference |= (digest[whole]! ^ prefix.bytes[whole]!) & (0xff << (8 - rest)) & 0xff;
  return difference === 0;
}

/**
 * Writes a prefix the way an answer names it: its hex digits.
 *
 * @param prefix - The prefix.
 * @returns {string} The digits, one per four bits, rounded up.
 */
export function prefixHex(prefix: DigestPrefix): string {
  return prefix.bytes.toHex().slice(0, Math.ceil(prefix.bits / 4));
}

/**
 * Says how often a wrong input passes a prefix.
 *
 * @param bits - The bits the prefix covers.
 * @returns {string} `1 in 256`, or `1 in 2^32` past 16 bits.
 */
export function prefixOdds(bits: number): string {
  return bits <= 16 ? `1 in ${2 ** bits}` : `1 in 2^${bits}`;
}

/**
 * Lists the single option changes, HAVAL's `bits`, a KDF's `keyLength` or a SHAKE's `outputLength`,
 * that give the expected length.
 * Each runs once on empty input, a KDF at its `floorCosts` if it has them, and counts if taken.
 *
 * @param hash - The algorithm.
 * @param options - The options the digest was computed with.
 * @param lengths - Bytes those options give, and bytes the expected digest has.
 * @returns {Array<Record<string, number | string>>} Each change that fits, one option apiece.
 */
export function lengthFixes(
  hash: Hash,
  options: Readonly<Record<string, unknown>>,
  lengths: Readonly<{ actual: number; expected: number }>,
): Array<Record<string, number | string>> {
  const { actual, expected } = lengths;
  const info = hash.info();
  const candidates =
    hash instanceof Kdf
      ? keyLengthCandidates(info, options, expected - actual)
      : choiceCandidates(info, options, expected);
  const base = Object.fromEntries(
    Object.entries(options).filter(([name]) => name !== "rounds" && name !== "chain"),
  );
  const floor = hash instanceof Kdf ? (hash.floorCosts ?? {}) : {};
  return candidates.filter((candidate) =>
    givesLength(hash, { ...base, ...floor, ...candidate }, expected),
  );
}

/**
 * Every value of an option with `choices` other than the one in use, one option apiece, and a
 * SHAKE's `outputLength` set to the length wanted.
 *
 * @param info - The algorithm's metadata.
 * @param options - The options it ran with.
 * @param length - Bytes wanted.
 * @returns {Array<Record<string, number | string>>} The candidates.
 */
function choiceCandidates(
  info: AlgorithmInfo,
  options: Readonly<Record<string, unknown>>,
  length: number,
): Array<Record<string, number | string>> {
  return info.options.flatMap((option) =>
    option.name === "outputLength"
      ? [{ outputLength: length }]
      : (option.choices ?? [])
          .filter((choice) => choice !== (options[option.name] ?? option.default))
          .map((choice) => ({ [option.name]: choice })),
  );
}

/**
 * Shifts `keyLength` by the difference, since EVP_BytesToKey puts its IV on top of the key.
 *
 * @param info - The KDF's metadata.
 * @param options - The options it ran with.
 * @param difference - Bytes missing, negative for bytes too many.
 * @returns {Array<Record<string, number>>} The `keyLength` to try, or nothing without one.
 */
function keyLengthCandidates(
  info: AlgorithmInfo,
  options: Readonly<Record<string, unknown>>,
  difference: number,
): Array<Record<string, number>> {
  const declared = info.options.find((option) => option.name === "keyLength");
  if (declared === undefined) return [];
  const keyLength = Number(options.keyLength ?? declared.default) + difference;
  return keyLength >= 1 ? [{ keyLength }] : [];
}

/**
 * Whether the library takes these options and gives a digest of `length` bytes with them.
 *
 * @param hash - The algorithm.
 * @param options - The options to try.
 * @param length - Bytes wanted.
 * @returns {boolean} False for options it refuses, too.
 */
function givesLength(
  hash: Hash,
  options: Readonly<Record<string, unknown>>,
  length: number,
): boolean {
  try {
    const probe = { ...options, encoding: "binary" } as HashOptions;
    return hash.hash(new Uint8Array(0), probe).digestLength === length;
  } catch (error) {
    if (error instanceof HashError) return false;
    throw error;
  }
}

/**
 * Refuses to verify without an option drawn at random, such as a KDF salt: a fresh one can't match.
 *
 * @param info - The algorithm's metadata.
 * @param options - The options the digest is recomputed with.
 */
export function assertDrawnOptions(
  info: AlgorithmInfo,
  options: Readonly<Record<string, unknown>>,
): void {
  const missing = info.options.find(
    (option) =>
      option.random && (!Object.hasOwn(options, option.name) || options[option.name] === undefined),
  );
  if (missing) {
    throw new MissingOptionError(`${missing.name} (the one the expected digest was made with)`);
  }
}
