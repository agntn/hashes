/**
 * Whether a digest lands in `hashes.db`, and the queue that hands the library's own `hash()` calls
 * to `src/record.ts`. No `node:*` import: Node's modules come through `process.getBuiltinModule`,
 * so a browser or a worker without them hashes on and keeps nothing.
 */

import { HashError } from "./errors.ts";
import type { HashInput, HashOptions, HashResult } from "./types.ts";

/** The surface a digest came through: the CLI, an MCP server, the library, Pi, OMP or the AI SDK. */
export type Source = "ai-sdk" | "api" | "cli" | "mcp" | "omp" | "pi";

/** A digest from `hash()`, copied on the spot, since a caller may refill the same buffer next. */
export interface LibraryDigest {
  readonly algorithm: string;
  readonly operation: string;
  readonly encoding: string;
  readonly digest: string;
  readonly options: Readonly<Record<string, unknown>>;
  readonly input: string;
  readonly inputEncoding: TextEncoding;
  readonly key: string | null;
  readonly keyEncoding: TextEncoding | null;
  readonly secret: string | null;
}

/** How a copied input or key reads: text as given, bytes in lowercase hex. */
type TextEncoding = "hex" | "utf8";

/** What `src/record.ts` gives the queue. */
interface Keeper {
  readonly keepDigests: (digests: readonly LibraryDigest[]) => Promise<void>;
}

/** The peer that writes the table. */
const DATABASES = "@agntn/databases";

/** Longest input, key or secret a row keeps, in characters, the cap a tool call has. */
const MAX_RECORDED_LENGTH = 1_000_000;

/** Most digests waiting for a write; a loop that never yields drops the rest, not the process. */
const MAX_QUEUED = 100_000;

/** Most characters of input, key and secret held for writing at once, the write in flight included. */
const MAX_RETAINED = 16_000_000;

/** Depth of `unrecorded` calls; the library's own hashing for search or identify stays out. */
let quiet = 0;
/** Whether the peer resolves: `none` where Node can't tell, as in a browser. */
let peer: "found" | "missing" | "none" | undefined;
let pending: LibraryDigest[] = [];
/** Characters `pending` holds, and the write in flight. */
let pendingLength = 0;
let writingLength = 0;
let keeper: Promise<Keeper | undefined> | undefined;
/** The write in flight. Digests queued meanwhile go in the next one, so a slow disk never piles up writes. */
let writing: Promise<void> | undefined;

/**
 * The variable that turns one surface off, such as `HASHES_RECORD_AI_SDK`.
 *
 * @param source - The surface.
 * @returns {string} The variable's name.
 */
export function recordSwitch(source: Source): string {
  return `HASHES_RECORD_${source.toUpperCase().replace("-", "_")}`;
}

/**
 * Whether a variable is set to `0`, where the host has an environment at all.
 *
 * @param name - The variable.
 * @returns {boolean} Whether it turns recording off.
 */
function off(name: string): boolean {
  return globalThis.process?.env[name] === "0";
}

/**
 * Whether a surface keeps its digests: on unless `HASHES_RECORD` or its own switch is `0`.
 *
 * @param source - The surface.
 * @returns {boolean} Whether it records.
 */
export function recordingOn(source: Source): boolean {
  return !off("HASHES_RECORD") && !off(recordSwitch(source));
}

/**
 * Whether an error says a package isn't installed.
 *
 * @param error - What resolving threw.
 * @returns {boolean} Whether its code is `ERR_MODULE_NOT_FOUND`.
 */
function notFound(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error
    ? error.code === "ERR_MODULE_NOT_FOUND"
    : false;
}

/**
 * Looks for the peer the way Node would import it from here.
 *
 * @returns {"found" | "missing" | "none"} `none` where nothing can resolve a package.
 */
function findDatabases(): "found" | "missing" | "none" {
  const nodeModule = globalThis.process?.getBuiltinModule?.("node:module");
  if (typeof nodeModule?.findPackageJSON !== "function") return "none";
  try {
    return nodeModule.findPackageJSON(DATABASES, import.meta.url) === undefined
      ? "missing"
      : "found";
  } catch (error) {
    return notFound(error) ? "missing" : "none";
  }
}

/**
 * Whether a surface records here. Refuses to hash when it would but the peer isn't installed.
 *
 * @param source - The surface.
 * @returns {boolean} Whether its digests get written.
 */
export function recordingReady(source: Source): boolean {
  if (!recordingOn(source)) return false;
  peer ??= findDatabases();
  if (peer === "missing") {
    throw new HashError(
      `Recording digests needs ${DATABASES}, a peer dependency: install it next to @agntn/hashes, or set ${recordSwitch(source)}=0 to hash without recording`,
    );
  }
  return peer === "found";
}

/**
 * Runs the library's own hashing without a row, for work like search, identify or a tool call.
 *
 * @param compute - The hashing.
 * @returns {T} What it returned.
 */
export function unrecorded<T>(compute: () => T): T {
  quiet++;
  try {
    return compute();
  } finally {
    quiet--;
  }
}

/**
 * Text and its encoding for an input or a key.
 *
 * @param value - Text, or bytes.
 * @returns {[string, TextEncoding]} The text, and `hex` for bytes.
 */
function textOf(value: HashInput): [string, TextEncoding] {
  return typeof value === "string" ? [value, "utf8"] : [value.toHex(), "hex"];
}

/**
 * Characters a value takes in a row: text as it is, bytes as hex.
 *
 * @param value - Text, bytes, or anything else, which takes none.
 * @returns {number} Its length.
 */
function textLength(value: unknown): number {
  if (typeof value === "string") return value.length;
  return value instanceof Uint8Array ? value.length * 2 : 0;
}

/**
 * Characters a call's row holds, or nothing when its input, key or secret is too long to keep.
 *
 * @param input - What was hashed.
 * @param options - The caller's options.
 * @returns {number | undefined} The total.
 */
function rowLength(
  input: HashInput,
  options: Readonly<HashOptions> | undefined,
): number | undefined {
  const secret = options !== undefined && "secret" in options ? options.secret : undefined;
  const lengths = [input, options?.key, secret].map((value) => textLength(value));
  return lengths.some((length) => length > MAX_RECORDED_LENGTH)
    ? undefined
    : lengths.reduce((sum, length) => sum + length, 0);
}

/**
 * Whether a row of this size fits the queue now.
 *
 * @param length - Its characters, none when it can't be kept.
 * @returns {length is number} Whether to queue it.
 */
function roomFor(length: number | undefined): length is number {
  if (length === undefined || pending.length >= MAX_QUEUED) return false;
  return pendingLength + writingLength + length <= MAX_RETAINED;
}

/**
 * Argon2's secret in lowercase hex, which its result leaves out.
 *
 * @param options - The caller's options.
 * @returns {string | null} None when left out or empty.
 */
function secretOf(options: Readonly<HashOptions> | undefined): string | null {
  const given: unknown = options !== undefined && "secret" in options ? options.secret : undefined;
  const hex = given instanceof Uint8Array ? given.toHex() : typeof given === "string" ? given : "";
  return hex.trim() === "" ? null : hex.trim().toLowerCase();
}

/**
 * Copies a digest and the call that made it.
 *
 * @param input - What was hashed.
 * @param options - The caller's options.
 * @param result - The digest.
 * @returns {LibraryDigest} A copy no later write to the caller's buffers can change.
 */
function copyOf(
  input: HashInput,
  options: Readonly<HashOptions> | undefined,
  result: HashResult,
): LibraryDigest {
  const [text, inputEncoding] = textOf(input);
  const [key, keyEncoding] = options?.key === undefined ? [null, null] : textOf(options.key);
  const { digest } = result;
  return {
    algorithm: result.algorithm,
    operation: result.operation,
    encoding: digest instanceof Uint8Array ? "hex" : result.encoding,
    digest: digest instanceof Uint8Array ? digest.toHex() : digest,
    options: { ...result.options },
    input: text,
    inputEncoding,
    key,
    keyEncoding,
    secret: secretOf(options),
  };
}

/**
 * Loads `src/record.ts`, or `dist/record.mjs`, by a URL no bundler follows.
 *
 * @returns {Promise<Keeper>} Its writer.
 */
async function importKeeper(): Promise<Keeper> {
  const here = import.meta.url;
  const chunk = here.includes("/_chunks/") ? "../record.mjs" : "./record.mjs";
  const file = here.endsWith(".ts") ? "../record.ts" : chunk;
  const module: unknown = await import(/* @vite-ignore */ new URL(file, here).href);
  if (typeof module !== "object" || module === null || !("keepDigests" in module)) {
    throw new TypeError("The record module has no keepDigests");
  }
  return module as Keeper;
}

/**
 * The writer, loaded once. A failed load tries again on the next write.
 *
 * @returns {Promise<Keeper | undefined>} None where it can't load.
 */
function loadKeeper(): Promise<Keeper | undefined> {
  keeper ??= importKeeper().catch(() => {
    keeper = undefined;
    return undefined;
  });
  return keeper;
}

/**
 * Writes the queue until it's empty, starting once the caller yields.
 *
 * @returns {Promise<void>} After the last write.
 */
async function drain(): Promise<void> {
  await Promise.resolve();
  try {
    while (pending.length > 0) {
      const digests = pending;
      writingLength = pendingLength;
      pending = [];
      pendingLength = 0;
      await (await loadKeeper())?.keepDigests(digests);
    }
  } catch {
    /* A writer that throws loses these rows, never the digests. */
  } finally {
    writing = undefined;
    writingLength = 0;
  }
}

/**
 * Hashes through `compute` and queues the digest for `hashes.db`, written once the caller yields.
 *
 * @param input - What gets hashed.
 * @param options - The caller's options.
 * @param compute - The hashing.
 * @returns {HashResult} The digest.
 */
export function recordHash(
  input: HashInput,
  options: Readonly<HashOptions> | undefined,
  compute: () => HashResult,
): HashResult {
  if (quiet > 0 || !recordingReady("api")) return compute();
  const result = compute();
  const length = rowLength(input, options);
  if (roomFor(length)) {
    pending.push(copyOf(input, options, result));
    pendingLength += length;
    writing ??= drain();
  }
  return result;
}

/**
 * Settles once every digest queued so far is written or given up on. Tests wait on it.
 *
 * @returns {Promise<void>} After the writes.
 */
export async function recorded(): Promise<void> {
  await writing;
}
