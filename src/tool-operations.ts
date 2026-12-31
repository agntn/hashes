/**
 * Tool executors shared by the MCP server, the AI SDK tools and the Pi and OMP extensions.
 *
 * Each executor returns the text a caller reads plus the structured details the agent harnesses
 * attach to the call. An MCP client sees only the text, so every fact needed for a follow-up call
 * (the salt a KDF drew, its cost parameters) has to be in it. Every bound the schemas declare is
 * enforced here again, because a host is free to skip schema validation.
 */

import type { Static } from "@agntn/tools";
import { decodeInput, parameterText, toBytes } from "./core/digest.ts";
import { HashError, quoted, shown } from "./core/errors.ts";
import { checkedParameters, parameterOptions, type ParameterValue } from "./core/options.ts";
import { algorithmInfos } from "./core/resolve.ts";
import { EXTENSION_ONE_ROUND, extendDigest, secretLengths } from "./core/extend.ts";
import { HMAC_ONE_ROUND } from "./core/fixed-hash.ts";
import { identifyDigest, identityText, type DigestIdentity } from "./core/identify.ts";
import {
  prefixNote,
  searchDigest,
  searchText,
  type DigestSearch,
  type DigestSearchBatch,
  type SearchCase,
  type SearchChain,
  type SearchDigestOptions,
  type SearchTarget,
} from "./core/search.ts";
import {
  assertDrawnOptions,
  assertExpected,
  digestPrefix,
  lengthFixes,
  prefixMatches,
  type DigestPrefix,
} from "./core/verify.ts";
import {
  InvalidOptionError,
  MissingOptionError,
  digestMatches,
  resolveAlgorithm,
  type AlgorithmInfo,
  type Hash,
  type HashInput,
  type HashOptions,
  type HashResult,
} from "./index.ts";
import {
  DIGEST_MATCHES,
  DIGEST_PATTERN,
  INPUT_ENCODINGS,
  MAX_ALGORITHM_LENGTH,
  MAX_BATCH_DIGESTS,
  MAX_BATCH_INPUTS,
  MAX_EXPECTED_LENGTH,
  MAX_LOOKUP_DIGEST_LENGTH,
  MAX_FAMILY_LENGTH,
  MAX_INPUT_LENGTH,
  MAX_KEY_LENGTH,
  MAX_PARAMETER_LENGTH,
  MAX_PARAMETERS,
  ITERATION_COSTS,
  MAX_ARGON2_WORK,
  MAX_FORGED_LENGTH,
  MAX_JOINER_LENGTH,
  MAX_SEARCH_ALGORITHMS,
  MAX_SEARCH_BYTES,
  MAX_SEARCH_HASHES,
  MAX_SEARCH_JOINERS,
  MAX_SEARCH_ROUNDS,
  MAX_SEARCH_WORDS,
  MAX_SECRET_LENGTH,
  MAX_SECRET_LENGTHS,
  MAX_ITERATION_WORK,
  MAX_SCRYPT_MEMORY,
  MAX_SQUEEZE_WORK,
  MAX_WORD_LENGTH,
  PARAMETER_LIMITS,
  PARAMETER_NAME_PATTERN,
  SALT_PATTERN,
  SEARCH_CASES,
  SEARCH_CHAINS,
  TEXT_ENCODINGS,
  ZERO_PARAMETERS,
} from "../extensions/shared/tool-contract.ts";
import type { toolSchemas } from "../extensions/shared/tool-schemas.ts";

export * from "../extensions/shared/tool-contract.ts";
export type { DigestCandidate, DigestIdentity } from "./core/identify.ts";
export type {
  DigestRecipe,
  DigestSearch,
  DigestSearchBatch,
  DigestSearchItem,
  SearchScope,
} from "./core/search.ts";

/** Text for the model plus details for the harness, shared by every tool surface. */
export interface ToolResult<Details> {
  content: Array<{ type: "text"; text: string }>;
  details: Details;
  /** Set when not one input of a list could be hashed. */
  isError?: boolean;
}

/** Encodings a tool can return: text only, since a tool answers in text. */
export type TextEncoding = (typeof TEXT_ENCODINGS)[number];

/** How a tool reads its input: text as UTF-8, or bytes written in hex or base64. */
export type InputEncoding = (typeof INPUT_ENCODINGS)[number];

export type ToolName = keyof typeof toolSchemas;

/** What a tool and its `_many` sibling both take. */
const COMPUTE_SETTINGS = ["inputEncoding", "encoding", "salt", "parameters"];
const HMAC_SETTINGS = ["inputEncoding", "key", "keyEncoding", "encoding", "parameters"];
const VERIFY_SETTINGS = ["inputEncoding", "expected", "encoding", "match", "salt", "parameters"];
const SEARCH_SETTINGS = [
  "encoding",
  "match",
  "words",
  "minWords",
  "maxWords",
  "joiners",
  "cases",
  "algorithms",
  "rounds",
  "chains",
];

/** Every argument each tool takes, pinned to the schemas by a test; anything else is rejected. */
export const TOOL_ARGUMENTS: Record<ToolName, readonly string[]> = {
  hashes_compute: ["algorithm", "input", ...COMPUTE_SETTINGS],
  hashes_compute_many: ["algorithm", "inputs", ...COMPUTE_SETTINGS],
  hashes_hmac_compute: ["algorithm", "input", ...HMAC_SETTINGS],
  hashes_hmac_compute_many: ["algorithm", "inputs", ...HMAC_SETTINGS],
  hashes_verify: ["algorithm", "input", ...VERIFY_SETTINGS],
  hashes_verify_many: ["algorithm", "inputs", ...VERIFY_SETTINGS],
  hashes_digest_extend: [
    "algorithm",
    "digest",
    "message",
    "messageEncoding",
    "suffix",
    "suffixEncoding",
    "secretLength",
    "secretLengthMax",
    "parameters",
  ],
  hashes_digest_identify: ["digest"],
  hashes_digest_identify_many: ["digests"],
  hashes_digest_search: ["digest", ...SEARCH_SETTINGS],
  hashes_digest_search_many: ["digests", ...SEARCH_SETTINGS],
  hashes_algorithms: ["category", "family", "algorithm"],
  hashes_lookup: ["input", "inputEncoding", "digest", "after"],
};

/** A tool's arguments as its schema declares them, read-only down to nested objects. */
type ReadonlyValue<V> = V extends object ? Readonly<V> : V;
type Arguments<T> = { readonly [K in keyof T]: ReadonlyValue<T[K]> };

export type HashComputeParams = Arguments<Static<typeof toolSchemas.hashes_compute>>;
export type HashComputeManyParams = Arguments<Static<typeof toolSchemas.hashes_compute_many>>;
export type HashHmacParams = Arguments<Static<typeof toolSchemas.hashes_hmac_compute>>;
export type HashHmacManyParams = Arguments<Static<typeof toolSchemas.hashes_hmac_compute_many>>;
export type HashVerifyParams = Arguments<Static<typeof toolSchemas.hashes_verify>>;
export type HashVerifyManyParams = Arguments<Static<typeof toolSchemas.hashes_verify_many>>;
export type HashDigestExtendParams = Arguments<Static<typeof toolSchemas.hashes_digest_extend>>;
export type HashDigestIdentifyParams = Arguments<Static<typeof toolSchemas.hashes_digest_identify>>;
export type HashDigestIdentifyManyParams = Arguments<
  Static<typeof toolSchemas.hashes_digest_identify_many>
>;
export type HashDigestSearchParams = Arguments<Static<typeof toolSchemas.hashes_digest_search>>;
export type HashDigestSearchManyParams = Arguments<
  Static<typeof toolSchemas.hashes_digest_search_many>
>;
export type HashAlgorithmsParams = Arguments<Static<typeof toolSchemas.hashes_algorithms>>;
export type HashLookupParams = Arguments<Static<typeof toolSchemas.hashes_lookup>>;

export interface DigestDetails {
  algorithm: string;
  operation: HashResult["operation"];
  encoding: TextEncoding;
  digest: string;
  digestLength: number;
  options: Record<string, unknown>;
}

export interface VerifyDetails extends DigestDetails {
  match: boolean;
  expected: string;
  /** Bytes the expected digest spells; a whole digest needs `digestLength` equal to it. */
  expectedLength: number;
  /** Bits a prefix covered, set when `match: "prefix"` compared only the leading digits. */
  bits?: number;
}

/** A mismatch no input could turn into a match, since the lengths differ. */
export interface LengthMismatch {
  /** Bytes the expected digest spells. */
  readonly expected: number;
  /** Bytes the algorithm gave with the options it ran with. */
  readonly actual: number;
  /** Option changes that give the expected length, empty when none does. */
  readonly fixes: readonly Readonly<Record<string, number | string>>[];
}

/** One forged message, its bytes in hex. */
export interface Extension {
  secretLength: number;
  digest: string;
  message: string;
  padding: string;
}

export interface ExtendDetails {
  algorithm: string;
  /** The options the digest was read with, such as HAVAL's passes and bits, when it has any. */
  parameters?: Record<string, ParameterValue>;
  extensions: Extension[];
}

/** An input of a list that has no digest, and why. */
export interface BatchError {
  error: string;
}

/** The digest of every input of a list, in the order given. */
export interface DigestBatchDetails {
  items: Array<DigestDetails | BatchError>;
}

/** How every candidate input of a list compares with the one expected digest. */
export interface VerifyBatchDetails {
  expected: string;
  matches: number;
  items: Array<VerifyDetails | BatchError>;
}

/** The identity of every hash of a list, in the order given. */
export interface IdentifyBatchDetails {
  items: DigestIdentity[];
}

export interface AlgorithmsDetails {
  algorithms: AlgorithmInfo[];
}

const saltPattern = new RegExp(SALT_PATTERN);
const digestPattern = new RegExp(DIGEST_PATTERN);
const parameterName = new RegExp(PARAMETER_NAME_PATTERN);

/**
 * Rejects any key the tool does not take. A misspelled optional argument would otherwise be
 * dropped and change the answer without a sign: `salt_hex` would hash with a fresh random salt.
 *
 * @param tool - The tool the arguments are for.
 * @param params - The arguments as the host passed them.
 */
export function assertArguments(tool: ToolName, params: Readonly<object>): void {
  const accepted = TOOL_ARGUMENTS[tool];
  for (const key of Object.keys(params)) {
    if (!accepted.includes(key)) {
      throw new InvalidOptionError(key, "(unknown)", `${tool} takes only ${accepted.join(", ")}`);
    }
  }
}

/**
 * Checks a required or optional string argument against its maximum length.
 *
 * @param name - Argument name, for the error.
 * @param value - The value as passed.
 * @param maxLength - Longest accepted value.
 * @returns {string} The value.
 */
function textArgument(name: string, value: unknown, maxLength: number): string {
  if (typeof value !== "string") throw new MissingOptionError(name);
  if (value.length > maxLength) {
    throw new InvalidOptionError(name, `${value.length} characters`, `at most ${maxLength}`);
  }
  return value;
}

/**
 * Checks the optional encoding argument.
 *
 * @param value - The value as passed.
 * @returns {TextEncoding} The encoding, `hex` when omitted.
 */
function encodingArgument(value: unknown): TextEncoding {
  if (value === undefined) return "hex";
  if (typeof value === "string" && (TEXT_ENCODINGS as readonly string[]).includes(value)) {
    return value as TextEncoding;
  }
  throw new InvalidOptionError("encoding", value, `use one of ${TEXT_ENCODINGS.join(", ")}`);
}

/**
 * Reads a checked text argument as utf8 text, or as the bytes its hex or base64 spells.
 *
 * @param name - The text argument, for the error.
 * @param text - Its checked value.
 * @param argument - The encoding argument: its name, for the error, and its value as passed.
 * @returns {HashInput} Text, or the decoded bytes.
 */
function decodedArgument(
  name: string,
  text: string,
  argument: readonly [name: string, value: unknown],
): HashInput {
  const [encodingName, encoding] = argument;
  if (encoding === undefined) return text;
  if (typeof encoding === "string" && (INPUT_ENCODINGS as readonly string[]).includes(encoding)) {
    return decodeInput(text, encoding as InputEncoding, name);
  }
  throw new InvalidOptionError(encodingName, encoding, `use one of ${INPUT_ENCODINGS.join(", ")}`);
}

/**
 * Checks the input and reads it as its encoding says.
 *
 * @param value - The input as passed.
 * @param encoding - The inputEncoding argument as passed.
 * @returns {HashInput} What to hash.
 */
function inputArgument(value: unknown, encoding: unknown): HashInput {
  const text = textArgument("input", value, MAX_INPUT_LENGTH);
  return decodedArgument("input", text, ["inputEncoding", encoding]);
}

/** One half of a saved pair, checked, and the row to start after. */
export type LookupQuery = { readonly after: number } & (
  | { readonly digest: string }
  | { readonly input: string; readonly inputEncoding: string }
);

/**
 * Leaves the input's spelling alone, since the table holds it as given. OMP may send an unused
 * input as an empty string.
 *
 * @param params - The lookup arguments, even from a host that skips schema validation.
 * @returns {LookupQuery} The input or the digest to look for.
 */
export function lookupQuery(params: HashLookupParams): LookupQuery {
  assertArguments("hashes_lookup", params);
  const { input, inputEncoding, digest } = params;
  countArgument("after", params.after, Number.MAX_SAFE_INTEGER);
  const after = params.after ?? 0;
  if (digest === undefined) {
    if (input === undefined) throw new MissingOptionError("input or digest");
    inputArgument(input, inputEncoding);
    return { after, input, inputEncoding: inputEncoding ?? "utf8" };
  }
  if ((input !== undefined && input !== "") || inputEncoding !== undefined) {
    throw new InvalidOptionError("digest", "with an input", "pass either input or digest");
  }
  const text = textArgument("digest", digest, MAX_LOOKUP_DIGEST_LENGTH);
  if (text.trim() === "") throw new InvalidOptionError("digest", "", "must not be empty");
  return { after, digest: assertExpected(text, "hex", "digest").toHex() };
}

/** The inputs of a list, hashed with the same options. */
interface Inputs {
  readonly texts: readonly string[];
  readonly values: readonly HashInput[];
}

/**
 * Reads a list of inputs, which shares the length limit of a single input.
 *
 * @param value - The list as passed.
 * @param encoding - The inputEncoding argument as passed.
 * @returns {Inputs} What to hash, with the text of each entry for its line.
 */
function inputsArgument(value: unknown, encoding: unknown): Inputs {
  const texts = requiredList("inputs", value, {
    items: MAX_BATCH_INPUTS,
    length: MAX_INPUT_LENGTH,
  });
  const total = texts.reduce((sum, text) => sum + text.length, 0);
  if (total > MAX_INPUT_LENGTH) {
    throw new InvalidOptionError(
      "inputs",
      `${total} characters in all`,
      `a list takes at most ${MAX_INPUT_LENGTH}`,
    );
  }
  const values = texts.map((text, index) =>
    decodedArgument(`input ${index + 1}`, text, ["inputEncoding", encoding]),
  );
  return { texts, values };
}

/**
 * Checks the HMAC key and reads it as its encoding says.
 *
 * @param value - The key as passed.
 * @param encoding - The keyEncoding argument as passed.
 * @returns {HashInput} The key.
 */
function keyArgument(value: unknown, encoding: unknown): HashInput {
  const text = textArgument("key", value, MAX_KEY_LENGTH);
  return decodedArgument("key", text, ["keyEncoding", encoding]);
}

/**
 * Checks the optional salt against the algorithm: one that declares a salt option takes it, any
 * other refuses it instead of hashing without it.
 *
 * @param algorithm - The resolved algorithm.
 * @param value - The salt as passed.
 * @returns {string | undefined} The salt in hex, when given.
 */
function saltArgument(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || !saltPattern.test(value)) {
    throw new InvalidOptionError("salt", value, "must be at most 256 bytes in hex");
  }
  return value;
}

/** Options a tool takes as arguments of their own when it has them, never inside `parameters`. */
const OWN_ARGUMENTS: readonly string[] = ["salt", "encoding", "key"];

/**
 * Names the argument that takes an option a model put into `parameters` instead.
 *
 * @param name - The parameter name.
 * @param hmac - Whether the algorithm has an HMAC mode.
 * @param accepted - The arguments the tool takes.
 * @returns {string | undefined} Where the option goes, or nothing for a real parameter.
 */
function argumentFor(name: string, hmac: boolean, accepted: readonly string[]): string | undefined {
  if (OWN_ARGUMENTS.includes(name) && accepted.includes(name)) {
    return `pass the ${name} as the ${name} argument`;
  }
  if (name === "key" && hmac) {
    const sibling = accepted.includes("inputs")
      ? "hashes_hmac_compute_many"
      : "hashes_hmac_compute";
    return `pass the key to ${sibling}`;
  }
  return undefined;
}

/**
 * Checks what the schema declares about `parameters` again: how many, the names, the length of
 * a text value, and that the salt, the encoding and an HMAC key come through their own arguments.
 *
 * @param given - The parameters as passed.
 * @param hmac - Whether the algorithm has an HMAC mode.
 * @param accepted - The arguments the tool takes.
 */
function assertParameterEntries(
  given: Readonly<Record<string, unknown>>,
  hmac: boolean,
  accepted: readonly string[],
): void {
  const entries = Object.entries(given);
  if (entries.length > MAX_PARAMETERS) {
    throw new InvalidOptionError("parameters", "(object)", `at most ${MAX_PARAMETERS} entries`);
  }
  for (const [name, value] of entries) {
    if (!parameterName.test(name)) {
      throw new InvalidOptionError(
        "parameters",
        name,
        "names are letters and digits, starting with a letter",
      );
    }
    const redirect = argumentFor(name, hmac, accepted);
    if (redirect !== undefined) throw new InvalidOptionError("parameters", name, redirect);
    if (typeof value === "string" && value.length > MAX_PARAMETER_LENGTH) {
      throw new InvalidOptionError(
        name,
        `${value.length} characters`,
        `at most ${MAX_PARAMETER_LENGTH}`,
      );
    }
  }
}

/**
 * Checks a numeric parameter against its tool limit.
 *
 * @param name - The parameter.
 * @param value - Its value.
 */
function assertWithinLimit(name: string, value: ParameterValue): void {
  const limit = Object.hasOwn(PARAMETER_LIMITS, name) ? PARAMETER_LIMITS[name] : undefined;
  const floor = ZERO_PARAMETERS.includes(name) ? 0 : 1;
  if (limit !== undefined && typeof value === "number" && (value < floor || value > limit)) {
    throw new InvalidOptionError(name, value, `must be ${floor} to ${limit} in a tool call`);
  }
}

/**
 * Checks the salt and the optional parameters against what the algorithm declares, and the cost
 * a model may choose against the tool limits. The salt joins them, so an algorithm without a salt
 * option refuses it by the same rule as any other undeclared parameter.
 *
 * @param algorithm - The resolved algorithm.
 * @param params - The salt and parameters arguments as passed.
 * @param tool - The arguments the tool takes, which an option in `parameters` is sent to, and why
 *   it runs one round, for HMAC and length extension.
 * @returns {Record<string, ParameterValue>} The options to hash with.
 */
function algorithmOptions(
  algorithm: Hash,
  params: Readonly<{ salt?: unknown; parameters?: unknown }>,
  tool: Readonly<{ accepted: readonly string[]; oneRound?: string }>,
): Record<string, ParameterValue> {
  const { salt, parameters } = params;
  const { accepted, oneRound } = tool;
  if (parameters !== undefined && (typeof parameters !== "object" || parameters === null)) {
    throw new InvalidOptionError("parameters", parameters, "must be an object of option values");
  }
  const given = { ...(parameters as Readonly<Record<string, unknown>> | undefined) };
  assertParameterEntries(given, algorithm.info().hmac, accepted);
  const hexSalt = saltArgument(salt);
  if (hexSalt !== undefined) given["salt"] = hexSalt;
  const options = checkedParameters(algorithm, given, oneRound);
  for (const [name, value] of Object.entries(options)) assertWithinLimit(name, value);
  assertScryptMemory(algorithm, options);
  assertArgon2Work(algorithm, options);
  assertIterationWork(algorithm, options);
  assertSqueezeWork(algorithm, options);
  return options;
}

/**
 * Reads a cost the call sets, or the algorithm's declared default when it leaves it out.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The options as given.
 * @returns {Map<string, number>} Every declared option with its value as a number.
 */
function costs(algorithm: Hash, options: Readonly<Record<string, unknown>>): Map<string, number> {
  return new Map(
    parameterOptions(algorithm).map((option) => [
      option.name,
      Number(options[option.name] ?? option.default),
    ]),
  );
}

/**
 * Bytes a call's KDF fills: the scrypt block table or the Argon2 memory, 0 for anything else.
 * A cost that's neither a number nor text counts as its default, and the schema refuses it after.
 *
 * @param args - The arguments of a tool call, read for `algorithm` and `parameters`.
 * @returns {number} The bytes, or 0 when the call names no KDF it can read.
 */
export function kdfMemory(args: Readonly<Record<string, unknown>>): number {
  const algorithm = knownAlgorithm(args["algorithm"]);
  if (algorithm === undefined) return 0;
  const { parameters } = args;
  const given = typeof parameters === "object" && parameters !== null ? parameters : {};
  const numbers = Object.entries(given as Readonly<Record<string, unknown>>).filter(
    ([, value]) => typeof value === "number" || typeof value === "string",
  );
  const cost = costs(algorithm, Object.fromEntries(numbers));
  const at = (name: string): number => cost.get(name) ?? 0;
  const memory = cost.has("N") ? 128 * at("r") * at("N") : 1024 * at("memory");
  return Number.isFinite(memory) ? memory : 0;
}

/**
 * Resolves a name the way a call does, or nothing when no algorithm answers to it.
 *
 * @param name - The name as passed.
 * @returns {Hash | undefined} The algorithm.
 */
function knownAlgorithm(name: unknown): Hash | undefined {
  if (typeof name !== "string") return undefined;
  try {
    return resolveAlgorithm(name);
  } catch {
    return undefined;
  }
}

/**
 * Keeps a scrypt call within `MAX_SCRYPT_MEMORY`, reading the costs the call leaves out from the
 * algorithm's declared defaults.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 */
function assertScryptMemory(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
): void {
  const all = costs(algorithm, options);
  if (!(all.has("N") && all.has("r") && all.has("p"))) return;
  const cost = (name: string): number => all.get(name) ?? 0;
  const memory = 128 * cost("r") * cost("N");
  if (memory > MAX_SCRYPT_MEMORY) {
    throw new InvalidOptionError(
      "N",
      cost("N"),
      `with r=${cost("r")} needs ${memory} bytes of blocks, over ${MAX_SCRYPT_MEMORY} in a tool call`,
    );
  }
}

/**
 * Keeps an Argon2 call within `MAX_ARGON2_WORK`, since its time grows with memory times passes,
 * reading the costs the call leaves out from the algorithm's declared defaults.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 */
function assertArgon2Work(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
): void {
  const all = costs(algorithm, options);
  if (!(all.has("memory") && all.has("iterations"))) return;
  const cost = (name: string): number => all.get(name) ?? 0;
  const work = cost("memory") * cost("iterations");
  if (work > MAX_ARGON2_WORK) {
    throw new InvalidOptionError(
      "iterations",
      cost("iterations"),
      `with memory=${cost("memory")} fills ${work} KiB, over ${MAX_ARGON2_WORK} in a tool call`,
    );
  }
}

/** What a PBKDF2 or EVP_BytesToKey call costs, and the output that sets the price. */
interface IterationWork {
  readonly digest: string;
  readonly bytes: number;
  readonly length: number;
  readonly iterations: number;
  readonly work: number;
}

/**
 * Prices a call by `ITERATION_COSTS`: each iteration runs once per digest the output takes, so
 * `keyLength` multiplies the bill. A digest the table lacks is the library's to refuse.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 * @returns {IterationWork | undefined} The price, or nothing for any other algorithm.
 */
function iterationWork(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
): IterationWork | undefined {
  const prices = Object.hasOwn(ITERATION_COSTS, algorithm.key)
    ? ITERATION_COSTS[algorithm.key]
    : undefined;
  const fallback = parameterOptions(algorithm).find((option) => option.name === "digest");
  const digest = String(options["digest"] ?? fallback?.default);
  if (prices === undefined || !Object.hasOwn(prices, digest)) return undefined;
  const all = costs(algorithm, options);
  const at = (name: string): number => all.get(name) ?? 0;
  const { nanoseconds, bytes: length } = prices[digest]!;
  const bytes = at("keyLength") + at("ivLength");
  const iterations = at("iterations");
  const work = iterations * Math.ceil(bytes / length) * nanoseconds;
  return { digest, bytes, length, iterations, work };
}

/**
 * Keeps a PBKDF2 or EVP_BytesToKey call within `MAX_ITERATION_WORK`, naming the count that fits.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 */
function assertIterationWork(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
): void {
  const priced = iterationWork(algorithm, options);
  if (priced === undefined || priced.work <= MAX_ITERATION_WORK) return;
  const { digest, bytes, length, iterations, work } = priced;
  const fits = Math.floor((MAX_ITERATION_WORK * iterations) / work);
  throw new InvalidOptionError(
    "iterations",
    iterations,
    `${digest} fills ${bytes} bytes ${length} at a time, so a tool call runs at most ${fits} iterations; lower iterations or ask for fewer bytes`,
  );
}

/**
 * Prices a SHAKE call by the bytes it squeezes over all its rounds.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 * @returns {BatchWork | undefined} The bytes and their limit, or nothing for a fixed digest.
 */
function squeezeWork(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
): BatchWork | undefined {
  const all = costs(algorithm, options);
  const length = all.get("outputLength");
  if (length === undefined) return undefined;
  const rounds = all.get("rounds") ?? 1;
  return { name: "rounds", value: rounds, work: rounds * length, limit: MAX_SQUEEZE_WORK };
}

/**
 * Keeps a SHAKE call within `MAX_SQUEEZE_WORK`, since a long output makes every round dearer.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 */
function assertSqueezeWork(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
): void {
  const squeeze = squeezeWork(algorithm, options);
  if (squeeze === undefined || squeeze.work <= squeeze.limit) return;
  const length = squeeze.work / squeeze.value;
  throw new InvalidOptionError(
    "rounds",
    squeeze.value,
    `with outputLength=${length} squeezes ${squeeze.work} bytes, over ${squeeze.limit} in a tool call; lower rounds or outputLength`,
  );
}

/** What one input of a list costs, against the most one call may spend. */
interface BatchWork {
  readonly name: string;
  readonly value: number;
  readonly work: number;
  readonly limit: number;
}

/**
 * Reads the tool limit of a cost parameter.
 *
 * @param name - The parameter.
 * @returns {number} Its limit.
 */
function limitOf(name: string): number {
  return PARAMETER_LIMITS[name] ?? 1;
}

/**
 * Prices one input against the limit that bounds its algorithm's time.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 * @returns {BatchWork | undefined} The cost and its limit, or nothing when it's free.
 */
function batchWork(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
): BatchWork | undefined {
  const all = costs(algorithm, options);
  const at = (name: string): number => all.get(name) ?? 0;
  if (all.has("N")) {
    const work = 128 * at("N") * at("r") * at("p");
    return { name: "N", value: at("N"), work, limit: MAX_SCRYPT_MEMORY * limitOf("p") };
  }
  if (all.has("memory")) {
    const work = at("memory") * at("iterations");
    return { name: "memory", value: at("memory"), work, limit: MAX_ARGON2_WORK };
  }
  if (all.has("cost")) {
    return { name: "cost", value: at("cost"), work: 2 ** at("cost"), limit: 2 ** limitOf("cost") };
  }
  const priced = iterationWork(algorithm, options);
  if (priced !== undefined) {
    const { iterations, work } = priced;
    return { name: "iterations", value: iterations, work, limit: MAX_ITERATION_WORK };
  }
  const name = ["iterations", "rounds"].find((each) => all.has(each));
  if (name === undefined) return undefined;
  return { name, value: at(name), work: at(name), limit: limitOf(name) };
}

/**
 * Keeps a list at one call's cost, so 64 inputs can't buy 64 times the PBKDF2 iterations.
 *
 * @param algorithm - The resolved algorithm.
 * @param options - The checked options.
 * @param count - How many inputs the call hashes.
 */
function assertBatchCost(
  algorithm: Hash,
  options: Readonly<Record<string, ParameterValue>>,
  count: number,
): void {
  if (count === 1) return;
  /* A SHAKE call pays in rounds and in bytes squeezed; a short output must not waive the rounds. */
  const batch = [batchWork(algorithm, options), squeezeWork(algorithm, options)].find(
    (work) => work !== undefined && work.work * count > work.limit,
  );
  if (batch === undefined) return;
  const fits = Math.max(1, Math.floor(batch.limit / batch.work));
  throw new InvalidOptionError(
    "inputs",
    `${count} inputs`,
    `with ${batch.name} ${batch.value} one call hashes at most ${counted(fits, "input")}; split the list or lower ${batch.name}`,
  );
}

/**
 * Counts a noun in English.
 *
 * @param count - How many.
 * @param noun - The noun in the singular.
 * @returns {string} Such as `1 input` or `3 inputs`.
 */
export function counted(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

/**
 * Resolves the algorithm argument.
 *
 * @param value - The name as passed.
 * @returns {Hash} The algorithm.
 */
function algorithmArgument(value: unknown): Hash {
  return resolveAlgorithm(textArgument("algorithm", value, MAX_ALGORITHM_LENGTH));
}

/**
 * Turns a text-encoded result into the details every digest tool returns.
 *
 * @param result - The computed hash.
 * @param encoding - Its text encoding.
 * @returns {DigestDetails} The details.
 */
export function digestDetails(result: HashResult, encoding: TextEncoding): DigestDetails {
  return {
    algorithm: result.algorithm,
    operation: result.operation,
    encoding,
    digest: String(result.digest),
    digestLength: result.digestLength,
    options: result.options,
  };
}

/**
 * Describes a digest in one line after the digest itself.
 *
 * @param details - The digest details.
 * @returns {string} The digest, then its algorithm, encoding, length and parameters.
 */
function digestText(details: DigestDetails): string {
  return `${details.digest}\n${aboutText(details, details.options)}`;
}

/**
 * Names the algorithm, encoding, length and the given parameters of a digest.
 *
 * @param details - The digest details.
 * @param options - The parameters to name.
 * @returns {string} One line.
 */
function aboutText(details: DigestDetails, options: Readonly<Record<string, unknown>>): string {
  const parameters = parameterText(options);
  const label = details.operation === "hmac" ? `HMAC-${details.algorithm}` : details.algorithm;
  const about = `${label}, ${details.encoding}, ${details.digestLength} bytes`;
  return parameters ? `${about}, ${parameters}` : about;
}

/** Longest stretch of an input its line repeats. */
const LABEL_LENGTH = 64;

/**
 * Quotes an input for its line in a list, so a space or a line feed in it stays visible.
 *
 * @param text - The input as passed.
 * @returns {string} The input in quotes, cut after `LABEL_LENGTH` characters.
 */
function inputLabel(text: string): string {
  if (text.length <= LABEL_LENGTH) return quoted(text);
  return `${quoted(text.slice(0, LABEL_LENGTH))}… (${text.length} characters)`;
}

/**
 * Turns the refusal of one input into its own entry; anything but a `HashError` is a bug.
 *
 * @param run - Hashes the input.
 * @returns {T | BatchError} The result, or the reason there is none.
 */
export function settled<T>(run: () => T): T | BatchError {
  try {
    return run();
  } catch (error) {
    if (error instanceof HashError) return { error: error.message };
    throw error;
  }
}

/**
 * The options every digest of a list shares, so the heading names them once.
 *
 * @param items - The digests.
 * @returns {Record<string, unknown>} The shared options; a drawn salt differs and stays out.
 */
function sharedOptions(items: readonly DigestDetails[]): Record<string, unknown> {
  const [first, ...rest] = items;
  if (first === undefined) return {};
  return Object.fromEntries(
    Object.entries(first.options).filter(([name, value]) =>
      rest.every((item) => String(item.options[name]) === String(value)),
    ),
  );
}

/**
 * The options of one digest that the heading of its list leaves out.
 *
 * @param details - The digest.
 * @param shared - What the heading names.
 * @returns {string} Its own parameters, or an empty string.
 */
function ownText(details: DigestDetails, shared: Readonly<Record<string, unknown>>): string {
  return parameterText(
    Object.fromEntries(
      Object.entries(details.options).filter(([name]) => !Object.hasOwn(shared, name)),
    ),
  );
}

/**
 * Lays out a list the way `sha256sum` does, digest then input, under one heading.
 *
 * @param items - Every entry, hashed or refused.
 * @param texts - The inputs as passed, for their labels.
 * @param prefixes - What goes before each digest, such as its verdict.
 * @returns {string[]} The heading's parameters and one line per input.
 */
export function digestLines(
  items: readonly (DigestDetails | BatchError)[],
  texts: readonly string[],
  prefixes: readonly string[] = [],
): { about: string | undefined; lines: string[] } {
  const digests = items.filter((item): item is DigestDetails => !("error" in item));
  const shared = sharedOptions(digests);
  const [first] = digests;
  const lines = items.map((item, index) => {
    const label = inputLabel(texts[index] ?? "");
    if ("error" in item) return `ERROR  ${label}  ${item.error}`;
    const own = ownText(item, shared);
    const digest = `${prefixes[index] ?? ""}${item.digest}`;
    return [digest, label, ...(own ? [own] : [])].join("  ");
  });
  return { about: first === undefined ? undefined : aboutText(first, shared), lines };
}

/**
 * The answer to a list of inputs: a heading, a line per input, and an error only when none hashed.
 *
 * @param text - The heading and the lines.
 * @param details - The details for the harness.
 * @param hashedAny - Whether any input got a digest.
 * @returns {ToolResult<T>} The result.
 */
function listResult<T>(text: string, details: T, hashedAny: boolean): ToolResult<T> {
  const content = [{ type: "text" as const, text }];
  return hashedAny ? { content, details } : { content, details, isError: true };
}

/** An algorithm with its checked options, and the digest it gives an input. */
interface DigestCall<T extends DigestDetails = DigestDetails> {
  readonly algorithm: Hash;
  readonly options: Readonly<Record<string, ParameterValue>>;
  readonly digest: (input: HashInput) => T;
}

/**
 * Checks everything but the input of a compute call.
 *
 * @param tool - The tool the arguments are for.
 * @param params - The arguments as passed.
 * @returns {DigestCall} What hashes an input.
 */
function computeCall(
  tool: "hashes_compute" | "hashes_compute_many",
  params: Omit<HashComputeParams, "input">,
): DigestCall {
  assertArguments(tool, params);
  const algorithm = algorithmArgument(params.algorithm);
  const encoding = encodingArgument(params.encoding);
  const options = algorithmOptions(algorithm, params, { accepted: TOOL_ARGUMENTS[tool] });
  const digest = (input: HashInput): DigestDetails =>
    digestDetails(algorithm.hash(input, { encoding, ...options } as HashOptions), encoding);
  return { algorithm, options, digest };
}

/**
 * Hashes text with any registered algorithm. A KDF without a salt draws a random one and the
 * answer names it, since the digest cannot be reproduced without it.
 *
 * @param params - Algorithm, input and its encoding, digest encoding and, for a KDF, the salt in
 *   hex.
 * @returns {ToolResult<DigestDetails>} The digest.
 */
export function hashCompute(params: HashComputeParams): ToolResult<DigestDetails> {
  const { digest } = computeCall("hashes_compute", params);
  return digestResult(digest(inputArgument(params.input, params.inputEncoding)));
}

/**
 * Hashes every input of a list with the same options.
 *
 * @param params - What `hashCompute` takes, with `inputs` for `input`.
 * @returns {ToolResult<DigestBatchDetails>} A digest or a refusal per input.
 */
export function hashComputeMany(params: HashComputeManyParams): ToolResult<DigestBatchDetails> {
  const { algorithm, options, digest } = computeCall("hashes_compute_many", params);
  const { texts, values } = inputsArgument(params.inputs, params.inputEncoding);
  assertBatchCost(algorithm, options, values.length);
  return digestListResult(
    values.map((input) => settled(() => digest(input))),
    texts,
  );
}

/**
 * The answer to one input: the digest, then what made it.
 *
 * @param details - The digest.
 * @returns {ToolResult<DigestDetails>} The result.
 */
function digestResult(details: DigestDetails): ToolResult<DigestDetails> {
  return { content: [{ type: "text", text: digestText(details) }], details };
}

/**
 * The answer to a list of inputs: what made the digests once, then a line per input.
 *
 * @param items - Every entry, hashed or refused.
 * @param texts - The inputs as passed.
 * @returns {ToolResult<DigestBatchDetails>} The result.
 */
function digestListResult(
  items: readonly (DigestDetails | BatchError)[],
  texts: readonly string[],
): ToolResult<DigestBatchDetails> {
  const { about, lines } = digestLines(items, texts);
  const heading = `${counted(items.length, "input")}, ${about ?? "none hashed"}`;
  return listResult([heading, ...lines].join("\n"), { items: [...items] }, about !== undefined);
}

/**
 * Checks everything but the input of an HMAC call.
 *
 * @param tool - The tool the arguments are for.
 * @param params - The arguments as passed.
 * @returns {DigestCall} What authenticates an input.
 */
function hmacCall(
  tool: "hashes_hmac_compute" | "hashes_hmac_compute_many",
  params: Omit<HashHmacParams, "input">,
): DigestCall {
  assertArguments(tool, params);
  const algorithm = algorithmArgument(params.algorithm);
  const key = keyArgument(params.key, params.keyEncoding);
  const encoding = encodingArgument(params.encoding);
  if (!algorithm.info().hmac) {
    throw new InvalidOptionError("algorithm", algorithm.name(), "has no HMAC mode");
  }
  const options = algorithmOptions(
    algorithm,
    { parameters: params.parameters },
    { accepted: TOOL_ARGUMENTS[tool], oneRound: HMAC_ONE_ROUND },
  );
  const digest = (input: HashInput): DigestDetails =>
    digestDetails(algorithm.hash(input, { ...options, encoding, key } as HashOptions), encoding);
  return { algorithm, options, digest };
}

/**
 * Computes an HMAC with an algorithm that offers it.
 *
 * @param params - Algorithm, input and its encoding, key and its encoding, digest encoding, and
 *   the algorithm's own options, such as HAVAL's passes and length.
 * @returns {ToolResult<DigestDetails>} The HMAC.
 */
export function hashHmac(params: HashHmacParams): ToolResult<DigestDetails> {
  const { digest } = hmacCall("hashes_hmac_compute", params);
  return digestResult(digest(inputArgument(params.input, params.inputEncoding)));
}

/**
 * Computes an HMAC of every input of a list under the same key.
 *
 * @param params - What `hashHmac` takes, with `inputs` for `input`.
 * @returns {ToolResult<DigestBatchDetails>} An HMAC or a refusal per input.
 */
export function hashHmacMany(params: HashHmacManyParams): ToolResult<DigestBatchDetails> {
  const { digest } = hmacCall("hashes_hmac_compute_many", params);
  const { texts, values } = inputsArgument(params.inputs, params.inputEncoding);
  return digestListResult(
    values.map((input) => settled(() => digest(input))),
    texts,
  );
}

type VerifyTool = "hashes_verify" | "hashes_verify_many";

/** A `DigestCall` that also holds each digest against the expected one. */
interface VerifyCall extends DigestCall<VerifyDetails> {
  readonly expected: string;
  /** Why no input could match, or what a prefix covered. */
  readonly note: (items: readonly (VerifyDetails | BatchError)[]) => string | undefined;
}

/**
 * Checks everything but the input of a verify call.
 *
 * @param tool - The tool the arguments are for.
 * @param params - The arguments as passed.
 * @returns {VerifyCall} What judges an input.
 */
function verifyCall(tool: VerifyTool, params: Omit<HashVerifyParams, "input">): VerifyCall {
  assertArguments(tool, params);
  const algorithm = algorithmArgument(params.algorithm);
  const expected = textArgument("expected", params.expected, MAX_EXPECTED_LENGTH).trim();
  if (expected === "") throw new InvalidOptionError("expected", "", "must not be empty");
  const encoding = encodingArgument(params.encoding);
  const prefix = matchArgument(params.match, params.encoding) ? digestPrefix(expected) : undefined;
  const expectedLength = prefix?.bytes.length ?? toolExpected(expected, encoding).length;
  const options = algorithmOptions(algorithm, params, { accepted: TOOL_ARGUMENTS[tool] });
  assertDrawnOptions(algorithm.info(), options);
  const digest = (input: HashInput): VerifyDetails =>
    verdictOf(algorithm.hash(input, { encoding, ...options } as HashOptions), {
      expected,
      expectedLength,
      prefix,
    });
  const note = (items: readonly (VerifyDetails | BatchError)[]): string | undefined => {
    if (prefix !== undefined) return prefixText(algorithm.name(), prefix, items);
    const mismatch = lengthMismatch(algorithm, options, items);
    return mismatch && lengthText(tool, algorithm.name(), mismatch);
  };
  return { algorithm, options, digest, expected, note };
}

/**
 * Hashes the input and compares the digest with an expected one, in constant time. Hex ignores
 * case; base64 and base64url do not. An expected digest that is not valid in its encoding is an
 * error, not a mismatch. A KDF needs the salt the expected digest was made with.
 *
 * @param params - Algorithm, input and its encoding, expected digest and its encoding and, for a
 *   KDF, the salt.
 * @returns {ToolResult<VerifyDetails>} Whether the digests match, with both of them.
 */
export function hashVerify(params: HashVerifyParams): ToolResult<VerifyDetails> {
  const { algorithm, digest, note } = verifyCall("hashes_verify", params);
  const details = digest(inputArgument(params.input, params.inputEncoding));
  return verifyResult(details, algorithm.name(), note([details]));
}

/**
 * Holds every candidate of a list against one expected digest, so one call tells which it was.
 *
 * @param params - What `hashVerify` takes, with `inputs` for `input`.
 * @returns {ToolResult<VerifyBatchDetails>} A verdict or a refusal per input.
 */
export function hashVerifyMany(params: HashVerifyManyParams): ToolResult<VerifyBatchDetails> {
  const { algorithm, options, digest, expected, note } = verifyCall("hashes_verify_many", params);
  const { texts, values } = inputsArgument(params.inputs, params.inputEncoding);
  assertBatchCost(algorithm, options, values.length);
  const items = values.map((input) => settled(() => digest(input)));
  const { text, matches, hashedAny } = verifyListText(items, texts, {
    name: algorithm.name(),
    expected,
    note: note(items),
  });
  return listResult(text, { expected, matches, items }, hashedAny);
}

/**
 * Finds a length every input missed by the same bytes, and the options that would give it.
 *
 * @param hash - The algorithm.
 * @param options - The options it ran with.
 * @param items - Every verdict, or the refusal of its input.
 * @returns {LengthMismatch | undefined} Both lengths and the fixes, or nothing when the lengths
 *   agree or an input matched.
 */
export function lengthMismatch(
  hash: Hash,
  options: Readonly<Record<string, unknown>>,
  items: readonly (VerifyDetails | BatchError)[],
): LengthMismatch | undefined {
  const verdicts = items.filter((item) => "match" in item);
  const [first] = verdicts;
  if (first === undefined) return undefined;
  const { expectedLength: expected, digestLength: actual } = first;
  const shared = verdicts.every((item) => !item.match && item.digestLength === actual);
  if (!shared || expected === actual) return undefined;
  return { expected, actual, fixes: lengthFixes(hash, options, { actual, expected }) };
}

/**
 * Compares one computed digest with the expected one, whole or by its hex prefix.
 *
 * @param result - The digest, in the encoding the expected one is written in.
 * @param expected - The expected digest, its byte length and the prefix it reads as, if any.
 * @returns {VerifyDetails} The verdict.
 */
export function verdictOf(
  result: HashResult,
  expected: Readonly<{ expected: string; expectedLength: number; prefix?: DigestPrefix }>,
): VerifyDetails {
  const { prefix, ...wanted } = expected;
  const details = { ...digestDetails(result, result.encoding as TextEncoding), ...wanted };
  if (prefix === undefined) return { ...details, match: digestMatches(result, wanted.expected) };
  const bytes = Uint8Array.fromHex(details.digest);
  return { ...details, match: prefixMatches(bytes, prefix), bits: prefix.bits };
}

/**
 * Reads the match argument, which only hex can take as a prefix.
 *
 * @param value - The match argument as passed.
 * @param encoding - The encoding argument as passed.
 * @returns {boolean} Whether to compare a prefix.
 */
export function matchArgument(value: unknown, encoding: unknown): boolean {
  if (value === undefined || value === "digest") return false;
  if (value !== "prefix") {
    throw new InvalidOptionError("match", value, `use one of ${DIGEST_MATCHES.join(", ")}`);
  }
  if (encoding !== undefined && encoding !== "hex") {
    throw new InvalidOptionError(
      "encoding",
      encoding,
      "a prefix is hex digits; leave encoding out",
    );
  }
  return true;
}

/**
 * Names what a prefix covered, or that the digests were too short to hold it.
 *
 * @param name - The algorithm.
 * @param prefix - The prefix.
 * @param items - Every verdict, or the refusal of its input.
 * @returns {string | undefined} One line, or nothing when no input was hashed.
 */
export function prefixText(
  name: string,
  prefix: DigestPrefix,
  items: readonly (VerifyDetails | BatchError)[],
): string | undefined {
  if (!items.some((item) => "match" in item)) return undefined;
  const needed = Math.ceil(prefix.bits / 8);
  const short = items.find((item) => "match" in item && item.digestLength < needed);
  if (short !== undefined && "digestLength" in short) {
    return `The ${prefix.bits}-bit prefix needs ${counted(needed, "byte")}, ${name} gave ${short.digestLength}: pick an algorithm at least that long.`;
  }
  return `Compared a ${prefixNote(prefix.bits)}.`;
}

/**
 * Names a length mismatch for a model: both lengths, then the call that gets the right one.
 *
 * @param tool - The tool that missed, which the fix calls again.
 * @param name - The algorithm.
 * @param mismatch - The lengths and fixes.
 * @returns {string} One line.
 */
function lengthText(tool: VerifyTool, name: string, mismatch: LengthMismatch): string {
  const { expected, actual, fixes } = mismatch;
  const sizes = `The lengths differ: expected is ${counted(expected, "byte")}, ${name} gave ${actual}.`;
  return fixes.length > 0
    ? `${sizes} Next: ${tool} with ${fixes.map(parameterText).join(" or ")}, which gives ${expected}, or hashes_digest_identify for the other algorithms that do.`
    : `${sizes} Next: hashes_digest_identify for the algorithms that give ${expected}.`;
}

/**
 * Lays out verdicts on candidate inputs: the match count, the expected digest, a line per input.
 *
 * @param items - Every verdict, or the refusal of its input.
 * @param texts - The inputs as passed, for their labels.
 * @param against - The algorithm, the expected digest, and why no input could match, under it.
 * @returns {{ text: string; matches: number; hashedAny: boolean }} The text, the count of
 *   matches and whether any input got a digest.
 */
export function verifyListText(
  items: readonly (VerifyDetails | BatchError)[],
  texts: readonly string[],
  against: Readonly<{ name: string; expected: string; note?: string | undefined }>,
): { text: string; matches: number; hashedAny: boolean } {
  const { name, expected, note } = against;
  const matches = items.filter((item) => !("error" in item) && item.match).length;
  const verdicts = items.map((item) =>
    "match" in item && item.match ? "match     " : "mismatch  ",
  );
  const { about, lines } = digestLines(items, texts, verdicts);
  const heading =
    matches > 0
      ? `MATCH: ${matches} of ${counted(items.length, "input")} ${matches === 1 ? "gives" : "give"} the expected ${name} digest`
      : `MISMATCH: none of ${counted(items.length, "input")} gives the expected ${name} digest`;
  const notes = note === undefined ? [] : [note];
  const text = [heading, `expected ${shown(expected)}`, ...notes, ...lines].join("\n");
  return { text, matches, hashedAny: about !== undefined };
}

/**
 * The answer to one input: MATCH with the digest, or MISMATCH with both and any length note.
 *
 * @param details - The verdict.
 * @param name - The algorithm.
 * @param note - Why the input could not match.
 * @returns {ToolResult<VerifyDetails>} The result.
 */
function verifyResult(
  details: VerifyDetails,
  name: string,
  note: string | undefined,
): ToolResult<VerifyDetails> {
  const lines = details.match
    ? [
        details.bits === undefined
          ? `MATCH: ${name} digest equals the expected value`
          : `MATCH: ${name} digest starts with the expected prefix`,
        details.digest,
      ]
    : [
        details.bits === undefined
          ? `MISMATCH: ${name} digest differs`
          : `MISMATCH: ${name} digest starts otherwise`,
        `expected ${shown(details.expected)}`,
        `actual   ${details.digest}`,
      ];
  if (note !== undefined) lines.push(note);
  const text = lines.join("\n");
  return { content: [{ type: "text", text }], details };
}

/**
 * Checks a secret length against the tool limit.
 *
 * @param name - The argument, for the error.
 * @param value - The value as passed.
 * @returns {number} The length.
 */
function secretLengthArgument(name: string, value: unknown): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new InvalidOptionError(name, value, "must be a whole number");
  }
  if (value < 0 || value > MAX_SECRET_LENGTH) {
    throw new InvalidOptionError(name, value, `must be 0 to ${MAX_SECRET_LENGTH} in a tool call`);
  }
  return value;
}

/**
 * Forges a digest per secret length, the message in hex since its padding is binary.
 *
 * @param params - Algorithm, known digest, message, suffix with their encodings, secret lengths,
 *   and the algorithm's own options, such as HAVAL's passes and bits.
 * @returns {ToolResult<ExtendDetails>} One forged message per secret length.
 */
export function hashDigestExtend(params: HashDigestExtendParams): ToolResult<ExtendDetails> {
  assertArguments("hashes_digest_extend", params);
  const hex = textArgument("digest", params.digest, MAX_EXPECTED_LENGTH).trim();
  if (!digestPattern.test(hex)) {
    throw new InvalidOptionError(
      "digest",
      hex,
      "must be 16 to 64 bytes in hex, without a 0x prefix",
    );
  }
  const message = toBytes(
    decodedArgument("message", textArgument("message", params.message, MAX_INPUT_LENGTH), [
      "messageEncoding",
      params.messageEncoding,
    ]),
  );
  const suffix = toBytes(
    decodedArgument("suffix", textArgument("suffix", params.suffix, MAX_INPUT_LENGTH), [
      "suffixEncoding",
      params.suffixEncoding,
    ]),
  );
  const first = secretLengthArgument("secretLength", params.secretLength);
  const last =
    params.secretLengthMax === undefined
      ? undefined
      : secretLengthArgument("secretLengthMax", params.secretLengthMax);
  const lengths = secretLengths(first, last, MAX_SECRET_LENGTHS);
  const algorithm = algorithmArgument(params.algorithm);
  const parameters = algorithmOptions(
    algorithm,
    { parameters: params.parameters },
    { accepted: TOOL_ARGUMENTS.hashes_digest_extend, oneRound: EXTENSION_ONE_ROUND },
  );
  const digest = Uint8Array.fromHex(hex);
  const extensions: Extension[] = [];
  let reported: Record<string, ParameterValue> = {};
  let forgedLength = 0;
  for (const secretLength of lengths) {
    const forged = extendDigest({
      algorithm: algorithm.name(),
      parameters,
      digest,
      message,
      secretLength,
      suffix,
    });
    reported = forged.parameters;
    forgedLength += forged.message.length * 2;
    if (forgedLength > MAX_FORGED_LENGTH) {
      throw new InvalidOptionError(
        lengths.length > 1 ? "secretLengthMax" : "message",
        lengths.length > 1 ? lengths.at(-1) : `${message.length} bytes`,
        `the forged messages run past ${MAX_FORGED_LENGTH} hex digits in a tool call. Try fewer lengths, or a shorter message or suffix`,
      );
    }
    extensions.push({
      secretLength,
      digest: forged.digest.toHex(),
      message: forged.message.toHex(),
      padding: forged.padding.toHex(),
    });
  }
  return extendResult(algorithm.name(), reported, extensions);
}

/**
 * Writes the forged messages out, each under the algorithm and the options it was read with.
 *
 * @param name - The algorithm's registry name.
 * @param parameters - Its options, such as HAVAL's passes and bits, or none.
 * @param extensions - One forged message per secret length.
 * @returns {ToolResult<ExtendDetails>} The answer.
 */
function extendResult(
  name: string,
  parameters: Readonly<Record<string, ParameterValue>>,
  extensions: readonly Readonly<Extension>[],
): ToolResult<ExtendDetails> {
  const about = parameterText(parameters);
  const heading = about === "" ? name : `${name}, ${about}`;
  const blocks = extensions.map((extension) =>
    [
      `${heading}, secret of ${extension.secretLength} bytes`,
      `digest  ${extension.digest}`,
      `message ${extension.message}`,
      `padding ${extension.padding}`,
    ].join("\n"),
  );
  const text = [
    "Send message (the original, the padding, the suffix) with digest. The server prepends the secret.",
    ...blocks,
  ].join("\n\n");
  const details: ExtendDetails = {
    algorithm: name,
    ...(about === "" ? {} : { parameters: { ...parameters } }),
    extensions: [...extensions],
  };
  return { content: [{ type: "text", text }], details };
}

/**
 * Lists the algorithms a hash may come from, with the next call for each one this package computes.
 *
 * @param params - The hash as found.
 * @returns {ToolResult<DigestIdentity>} How it was read and the candidates, most likely first.
 */
export function hashDigestIdentify(params: HashDigestIdentifyParams): ToolResult<DigestIdentity> {
  assertArguments("hashes_digest_identify", params);
  const found = identifyDigest(textArgument("digest", params.digest, MAX_EXPECTED_LENGTH));
  const { text, next } = identityBlock(found);
  return { content: [{ type: "text", text: [text, ...next].join("\n") }], details: found };
}

/**
 * Identifies every hash of a list, a block each and the next step once.
 *
 * @param params - The hashes as found.
 * @returns {ToolResult<IdentifyBatchDetails>} What `hashDigestIdentify` finds, per hash.
 */
export function hashDigestIdentifyMany(
  params: HashDigestIdentifyManyParams,
): ToolResult<IdentifyBatchDetails> {
  assertArguments("hashes_digest_identify_many", params);
  const digests = digestsArgument(params.digests);
  const blank = digests.findIndex((digest) => digest.trim() === "");
  if (blank !== -1)
    throw new InvalidOptionError(`digest ${blank + 1}`, "(empty)", "must not be empty");
  const items = identifyDigest(digests);
  const blocks = items.map((found, index) => ({
    ...identityBlock(found),
    digest: digests[index] ?? "",
  }));
  const next = [...new Set(blocks.flatMap((block) => block.next))];
  const text = [
    ...blocks.map((block) => `${quoted(block.digest.trim())}\n${block.text}`),
    ...(next.length > 0 ? [next.join("\n")] : []),
  ].join("\n\n");
  return { content: [{ type: "text", text }], details: { items } };
}

/**
 * The lines about one hash, and the next step when a candidate can be checked.
 *
 * @param found - The identity.
 * @returns {{ text: string; next: string[] }} The heading, candidates and limits, then the step.
 */
function identityBlock(found: DigestIdentity): { text: string; next: string[] } {
  const { heading, lines } = identityText(found);
  const refusals = found.candidates.map((candidate) =>
    candidate.algorithm === undefined
      ? undefined
      : toolRefusal(candidate.algorithm, candidate.salt, candidate.parameters),
  );
  const over = found.candidates.flatMap((candidate, index) => {
    const reason = refusals[index];
    return reason === undefined
      ? []
      : [`${candidate.name} is past what hashes_verify runs: ${reason}.`];
  });
  const callable = found.candidates.some(
    (candidate, index) => candidate.algorithm !== undefined && refusals[index] === undefined,
  );
  const next = callable
    ? [
        found.reading === "format"
          ? "Next: hashes_verify a guessed input with that algorithm, salt, parameters and expected."
          : "Next: hashes_verify a known input with each computable candidate. Only a MATCH settles it.",
      ]
    : [];
  return { text: [heading, ...lines, ...over].join("\n"), next };
}

/**
 * Checks a list argument: an array of at most `items` strings, each within its length.
 *
 * @param name - The argument, for the error.
 * @param value - The value as passed.
 * @param limits - Most entries, and the longest entry.
 * @returns {string[] | undefined} The entries, or nothing when the argument was left out.
 */
function listArgument(
  name: string,
  value: unknown,
  limits: Readonly<{ items: number; length: number }>,
): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw new InvalidOptionError(name, value, "must be a list of strings");
  if (value.length === 0 || value.length > limits.items) {
    throw new InvalidOptionError(name, `${value.length} entries`, `takes 1 to ${limits.items}`);
  }
  return value.map((entry: unknown) => textArgument(name, entry, limits.length));
}

/**
 * Checks a list argument the call can't leave out.
 *
 * @param name - The argument, for the error.
 * @param value - The value as passed.
 * @param limits - Most entries, and the longest entry.
 * @returns {string[]} The entries.
 */
function requiredList(
  name: string,
  value: unknown,
  limits: Readonly<{ items: number; length: number }>,
): string[] {
  const entries = listArgument(name, value, limits);
  if (entries === undefined) throw new MissingOptionError(name);
  return entries;
}

/**
 * Checks the digests of a `_many` call.
 *
 * @param value - The list as passed.
 * @returns {string[]} The digests.
 */
function digestsArgument(value: unknown): string[] {
  return requiredList("digests", value, { items: MAX_BATCH_DIGESTS, length: MAX_EXPECTED_LENGTH });
}

/**
 * Checks an optional whole number argument against its tool bounds.
 *
 * @param name - The argument, for the error.
 * @param value - The value as passed.
 * @param maximum - Largest value.
 * @returns {number | undefined} The value, or nothing when it was left out.
 */
function countArgument(name: string, value: unknown, maximum: number): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > maximum) {
    throw new InvalidOptionError(name, value, `must be a whole number from 1 to ${maximum}`);
  }
  return value;
}

/**
 * Reads how a search takes a digest: whole in its encoding, or a prefix when `match` says so.
 *
 * @param params - The encoding and match arguments as passed.
 * @returns {Function} Turns a digest into its bytes or prefix, named in any error.
 */
function targetReader(
  params: Pick<HashDigestSearchParams, "encoding" | "match">,
): (text: string, name: string) => SearchTarget {
  const prefix = matchArgument(params.match, params.encoding);
  const encoding = encodingArgument(params.encoding);
  return (text, name) =>
    prefix ? digestPrefix(text.trim(), name) : toolExpected(text.trim(), encoding, name);
}

/**
 * Checks what a search tries, held to `MAX_SEARCH_HASHES` and to `MAX_SEARCH_BYTES`, since a long
 * text costs more to hash.
 *
 * @param params - The words and what to try with them, as passed.
 * @param onProgress - Hears the running count, as `searchDigest` reports it.
 * @returns {SearchDigestOptions} The checked options.
 */
function searchOptions(
  params: Omit<HashDigestSearchParams, "digest">,
  onProgress?: SearchDigestOptions["onProgress"],
): SearchDigestOptions {
  return {
    words: requiredList("words", params.words, {
      items: MAX_SEARCH_WORDS,
      length: MAX_WORD_LENGTH,
    }),
    minWords: countArgument("minWords", params.minWords, MAX_SEARCH_WORDS),
    maxWords: countArgument("maxWords", params.maxWords, MAX_SEARCH_WORDS),
    joiners: listArgument("joiners", params.joiners, {
      items: MAX_SEARCH_JOINERS,
      length: MAX_JOINER_LENGTH,
    }),
    cases: listArgument("cases", params.cases, {
      items: SEARCH_CASES.length,
      length: MAX_ALGORITHM_LENGTH,
    }) as SearchCase[] | undefined,
    algorithms: listArgument("algorithms", params.algorithms, {
      items: MAX_SEARCH_ALGORITHMS,
      length: MAX_ALGORITHM_LENGTH,
    }),
    rounds: countArgument("rounds", params.rounds, MAX_SEARCH_ROUNDS),
    chains: listArgument("chains", params.chains, {
      items: SEARCH_CHAINS.length,
      length: MAX_ALGORITHM_LENGTH,
    }) as SearchChain[] | undefined,
    limit: MAX_SEARCH_HASHES,
    byteLimit: MAX_SEARCH_BYTES,
    onProgress,
  };
}

/**
 * Searches for the transform of the words behind a digest.
 *
 * @param params - The digest and its encoding, the words, and what to try with them.
 * @param onProgress - Hears the running count, as `searchDigest` reports it.
 * @returns {ToolResult<DigestSearch>} The recipe on a match, or what the search covered.
 */
export function hashDigestSearch(
  params: HashDigestSearchParams,
  onProgress?: SearchDigestOptions["onProgress"],
): ToolResult<DigestSearch> {
  assertArguments("hashes_digest_search", params);
  const digest = textArgument("digest", params.digest, MAX_EXPECTED_LENGTH);
  const target = targetReader(params)(digest, "digest");
  return searchResult(searchDigest(target, searchOptions(params, onProgress)));
}

/**
 * Searches for the transform behind each digest of a list in one pass over the words.
 *
 * @param params - What `hashDigestSearch` takes, with `digests` for `digest`.
 * @returns {ToolResult<DigestSearchBatch>} What the search covered and a block per digest.
 */
export function hashDigestSearchMany(
  params: HashDigestSearchManyParams,
): ToolResult<DigestSearchBatch> {
  assertArguments("hashes_digest_search_many", params);
  const read = targetReader(params);
  const targets = digestsArgument(params.digests).map((digest, index) =>
    read(digest, `digest ${index + 1}`),
  );
  return searchResult(searchDigest(targets, searchOptions(params)));
}

/**
 * The answer of a search, with what to narrow when it hit a tool limit.
 *
 * @param found - What the search found.
 * @returns {ToolResult<T>} The result.
 */
function searchResult<T extends DigestSearch | DigestSearchBatch>(found: T): ToolResult<T> {
  const { heading, lines } = searchText(found);
  const next = found.stopped
    ? [
        `The tool stops at ${MAX_SEARCH_HASHES} hashes or ${MAX_SEARCH_BYTES} bytes hashed. Narrow words, minWords, maxWords, joiners, cases, algorithms or rounds, or run hashes search from the CLI, which takes --limit.`,
      ]
    : [];
  const text = [...heading, ...lines, ...next].join("\n");
  return { content: [{ type: "text", text }], details: found };
}

/**
 * Decodes an expected digest like `assertExpected`, adding the tool limit a format's costs break.
 *
 * @param expected - The digest as given, trimmed.
 * @param encoding - Its encoding.
 * @param name - The argument that carried it.
 * @returns {Uint8Array} Its bytes.
 */
function toolExpected(
  expected: string,
  encoding: HashResult["encoding"],
  name = "expected",
): Uint8Array {
  try {
    return assertExpected(expected, encoding, name);
  } catch (error) {
    if (!(error instanceof InvalidOptionError)) throw error;
    const over = formatLimit(expected);
    if (over === undefined) throw error;
    throw new InvalidOptionError(error.option, error.value, `${error.reason}; ${over}`);
  }
}

/**
 * Names the tool limit the costs a format string carries break, the way identify does.
 *
 * @param text - A string that failed to decode as a digest.
 * @returns {string | undefined} The limit, or nothing when the call would run or no format fits.
 */
function formatLimit(text: string): string | undefined {
  const [candidate] = identifyDigest(text).candidates;
  if (candidate?.fit !== "format" || candidate.algorithm === undefined) return undefined;
  const reason = toolRefusal(candidate.algorithm, candidate.salt, candidate.parameters);
  return reason === undefined
    ? undefined
    : `${candidate.name} is past what hashes_verify runs: ${reason}`;
}

/**
 * Says why `hashes_verify` would refuse a call that identify read out of a string.
 *
 * @param name - The algorithm.
 * @param salt - The salt in hex.
 * @param parameters - The costs.
 * @returns {string | undefined} The tool limit it breaks, or nothing.
 */
function toolRefusal(
  name: string,
  salt: string | undefined,
  parameters: Readonly<Record<string, number | string>> | undefined,
): string | undefined {
  try {
    algorithmOptions(
      resolveAlgorithm(name),
      { salt, parameters },
      { accepted: TOOL_ARGUMENTS.hashes_verify },
    );
    return undefined;
  } catch (error) {
    if (error instanceof InvalidOptionError) return error.message;
    throw error;
  }
}

/**
 * Formats one algorithm for the listing.
 *
 * @param info - The algorithm's metadata.
 * @returns {string} Name, family, category, digest size, HMAC support and label.
 */
function listingLine(info: AlgorithmInfo): string {
  const digest = info.digestLength === undefined ? "variable" : `${info.digestLength * 8}-bit`;
  return `${info.name} [${info.family}, ${info.category}] ${digest}, HMAC ${info.hmac ? "yes" : "no"}: ${info.label}`;
}

/**
 * Describes one algorithm with its options, the encoding and key as the tools take them.
 *
 * @param info - The algorithm's metadata.
 * @returns {string} The description.
 */
function infoText(info: AlgorithmInfo): string {
  const lines = [listingLine(info), info.description];
  if (info.securityNote) lines.push(`Security: ${info.securityNote}`);
  const toolDescriptions: Readonly<Record<string, string>> = {
    encoding: `Output encoding: ${TEXT_ENCODINGS.join(", ")}`,
    key: "HMAC key; pass it to hashes_hmac_compute",
  };
  lines.push("Options:");
  for (const option of info.options) {
    const requirement = option.required
      ? "required"
      : `default ${String(option.default ?? "none")}`;
    const description = toolDescriptions[option.name] ?? option.description;
    const choices = option.choices ? `; one of ${option.choices.join(", ")}` : "";
    lines.push(`  ${option.name} (${option.type}, ${requirement}): ${description}${choices}`);
  }
  return lines.join("\n");
}

/**
 * Lists the registered algorithms, optionally one category or family, or describes one algorithm.
 *
 * @param params - Category and family to keep, or an algorithm to describe.
 * @returns {ToolResult<AlgorithmsDetails>} The listing or the description.
 */
export function hashAlgorithms(
  params: Readonly<HashAlgorithmsParams>,
): ToolResult<AlgorithmsDetails> {
  assertArguments("hashes_algorithms", params);
  if (params.algorithm !== undefined) {
    const info = algorithmArgument(params.algorithm).info();
    return { content: [{ type: "text", text: infoText(info) }], details: { algorithms: [info] } };
  }
  const family =
    params.family === undefined
      ? undefined
      : textArgument("family", params.family, MAX_FAMILY_LENGTH);
  const infos = algorithmInfos({ category: params.category, family });
  const lines = [
    `${infos.length} algorithms, listing order:`,
    ...infos.map(listingLine),
    "",
    "Call hashes_algorithms with an algorithm name to see its options.",
  ];
  return { content: [{ type: "text", text: lines.join("\n") }], details: { algorithms: infos } };
}
