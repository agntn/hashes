/** The hash tools, declared once for MCP, Pi, OMP and the AI SDK. Executors load on first call. */

import { defineTool, type ToolDefinition } from "@agntn/tools";
import { unrecorded } from "./core/recording.ts";
import {
  BUILTIN_FAMILIES,
  HASH_CATEGORIES,
  TOOL_DESCRIPTIONS,
  TOOL_TITLES,
} from "../extensions/shared/tool-contract.ts";
import {
  hashAlgorithmsSchema,
  hashComputeManySchema,
  hashComputeSchema,
  hashDigestExtendSchema,
  hashDigestIdentifyManySchema,
  hashDigestIdentifySchema,
  hashDigestSearchManySchema,
  hashDigestSearchSchema,
  hashHmacManySchema,
  hashHmacSchema,
  hashVerifyManySchema,
  hashVerifySchema,
} from "../extensions/shared/tool-schemas.ts";

let operations: Promise<typeof import("./tool-operations.ts")> | undefined;

/**
 * Loads the shared executors once.
 *
 * @returns {Promise<typeof import("./tool-operations.ts")>} The executors.
 */
function loadOperations(): Promise<typeof import("./tool-operations.ts")> {
  operations ??= import("./tool-operations.ts");
  return operations;
}

/* The surface that serves a tool records its digests, so the library's own rows stay out. */

/** Not idempotent: a KDF without a salt draws a new one each call. */
export const computeTool = defineTool({
  name: "hashes_compute",
  title: TOOL_TITLES.hashes_compute,
  description: TOOL_DESCRIPTIONS.hashes_compute,
  snippet: "Use hashes_compute to hash text or produce a checksum.",
  guidelines: [
    "Default output is hex; base64 and base64url are the other encodings.",
    "For scrypt, pbkdf2 and argon2, keep the salt the answer names: hashes_verify needs it.",
    "Two or more inputs go to hashes_compute_many in one call.",
  ],
  effect: "read",
  idempotent: false,
  input: hashComputeSchema,
  cli: { command: "hash" },
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashCompute(params));
  },
});

/** Not idempotent for the same reason. */
export const computeManyTool = defineTool({
  name: "hashes_compute_many",
  title: TOOL_TITLES.hashes_compute_many,
  description: TOOL_DESCRIPTIONS.hashes_compute_many,
  snippet: "Use hashes_compute_many to hash a list of texts in one call.",
  guidelines: [
    "Use hashes_compute_many for two or more inputs instead of one hashes_compute call each.",
  ],
  effect: "read",
  idempotent: false,
  input: hashComputeManySchema,
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashComputeMany(params));
  },
});

export const hmacComputeTool = defineTool({
  name: "hashes_hmac_compute",
  title: TOOL_TITLES.hashes_hmac_compute,
  description: TOOL_DESCRIPTIONS.hashes_hmac_compute,
  snippet: "Use hashes_hmac_compute for keyed hashes.",
  guidelines: [
    "hashes_algorithms tells which algorithms have an HMAC mode.",
    "Two or more inputs under one key go to hashes_hmac_compute_many in one call.",
  ],
  effect: "read",
  input: hashHmacSchema,
  cli: { command: "hmac" },
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashHmac(params));
  },
});

export const hmacComputeManyTool = defineTool({
  name: "hashes_hmac_compute_many",
  title: TOOL_TITLES.hashes_hmac_compute_many,
  description: TOOL_DESCRIPTIONS.hashes_hmac_compute_many,
  snippet: "Use hashes_hmac_compute_many for keyed hashes of a list under one key.",
  guidelines: [
    "Use hashes_hmac_compute_many for two or more inputs instead of one hashes_hmac_compute call each.",
  ],
  effect: "read",
  input: hashHmacManySchema,
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashHmacMany(params));
  },
});

export const verifyTool = defineTool({
  name: "hashes_verify",
  title: TOOL_TITLES.hashes_verify,
  description: TOOL_DESCRIPTIONS.hashes_verify,
  snippet: "Use hashes_verify to check text against an expected digest.",
  guidelines: [
    "Pass the encoding the expected digest is written in (default hex).",
    "Several candidates for one digest go to hashes_verify_many in one call.",
  ],
  effect: "read",
  input: hashVerifySchema,
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashVerify(params));
  },
});

export const verifyManyTool = defineTool({
  name: "hashes_verify_many",
  title: TOOL_TITLES.hashes_verify_many,
  description: TOOL_DESCRIPTIONS.hashes_verify_many,
  snippet: "Use hashes_verify_many to find which of several texts gives an expected digest.",
  guidelines: [
    "Use hashes_verify_many for two or more candidates instead of one hashes_verify call each.",
  ],
  effect: "read",
  input: hashVerifyManySchema,
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashVerifyMany(params));
  },
});

export const digestExtendTool = defineTool({
  name: "hashes_digest_extend",
  title: TOOL_TITLES.hashes_digest_extend,
  description: TOOL_DESCRIPTIONS.hashes_digest_extend,
  snippet: "Use hashes_digest_extend for a length extension attack on H(secret || message).",
  guidelines: [
    "It needs the secret's length, not the secret. Unsure? Pass secretLengthMax to try a range.",
    "Send the forged message as its bytes: the padding in it is binary.",
  ],
  effect: "read",
  input: hashDigestExtendSchema,
  cli: {
    command: "extend",
    description: "Length extension: from H(secret || message), the digest of a longer message",
    positional: ["algorithm", "digest"],
  },
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashDigestExtend(params));
  },
});

export const digestIdentifyTool = defineTool({
  name: "hashes_digest_identify",
  title: TOOL_TITLES.hashes_digest_identify,
  description: TOOL_DESCRIPTIONS.hashes_digest_identify,
  snippet: "Use hashes_digest_identify on a hash nobody named before guessing its algorithm.",
  guidelines: [
    "The candidates come from the shape alone. Confirm one with hashes_verify on a known input.",
    "Two or more hashes go to hashes_digest_identify_many in one call.",
  ],
  effect: "read",
  input: hashDigestIdentifySchema,
  cli: { command: "identify" },
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashDigestIdentify(params));
  },
});

export const digestIdentifyManyTool = defineTool({
  name: "hashes_digest_identify_many",
  title: TOOL_TITLES.hashes_digest_identify_many,
  description: TOOL_DESCRIPTIONS.hashes_digest_identify_many,
  snippet: "Use hashes_digest_identify_many on several hashes nobody named, such as a dump.",
  guidelines: [
    "Use hashes_digest_identify_many for two or more hashes instead of one hashes_digest_identify call each.",
  ],
  effect: "read",
  input: hashDigestIdentifyManySchema,
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashDigestIdentifyMany(params));
  },
});

export const digestSearchTool = defineTool({
  name: "hashes_digest_search",
  title: TOOL_TITLES.hashes_digest_search,
  description: TOOL_DESCRIPTIONS.hashes_digest_search,
  snippet:
    "Use hashes_digest_search when a puzzle's password or key may be a hash of some words you have.",
  guidelines: [
    "Each word is used at most once per combination; leave out the lists you are unsure of to try every value.",
    "NO MATCH covers only the scope it names. Add words, joiners or rounds before calling the idea wrong.",
    "Several digests over the same words go to hashes_digest_search_many, which hashes each text once.",
  ],
  effect: "read",
  input: hashDigestSearchSchema,
  cli: { command: "search" },
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashDigestSearch(params));
  },
});

export const digestSearchManyTool = defineTool({
  name: "hashes_digest_search_many",
  title: TOOL_TITLES.hashes_digest_search_many,
  description: TOOL_DESCRIPTIONS.hashes_digest_search_many,
  snippet:
    "Use hashes_digest_search_many when several digests may be hashes of the same words you have.",
  guidelines: [
    "Use hashes_digest_search_many for two or more digests: separate hashes_digest_search calls hash the same texts again.",
  ],
  effect: "read",
  input: hashDigestSearchManySchema,
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashDigestSearchMany(params));
  },
});

export const algorithmsTool = defineTool({
  name: "hashes_algorithms",
  title: TOOL_TITLES.hashes_algorithms,
  description: TOOL_DESCRIPTIONS.hashes_algorithms,
  snippet: "Use hashes_algorithms to see which hash algorithms exist and their options.",
  guidelines: [
    `Filter by family (${BUILTIN_FAMILIES}) or category (${HASH_CATEGORIES.join(", ")}).`,
    "Pass an algorithm name to see its options.",
  ],
  effect: "read",
  input: hashAlgorithmsSchema,
  cli: {
    aliases: ["info"],
    description: "List the algorithms, or show one with its options",
    positional: ["algorithm"],
    short: { family: "f", category: "c" },
  },
  execute: async (params) => {
    const loaded = await loadOperations();
    return unrecorded(() => loaded.hashAlgorithms(params));
  },
});

/** The hash tools in listing order, each keeping its literal name for `toAiTools`. */
export const hashesTools = [
  computeTool,
  computeManyTool,
  hmacComputeTool,
  hmacComputeManyTool,
  verifyTool,
  verifyManyTool,
  digestExtendTool,
  digestIdentifyTool,
  digestIdentifyManyTool,
  digestSearchTool,
  digestSearchManyTool,
  algorithmsTool,
] as const satisfies readonly ToolDefinition[];
