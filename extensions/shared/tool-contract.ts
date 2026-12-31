/**
 * The contract of the hash tools: bounds, allowed values and descriptions. The schemas declare it,
 * the executors in `src/tool-operations.ts` enforce it again, since a host may skip validation.
 *
 * Nothing here imports a dependency: the library and the docs site read it too.
 */

/** Bounds on model-controlled work: a KDF runs its full cost on whatever input it gets. */
export const MAX_INPUT_LENGTH = 1_000_000;
export const MAX_KEY_LENGTH = 10_000;
export const MAX_ALGORITHM_LENGTH = 32;
export const MAX_FAMILY_LENGTH = 32;
export const MAX_EXPECTED_LENGTH = 1_024;
/** The longest digest a tool returns, 1024 bytes of SHAKE output, in hex. */
export const MAX_LOOKUP_DIGEST_LENGTH = 2_048;
export const SALT_PATTERN = "^(?:[0-9A-Fa-f]{2}){0,256}$";
/** Most parameters a call may pass, and the pattern of their names. */
export const MAX_PARAMETERS = 8;
export const PARAMETER_NAME_PATTERN = "^[A-Za-z][A-Za-z0-9]{0,31}$";
/** Most inputs and digests a `_many` tool takes; a list still shares one call's limits. */
export const MAX_BATCH_INPUTS = 64;
export const MAX_BATCH_DIGESTS = 16;
/** Longest text parameter. HKDF info for a TLS 1.3 label runs past 64 hex digits. */
export const MAX_PARAMETER_LENGTH = 1_024;

/**
 * Upper bounds on the cost parameters a model may choose. A caller of the library picks any cost;
 * a tool call is capped so one argument cannot pin the CPU or allocate gigabytes.
 */
export const PARAMETER_LIMITS: Readonly<Record<string, number>> = {
  N: 1_048_576,
  r: 32,
  p: 16,
  iterations: 10_000_000,
  keyLength: 1_024,
  ivLength: 1_024,
  /** About 5 s of SHA3-512 in hex. */
  rounds: 1_000_000,
  memory: 262_144,
  cost: 16,
  /** SHAKE would squeeze forever. 1024 bytes is already 2 KiB of hex in the answer. */
  outputLength: 1_024,
};
/** Parameters that may be 0 under their tool limit: no IV for a cipher without one, no SHAKE output. */
export const ZERO_PARAMETERS: readonly string[] = ["ivLength", "outputLength"];
/** Largest block table a scrypt call may fill, 128 * r * N bytes. */
export const MAX_SCRYPT_MEMORY = 256 * 1024 * 1024;
/** Most KiB an Argon2 call may fill over all its passes, memory * iterations: about 5 s. */
export const MAX_ARGON2_WORK = 1_048_576;
/** What one PBKDF2 or EVP_BytesToKey iteration costs. */
export interface IterationCost {
  /** Nanoseconds per digest of output, on Node 26. */
  readonly nanoseconds: number;
  /** Bytes of that digest, kept here since a registered class may shadow the name. */
  readonly bytes: number;
}
/** The price of an iteration, by KDF and digest. */
export const ITERATION_COSTS: Readonly<Record<string, Readonly<Record<string, IterationCost>>>> = {
  pbkdf2: {
    sha256: { nanoseconds: 1_000, bytes: 32 },
    sha384: { nanoseconds: 3_800, bytes: 48 },
    sha512: { nanoseconds: 3_800, bytes: 64 },
    "sha3-256": { nanoseconds: 4_300, bytes: 32 },
    "sha3-512": { nanoseconds: 4_600, bytes: 64 },
    whirlpool: { nanoseconds: 8_600, bytes: 64 },
  },
  "evp-bytestokey": {
    md5: { nanoseconds: 250, bytes: 16 },
    sha1: { nanoseconds: 300, bytes: 20 },
    sha256: { nanoseconds: 450, bytes: 32 },
  },
};
/** Most nanoseconds a PBKDF2 or EVP_BytesToKey call may spend, iterations * digests * cost: 5 s. */
export const MAX_ITERATION_WORK = 5_000_000_000;
/** Most bytes a SHAKE call squeezes, rounds * outputLength: about 4 s in hex at any length. */
export const MAX_SQUEEZE_WORK = 64_000_000;

/** A digest to extend in hex: 16 to 64 bytes, MD4 to SHA-512. */
export const DIGEST_PATTERN = "^(?:[0-9A-Fa-f]{2}){16,64}$";
/** Longest secret, and most secret lengths, one length extension call tries. */
export const MAX_SECRET_LENGTH = 1_000_000;
export const MAX_SECRET_LENGTHS = 64;
/** Most hex digits of forged messages one length extension call returns. */
export const MAX_FORGED_LENGTH = 1_000_000;

/** How a search cases the words: as given, lowercase, uppercase, or each word capitalized. */
export const SEARCH_CASES = ["as-is", "lower", "upper", "title"] as const;
/** What each round after the first hashes: the digest's bytes, or its hex in either case. */
export const SEARCH_CHAINS = ["bytes", "hex", "hex-upper"] as const;
/** Joiners a search tries when the caller names none: nothing, a space, a comma, a line feed. */
export const SEARCH_JOINERS: readonly string[] = ["", " ", ",", "\n"];
/** Most words, joiners and algorithms one search call takes, and the longest word and joiner. */
export const MAX_SEARCH_WORDS = 12;
export const MAX_WORD_LENGTH = 256;
export const MAX_SEARCH_JOINERS = 8;
export const MAX_JOINER_LENGTH = 16;
export const MAX_SEARCH_ALGORITHMS = 64;
/** Deepest repetition a search call tries. */
export const MAX_SEARCH_ROUNDS = 64;
/** Most hashes one search call computes: about 3.5 s of SHA3-256 on short text. */
export const MAX_SEARCH_HASHES = 1_000_000;
/** Most bytes of text one search call hashes, so long words lower the hash limit. */
export const MAX_SEARCH_BYTES = 64_000_000;

export const TEXT_ENCODINGS = ["hex", "base64", "base64url"] as const;
/** How verify and search hold a digest against the expected one: all of it, or its first digits. */
export const DIGEST_MATCHES = ["digest", "prefix"] as const;
export const INPUT_ENCODINGS = ["utf8", "hex", "base64"] as const;
export const HASH_CATEGORIES = [
  "cryptographic",
  "legacy",
  "non-cryptographic",
  "password",
] as const;
export const BUILTIN_FAMILIES =
  "SHA, Keccak, BLAKE, RIPEMD, Whirlpool, MD, HAVAL, Tiger, CRC, Adler, xxHash, FNV, MurmurHash, scrypt, PBKDF, HKDF, OpenSSL, Argon2, bcrypt";
export const BUILTIN_ALGORITHMS =
  "sha256, sha384, sha512, sha224, sha512-224, sha512-256, sha512-half, sha3-256, sha3-512, shake128, shake256, keccak256, blake2b, blake2b-256, blake2b-224, blake2s, blake3, blake256, ripemd160, ripemd320, hash160, sha256d, whirlpool, md5, md4, md2, ntlm, sha1, sha0, ripemd128, ripemd256, haval, tiger, crc32, crc64, crc24, crc16-xmodem, adler32, xxhash, fnv1a, murmur, scrypt, pbkdf2, hkdf, evp-bytestokey, argon2id, argon2i, argon2d, bcrypt";
export const EXTENDABLE_ALGORITHMS =
  "sha256, sha512, ripemd160, ripemd320, whirlpool, md5, md4, sha1, sha0, ripemd128, ripemd256, haval, tiger";
export const HMAC_ALGORITHMS =
  "sha256, sha384, sha512, sha224, sha512-224, sha512-256, sha3-256, sha3-512, keccak256, blake2b, blake2s, ripemd160, ripemd320, whirlpool, md5, md4, md2, sha1, sha0, ripemd128, ripemd256, haval, tiger";

/** What each tool does, the same text on every surface. */
export const TOOL_DESCRIPTIONS = {
  hashes_compute:
    "Hash text or bytes with any registered algorithm. The answer is the digest, then the algorithm, encoding, length and, for a KDF, the salt and parameters needed to reproduce it.",
  hashes_compute_many:
    "Hash a list of inputs in one call, all with the same algorithm and options. The answer names what the digests share once, then gives one line each, digest then input, in the order given. Each salt a KDF drew ends its own line. An input the algorithm refuses gets an ERROR line and the others still hash.",
  hashes_hmac_compute:
    "Compute an HMAC of text or bytes with a key, using an algorithm that has an HMAC mode.",
  hashes_hmac_compute_many:
    "Compute an HMAC of every input in a list under the same key, using an algorithm that has an HMAC mode. One line each, HMAC then input, in the order given. A refused input gets an ERROR line and the others still get theirs.",
  hashes_verify:
    "Hash text or bytes and compare the digest with an expected one in constant time. Answers MATCH or MISMATCH with both digests, and a MISMATCH of lengths names the parameters that give the expected one. scrypt, pbkdf2, argon2 and bcrypt need the salt the expected digest was made with. With match prefix, expected is the leading hex digits a puzzle publishes and the answer says how many bits they covered.",
  hashes_verify_many:
    "Hash a list of candidate inputs and learn which of them gives the one expected digest, compared in constant time. Answers MATCH with the count or MISMATCH, then a verdict, digest and input per line, in the order given. A MISMATCH of lengths names the parameters that give the expected one. scrypt, pbkdf2, argon2 and bcrypt need the salt the expected digest was made with. With match prefix, expected is the leading hex digits a puzzle publishes and the answer says how many bits they covered.",
  hashes_digest_extend:
    "Forge a digest by length extension: from H(secret || message) and the secret's length, the digest of secret || message || padding || suffix, without the secret. The answer is the message to send in hex, the padding inside it and the new digest, once per secret length tried.",
  hashes_digest_identify:
    "Guess which algorithms a hash may come from by its shape: a prefix such as $2b$, $argon2id$ or $6$, or the byte length of its hex or base64. Each candidate says whether this package computes it; for a format it computes, the salt, costs and digest read out of the string are in the answer, ready for hashes_verify. A guess, not proof.",
  hashes_digest_identify_many:
    "Guess which algorithms each hash of a list may come from, by its prefix or its length, one block per hash in the order given. Each candidate says whether this package computes it, with the salt, costs and digest read out of a format it computes, ready for hashes_verify. A guess, not proof.",
  hashes_digest_search:
    "Find the transform behind a digest from candidate words: subsets of them in every order, joined, cased, hashed with each algorithm of the digest's length and hashed again up to rounds times. Answers MATCH with the recipe and the text that was hashed, NO MATCH with what the search covered, or STOPPED at the hash limit. With match prefix, the digest is leading hex digits and a match names the whole one.",
  hashes_digest_search_many:
    "Find the transform behind each digest of a list from the same candidate words, in one pass that hashes every text once. It tries what hashes_digest_search does: subsets of the words in every order, joined, cased, hashed with each algorithm of a digest's length and hashed again up to rounds times. Answers with how many digests got a recipe and what the search covered, then one block per digest. With match prefix, each digest is leading hex digits and a match names the whole one.",
  hashes_algorithms:
    "List the registered algorithms with family, category, digest size and HMAC support, or describe one algorithm with its options.",
  hashes_lookup:
    "Read the local table of past hashes, either way: pass input for its saved digests, or digest for the inputs that were hashed to it. Ten rows at a time, each with the algorithm, its options and the first recorded date. Only finds what was hashed here before. No HMAC, KDF or NTLM rows. Requires local recording.",
} as const;

/** What each tool is called in a status line or a tool list. */
export const TOOL_TITLES = {
  hashes_compute: "Hash Compute",
  hashes_compute_many: "Hash Compute Many",
  hashes_hmac_compute: "Hash HMAC",
  hashes_hmac_compute_many: "Hash HMAC Many",
  hashes_verify: "Hash Verify",
  hashes_verify_many: "Hash Verify Many",
  hashes_digest_extend: "Hash Extend",
  hashes_digest_identify: "Hash Identify",
  hashes_digest_identify_many: "Hash Identify Many",
  hashes_digest_search: "Hash Search",
  hashes_digest_search_many: "Hash Search Many",
  hashes_algorithms: "Hash Algorithms",
  hashes_lookup: "Hash Lookup",
} as const;

/**
 * Builds the argument descriptions. Behind a pure call because esbuild keeps a module-level
 * template literal with a substitution, and with it this text, in a bundle that never reads it.
 *
 * @returns {Readonly<Record<string, string>>} The descriptions by argument name.
 */
function parameterDescriptions() {
  return {
    algorithm: `Algorithm name or label, case and punctuation ignored: ${BUILTIN_ALGORITHMS}`,
    hmacAlgorithm: `Algorithm with an HMAC mode: ${HMAC_ALGORITHMS}`,
    input: "Input to hash, read as inputEncoding says",
    lookupInput:
      "The input exactly as recorded, including case and spaces. Pass this or digest, not both",
    lookupDigest: "A saved digest in hex, case ignored, no 0x prefix. Pass this or input, not both",
    lookupEncoding: "The encoding used when recording the input (default utf8)",
    after:
      "For the next page, pass the previous answer's nextAfter with the other arguments unchanged",
    inputs: `1 to ${MAX_BATCH_INPUTS} inputs to hash with the same options, each read as inputEncoding says. They share the limits of one input: ${MAX_INPUT_LENGTH} characters in all, and a KDF cost times the count stays within the cost one call may take`,
    hmacInput: "Input to authenticate, read as inputEncoding says",
    hmacInputs: `1 to ${MAX_BATCH_INPUTS} inputs to authenticate under the same key, each read as inputEncoding says, ${MAX_INPUT_LENGTH} characters in all`,
    inputEncoding:
      "How to read input (default utf8). hex and base64 hash the bytes they spell, such as a public key or a raw transaction. hex takes no 0x prefix",
    key: "HMAC key, read as keyEncoding says",
    keyEncoding:
      "How to read key (default utf8). hex and base64 give a binary key, such as a BIP32 chain code. hex takes no 0x prefix",
    encoding: "Digest encoding (default hex)",
    salt: 'KDFs only (scrypt, pbkdf2, argon2id, argon2i, argon2d, bcrypt, hkdf, evp-bytestokey): salt in hex. Omitted, scrypt, pbkdf2 and argon2 draw a random 32-byte salt, bcrypt a 16-byte one, and the answer names it, hashes_verify needs it. hkdf reads a missing salt as zeros, evp-bytestokey as none. argon2 takes at least 8 bytes, bcrypt exactly 16, evp-bytestokey exactly 8. "" is an empty salt, not a missing one',
    expected:
      "Expected digest. Hex ignores case and takes no 0x prefix, base64 and base64url keep case",
    expectedEncoding: "Encoding of the expected digest (default hex)",
    verifyMatch:
      "digest (default) compares the whole digest. prefix takes expected as its leading hex digits, an odd count too, with encoding left out",
    searchMatch:
      "digest (default) wants the whole digest. prefix takes a digest as its leading hex digits, with encoding left out, and tries every algorithm at least that long",
    verifySalt:
      "KDFs only (scrypt, pbkdf2, argon2id, argon2i, argon2d, bcrypt, hkdf, evp-bytestokey): the salt in hex the expected digest was made with, required for scrypt, pbkdf2, argon2 and bcrypt",
    parameters:
      "Options the algorithm takes besides encoding, key and salt, as hashes_algorithms lists them: rounds and chain (bytes or hex) for every algorithm but the KDFs, bitLength for sha256 when the last input byte is partial (its bits at the top, the rest zero), passes and bits for haval, outputLength (bytes) for shake128 and shake256, bits and seed for xxhash, variant for crc32, crc64 and crc24, variant (string) and seed for murmur, N, r, p and keyLength for scrypt, iterations, digest and keyLength for pbkdf2, info (hex), digest and keyLength for hkdf, digest, iterations, keyLength and ivLength for evp-bytestokey, memory (KiB), iterations, parallelism, keyLength, secret (hex) and associatedData (hex) for argon2id, argon2i and argon2d, cost (4 to 31) for bcrypt",
    hmacParameters:
      "Options the algorithm takes besides encoding and key, as hashes_algorithms lists them: passes (3, 4 or 5) and bits (128 to 256) for haval. HMAC runs one round",
    extendAlgorithm: `Merkle-Damgard algorithm whose digest is its whole state: ${EXTENDABLE_ALGORITHMS}. haval only at bits 256, set in parameters`,
    knownDigest: "The known digest of the secret followed by message, in hex without a 0x prefix",
    message: "The message that followed the secret, read as messageEncoding says",
    messageEncoding: "How to read message (default utf8): utf8, or hex and base64 for bytes",
    suffix: "What to append after the padding, read as suffixEncoding says",
    suffixEncoding: "How to read suffix (default utf8): utf8, or hex and base64 for bytes",
    secretLength: "Length of the secret in bytes",
    secretLengthMax: `Try every secret length from secretLength up to this one, at most ${MAX_SECRET_LENGTHS} lengths. Omit to try secretLength alone`,
    extendParameters:
      "Options the algorithm takes, as hashes_algorithms lists them: passes (3, 4 or 5) and bits for haval, which extends only at 256 bits. Extension runs one round",
    unknownDigest:
      "The hash to identify, as found: hex (a 0x prefix allowed), base64, or a string with a prefix such as $2b$ or $argon2id$",
    unknownDigests: `1 to ${MAX_BATCH_DIGESTS} hashes to identify, each as found: hex (a 0x prefix allowed), base64, or a string with a prefix such as $2b$ or $argon2id$`,
    targetDigest: "The digest to explain, written as encoding says",
    targetDigests: `1 to ${MAX_BATCH_DIGESTS} digests to explain, each written as encoding says. Lengths may differ`,
    targetEncoding: "Digest encoding (default hex). Hex takes no 0x prefix",
    words: `Candidate words, at most ${MAX_SEARCH_WORDS}, each used at most once per combination. Two that one of the cases makes the same text are refused`,
    minWords: "Fewest words in a combination (default 1)",
    maxWords: "Most words in a combination (default all of them)",
    joiners: `What goes between two words, at most ${MAX_SEARCH_JOINERS}. Default: nothing, a space, a comma and a line feed`,
    cases: "Cases to try (default all): as-is, lower, upper, or title for each word capitalized",
    searchAlgorithms: `Fixed-length digests to try, at most ${MAX_SEARCH_ALGORITHMS}, each with the option values that fit, such as crc32 variant bzip2. Default: every one as long as a digest. A KDF is refused`,
    rounds: `Deepest repetition, 1 to ${MAX_SEARCH_ROUNDS} (default 1): 2 also hashes each digest once more, as chains says`,
    chains:
      "What each round after the first hashes (default all): the digest's bytes, its lowercase hex or its uppercase hex",
    category: "Category to list. Omit to list every category",
    family: `Family to list, case-insensitive: ${BUILTIN_FAMILIES}. Omit to list every family`,
    describe: "Registered algorithm to describe with its options. Omit to list",
  } as const;
}

/** What each argument means, the same text in every schema that declares it. */
export const PARAMETER_DESCRIPTIONS = /* @__PURE__ */ parameterDescriptions();
