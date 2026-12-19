import { HASH_CATEGORIES } from "../../extensions/shared/tool-contract.ts";

/** Built-in algorithm names, in listing order. Not in this list, not in the registry. */
export const builtinAlgorithms = [
  // Cryptographic (SHA-2)
  "sha256",
  "sha384",
  "sha512",
  "sha224",
  "sha512-224",
  "sha512-256",
  "sha512-half",
  // Cryptographic (SHA-3 and Keccak)
  "sha3-256",
  "sha3-512",
  "shake128",
  "shake256",
  "keccak256",
  // Cryptographic (BLAKE)
  "blake2b",
  "blake2b-256",
  "blake2b-224",
  "blake2s",
  "blake3",
  "blake256",
  // Cryptographic (RIPEMD and Bitcoin's compositions)
  "ripemd160",
  "ripemd320",
  "hash160",
  "sha256d",
  /** Cryptographic (Whirlpool) */
  "whirlpool",
  // Legacy
  "md5",
  "md4",
  "md2",
  "ntlm",
  "sha1",
  "sha0",
  "ripemd128",
  "ripemd256",
  "haval",
  "tiger",
  // Non-cryptographic
  "crc32",
  "crc64",
  "crc24",
  "crc16-xmodem",
  "adler32",
  "xxhash",
  "fnv1a",
  "murmur",
  // Password/KDF
  "scrypt",
  "pbkdf2",
  "hkdf",
  "evp-bytestokey",
  "argon2id",
  "argon2i",
  "argon2d",
  "bcrypt",
] as const;

export type BuiltinAlgorithm = (typeof builtinAlgorithms)[number];

/** Algorithm categories, in listing order. The tool contract owns the list, since the extensions read it without the library. */
export const hashCategories = HASH_CATEGORIES;
