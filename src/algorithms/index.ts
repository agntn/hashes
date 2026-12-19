import type { HashConstructor } from "../core/hash.ts";
import { Adler32 } from "./adler32.ts";
import { Argon2d } from "./argon2d.ts";
import { Argon2i } from "./argon2i.ts";
import { Argon2id } from "./argon2id.ts";
import { Bcrypt } from "./bcrypt.ts";
import { Blake256 } from "./blake256.ts";
import { Blake2b } from "./blake2b.ts";
import { Blake2b224 } from "./blake2b-224.ts";
import { Blake2b256 } from "./blake2b-256.ts";
import { Blake2s } from "./blake2s.ts";
import { Blake3 } from "./blake3.ts";
import { Crc16Xmodem } from "./crc16-xmodem.ts";
import { Crc32 } from "./crc32.ts";
import { Crc24 } from "./crc24.ts";
import { Crc64 } from "./crc64.ts";
import { EvpBytesToKey } from "./evp-bytestokey.ts";
import { Fnv1a } from "./fnv1a.ts";
import { Hash160 } from "./hash160.ts";
import { Sha256d } from "./sha256d.ts";
import { Haval } from "./haval.ts";
import { Hkdf } from "./hkdf.ts";
import { Keccak256 } from "./keccak256.ts";
import { Md2 } from "./md2.ts";
import { Md4 } from "./md4.ts";
import { Md5 } from "./md5.ts";
import { Murmur } from "./murmur.ts";
import { Ntlm } from "./ntlm.ts";
import { Pbkdf2 } from "./pbkdf2.ts";
import { Ripemd128 } from "./ripemd128.ts";
import { Ripemd160 } from "./ripemd160.ts";
import { Ripemd256 } from "./ripemd256.ts";
import { Ripemd320 } from "./ripemd320.ts";
import { Scrypt } from "./scrypt.ts";
import { Sha0 } from "./sha0.ts";
import { Sha1 } from "./sha1.ts";
import { Sha224 } from "./sha224.ts";
import { Sha256 } from "./sha256.ts";
import { Sha3_256 } from "./sha3-256.ts";
import { Sha3_512 } from "./sha3-512.ts";
import { Sha384 } from "./sha384.ts";
import { Sha512 } from "./sha512.ts";
import { Sha512_224 } from "./sha512-224.ts";
import { Sha512_256 } from "./sha512-256.ts";
import { Sha512Half } from "./sha512-half.ts";
import { Shake128 } from "./shake128.ts";
import { Shake256 } from "./shake256.ts";
import { Tiger } from "./tiger.ts";
import { Whirlpool } from "./whirlpool.ts";
import { Xxhash } from "./xxhash.ts";

/**
 * Every algorithm class the package ships, in the order of `builtinAlgorithms`. Not in this list,
 * not in the registry; a test compares it with the files in this folder.
 */
export const builtins: readonly HashConstructor[] = [
  Sha256,
  Sha384,
  Sha512,
  Sha224,
  Sha512_224,
  Sha512_256,
  Sha512Half,
  Sha3_256,
  Sha3_512,
  Shake128,
  Shake256,
  Keccak256,
  Blake2b,
  Blake2b256,
  Blake2b224,
  Blake2s,
  Blake3,
  Blake256,
  Ripemd160,
  Ripemd320,
  Hash160,
  Sha256d,
  Whirlpool,
  Md5,
  Md4,
  Md2,
  Ntlm,
  Sha1,
  Sha0,
  Ripemd128,
  Ripemd256,
  Haval,
  Tiger,
  Crc32,
  Crc64,
  Crc24,
  Crc16Xmodem,
  Adler32,
  Xxhash,
  Fnv1a,
  Murmur,
  Scrypt,
  Pbkdf2,
  Hkdf,
  EvpBytesToKey,
  Argon2id,
  Argon2i,
  Argon2d,
  Bcrypt,
];

export {
  Argon2d,
  Argon2i,
  Argon2id,
  Blake256,
  Blake2b,
  Blake2b224,
  Blake2b256,
  Blake2s,
  Blake3,
  Crc16Xmodem,
  Crc32,
  EvpBytesToKey,
  Fnv1a,
  Hash160,
  Sha256d,
  Haval,
  Hkdf,
  Keccak256,
  Md2,
  Md4,
  Md5,
  Murmur,
  Ntlm,
  Pbkdf2,
  Ripemd128,
  Ripemd160,
  Ripemd256,
  Ripemd320,
  Scrypt,
  Sha0,
  Sha1,
  Sha224,
  Sha256,
  Sha384,
  Sha3_256,
  Sha3_512,
  Sha512,
  Sha512_224,
  Sha512_256,
  Sha512Half,
  Shake128,
  Shake256,
  Tiger,
  Whirlpool,
  Xxhash,
};
