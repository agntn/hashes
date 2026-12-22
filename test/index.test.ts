import { execFileSync } from "node:child_process";
import { argon2Sync, createHash, createHmac, hkdfSync, pbkdf2Sync, scryptSync } from "node:crypto";
import { readdirSync } from "node:fs";
import { crc32 as zlibCrc32 } from "node:zlib";
import { describe, expect, it } from "vite-plus/test";
import { Md4, Md5, Scrypt, Sha1, builtins } from "../src/algorithms/index.ts";
import { Crc32 } from "../src/algorithms/crc32.ts";
import { algorithmInfos } from "../src/core/resolve.ts";
import { HAVAL_BITS, HAVAL_PASSES, HavalHasher, type HavalBits } from "../src/core/haval.ts";
import { Md2Hasher } from "../src/core/md2.ts";
import { Sha512tHasher } from "../src/core/sha2.ts";
import { TigerHasher } from "../src/core/tiger.ts";
import { WhirlpoolHasher } from "../src/core/whirlpool.ts";
import {
  type AlgorithmInfo,
  DependencyError,
  Hash,
  HashError,
  FixedHash,
  InvalidOptionError,
  Kdf,
  MissingOptionError,
  UnknownAlgorithmError,
  Blake2bHasher,
  Keccak256Hasher,
  Md5Hasher,
  Ripemd160Hasher,
  Sha1Hasher,
  Sha224Hasher,
  Sha256Hasher,
  Sha384Hasher,
  Sha3_256Hasher,
  Sha3_512Hasher,
  Sha512Hasher,
  algorithms,
  argon2d,
  argon2i,
  argon2id,
  bcrypt,
  bcryptString,
  blake256,
  extendDigest,
  extendableAlgorithms,
  identifyDigest,
  searchDigest,
  blake2b,
  builtinAlgorithms,
  checkedParameters,
  adler32,
  crc16Xmodem,
  crc24,
  crc32,
  crc32Bzip2,
  crc32Iscsi,
  crc32IsoHdlc,
  crc64,
  create,
  digestMatches,
  digestPrefix,
  evpBytesToKey,
  has,
  hash160,
  sha256d,
  hashCategories,
  hkdf,
  hkdfExpand,
  hkdfExtract,
  hmac,
  keccak256,
  keccakF1600,
  md5,
  prefixMatches,
  normalizeError,
  oneRoundOptions,
  pbkdf2,
  register,
  resolveAlgorithm,
  ripemd160,
  scrypt,
  sha1,
  sha224,
  sha256,
  sha256Bits,
  sha256Midstate,
  sha3_256,
  sha3_512,
  shake128,
  shake256,
  sha384,
  sha512,
  version,
  xxhash,
  type HashOptions,
  type HavalOptions,
  type Sha256Options,
  type Derivation,
  type Argon2Options,
  type BcryptOptions,
  type EvpBytesToKeyOptions,
  type HkdfOptions,
  type Pbkdf2Options,
  type ScryptOptions,
  type XxhashOptions,
} from "../src/index.ts";
import * as root from "../src/index.ts";
import { CHECKSUM_REFERENCES, ONES_REFERENCES, checksumInput } from "./fixtures/checksums.ts";
import { SHA256_BIT_VECTORS } from "./fixtures/sha256-bits.ts";
import buildConfig from "../build.config.ts";
import pkg from "../package.json" with { type: "json" };

/** Algorithms Node's OpenSSL computes too, under its own name. */
const OPENSSL_NAMES = {
  sha256: "sha256",
  sha384: "sha384",
  sha512: "sha512",
  sha224: "sha224",
  "sha512-224": "sha512-224",
  "sha512-256": "sha512-256",
  "sha3-256": "sha3-256",
  "sha3-512": "sha3-512",
  keccak256: "keccak-256",
  blake2b: "blake2b512",
  blake2s: "blake2s256",
  ripemd160: "ripemd160",
  md5: "md5",
  sha1: "sha1",
} as const;

const SAMPLES = ["", "abc", "hello world", "zażółć gęślą jaźń 🦊"];

/** What a byte function adds when it gets text instead of bytes. */
const TEXT_HINT = ". Use TextEncoder, or create(name).hash(text)";

describe("@agntn/hashes", () => {
  it("exports the package version", () => {
    expect(version).toBe(pkg.version);
  });
});

describe("registry", () => {
  it("seeds every built-in in listing order", () => {
    expect(algorithms().slice(0, builtinAlgorithms.length)).toEqual([...builtinAlgorithms]);
  });

  it("keeps the builtins list, the names list and the algorithm files in step", () => {
    const files = readdirSync(new URL("../src/algorithms/", import.meta.url))
      .filter((file) => file !== "index.ts")
      .map((file) => file.replace(/\.ts$/, ""))
      .toSorted();

    expect(builtins.map((HashClass) => HashClass.key)).toEqual([...builtinAlgorithms]);
    expect([...builtinAlgorithms].toSorted()).toEqual(files);
  });

  it("names every algorithm the way its info does", () => {
    for (const name of builtinAlgorithms) {
      const algorithm = create(name);
      expect(algorithm.name()).toBe(name);
      expect(algorithm.info().name).toBe(name);
      expect(hashCategories).toContain(algorithm.info().category);
    }
  });

  it("files each algorithm under its lineage, apart from what it is fit for", () => {
    const family = (name: string): string => create(name).info().family;
    const sha = builtinAlgorithms.filter((name) => family(name) === "SHA");

    expect(sha).toEqual([
      "sha256",
      "sha384",
      "sha512",
      "sha224",
      "sha512-224",
      "sha512-256",
      "sha512-half",
      "sha3-256",
      "sha3-512",
      "shake128",
      "shake256",
      "sha256d",
      "sha1",
      "sha0",
    ]);
    expect(new Set(sha.map((name) => create(name).info().category))).toEqual(
      new Set(["cryptographic", "legacy"]),
    );
    expect(family("keccak256")).toBe("Keccak");
    expect(family("hash160")).toBe("RIPEMD");
    expect(builtinAlgorithms.filter((name) => family(name) === "BLAKE")).toHaveLength(6);
  });

  it("keeps an algorithm in its family whatever case it spells the family in", () => {
    class LowerSha1 extends Sha1 {
      override info(): AlgorithmInfo {
        return { ...super.info(), family: "sha" };
      }
    }
    register(LowerSha1);
    try {
      expect(algorithmInfos({ family: "SHA" }).map((info) => info.name)).toContain("sha1");
      expect(algorithmInfos({ family: "Sha" }).map((info) => info.name)).toContain("sha256");
    } finally {
      register(Sha1);
    }
  });

  it("answers has() for registered names only", () => {
    expect(has("sha256")).toBe(true);
    expect(has("nonexistent")).toBe(false);
    expect(has("toString")).toBe(false);
  });

  it("credits WireGuard to BLAKE2s, the variant it hashes with", () => {
    const credited = builtinAlgorithms.filter((name) =>
      create(name).info().description.includes("WireGuard"),
    );
    expect(credited).toEqual(["blake2s"]);
  });

  it("registers a class from outside the package", () => {
    class Sha3_384 extends FixedHash {
      static readonly key = "sha3-384";
      protected readonly about = {
        label: "SHA3-384",
        description: "SHA-3 family 384-bit hash",
        family: "SHA",
        category: "cryptographic",
        digestLength: 48,
      } as const;

      protected digest(bytes: Uint8Array): Uint8Array {
        return createHash("sha3-384").update(bytes).digest();
      }
    }
    register(Sha3_384);

    expect(has("sha3-384")).toBe(true);
    expect(algorithms().at(-1)).toBe("sha3-384");
    const sha3_384 = resolveAlgorithm("SHA3_384");
    expect(sha3_384).toBeInstanceOf(Sha3_384);
    expect(sha3_384.name()).toBe("sha3-384");
    expect(sha3_384.info()).toMatchObject({ name: "sha3-384", hmac: false, digestLength: 48 });
    /** FIPS 202, the "abc" example. */
    expect(sha3_384.hash("abc").digest).toBe(
      "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
    );
  });

  it("registers a KDF from outside the package", () => {
    interface WpaPskOptions extends HashOptions {
      ssid?: string;
    }
    /* The WPA2 pre-shared key: PBKDF2-HMAC-SHA1 with the network name as salt. */
    class WpaPsk extends Kdf<WpaPskOptions> {
      static readonly key = "wpa-psk";
      protected readonly about = {
        label: "WPA-PSK",
        description: "WPA2 pre-shared key from a passphrase and the network name",
        family: "PBKDF",
        category: "password",
        digestLength: 32,
      } as const;
      protected override readonly options = [
        { name: "ssid", type: "string", required: true, description: "Network name" },
      ] as const;

      protected derive(passphrase: Uint8Array, options?: Readonly<WpaPskOptions>): Derivation {
        if (options?.ssid === undefined) throw new MissingOptionError("ssid");
        const salt = new TextEncoder().encode(options.ssid);
        return {
          digest: pbkdf2(() => new Sha1Hasher(), passphrase, {
            salt,
            iterations: 4096,
            keyLength: 32,
          }),
          reported: { ssid: options.ssid },
        };
      }
    }
    register(WpaPsk);
    const wpa = new WpaPsk();
    /* IEEE 802.11i's PSK vector: "password" on a network called "IEEE". */
    const psk = pbkdf2Sync("password", "IEEE", 4096, 32, "sha1").toString("hex");

    expect(psk).toBe("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
    expect(create("wpa-psk")).toBeInstanceOf(WpaPsk);
    expect(wpa.hash("password", { ssid: "IEEE" })).toEqual({
      digest: psk,
      algorithm: "wpa-psk",
      operation: "hash",
      encoding: "hex",
      digestLength: 32,
      options: { encoding: "hex", ssid: "IEEE" },
    });
    const list = wpa.hash(["password", "password"], { ssid: "IEEE", encoding: "base64" });
    const base64 = Buffer.from(psk, "hex").toString("base64");
    expect(list.map((result) => result.digest)).toEqual([base64, base64]);
    expect(wpa.info()).toMatchObject({ name: "wpa-psk", hmac: false, digestLength: 32 });
    expect(wpa.info().options.map((option) => option.name)).toEqual(["encoding", "ssid"]);
    expect(() => wpa.hash("password")).toThrow(MissingOptionError);
    expect(() => wpa.hash("password", { ssid: "IEEE", key: "k" })).toThrow(
      new HashError("[wpa-psk] wpa-psk has no HMAC mode"),
    );
    expect(() => wpa.hash("password", { ssid: "IEEE", rounds: 2 })).toThrow(
      "Invalid option rounds=2: wpa-psk sets its cost with its own parameters",
    );
  });

  it("builds every built-in KDF on Kdf", () => {
    expect(builtinAlgorithms.filter((name) => create(name) instanceof Kdf)).toEqual([
      "scrypt",
      "pbkdf2",
      "hkdf",
      "evp-bytestokey",
      "argon2id",
      "argon2i",
      "argon2d",
      "bcrypt",
    ]);
  });

  it("creates one cached instance per key, and a new one after register", () => {
    const first = create("md5");
    expect(create("md5")).toBe(first);
    expect(first).toBeInstanceOf(Hash);

    class Md5Again extends Md5 {}
    register(Md5Again);
    expect(create("md5")).toBeInstanceOf(Md5Again);
    expect(create("md5").hash("hello").digest).toBe("5d41402abc4b2a76b9719d911017c592");
    register(Md5);
  });

  it("resolves typed names: case, spaces and underscores", () => {
    expect(resolveAlgorithm("SHA256").name()).toBe("sha256");
    expect(resolveAlgorithm(" sha3_256 ").name()).toBe("sha3-256");
    expect(resolveAlgorithm("SHA3 512").name()).toBe("sha3-512");
  });

  it("resolves a key or label without its punctuation", () => {
    expect(resolveAlgorithm("SHA-256").name()).toBe("sha256");
    expect(resolveAlgorithm("ripemd-160").name()).toBe("ripemd160");
    expect(resolveAlgorithm("SHA-512/256").name()).toBe("sha512-256");
    expect(resolveAlgorithm("crc16xmodem").name()).toBe("crc16-xmodem");
    for (const name of algorithms()) {
      expect(resolveAlgorithm(create(name).info().label).name()).toBe(name);
    }
    expect(() => resolveAlgorithm("--")).toThrow(UnknownAlgorithmError);
    expect(() => resolveAlgorithm("CRC-32/BZIP2")).toThrow(UnknownAlgorithmError);
    expect(() => resolveAlgorithm("XXH-32")).toThrow(UnknownAlgorithmError);
  });

  it("refuses a spelling two algorithms share", () => {
    class Md4AsMd5 extends FixedHash {
      static readonly key = "md4";
      protected readonly about = {
        label: "MD5",
        description: "MD4 under MD5's label",
        family: "MD",
        category: "legacy",
        digestLength: 16,
      } as const;

      protected digest(bytes: Uint8Array): Uint8Array {
        return createHash("md5").update(bytes).digest();
      }
    }
    register(Md4AsMd5);
    try {
      expect(() => resolveAlgorithm("md-5")).toThrow(UnknownAlgorithmError);
      expect(resolveAlgorithm("md5").name()).toBe("md5");
    } finally {
      register(Md4);
    }
  });

  it("throws UnknownAlgorithmError with the registered names", () => {
    expect(() => resolveAlgorithm("nonexistent")).toThrow(UnknownAlgorithmError);
    expect(() => resolveAlgorithm("nonexistent")).toThrow(/Available: sha256, sha384/);
    expect(() => create("constructor")).toThrow(UnknownAlgorithmError);
    expect(() => resolveAlgorithm()).toThrow("Unknown algorithm: (none)");
  });

  it("names the SHA-3 lengths for sha3, never sha384", () => {
    expect(() => resolveAlgorithm("sha3")).toThrow(
      /^Unknown algorithm: sha3\. Did you mean sha3-256(?:, | or )sha3-512\b/,
    );
    expect(() => resolveAlgorithm("sha3")).not.toThrow(/sha384/);
  });

  it.each([
    ["Keccak", "Did you mean keccak256?"],
    ["blake2", "Did you mean blake2b, blake2b-256, blake2b-224 or blake2s?"],
    ["argon2", "Did you mean argon2id, argon2i or argon2d?"],
    ["CRC-32/BZIP2", "Did you mean crc32 with variant=bzip2?"],
    ["CRC-32/ISCSI", "Did you mean crc32 with variant=iscsi?"],
    ["crc32c", "Did you mean crc32 with variant=iscsi?"],
    ["CRC-32/Castagnoli", "Did you mean crc32 with variant=iscsi?"],
    ["CRC-64/XZ", "Did you mean crc64 with variant=xz?"],
    ["HAVAL/256", "Did you mean haval with bits=256?"],
  ])("names what %s points at instead of every key", (name, hint) => {
    expect(() => resolveAlgorithm(name)).toThrow(UnknownAlgorithmError);
    expect(() => resolveAlgorithm(name)).toThrow(`Unknown algorithm: ${name}. ${hint}`);
  });

  it("points crc32c only at a variant the registered crc32 declares", () => {
    class Crc32WithoutIscsi extends Crc32 {
      override info(): AlgorithmInfo {
        const info = super.info();
        const options = info.options.map((option) => ({ ...option, choices: ["iso-hdlc"] }));
        return { ...info, options };
      }
    }
    register(Crc32WithoutIscsi);
    try {
      expect(() => resolveAlgorithm("crc32c")).toThrow(/^Unknown algorithm: crc32c\. Available: /);
    } finally {
      register(Crc32);
    }
    expect(() => resolveAlgorithm("crc32c")).toThrow("Did you mean crc32 with variant=iscsi?");
  });

  it.each(["sha2", "sha5", "sha-257", "tiger2", "whirlpool-t", "sha3-224", "crc32/foo", "/bzip2"])(
    "suggests nothing for %s, which no key begins and no option spells",
    (name) => {
      expect(() => resolveAlgorithm(name)).toThrow(UnknownAlgorithmError);
      expect(() => resolveAlgorithm(name)).toThrow(/\. Available: sha256, sha384, /);
    },
  );
});

describe("digests", () => {
  it.each(Object.entries(OPENSSL_NAMES))("%s matches OpenSSL", (name, openssl) => {
    for (const sample of SAMPLES) {
      const result = create(name).hash(sample);
      expect(result.digest).toBe(createHash(openssl).update(sample).digest("hex"));
      expect(result.digestLength).toBe(create(name).info().digestLength);
      expect(result).toMatchObject({ algorithm: name, operation: "hash", encoding: "hex" });
    }
  });

  it.each(Object.entries(OPENSSL_NAMES).filter(([name]) => create(name).info().hmac))(
    "HMAC-%s matches OpenSSL",
    (name, openssl) => {
      const result = create(name).hash("message", { key: "secret" });
      expect(result.digest).toBe(createHmac(openssl, "secret").update("message").digest("hex"));
      expect(result.operation).toBe("hmac");
    },
  );

  it.each(Object.entries(OPENSSL_NAMES))(
    "%s matches OpenSSL on every length through three blocks, whole and as HMAC",
    (name, openssl) => {
      const hash = create(name);
      for (let length = 0; length <= 3 * 136 + 1; length++) {
        const input = new Uint8Array(length).map((_, index) => (index * 7 + length) & 0xff);
        expect(hash.hash(input).digest).toBe(createHash(openssl).update(input).digest("hex"));
      }
      // A view at an odd offset: blocks are read through a DataView, never assumed aligned.
      const shifted = new Uint8Array(301).map((_, index) => index * 3).subarray(1);
      expect(hash.hash(shifted).digest).toBe(createHash(openssl).update(shifted).digest("hex"));
      const message = new Uint8Array(200).map((_, index) => index);
      // Keys around each block size: 64, 72 (sha3-512), 128 and 136 (sha3-256, keccak256).
      for (const length of [0, 1, 63, 64, 65, 71, 72, 73, 127, 128, 129, 135, 136, 137, 300]) {
        const key = new Uint8Array(length).map((_, index) => index * 13);
        expect(hash.hash(message, { key }).digest).toBe(
          createHmac(openssl, key).update(message).digest("hex"),
        );
      }
    },
  );

  it("takes an empty HMAC key as a key, not as no key", () => {
    expect(create("sha256").hash("message", { key: "" }).digest).toBe(
      createHmac("sha256", "").update("message").digest("hex"),
    );
  });

  it("refuses HMAC where the algorithm has none, instead of ignoring the key", () => {
    const without = builtinAlgorithms.filter((name) => !create(name).info().hmac);
    expect(without).toEqual([
      "sha512-half",
      "shake128",
      "shake256",
      "blake2b-256",
      "blake2b-224",
      "blake3",
      "blake256",
      "hash160",
      "sha256d",
      "ntlm",
      "crc32",
      "crc64",
      "crc24",
      "crc16-xmodem",
      "adler32",
      "xxhash",
      "fnv1a",
      "murmur",
      "scrypt",
      "pbkdf2",
      "hkdf",
      "evp-bytestokey",
      "argon2id",
      "argon2i",
      "argon2d",
      "bcrypt",
    ]);
    for (const name of without) {
      expect(() => create(name).hash("message", { key: "secret" })).toThrow(HashError);
    }
  });

  it.each([
    [0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"],
    [1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"],
    [63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"],
    [64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"],
    [65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"],
    [127, "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d"],
    [128, "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef"],
    [129, "683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12"],
    [1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"],
    [1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"],
    [1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"],
    [2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"],
    [2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"],
    [3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"],
    [3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"],
    [4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"],
    [4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"],
    [5121, "628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff"],
    [6144, "3e2e5b74e048f3add6d21faab3f83aa44d3b2278afb83b80b3c35164ebeca205"],
    [7169, "a003fc7a51754a9b3c7fae0367ab3d782dccf28855a03d435f8cfe74605e7817"],
    [8192, "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"],
    [8193, "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b"],
    [16384, "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4"],
    [31744, "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47"],
    [102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"],
  ] as const)(
    "matches the reference BLAKE3 on the official vector lengths (%i bytes of i %% 251)",
    (length, expected) => {
      const input = new Uint8Array(length).map((_, index) => index % 251);
      expect(create("blake3").hash(input).digest).toBe(expected);
    },
  );

  it("matches the published BLAKE3 vectors", () => {
    expect(create("blake3").hash("").digest).toBe(
      "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    );
    expect(create("blake3").hash("abc").digest).toBe(
      "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    );
  });

  it("matches the published CRC-32 check value", () => {
    expect(create("crc32").hash("123456789").digest).toBe("cbf43926");
    expect(create("crc32").hash("").digest).toBe("00000000");
  });

  it("matches zlib for CRC-32, eight bytes at a time and the tail", () => {
    for (const sample of SAMPLES) {
      expect(create("crc32").hash(sample).digest).toBe(
        zlibCrc32(sample).toString(16).padStart(8, "0"),
      );
    }
    for (let length = 0; length <= 40; length++) {
      const input = new Uint8Array(length).map((_, index) => (index * 37 + length) & 0xff);
      expect(create("crc32").hash(input).digest).toBe(
        zlibCrc32(input).toString(16).padStart(8, "0"),
      );
      expect(Buffer.from(crc32IsoHdlc(input)).readUInt32BE()).toBe(zlibCrc32(input));
    }
  });

  it("matches the published XXH64 vectors, with a seed", () => {
    expect(create("xxhash").hash("").digest).toBe("ef46db3751d8e999");
    expect(create("xxhash").hash("abc").digest).toBe("44bc2cf5ad770999");
    const long = "Nobody inspects the spammish repetition";
    expect(create("xxhash").hash(long).digest).toBe("fbcea83c8a378bf1");
    const seeded = create("xxhash").hash("abc", { seed: 1 } as XxhashOptions);
    expect(seeded.digest).not.toBe("44bc2cf5ad770999");
    expect(seeded.options).toMatchObject({ seed: 1 });
    expect(() => create("xxhash").hash("abc", { seed: -1 } as XxhashOptions)).toThrow(
      InvalidOptionError,
    );
  });

  it("matches the reference XXH64 on every tail and stripe up to 100 bytes", () => {
    /** SHA-256 of the 303 digests the reference xxhash-wasm 1.1.0 gives for these inputs. */
    const reference = "a6f10f37e9ac5e3ec29e2987daddb3feb430b9afec342fa1dda286a4f94fd17d";
    const digests = createHash("sha256");
    for (const seed of [0, 4294967297, "18446744073709551615"]) {
      for (let length = 0; length <= 100; length++) {
        const input = new Uint8Array(length).map((_, index) => (index * 37 + length) & 0xff);
        digests.update(create("xxhash").hash(input, { seed } as XxhashOptions).digest);
      }
    }
    expect(digests.digest("hex")).toBe(reference);
  });

  it("matches the published check values of the compression checksums", () => {
    expect(create("crc32").hash("123456789", { variant: "bzip2" } as HashOptions).digest).toBe(
      "fc891918",
    );
    expect(create("crc32").hash("123456789", { variant: "iscsi" } as HashOptions).digest).toBe(
      "e3069283",
    );
    expect(create("crc64").hash("123456789").digest).toBe("995dc9bbdf1939fa");
    expect(create("crc24").hash("123456789").digest).toBe("21cf02");
    expect(create("crc24").hash("123456789", { encoding: "base64" }).digest).toBe("Ic8C");
    expect(create("adler32").hash("Wikipedia").digest).toBe("11e60398");
    expect(create("xxhash").hash("", { bits: 32 } as XxhashOptions).digest).toBe("02cc5d05");
    expect(create("xxhash").hash("abc", { bits: 32 } as XxhashOptions).digest).toBe("32d153ff");
  });

  it.each(CHECKSUM_REFERENCES)(
    "matches zlib, crccheck, xxhash, GnuPG and binascii on %i bytes",
    (length, ...digests) => {
      const [adler, bzip2, xz, xxh32Digest, xxh32Seeded, xxh64Digest, openpgp, xmodem, iscsi] =
        digests;
      const input = checksumInput(length);
      const xxh32 = (seed?: number) => ({ bits: 32, seed }) as XxhashOptions;
      expect(create("adler32").hash(input).digest).toBe(adler);
      expect(create("crc32").hash(input, { variant: "bzip2" } as HashOptions).digest).toBe(bzip2);
      expect(Buffer.from(crc32Bzip2(input)).toString("hex")).toBe(bzip2);
      expect(create("crc64").hash(input).digest).toBe(xz);
      expect(create("xxhash").hash(input, xxh32()).digest).toBe(xxh32Digest);
      expect(create("xxhash").hash(input, xxh32(0xdeadbeef)).digest).toBe(xxh32Seeded);
      expect(create("xxhash").hash(input).digest).toBe(xxh64Digest);
      expect(create("crc24").hash(input).digest).toBe(openpgp);
      expect(create("crc16-xmodem").hash(input).digest).toBe(xmodem);
      expect(create("crc32").hash(input, { variant: "iscsi" } as HashOptions).digest).toBe(iscsi);
      expect(Buffer.from(crc32Iscsi(input)).toString("hex")).toBe(iscsi);
    },
  );

  it.each(ONES_REFERENCES)(
    "matches zlib, crccheck, GnuPG and binascii on %i bytes of 0xff",
    (length, ...digests) => {
      const input = new Uint8Array(length).fill(0xff);
      const checksums = [
        adler32(input),
        crc32(input, "bzip2"),
        crc64(input),
        crc24(input),
        crc16Xmodem(input),
        crc32Iscsi(input),
      ];
      expect(checksums.map((digest) => digest.toHex())).toEqual(digests);
    },
  );

  it("takes a variant or a width only from the family's choices", () => {
    const xxhash32 = (seed: unknown) => ({ bits: 32, seed }) as XxhashOptions;
    expect(create("xxhash").hash("abc", xxhash32("4294967295")).options).toMatchObject({
      bits: 32,
      seed: "4294967295",
    });
    expect(create("crc32").hash("abc").options).not.toHaveProperty("variant");
    for (const seed of [-1, 2 ** 32, 1.5, "0x10"]) {
      expect(() => create("xxhash").hash("abc", xxhash32(seed))).toThrow(InvalidOptionError);
    }
    expect(() => create("xxhash").hash("abc", { bits: 48 } as unknown as XxhashOptions)).toThrow(
      InvalidOptionError,
    );
    expect(() => create("crc32").hash("abc", { variant: "jamcrc" } as HashOptions)).toThrow(
      InvalidOptionError,
    );
    expect(() => crc24(new Uint8Array(1), "ble" as unknown as "openpgp")).toThrow(
      InvalidOptionError,
    );
    expect(() => xxhash(new Uint8Array(1), 32, 2 ** 32)).toThrow(InvalidOptionError);
    expect(() => xxhash(new Uint8Array(1), 64, -1n)).toThrow(InvalidOptionError);
    expect(xxhash(new Uint8Array(0), 64, 0xffffffffffffffffn)).toHaveLength(8);
    expect(xxhash(new Uint8Array(0), 32)).toHaveLength(4);
  });

  it("matches the published FNV-1a 64 vectors", () => {
    expect(create("fnv1a").hash("").digest).toBe("cbf29ce484222325");
    expect(create("fnv1a").hash("a").digest).toBe("af63dc4c8601ec8c");
    expect(create("fnv1a").hash("foobar").digest).toBe("85944171f73967e8");
  });

  it("hashes bytes as they are", () => {
    const bytes = new Uint8Array([0, 255, 1, 128]);
    expect(create("sha256").hash(bytes).digest).toBe(
      createHash("sha256").update(bytes).digest("hex"),
    );
  });

  it("encodes as hex, base64, unpadded base64url and raw bytes", () => {
    const raw = createHash("sha256").update("test").digest();
    const sha256 = create("sha256");

    expect(sha256.hash("test", { encoding: "base64" }).digest).toBe(raw.toString("base64"));
    expect(sha256.hash("test", { encoding: "base64url" }).digest).toBe(raw.toString("base64url"));
    expect(sha256.hash("test", { encoding: "base64url" }).digest).not.toMatch(/[=+/]/);
    expect(sha256.hash("test", { encoding: "binary" }).digest).toEqual(new Uint8Array(raw));
    expect(create("crc32").hash("test", { encoding: "binary" }).digest).toEqual(
      new Uint8Array(Buffer.from(zlibCrc32("test").toString(16).padStart(8, "0"), "hex")),
    );
  });

  it("refuses an encoding it doesn't write instead of answering in base64", () => {
    const loose = (value: object) => value as HashOptions;
    const calls = [
      ["sha256", {}],
      ["sha256", { key: "k" }],
      ["crc32", {}],
      ["scrypt", { N: 16 }],
      ["bcrypt", { cost: 4 }],
    ] as const;
    for (const encoding of ["HEX", "hex ", "utf8", "base32", "", 16, null]) {
      for (const [name, options] of calls) {
        expect(() => create(name).hash("abc", loose({ ...options, encoding })), name).toThrow(
          InvalidOptionError,
        );
      }
    }
    expect(create("sha256").hash("abc", loose({ encoding: undefined })).encoding).toBe("hex");
    expect(() => create("sha256").hash(["a", "b"], loose({ encoding: "HEX" }))).toThrow(
      "Invalid option encoding=HEX: use one of hex, base64, base64url, binary",
    );
    /* PBKDF2 would refuse zero iterations too, so this error says the encoding went first. */
    expect(() => create("pbkdf2").hash("abc", loose({ encoding: "HEX", iterations: 0 }))).toThrow(
      "Invalid option encoding=HEX",
    );
  });
});

describe("hashes chains use", () => {
  it("hash160 gives the Bitcoin key hash of the generator point", () => {
    // Compressed public key of private key 1; its P2PKH address is 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH.
    const key = Buffer.from(
      "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
      "hex",
    );
    expect(create("hash160").hash(key).digest).toBe("751e76e8199196d454941c45d1b3a323f1433bd6");
  });

  it("sha256d gives the genesis block hash, byte-reversed as explorers print it", () => {
    const header = Buffer.from(
      "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
      "hex",
    );
    const digest = create("sha256d").hash(header, { encoding: "binary" }).digest as Uint8Array;
    expect(Buffer.from(digest).reverse().toString("hex")).toBe(
      "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    );
  });

  it("keccak256 matches the published vectors and differs from sha3-256", () => {
    expect(create("keccak256").hash("").digest).toBe(
      "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    );
    expect(create("keccak256").hash("abc").digest).toBe(
      "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    );
    expect(create("keccak256").hash("abc").digest).not.toBe(create("sha3-256").hash("abc").digest);
  });

  it("sha0 matches the FIPS 180 vectors and differs from sha1", () => {
    // FIPS 180 (1993), appendices A, B and C; OpenSSL and hashlib no longer ship SHA-0.
    expect(create("sha0").hash("abc").digest).toBe("0164b8a914cd2a5e74c4f7ff082c4d97f1edf880");
    expect(
      create("sha0").hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").digest,
    ).toBe("d2516ee1acfa5baf33dfc1c471e438449ef134c8");
    expect(create("sha0").hash("a".repeat(1_000_000)).digest).toBe(
      "3232affa48628a26653b5aaa44541fd90d690603",
    );
    expect(create("sha0").hash("").digest).toBe("f96cea198ad1dd5617ac084a3d92c6107708c0ef");
    expect(create("sha0").hash("abc").digest).not.toBe(create("sha1").hash("abc").digest);
  });

  it("md4 matches the RFC 1320 vectors", () => {
    for (const [input, digest] of [
      ["", "31d6cfe0d16ae931b73c59d7e0c089c0"],
      ["a", "bde52cb31de33e46245e05fbdbd6fb24"],
      ["abc", "a448017aaf21d8525fc10ae87aa6729d"],
      ["message digest", "d9130a8164549fe818874806e1c7014b"],
      ["abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"],
      [
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "043f8582f241db351ce627e153e7f0e4",
      ],
      ["1234567890".repeat(8), "e33b4ddc9c38f2199c3e7b164fcc0536"],
    ]) {
      expect(create("md4").hash(input!).digest).toBe(digest);
    }
  });

  it("md2 matches the RFC 1319 vectors", () => {
    for (const [input, digest] of [
      ["", "8350e5a3e24c153df2275c9f80692773"],
      ["a", "32ec01ec4a6dac72c0ab96fb34c0b5d1"],
      ["abc", "da853b0d3f88d99b30283a69e6ded6bb"],
      ["message digest", "ab4f496bfb2a530b219ff33031fe06b0"],
      ["abcdefghijklmnopqrstuvwxyz", "4e8ddff3650292ab5a4108c3aa47940b"],
      [
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "da33def2a42df13975352846c30338cd",
      ],
      ["1234567890".repeat(8), "d5976f79d83d3a0dc9806c3c66f3efd8"],
    ]) {
      expect(create("md2").hash(input!).digest).toBe(digest);
    }
  });

  it("md2 and its HMAC match pycryptodome at every length up to 299, fed whole or in pieces", () => {
    /* Every expected value is what pycryptodome 3.24.1 gives for the same bytes and keys. */
    const digests: Uint8Array[] = [];
    const tags: Uint8Array[] = [];
    for (let length = 0; length < 300; length++) {
      const data = Uint8Array.from({ length }, (_, i) => (i * 31 + length) & 0xff);
      const key = Uint8Array.from({ length: length % 40 }, (_, i) => (i * 17 + 3) & 0xff);
      const step = 1 + (length % 23);
      const pieces = new Md2Hasher();
      for (let offset = 0; offset < length; offset += step) {
        pieces.update(data.subarray(offset, offset + step));
      }
      const digest = create("md2").hash(data, { encoding: "binary" }).digest as Uint8Array;
      expect(pieces.digest()).toEqual(digest);
      digests.push(digest);
      tags.push(create("md2").hash(data, { key, encoding: "binary" }).digest as Uint8Array);
    }
    expect(createHash("sha256").update(Buffer.concat(digests)).digest("hex")).toBe(
      "44d5360090e64d9c1ba2905f2a44540f5f7ecdd93ccc8905f05c73e4802e9477",
    );
    expect(createHash("sha256").update(Buffer.concat(tags)).digest("hex")).toBe(
      "b3a89ce395e61f94073b1fdca5f6d72c00755879ac7c93a5b6924d0a79b9ae85",
    );
    expect(create("md2").hash("what do ya want for nothing?", { key: "Jefe" }).digest).toBe(
      "292f9d34f9e311846de86c495d7adfa2",
    );
    expect(create("md2").hash("a".repeat(1_000_000)).digest).toBe(
      "8c0a09ff1216ecaf95c8130953c62efd",
    );
  });

  it("haval matches Barreto's vectors in every pass count and length", () => {
    /* The vectors MrHash's haval.cpp lists, Barreto's public domain code by way of libmhash. */
    const vectors: Record<string, readonly string[]> = {
      abc: [
        "9e40ed883fb63e985d299b40cda2b8f2",
        "b21e876c4d391e2a897661149d83576b5530a089",
        "a7b14c9ef3092319b0e75e3b20b957d180bf20745629e8de",
        "5bc955220ba2346a948d2848eca37bdd5eca6ecca7b594bd32923fab",
        "8699f1e3384d05b2a84b032693e2b6f46df85a13a50d93808d6874bb8fb9e86c",
        "6f2132867c9648419adcd5013e532fa2",
        "77aca22f5b12cc09010afc9c0797308638b1cb9b",
        "7e29881ed05c915903dd5e24a8e81cde5d910142ae66207c",
        "124c43d2ba4884599d013e8c872bfea4c88b0b6bf6303974cbe04e68",
        "8f409f1bb6b30c5016fdce55f652642261575bedca0b9533f32f5455459142b5",
        "d054232fe874d9c6c6dc8e6a853519ea",
        "ae646b04845e3351f00c5161d138940e1fa0c11c",
        "d12091104555b00119a8d07808a3380bf9e60018915b9025",
        "8081027a500147c512e5f1055986674d746d92af4841abeb89da64ad",
        "976cd6254c337969e5913b158392a2921af16fca51f5601d486e0a9de01156e7",
      ],
      abcdefghijklmnopqrstuvwxyz: [
        "dc502247fb3eb8376109eda32d361d82",
        "eba9fa6050f24c07c29d1834a60900ea4e32e61b",
        "a25e1456e6863e7d7c74017bb3e098e086ad4be0580d7056",
        "06ae38ebc43db58bd6b1d477c7b4e01b85a1e7b19b0bd088e33b58d1",
        "72fad4bde1da8c8332fb60561a780e7f504f21547b98686824fc33fc796afa76",
        "b2a73b99775ffb17cd8781b85ec66221",
        "1c7884af86d11ac120fe5df75cee792d2dfa48ef",
        "2e2e581d725e799fda1948c75e85a28cfe1cf0c6324a1ada",
        "a0ac696cdb2030fa67f6cc1d14613b1962a7b69b4378a9a1b9738796",
        "124f6eb645dc407637f8f719cc31250089c89903bf1db8fac21ea4614df4e99a",
        "0efff71d7d14344cba1f4b25f924a693",
        "917836a9d27eed42d406f6002e7d11a0f87c404c",
        "85f1f1c0eca04330cf2de5c8c83cf85a611b696f793284de",
        "1b360acff7806502b5d40c71d237cc0c40343d2000ae2f65cf487c94",
        "c9c7d8afa159fd9e965cb83ff5ee6f58aeda352c0eff005548153a61551c38ee",
      ],
      "haval test vector": [
        "3a32babe845b476841d09615c049ed54",
        "dc597ba0b31181eaecd07d16a7bacb938b4535fe",
        "d303fab309a48f588129e30d944aaffb47e4312828f90a45",
        "db787e0434dbc763752b38d0119b96aa6d3b171df7b415909ed2d132",
        "6760b03b9dab7f46af14b385b563c4e8eddc1d102278f1296d76523ac444c4ba",
        "cabe71b3a20822ae457d4391d483de76",
        "9b4f0fada7d58eb548f2a789cca6c8de42c2a047",
        "1d2fa58831c4f7e219133db04debf518e1029b757a0a8958",
        "01566e57d13c43bef667dcaa909b1a021feaca43a6d855c0ce754133",
        "6c4a6cf0bd92a99ed509b746b01fc6ec34503f83bd2ecd6f09b73c01029e8478",
        "aa673b41bc54d467969a41c0c06e9bee",
        "7857f533520bab5689ed95c8019f0b84a5a8053b",
        "459a0399abac23ceb4d6a89e7eb312a69eca335fa180a504",
        "5ad21f9ac2bbd8c906312de06d554f10d1f058fe6d1ef397facb0b69",
        "cde2484665a560f21ead246eff408828fec111381d92eddcfb502b36969fea25",
      ],
    };
    for (const [input, digests] of Object.entries(vectors)) {
      const found = HAVAL_PASSES.flatMap((passes) =>
        HAVAL_BITS.map(
          (bits) => create("haval").hash(input, { passes, bits } as HashOptions).digest,
        ),
      );
      expect(found).toEqual(digests);
    }
  });

  it("haval and its HMAC match PHP's hash() at every length up to 299, fed whole or in pieces", () => {
    /* Every expected value is what PHP 8.5.11's hash() and hash_hmac() give for the same bytes and keys. */
    const variants = HAVAL_PASSES.flatMap((passes) => HAVAL_BITS.map((bits) => ({ passes, bits })));
    const digests: Uint8Array[] = [];
    const tags: Uint8Array[] = [];
    for (const { passes, bits } of variants) {
      for (let length = 0; length < 300; length++) {
        const data = Uint8Array.from({ length }, (_, i) => (i * 31 + length) & 0xff);
        const key = Uint8Array.from({ length: length % 40 }, (_, i) => (i * 17 + 3) & 0xff);
        const step = 1 + (length % 23);
        const pieces = new HavalHasher(passes, bits);
        for (let offset = 0; offset < length; offset += step) {
          pieces.update(data.subarray(offset, offset + step));
        }
        const options = { passes, bits, encoding: "binary" } as HashOptions;
        const digest = create("haval").hash(data, options).digest as Uint8Array;
        expect(pieces.digest()).toEqual(digest);
        digests.push(digest);
        tags.push(create("haval").hash(data, { ...options, key }).digest as Uint8Array);
      }
    }
    expect(createHash("sha256").update(Buffer.concat(digests)).digest("hex")).toBe(
      "316dca8a92f48aee41b193f45923d742f27de517c99ec8452c3f280b5c6e7e39",
    );
    expect(createHash("sha256").update(Buffer.concat(tags)).digest("hex")).toBe(
      "a008ced57a96c6525bc4f0ea6ef567d090d692b29cc9bc31604c56bbc49e4f48",
    );
    const jefe = "what do ya want for nothing?";
    expect(create("haval").hash(jefe, { key: "Jefe" }).digest).toBe(
      "a243045973c49c89e88da55757fe4d27",
    );
    expect(
      create("haval").hash(jefe, { key: "Jefe", passes: 5, bits: 256 } as HashOptions).digest,
    ).toBe("47031a21970c8a80ce3eccd850bc921471904a4c9ef1e12a4eef0df27c76267f");
    const million = "a".repeat(1_000_000);
    expect(create("haval").hash(million).digest).toBe("8beaa7dd5bb591c8009e429d79041813");
    expect(create("haval").hash(million, { passes: 5, bits: 256 } as HashOptions).digest).toBe(
      "3f2be6dd53dc7944290e8939192bcccc8077c99b622e0c20355942dd6a4ec009",
    );
  });

  it("haval names its variant with every digest and refuses one it doesn't define", () => {
    expect(create("haval").hash("abc").options).toEqual({ encoding: "hex", passes: 3, bits: 128 });
    const options: HavalOptions = { key: "k", bits: 256 };
    expect(create("haval").hash("abc", options as HashOptions).options).toEqual({
      encoding: "hex",
      passes: 3,
      bits: 256,
      hmac: true,
    });
    expect(() => create("haval").hash("abc", { key: "k", chain: "hex" })).toThrow(
      "Invalid option chain=hex: HMAC runs one round",
    );
    expect(() => create("haval").hash("abc", { passes: 6 } as HashOptions)).toThrow(
      "Invalid option passes=6: use one of 3, 4, 5",
    );
    expect(() => new HavalHasher(3, 100 as HavalBits)).toThrow(
      "Invalid option bits=100: use one of 128, 160, 192, 224, 256",
    );
  });

  it("shake128 and shake256 squeeze OpenSSL's default length, or the one asked for", () => {
    for (const [name, defaultLength] of [
      ["shake128", 32],
      ["shake256", 64],
    ] as const) {
      for (const sample of SAMPLES) {
        expect(create(name).hash(sample)).toEqual({
          digest: createHash(name, { outputLength: defaultLength }).update(sample).digest("hex"),
          algorithm: name,
          operation: "hash",
          encoding: "hex",
          digestLength: defaultLength,
          options: { encoding: "hex" },
        });
        for (const outputLength of [0, 1, 16, 114, 200]) {
          const result = create(name).hash(sample, { outputLength } as HashOptions);
          expect(result.digest).toBe(
            createHash(name, { outputLength }).update(sample).digest("hex"),
          );
          expect(result.options).toEqual({ encoding: "hex", outputLength });
        }
      }
      expect(create(name).info().digestLength).toBe(defaultLength);
    }
  });

  it("shake128 and shake256 hash each round at the asked length and refuse a length that isn't one", () => {
    const once = createHash("shake256", { outputLength: 20 }).update("abc").digest();
    const twice = createHash("shake256", { outputLength: 20 }).update(once).digest("hex");
    expect(
      create("shake256").hash("abc", { outputLength: 20, rounds: 2 } as HashOptions),
    ).toMatchObject({
      digest: twice,
      options: { encoding: "hex", outputLength: 20, rounds: 2, chain: "bytes" },
    });
    expect(() => create("shake128").hash("abc", { outputLength: -1 } as HashOptions)).toThrow(
      "Invalid option outputLength=-1: must be a whole number from 0",
    );
    expect(() => create("shake256").hash("abc", { outputLength: null } as never)).toThrow(
      "Invalid option outputLength=null: must be a whole number from 0",
    );
    expect(() => create("shake128").hash("abc", { key: "k" })).toThrow(HashError);
  });

  it("tiger matches the authors' NESSIE vectors", () => {
    /* Set 1 of test-vectors-nessie-format.dat from Biham's Tiger page. */
    const vectors: Record<string, string> = {
      "": "3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3",
      a: "77befbef2e7ef8ab2ec8f93bf587a7fc613e247f5f247809",
      abc: "2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93",
      "message digest": "d981f8cb78201a950dcf3048751e441c517fca1aa55a29f6",
      abcdefghijklmnopqrstuvwxyz: "1714a472eee57d30040412bfcc55032a0b11602ff37beee9",
      abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq:
        "0f7bf9a19b9c58f2b7610df7e84f0ac3a71c631e7b53f78e",
      ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:
        "8dcea680a17583ee502ba38a3c368651890ffbccdc49a8cc",
      ["1234567890".repeat(8)]: "1c14795529fd9f207a958f84c52f11e887fa0cabdfd91bfd",
      ["a".repeat(1_000_000)]: "6db0e2729cbead93d715c6a7d36302e9b3cee0d2bc314b41",
    };
    for (const [input, digest] of Object.entries(vectors)) {
      expect(create("tiger").hash(input).digest).toBe(digest);
    }
  });

  it("tiger writes each word little-endian, the words testtiger prints", () => {
    /* Biham's testresults.html prints each 64-bit word as a number, most significant byte first. */
    const words = (input: string | Uint8Array): string[] => {
      const digest = create("tiger").hash(input, { encoding: "binary" }).digest as Uint8Array;
      const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
      return [0, 8, 16].map((offset) =>
        view.getBigUint64(offset, true).toString(16).padStart(16, "0"),
      );
    };
    expect(words("")).toEqual(["24f0130c63ac9332", "16166e76b1bb925f", "f373de2d49584e7a"]);
    expect(words("abc")).toEqual(["f258c1e88414ab2a", "527ab541ffc5b8bf", "935f7b951c132951"]);
    expect(words("Tiger")).toEqual(["9f00f599072300dd", "276abb38c8eb6dec", "37790c116f9d2bdf"]);
    expect(words(Uint8Array.from({ length: 65_536 }, (_, i) => i & 0xff))).toEqual([
      "8ef43951b3f5f4fd",
      "1d41afe51b420e71",
      "0462f233c3aaa8e1",
    ]);
  });

  it("tiger pads with 0x01 and prints bytes, so neither Tiger2 nor the word order stands in", () => {
    /* Tiger2 is the same function padded with 0x80, from tiger2-test-vectors-nessie-format.dat. */
    const abc = create("tiger").hash("abc").digest;
    expect(abc).not.toBe("f68d7bc5af4b43a06e048d7829560d4a9415658bb0b1f3bf");
    expect(abc).not.toBe("f258c1e88414ab2a527ab541ffc5b8bf935f7b951c132951");
    expect(() => create("tiger2")).toThrow("Unknown algorithm");
  });

  it("tiger and its HMAC match PHP's hash() at every length up to 299, fed whole or in pieces", () => {
    /* The expected values are what PHP 8.5.11's hash("tiger192,3") and hash_hmac() give. */
    const digests: Uint8Array[] = [];
    const tags: Uint8Array[] = [];
    for (let length = 0; length < 300; length++) {
      const data = Uint8Array.from({ length }, (_, i) => (i * 31 + length) & 0xff);
      const key = Uint8Array.from({ length: length % 40 }, (_, i) => (i * 17 + 3) & 0xff);
      const step = 1 + (length % 23);
      const pieces = new TigerHasher();
      for (let offset = 0; offset < length; offset += step) {
        pieces.update(data.subarray(offset, offset + step));
      }
      const digest = create("tiger").hash(data, { encoding: "binary" }).digest as Uint8Array;
      expect(pieces.digest()).toEqual(digest);
      digests.push(digest);
      tags.push(create("tiger").hash(data, { encoding: "binary", key }).digest as Uint8Array);
    }
    expect(createHash("sha256").update(Buffer.concat(digests)).digest("hex")).toBe(
      "234ae15900dc09f9c85a42ca167c918c6d5be49ed7668ef25becd4e05e7c553e",
    );
    expect(createHash("sha256").update(Buffer.concat(tags)).digest("hex")).toBe(
      "272f947311d908779da44eb9477cf64668ab3917749845e83046e548304430d3",
    );
    expect(create("tiger").hash("what do ya want for nothing?", { key: "Jefe" }).digest).toBe(
      "3a351b1dec6075d6290e68b604e553821edc39041b82da83",
    );
  });

  it("whirlpool matches the authors' NESSIE vectors", () => {
    /* The authors' vectors in Linux's crypto/testmgr.h, and a million a's from PHP and RHash. */
    const vectors: Record<string, string> = {
      "": "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a73e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3",
      a: "8aca2602792aec6f11a67206531fb7d7f0dff59413145e6973c45001d0087b42d11bc645413aeff63a42391a39145a591a92200d560195e53b478584fdae231a",
      abc: "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5",
      "message digest":
        "378c84a4126e2dc6e56dcc7458377aac838d00032230f53ce1f5700c0ffb4d3b8421557659ef55c106b4b52ac5a4aaa692ed920052838f3362e86dbd37a8903e",
      abcdefghijklmnopqrstuvwxyz:
        "f1d754662636ffe92c82ebb9212a484a8d38631ead4238f5442ee13b8054e41b08bf2a9251c30b6a0b8aae86177ab4a6f68f673e7207865d5d9819a3dba4eb3b",
      ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:
        "dc37e008cf9ee69bf11f00ed9aba26901dd7c28cdec066cc6af42e40f82f3a1e08eba26629129d8fb7cb57211b9281a65517cc879d7b962142c65f5a7af01467",
      ["1234567890".repeat(8)]:
        "466ef18babb0154d25b9d38a6414f5c08784372bccb204d6549c4afadb6014294d5bd8df2a6c44e538cd047b2681a51a2c60481e88c5a20b2c2a80cf3a9a083b",
      abcdbcdecdefdefgefghfghighijhijk:
        "2a987ea40f917061f5d6f0a0e4644f488a7a5a52deee656207c562f988e95c6916bdc8031bc5be1b7b947639fe050b56939baaa0adff9ae6745b7b181c3be3fd",
      ["a".repeat(1_000_000)]:
        "0c99005beb57eff50a7cf005560ddf5d29057fd86b20bfd62deca0f1ccea4af51fc15490eddc47af32bb2b66c34ff9ad8c6008ad677f77126953b226e4ed8b01",
    };
    for (const [input, digest] of Object.entries(vectors)) {
      expect(create("whirlpool").hash(input).digest).toBe(digest);
    }
  });

  it("whirlpool is the final revision, so neither Whirlpool-0 nor Whirlpool-T stands in", () => {
    /* All three digests of the sentence as Wikipedia's Whirlpool article lists them. */
    const fox = create("whirlpool").hash("The quick brown fox jumps over the lazy dog").digest;
    expect(fox).toBe(
      "b97de512e91e3828b40d2b0fdce9ceb3c4a71f9bea8d88e75c4fa854df36725fd2b52eb6544edcacd6f8beddfea403cb55ae31f03ad62a5ef54e42ee82c3fb35",
    );
    expect(() => create("whirlpool-t")).toThrow("Unknown algorithm");
  });

  it("whirlpool and its HMAC match PHP's hash() at every length up to 299, fed whole or in pieces", () => {
    /* The expected values are what PHP 8.5.11's hash("whirlpool") and hash_hmac() give. */
    const digests: Uint8Array[] = [];
    const tags: Uint8Array[] = [];
    for (let length = 0; length < 300; length++) {
      const data = Uint8Array.from({ length }, (_, i) => (i * 31 + length) & 0xff);
      const key = Uint8Array.from({ length: length % 40 }, (_, i) => (i * 17 + 3) & 0xff);
      const step = 1 + (length % 23);
      const pieces = new WhirlpoolHasher();
      for (let offset = 0; offset < length; offset += step) {
        pieces.update(data.subarray(offset, offset + step));
      }
      const digest = create("whirlpool").hash(data, { encoding: "binary" }).digest as Uint8Array;
      expect(pieces.digest()).toEqual(digest);
      digests.push(digest);
      tags.push(create("whirlpool").hash(data, { encoding: "binary", key }).digest as Uint8Array);
    }
    expect(createHash("sha256").update(Buffer.concat(digests)).digest("hex")).toBe(
      "c902dc263eea18fae47249033b0a8f008d2a2709c587b724713cfbe10b00e8e1",
    );
    expect(createHash("sha256").update(Buffer.concat(tags)).digest("hex")).toBe(
      "39120a229724e40eece9028b4efdbf4461cd6c1e7bf7e01fc95c04ce706b6749",
    );
    expect(create("whirlpool").hash("what do ya want for nothing?", { key: "Jefe" }).digest).toBe(
      "3d595ccd1d4f4cfd045af53ba7d5c8283fee6ded6eaf1269071b6b4ea64800056b5077c6a942cfa1221bd4e5aed791276e5dd46a407d2b8007163d3e7cd1de66",
    );
  });

  it("ntlm hashes the password as UTF-16LE, a BOM included", () => {
    /** `printf %s <password> | iconv -t utf-16le | rhash --md4 -`. */
    expect(create("ntlm").hash("password").digest).toBe("8846f7eaee8fb117ad06bdd830b7586c");
    expect(create("ntlm").hash("").digest).toBe("31d6cfe0d16ae931b73c59d7e0c089c0");
    expect(create("ntlm").hash("Zażółć").digest).toBe("77ea2deb8eb6fb24fce4bf693f010787");
    expect(create("ntlm").hash("fox 🦊").digest).toBe("201f5a9dce227da42aa1fd00d10d3339");
    expect(create("ntlm").hash("\uFEFFabc").digest).toBe("e7e52b5469f2a7d9a9231dac50e030ae");
    expect(create("ntlm").hash(new TextEncoder().encode("password")).digest).toBe(
      "8846f7eaee8fb117ad06bdd830b7586c",
    );
  });

  it("ntlm refuses bytes that are not UTF-8 text", () => {
    expect(() => create("ntlm").hash(new Uint8Array([0xff]))).toThrow(
      new HashError("ntlm hashes text, and the input is not valid UTF-8"),
    );
  });

  it("ripemd128, ripemd256 and ripemd320 match the RIPEMD authors' vectors", () => {
    /** The RIPEMD page's vectors, which RustCrypto's ripemd 0.1.3 computes too. */
    const vectors = [
      [
        "",
        "cdf26213a150dc3ecb610f18f6b38b46",
        "02ba4c4e5f8ecd1877fc52d64d30e37a2d9774fb1e5d026380ae0168e3c5522d",
        "22d65d5661536cdc75c1fdf5c6de7b41b9f27325ebc61e8557177d705a0ec880151c3a32a00899b8",
      ],
      [
        "abc",
        "c14a12199c66e4ba84636b0f69144c77",
        "afbd6e228b9d8cbbcef5ca2d03e6dba10ac0bc7dcbe4680e1e42d2e975459b65",
        "de4c01b3054f8930a79d09ae738e92301e5a17085beffdc1b8d116713e74f82fa942d64cdbc4682d",
      ],
      [
        "message digest",
        "9e327b3d6e523062afc1132d7df9d1b8",
        "87e971759a1ce47a514d5c914c392c9018c7c46bc14465554afcdf54a5070c0e",
        "3a8e28502ed45d422f68844f9dd316e7b98533fa3f2a91d29f84d425c88d6b4eff727df66a7c0197",
      ],
      [
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "a1aa0689d0fafa2ddc22e88b49133a06",
        "3843045583aac6c8c8d9128573e7a9809afb2a0f34ccc36ea9e72f16f6368e3f",
        "d034a7950cf722021ba4b84df769a5de2060e259df4c9bb4a4268c0e935bbc7470a969c9d072a1ac",
      ],
      [
        "1234567890".repeat(8),
        "3f45ef194732c2dbb2c4a2c769795fa3",
        "06fdcc7a409548aaf91368c06a6275b553e3f099bf0ea4edfd6778df89a890dd",
        "557888af5f6d8ed62ab66945c6d2a0a47ecd5341e915eb8fea1d0524955f825dc717e4a008ab2d42",
      ],
      [
        "a".repeat(1_000_000),
        "4a7f5723f954eba1216c9d8f6320431f",
        "ac953744e10e31514c150d4d8d7b677342e33399788296e43ae4850ce4f97978",
        "bdee37f4371e20646b8b0d862dda16292ae36f40965e8c8509e63d1dbddecc503e2b63eb9245bb66",
      ],
    ] as const;
    for (const [input, r128, r256, r320] of vectors) {
      expect(create("ripemd128").hash(input).digest).toBe(r128);
      expect(create("ripemd256").hash(input).digest).toBe(r256);
      expect(create("ripemd320").hash(input).digest).toBe(r320);
    }
  });

  it("ripemd128 keys HMAC as RFC 2286 test case 2 does", () => {
    expect(create("ripemd128").hash("what do ya want for nothing?", { key: "Jefe" }).digest).toBe(
      "875f828862b6b334b427c55f9f7ff09b",
    );
  });

  it("blake2b-256 and blake2b-224 match the reference BLAKE2b", () => {
    // Python hashlib.blake2b(data, digest_size=32 or 28).
    expect(create("blake2b-256").hash("").digest).toBe(
      "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
    );
    expect(create("blake2b-256").hash("abc").digest).toBe(
      "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    );
    expect(create("blake2b-224").hash("abc").digest).toBe(
      "9bd237b02a29e43bdd6738afa5b53ff0eee178d6210b618e4511aec8",
    );
  });

  it("blake256 matches the BLAKE submission's test vectors", () => {
    expect(create("blake256").hash("").digest).toBe(
      "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a",
    );
    expect(create("blake256").hash(new Uint8Array(1)).digest).toBe(
      "0ce8d4ef4dd7cd8d62dfded9d4edb0a774ae6a41929a74da23109e8f11139c87",
    );
    expect(create("blake256").hash(new Uint8Array(72)).digest).toBe(
      "d419bad32d504fb7d44d460c42c5593fe544fa4c135dec31e21bd9abdcc22d41",
    );
  });

  it("sha512-half is the first half of SHA-512", () => {
    expect(create("sha512-half").hash("abc").digest).toBe(
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
    );
  });

  it("crc16-xmodem matches the catalogue check value", () => {
    expect(create("crc16-xmodem").hash("123456789").digest).toBe("31c3");
    expect(create("crc16-xmodem").hash("").digest).toBe("0000");
  });
});

describe("byte functions", () => {
  /** Lengths around every block size and the padding edge of each hash. */
  const LENGTHS = [
    0, 1, 20, 27, 28, 32, 33, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 135, 136, 137, 1000,
  ];
  const inputs = LENGTHS.map((length) =>
    Uint8Array.from({ length }, (_, i) => (i * 131 + length) & 0xff),
  );

  it("match Node for the digests OpenSSL and zlib compute", () => {
    for (const bytes of inputs) {
      const inner = createHash("sha256").update(bytes).digest();
      expect(md5(bytes).toHex()).toBe(createHash("md5").update(bytes).digest("hex"));
      expect(sha1(bytes).toHex()).toBe(createHash("sha1").update(bytes).digest("hex"));
      expect(sha224(bytes).toHex()).toBe(createHash("sha224").update(bytes).digest("hex"));
      expect(sha256(bytes).toHex()).toBe(inner.toString("hex"));
      expect(sha384(bytes).toHex()).toBe(createHash("sha384").update(bytes).digest("hex"));
      expect(sha512(bytes).toHex()).toBe(createHash("sha512").update(bytes).digest("hex"));
      expect(ripemd160(bytes).toHex()).toBe(createHash("ripemd160").update(bytes).digest("hex"));
      expect(hash160(bytes).toHex()).toBe(createHash("ripemd160").update(inner).digest("hex"));
      expect(sha256d(bytes).toHex()).toBe(createHash("sha256").update(inner).digest("hex"));
      expect(keccak256(bytes).toHex()).toBe(createHash("keccak-256").update(bytes).digest("hex"));
      expect(sha3_256(bytes).toHex()).toBe(createHash("sha3-256").update(bytes).digest("hex"));
      expect(sha3_512(bytes).toHex()).toBe(createHash("sha3-512").update(bytes).digest("hex"));
      expect(blake2b(bytes, 64).toHex()).toBe(createHash("blake2b512").update(bytes).digest("hex"));
      expect(new DataView(crc32(bytes).buffer).getUint32(0)).toBe(zlibCrc32(bytes));
    }
  });

  it("match Node when two hashers take a message in turns, in pieces around a block", () => {
    const message = inputs.at(-1)!;
    const pieces = [1, 63, 64, 65, 128, 129, 3, 200];
    const pairs = [
      [() => new Sha256Hasher(), "sha256", () => new Sha512Hasher(), "sha512"],
      [() => new Md5Hasher(), "md5", () => new Ripemd160Hasher(), "ripemd160"],
      [() => new Sha1Hasher(), "sha1", () => new Sha256Hasher(), "sha256"],
      [() => new Sha224Hasher(), "sha224", () => new Sha256Hasher(), "sha256"],
      [() => new Sha384Hasher(), "sha384", () => new Sha512Hasher(), "sha512"],
      [() => new Sha3_256Hasher(), "sha3-256", () => new Sha3_512Hasher(), "sha3-512"],
    ] as const;
    for (const [left, leftName, right, rightName] of pairs) {
      const a = left();
      const b = right();
      for (let i = 0, offset = 0; offset < message.length; offset += pieces[i++ % pieces.length]!) {
        const piece = message.slice(offset, offset + pieces[i % pieces.length]!);
        a.update(piece);
        b.update(piece);
      }
      expect(a.digest().toHex()).toBe(createHash(leftName).update(message).digest("hex"));
      expect(b.digest().toHex()).toBe(createHash(rightName).update(message).digest("hex"));
    }
  });

  it("give keccak256 from a Keccak256Hasher fed in pieces across its rate", () => {
    const message = inputs.at(-1)!;
    const hasher = new Keccak256Hasher();
    for (const [start, end] of [
      [0, 1],
      [1, 136],
      [136, 273],
      [273, 500],
      [500, 1000],
    ] as const)
      hasher.update(message.subarray(start, end));
    expect(hasher.digest()).toEqual(keccak256(message));
  });

  it("run a sponge on keccakF1600 that gives Node's SHA3-256 and SHAKE128", () => {
    /* Absorbs whole and squeezes `length` bytes, on a state off a word boundary. */
    const sponge = (
      message: Uint8Array,
      { rate, suffix, length }: Readonly<Record<"rate" | "suffix" | "length", number>>,
    ) => {
      const padded = new Uint8Array((Math.floor(message.length / rate) + 1) * rate);
      padded.set(message);
      padded[message.length] = padded[message.length]! ^ suffix;
      const last = padded.length - 1;
      padded[last] = padded[last]! ^ 0x80;
      const state = new Uint8Array(201).subarray(1);
      for (let offset = 0; offset < padded.length; offset += rate) {
        for (let i = 0; i < rate; i++) state[i] = state[i]! ^ padded[offset + i]!;
        expect(keccakF1600(state)).toBe(state);
      }
      const out = new Uint8Array(length);
      for (let offset = 0; offset < length; offset += rate) {
        if (offset > 0) keccakF1600(state);
        out.set(state.subarray(0, Math.min(rate, length - offset)), offset);
      }
      return out;
    };
    for (const bytes of inputs) {
      expect(sponge(bytes, { rate: 136, suffix: 0x06, length: 32 }).toHex()).toBe(
        createHash("sha3-256").update(bytes).digest("hex"),
      );
      expect(sponge(bytes, { rate: 168, suffix: 0x1f, length: 400 }).toHex()).toBe(
        createHash("shake128", { outputLength: 400 }).update(bytes).digest("hex"),
      );
    }
  });

  it("squeeze SHAKE128 and SHAKE256 to Node's output at any length", () => {
    /* 114 bytes for Ed448, and lengths that run past both rates into more blocks. */
    for (const length of [0, 1, 32, 64, 114, 135, 136, 137, 167, 168, 169, 272, 336, 1000]) {
      for (const bytes of inputs) {
        expect(shake128(bytes, length).toHex()).toBe(
          createHash("shake128", { outputLength: length }).update(bytes).digest("hex"),
        );
        expect(shake256(bytes, length).toHex()).toBe(
          createHash("shake256", { outputLength: length }).update(bytes).digest("hex"),
        );
      }
    }
  });

  it("refuse a SHAKE length that isn't a whole number of bytes", () => {
    for (const length of [-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() => shake256(new Uint8Array(1), length)).toThrow(
        new InvalidOptionError("outputLength", length, "must be a whole number from 0"),
      );
    }
    expect(() => shake128(new Uint8Array(1), -1)).toThrow(InvalidOptionError);
  });

  it("refuse a keccakF1600 state that isn't 200 bytes", () => {
    expect(() => keccakF1600(new Uint8Array(199))).toThrow(
      new HashError("state must be 200 bytes, not 199"),
    );
    expect(() => keccakF1600(new Uint8Array(201))).toThrow("not 201");
  });

  it("run HMAC and PBKDF2 over the SHA-224, SHA-384 and SHA-3 hashers as Node does", () => {
    const key = new TextEncoder().encode(
      "a key longer than one SHA3-512 block of 72 bytes".repeat(2),
    );
    const salt = new TextEncoder().encode("salt");
    for (const [create, name] of [
      [() => new Sha224Hasher(), "sha224"],
      [() => new Sha384Hasher(), "sha384"],
      [() => new Sha3_256Hasher(), "sha3-256"],
      [() => new Sha3_512Hasher(), "sha3-512"],
    ] as const) {
      expect(hmac(create, key, salt).toHex()).toBe(
        createHmac(name, key).update(salt).digest("hex"),
      );
      expect(pbkdf2(create, key, { salt, iterations: 3, keyLength: 100 }).toHex()).toBe(
        pbkdf2Sync(key, salt, 3, 100, name).toString("hex"),
      );
    }
  });

  it("show a compress override that keeps its view nothing of later hashes", () => {
    const kept: DataView[] = [];
    class Spy extends Sha256Hasher {
      protected override compress(view: DataView, offset: number): void {
        kept.push(view);
        super.compress(view, offset);
      }
    }
    new Spy().update(new Uint8Array([1, 2, 3])).digest();
    const key = new TextEncoder().encode("secret key");
    hmac(() => new Sha256Hasher(), key, key);
    expect(kept).toHaveLength(1);
    expect(new Uint8Array(kept[0]!.buffer).every((byte) => byte === 0)).toBe(true);
  });

  it("hash right when a compress override hashes before its own block", () => {
    class Nested extends Sha256Hasher {
      protected override compress(view: DataView, offset: number): void {
        sha256(new Uint8Array([offset]));
        super.compress(view, offset);
      }
    }
    expect(new Nested().update(new TextEncoder().encode("abc")).digest().toHex()).toBe(
      createHash("sha256").update("abc").digest("hex"),
    );
  });

  it("keep the half-filled blocks of hundreds of live hashers apart", () => {
    const messages = Array.from({ length: 300 }, (_, i) => inputs.at(-1)!.subarray(i, i + 100));
    const hashers = messages.map((message, i) => {
      const hasher = i % 2 === 0 ? new Sha512Hasher() : new Sha256Hasher();
      return hasher.update(message.subarray(0, 37));
    });
    hashers.forEach((hasher, i) => hasher.update(messages[i]!.subarray(37)));
    for (const [i, hasher] of hashers.entries()) {
      expect(hasher.digest().toHex()).toBe(
        createHash(i % 2 === 0 ? "sha512" : "sha256")
          .update(messages[i]!)
          .digest("hex"),
      );
    }
  });

  it("return a Uint8Array of the digest's length", () => {
    for (const [digest, length] of [
      [sha256(new Uint8Array(1)), 32],
      [hash160(new Uint8Array(1)), 20],
      [blake2b(new Uint8Array(1), 1), 1],
      [crc16Xmodem(new Uint8Array(1)), 2],
    ] as const) {
      expect(digest).toBeInstanceOf(Uint8Array);
      expect(digest).toHaveLength(length);
    }
  });

  it("take a Buffer and a subarray as the bytes they show", () => {
    const bytes = Buffer.from("zażółć gęślą jaźń");
    const framed = new Uint8Array(bytes.length + 8);
    framed.set(bytes, 4);
    expect(sha256(bytes)).toEqual(sha256(new Uint8Array(bytes)));
    expect(sha256(framed.subarray(4, 4 + bytes.length))).toEqual(sha256(new Uint8Array(bytes)));
  });

  it("run HMAC and PBKDF2 over an exported hasher as Node does", () => {
    const hashers = {
      sha256: () => new Sha256Hasher(),
      sha512: () => new Sha512Hasher(),
      ripemd160: () => new Ripemd160Hasher(),
      blake2b512: () => new Blake2bHasher(64),
    };
    const password = new TextEncoder().encode("abandon ability able about above absent");
    const salt = new TextEncoder().encode("mnemonic");
    for (const [name, create] of Object.entries(hashers)) {
      for (const key of [
        new Uint8Array(0),
        new Uint8Array(20).fill(0x0b),
        new Uint8Array(200).fill(0xaa),
      ]) {
        for (const bytes of inputs) {
          expect(hmac(create, key, bytes).toHex()).toBe(
            createHmac(name, key).update(bytes).digest("hex"),
          );
        }
      }
      expect(pbkdf2(create, password, { salt, iterations: 2048, keyLength: 64 }).toHex()).toBe(
        pbkdf2Sync(password, salt, 2048, 64, name).toString("hex"),
      );
    }
  });

  it("derive the RFC 5869 SHA-256 test cases 1 and 3 with HKDF", () => {
    const sha256Hasher = () => new Sha256Hasher();
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = Uint8Array.fromHex("000102030405060708090a0b0c");
    const info = Uint8Array.fromHex("f0f1f2f3f4f5f6f7f8f9");
    const prk = hkdfExtract(sha256Hasher, salt, ikm);
    expect(prk.toHex()).toBe("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    expect(hkdfExpand(sha256Hasher, prk, { info, keyLength: 42 }).toHex()).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
    const empty = new Uint8Array(0);
    expect(hkdfExtract(sha256Hasher, empty, ikm).toHex()).toBe(
      "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
    );
    expect(hkdf(sha256Hasher, ikm, { salt: empty, info: empty, keyLength: 42 }).toHex()).toBe(
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
  });

  it("run HKDF over an exported hasher as Node does, up to 255 blocks", () => {
    const hashers = {
      sha256: () => new Sha256Hasher(),
      sha512: () => new Sha512Hasher(),
      ripemd160: () => new Ripemd160Hasher(),
    };
    const ikm = new TextEncoder().encode("shared secret");
    const info = new Uint8Array(80).map((_, i) => 0xb0 + i);
    for (const [name, create] of Object.entries(hashers)) {
      const hashLength = create().outputLength;
      for (const salt of [new Uint8Array(0), new Uint8Array(13), new Uint8Array(200).fill(0xaa)]) {
        for (const keyLength of [1, hashLength - 1, hashLength, hashLength + 1, 255 * hashLength]) {
          expect(hkdf(create, ikm, { salt, info, keyLength }).toHex(), `${name} ${keyLength}`).toBe(
            Buffer.from(hkdfSync(name, ikm, salt, info, keyLength)).toString("hex"),
          );
        }
      }
      for (const keyLength of [0, 255 * hashLength + 1, 1.5, Number.NaN]) {
        const parameters = { salt: new Uint8Array(0), info, keyLength };
        expect(() => hkdf(create, ikm, parameters)).toThrow(InvalidOptionError);
      }
    }
  });

  it("derive EVP_BytesToKey over an exported hasher as OpenSSL does", () => {
    const hashers = {
      md5: () => new Md5Hasher(),
      sha1: () => new Sha1Hasher(),
      sha256: () => new Sha256Hasher(),
    };
    /** `openssl enc -aes-256-cbc -P -pass pass:password -S 0102030405060708 -md <digest>`. */
    const vectors = {
      md5: "e7b0971e52ca5cc8d0539fb3412f6316f7ba2e6ee293d9f3457b99436b51ce028d450e2ed75a84a923d4eac9fe49226b",
      sha1: "37ebd7b0dda7cbc993a9de9962e1dc2551ef134d19e96e7ce1fa3eadb854dcb504bc65de80fed6862403ff9fbb0c2f43",
      sha256:
        "2435177f1410536baad2acc155c0f94783d58384573cb0f72157443606285d3ff96efc044e0f1613bf324245c95e7411",
    };
    const password = new TextEncoder().encode("password");
    const salt = Uint8Array.fromHex("0102030405060708");
    for (const [name, create] of Object.entries(hashers)) {
      expect(
        evpBytesToKey(create, password, { salt, iterations: 1, length: 48 }).toHex(),
        name,
      ).toBe(vectors[name as keyof typeof vectors]);
    }
  });

  it("derive EVP_BytesToKey like a loop over Node's digests for any salt, cost and length", () => {
    /* Each block is the digest of the last block, the password and the salt, rehashed per pass. */
    function nodeEvp(
      name: string,
      password: Uint8Array,
      parameters: Parameters<typeof evpBytesToKey>[2],
    ) {
      const { salt, iterations, length } = parameters;
      const out: number[] = [];
      let block = Buffer.alloc(0);
      while (out.length < length) {
        block = createHash(name).update(block).update(password).update(salt).digest();
        for (let i = 1; i < iterations; i++) block = createHash(name).update(block).digest();
        out.push(...block);
      }
      return Buffer.from(out.slice(0, length)).toString("hex");
    }
    const hashers = {
      md5: () => new Md5Hasher(),
      sha1: () => new Sha1Hasher(),
      sha256: () => new Sha256Hasher(),
    };
    const password = new TextEncoder().encode("correct horse");
    for (const [name, create] of Object.entries(hashers)) {
      for (const salt of [
        new Uint8Array(0),
        new Uint8Array(8).fill(7),
        new Uint8Array(13).fill(9),
      ]) {
        for (const iterations of [1, 3]) {
          for (const length of [1, 16, 31, 32, 33, 100]) {
            const parameters = { salt, iterations, length };
            expect(evpBytesToKey(create, password, parameters).toHex()).toBe(
              nodeEvp(name, password, parameters),
            );
          }
        }
      }
    }
  });

  it("refuse EVP_BytesToKey costs and lengths that are not positive integers", () => {
    const derive = (iterations: number, length: number) =>
      evpBytesToKey(() => new Md5Hasher(), new Uint8Array(1), {
        salt: new Uint8Array(0),
        iterations,
        length,
      });
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => derive(bad, 32)).toThrow(`Invalid option iterations=${bad}`);
      expect(() => derive(1, bad)).toThrow(`Invalid option length=${bad}`);
    }
  });

  it("refuse anything but bytes instead of hashing it as something else", () => {
    const loose = (value: unknown) => value as Uint8Array;
    expect(() => sha256(loose("abc"))).toThrow(
      new HashError("data must be a Uint8Array, not string" + TEXT_HINT),
    );
    expect(() => keccak256(loose([1, 2, 3]))).toThrow(
      new HashError("data must be a Uint8Array, not object"),
    );
    expect(() => keccakF1600(loose(Array.from({ length: 200 }, () => 0)))).toThrow(
      new HashError("state must be a Uint8Array, not object"),
    );
    expect(() => shake256(loose("abc"), 32)).toThrow(
      new HashError("data must be a Uint8Array, not string" + TEXT_HINT),
    );
    expect(() => blake256(loose(null))).toThrow(
      new HashError("message must be a Uint8Array, not null"),
    );
    expect(() => blake256(loose("abc"))).toThrow(
      new HashError("message must be a Uint8Array, not string" + TEXT_HINT),
    );
    expect(() => crc32(loose(new ArrayBuffer(4)))).toThrow(HashError);
    expect(() => crc32IsoHdlc(loose(new ArrayBuffer(4)))).toThrow(HashError);
    expect(() => crc32Bzip2(loose(new ArrayBuffer(4)))).toThrow(HashError);
    expect(() => crc32Iscsi(loose(new ArrayBuffer(4)))).toThrow(HashError);
    expect(() => blake2b(new Uint8Array(1), 64, loose("UA_F4Jumble_H"))).toThrow(
      new HashError("personalization must be a Uint8Array, not string"),
    );
    for (const hasher of [
      new Sha256Hasher(),
      new Sha512Hasher(),
      new Ripemd160Hasher(),
      new Blake2bHasher(32),
      new Sha3_256Hasher(),
    ]) {
      expect(() => hasher.update(loose("abc"))).toThrow(
        new HashError("data must be a Uint8Array, not string" + TEXT_HINT),
      );
    }
    expect(() => hmac(() => new Sha256Hasher(), loose("key"), new Uint8Array(0))).toThrow(
      new HashError("key must be a Uint8Array, not string"),
    );
    expect(() =>
      pbkdf2(() => new Sha256Hasher(), new Uint8Array(1), {
        salt: loose("salt"),
        iterations: 1,
        keyLength: 32,
      }),
    ).toThrow(new HashError("salt must be a Uint8Array, not string"));
    expect(() =>
      hkdf(() => new Sha256Hasher(), new Uint8Array(1), {
        salt: new Uint8Array(0),
        info: loose("info"),
        keyLength: 32,
      }),
    ).toThrow(new HashError("info must be a Uint8Array, not string"));
    expect(() =>
      evpBytesToKey(() => new Md5Hasher(), loose("password"), {
        salt: new Uint8Array(0),
        iterations: 1,
        length: 32,
      }),
    ).toThrow(new HashError("password must be a Uint8Array, not string"));
    expect(() =>
      scrypt(new Uint8Array(1), loose("salt"), { N: 16, r: 1, p: 1, keyLength: 32 }),
    ).toThrow(new HashError("salt must be a Uint8Array, not string"));
  });

  it("refuse KDF parameters that are not an object, such as costs passed one by one", () => {
    const bytes = new Uint8Array(8);
    const sha256Hasher = () => new Sha256Hasher();
    for (const value of [undefined, null, 1024]) {
      const loose = value as never;
      for (const derive of [
        () => scrypt(bytes, bytes, loose),
        () => pbkdf2(sha256Hasher, bytes, loose),
        () => hkdf(sha256Hasher, bytes, loose),
        () => hkdfExpand(sha256Hasher, new Uint8Array(32), loose),
        () => evpBytesToKey(sha256Hasher, bytes, loose),
        () => argon2id(bytes, bytes, loose),
      ]) {
        expect(derive).toThrow(new InvalidOptionError("parameters", value, "must be an object"));
      }
    }
  });

  it("check the scrypt costs they run with, even when a getter changes its answer", () => {
    let reads = 0;
    const parameters = {
      get N() {
        return ++reads === 1 ? 3 : 16;
      },
      r: 1,
      p: 1,
      keyLength: 32,
    };
    expect(() => scrypt(new Uint8Array(1), new Uint8Array(1), parameters)).toThrow(
      "Invalid option N=3",
    );
  });

  it("refuse a factory that gives no hasher before the first block", () => {
    const bytes = new Uint8Array(1);
    const pbkdf2Parameters = { salt: bytes, iterations: 1, keyLength: 32 };
    const hkdfParameters = { salt: bytes, info: bytes, keyLength: 32 };
    const evpParameters = { salt: bytes, iterations: 1, length: 48 };
    const factories = [
      () => create("sha256"),
      () => undefined,
      () => Sha256Hasher,
      (): object => Object.create(null) as object,
      () => ({ update() {}, digestInto() {}, digest() {}, load() {} }),
      () => ({
        blockLength: 64,
        outputLength: 0,
        update() {},
        digestInto() {},
        digest() {},
        load() {},
      }),
      create("sha256"),
      "sha256",
    ] as unknown as (() => Sha256Hasher)[];
    for (const factory of factories) {
      for (const derive of [
        () => hmac(factory, bytes, bytes),
        () => pbkdf2(factory, bytes, pbkdf2Parameters),
        () => hkdf(factory, bytes, hkdfParameters),
        () => hkdfExtract(factory, bytes, bytes),
        () => hkdfExpand(factory, new Uint8Array(32), hkdfParameters),
        () => evpBytesToKey(factory, bytes, evpParameters),
      ]) {
        expect(derive).toThrow(InvalidOptionError);
      }
    }
    expect(() => pbkdf2(factories[0]!, bytes, pbkdf2Parameters)).toThrow(
      new InvalidOptionError(
        "create",
        "Sha256",
        "must return a Hasher, such as new Sha256Hasher()",
      ),
    );
    expect(() => hmac(factories[2]!, bytes, bytes)).toThrow(
      new InvalidOptionError(
        "create",
        "Sha256Hasher",
        "must return a Hasher, such as new Sha256Hasher()",
      ),
    );
    expect(() => hmac(factories[3]!, bytes, bytes)).toThrow("Invalid option create=object");
    expect(() => evpBytesToKey(factories[5]!, bytes, evpParameters)).toThrow(
      "Invalid option create=Object",
    );
    let calls = 0;
    const flaky = (() => (++calls > 1 ? undefined : new Sha256Hasher())) as () => Sha256Hasher;
    for (const derive of [
      () => hmac(flaky, bytes, bytes),
      () => pbkdf2(flaky, bytes, pbkdf2Parameters),
      () => hkdfExpand(flaky, new Uint8Array(32), hkdfParameters),
      () => evpBytesToKey(flaky, bytes, evpParameters),
    ]) {
      calls = 0;
      expect(derive).toThrow("Invalid option create=undefined");
    }
    expect(() => evpBytesToKey(factories[6]!, bytes, evpParameters)).toThrow(
      new InvalidOptionError("create", "Sha256", "must be a function that returns a Hasher"),
    );
  });

  it("build each SHA-2 length from its own initial value, nothing in between", () => {
    const bytes = new Uint8Array([1, 2, 3]);
    for (const [hasher, name] of [
      [new Sha224Hasher(), "sha224"],
      [new Sha384Hasher(), "sha384"],
      [new Sha512Hasher(48), "sha384"],
      [new Sha512tHasher(32), "sha512-256"],
      [new Sha512tHasher(28), "sha512-224"],
    ] as const) {
      expect(hasher.update(bytes).digest().toHex()).toBe(
        createHash(name).update(bytes).digest("hex"),
      );
    }
    for (const length of [32, 0, Number.NaN]) {
      expect(() => new Sha512Hasher(length as 64)).toThrow(InvalidOptionError);
    }
    for (const length of [48, 64, 0, Number.NaN]) {
      expect(() => new Sha512tHasher(length as 32)).toThrow(InvalidOptionError);
    }
  });

  it("refuse a BLAKE2b length outside 1 to 64 bytes", () => {
    for (const length of [0, 65, 1.5, Number.NaN]) {
      expect(() => blake2b(new Uint8Array(1), length)).toThrow(InvalidOptionError);
      expect(() => new Blake2bHasher(length)).toThrow(InvalidOptionError);
    }
  });

  it("personalize BLAKE2b as Python's hashlib does", () => {
    const ascii = (text: string) => new TextEncoder().encode(text);
    // Python hashlib.blake2b(data, digest_size=length, person=personalization).
    for (const [data, length, personalization, digest] of [
      [
        new Uint8Array(0),
        64,
        Uint8Array.from([...ascii("UA_F4Jumble_H"), 0, 0, 0]),
        "c74ca4ba9f11b8300b364aadef413c9b7379d5e2f4110c109ff943d1bf446957087720638d6d3c91f7a9067d51ddf3c52ac959ceaaee3cbd5071cef72fcfc21d",
      ],
      [
        ascii("abc"),
        64,
        Uint8Array.from([...ascii("UA_F4Jumble_G"), 1, 2, 1]),
        "3ca7f474c174bd0115190e1e09451055928a8a4da3718edd2ea6ecf507299372fe5b8c47024be81342ac9af3b5bc47151a98c9236af15afc86680a5624467032",
      ],
      [
        Uint8Array.from({ length: 200 }, (_, i) => i),
        38,
        ascii("ZcashPoW"),
        "de9a31a73652820f2eae61766383ecef002e53307324026506e915b4e04e126eb37644232e53",
      ],
      [
        Uint8Array.from({ length: 128 }, (_, i) => i),
        32,
        ascii("0123456789abcdef"),
        "68f5bac43bc706250ecbf60870c6e7c556f62ab2e572d17d6da79e07667a91fa",
      ],
    ] as const) {
      expect(blake2b(data, length, personalization).toHex()).toBe(digest);
    }
    const bytes = new Uint8Array([1, 2, 3]);
    expect(blake2b(bytes, 64, new Uint8Array(0))).toEqual(blake2b(bytes, 64));
    expect(blake2b(bytes, 64, new Uint8Array(16))).toEqual(blake2b(bytes, 64));
  });

  it("jumble a Zcash Unified Address with personalized BLAKE2b", () => {
    const personal = (tag: string, round: number, block = 0) =>
      Uint8Array.from([...new TextEncoder().encode(tag), round, block & 0xff, block >>> 8]);
    const xor = (bytes: Uint8Array, mask: Uint8Array) =>
      bytes.map((byte, index) => byte ^ mask[index]!);
    const expand = (round: number, input: Uint8Array, length: number) => {
      const out = new Uint8Array(Math.ceil(length / 64) * 64);
      for (let block = 0; block * 64 < length; block++)
        out.set(blake2b(input, 64, personal("UA_F4Jumble_G", round, block)), block * 64);
      return out.subarray(0, length);
    };
    // ZIP 316 F4Jumble forwards, against zcash-test-vectors `f4jumble.json`, normal then jumbled.
    for (const [normal, jumbled] of [
      [
        "5d7a8f739a2d9e945b0ce152a8049e294c4d6e66b164939daffa2ef6ee6921481cdd86b3cc4318d9614fc820905d042b",
        "0304d029141b995da5387c125970673504d6c764d91ea6c082123770c7139ccd88ee27368cd0c0921a0444c8e5858d22",
      ],
      [
        "b1ef9ca3f24988c7b3534201cfb1cd8dbf69b8250c18ef41294ca97993db546c1fe01f7e9c8e36d6a5e29d4e30a73594bf5098421c69378af1e40f64e125946f",
        "5271fa3321f3adbcfb075196883d542b438ec6339176537daf859841fe6a56222bff76d1662b5509a9e1079e446eeedd2e683c31aae3ee1851d7954328526be1",
      ],
      [
        "62c2fa7b2fecbcb64b6968912a6381ce3dc166d56a1d62f5a8d7551db5fd9313e8c7203d996af7d477083756d59af80d06a745f44ab023752cb5b406ed8985e18130ab33362697b0e4e4c763ccb8f676495c222f7fba1e31defa3d5a57efc2e1e9b01a035587d5fb1a38e01d94903d3c3e0ad3360c1d3710acd20b183e31d49f",
        "498cf1b1ba6f4577effe64151d67469adc30acc325e326207e7d78487085b4162669f82f02f9774c0cc26ae6e1a76f1e266c6a9a8a2f4ffe8d2d676b1ed71cc47195a3f19208998f7d8cdfc0b74d2a96364d733a62b4273c77d9828aa1fa061588a7c4c88dd3d3dde02239557acfaad35c55854f4541e1a1b3bc8c17076e7316",
      ],
      [
        "25c9a138f49b1a537edcf04be34a9851a7af9db6990ed83dd64af3597c04323ea51b0052ad8084a8b9da948d320dadd64f5431e61ddf658d24ae67c22c8d1309131fc00fe7f235734276d38d47f1e191e00c7a1d48af046827591e9733a97fa6b679f3dc601d008285edcbdae69ce8fc1be4aac00ff2711ebd931de518856878f7",
        "7508a3a146714f229db91b543e240633ed57853f6451c9db6d64c6e86af1b88b28704f608582c53c51ce7d5b8548827a971d2b98d41b7f6258655902440cd66ee11e84dbfac7d2a43696fd0468810a3d9637c3fa58e7d2d341ef250fa09b9fb71a78a41d389370138a55ea58fcde779d714a04e0d30e61dc2d8be0da61cd684509",
      ],
    ]) {
      const message = Uint8Array.fromHex(normal!);
      const leftLength = Math.min(64, Math.floor(message.length / 2));
      const a = message.subarray(0, leftLength);
      const b = message.subarray(leftLength);
      const x = xor(b, expand(0, a, b.length));
      const y = xor(a, blake2b(x, leftLength, personal("UA_F4Jumble_H", 0)));
      const d = xor(x, expand(1, y, x.length));
      const c = xor(y, blake2b(d, leftLength, personal("UA_F4Jumble_H", 1)));
      expect(c.toHex() + d.toHex()).toBe(jumbled);
    }
  });

  it("refuse a BLAKE2b personalization longer than 16 bytes", () => {
    expect(() => blake2b(new Uint8Array(1), 64, new Uint8Array(17))).toThrow(InvalidOptionError);
    expect(() => new Blake2bHasher(64, new Uint8Array(17))).toThrow(InvalidOptionError);
  });

  it("derive scrypt bytes as RFC 7914 and Node do", () => {
    const text = (value: string) => new TextEncoder().encode(value);
    expect(
      scrypt(new Uint8Array(0), new Uint8Array(0), { N: 16, r: 1, p: 1, keyLength: 64 }).toHex(),
    ).toBe(
      "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
    );
    for (const [N, r, p, keyLength] of [
      [1024, 8, 16, 64],
      [2, 1, 1, 16],
      [16, 3, 2, 33],
    ] as const) {
      expect(scrypt(text("password"), text("NaCl"), { N, r, p, keyLength })).toEqual(
        new Uint8Array(scryptSync("password", "NaCl", keyLength, { N, r, p })),
      );
    }
  });

  it("refuse scrypt costs that RFC 7914 rules out before any work", () => {
    const parameters = { N: 16, r: 8, p: 1, keyLength: 32 };
    const derive = (changed: Partial<typeof parameters>) => () =>
      scrypt(new Uint8Array(1), new Uint8Array(1), { ...parameters, ...changed });
    for (const N of [0, 1, 3, 1000, 1.5, Number.NaN]) {
      expect(derive({ N })).toThrow(`Invalid option N=${N}`);
    }
    for (const bad of [0, -1, 1.5, Number.NaN, 2 ** 31]) {
      expect(derive({ r: bad })).toThrow(`Invalid option r=${bad}`);
      expect(derive({ p: bad })).toThrow(`Invalid option p=${bad}`);
      expect(derive({ keyLength: bad })).toThrow(`Invalid option keyLength=${bad}`);
    }
    expect(derive({ N: 65536, r: 1 })).toThrow("Invalid option N=65536");
    expect(derive({ N: 2, r: 1, p: 2 ** 24 })).toThrow("Invalid option p=16777216");
  });

  it("derive Argon2 bytes as RFC 9106 and Node do, past 128 blocks a lane and 64 bytes out", () => {
    const rfc = {
      memory: 32,
      iterations: 3,
      parallelism: 4,
      keyLength: 32,
      secret: new Uint8Array(8).fill(3),
      associatedData: new Uint8Array(12).fill(4),
    };
    const password = new Uint8Array(32).fill(1);
    const salt = new Uint8Array(16).fill(2);
    expect(argon2d(password, salt, rfc).toHex()).toBe(
      "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
    );
    expect(argon2i(password, salt, rfc).toHex()).toBe(
      "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
    );
    expect(argon2id(password, salt, rfc).toHex()).toBe(
      "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
    );
    for (const [memory, iterations, parallelism, keyLength] of [
      [1100, 2, 1, 16],
      [77, 1, 3, 65],
      [16, 3, 2, 200],
    ] as const) {
      for (const [name, derive] of [
        ["argon2d", argon2d],
        ["argon2i", argon2i],
        ["argon2id", argon2id],
      ] as const) {
        const message = new TextEncoder().encode(name);
        const nonce = new Uint8Array(9).fill(memory & 0xff);
        expect(
          derive(message, nonce, { memory, iterations, parallelism, keyLength }),
          `${name} m=${memory}`,
        ).toEqual(
          new Uint8Array(
            argon2Sync(name, {
              message,
              nonce,
              memory,
              passes: iterations,
              parallelism,
              tagLength: keyLength,
            }),
          ),
        );
      }
    }
  });

  /** This salt meets a product whose float lands just under its high word. Most never do. */
  it("round the float products inside Argon2 instead of cutting them", () => {
    const salt = Uint8Array.fromHex("000123b500000000");
    const cost = { memory: 8, iterations: 1, parallelism: 1, keyLength: 16 };
    expect(argon2d(new Uint8Array(0), salt, cost)).toEqual(
      new Uint8Array(
        argon2Sync("argon2d", {
          message: new Uint8Array(0),
          nonce: salt,
          memory: 8,
          passes: 1,
          parallelism: 1,
          tagLength: 16,
        }),
      ),
    );
  });

  it("refuse Argon2 parameters that RFC 9106 rules out before any work", () => {
    const derive =
      (parameters: object, salt = new Uint8Array(8)) =>
      () =>
        argon2id(new Uint8Array(1), salt, {
          memory: 8,
          iterations: 1,
          parallelism: 1,
          keyLength: 4,
          ...parameters,
        });
    for (const bad of [0, -1, 1.5, Number.NaN, 2 ** 32]) {
      expect(derive({ iterations: bad })).toThrow(`Invalid option iterations=${bad}`);
      expect(derive({ parallelism: bad })).toThrow(`Invalid option parallelism=${bad}`);
      expect(derive({ memory: bad })).toThrow(`Invalid option memory=${bad}`);
      expect(derive({ keyLength: bad })).toThrow(`Invalid option keyLength=${bad}`);
    }
    expect(derive({ keyLength: 3 })).toThrow("Invalid option keyLength=3");
    expect(derive({ parallelism: 2 ** 24 })).toThrow("Invalid option parallelism=16777216");
    expect(derive({ memory: 15, parallelism: 2 })).toThrow("Invalid option memory=15");
    expect(derive({}, new Uint8Array(7))).toThrow("Invalid option salt=7 bytes");
    expect(derive({ secret: "00" })).toThrow(
      new HashError("secret must be a Uint8Array, not string"),
    );
    const loose = (value: unknown) => value as Parameters<typeof argon2id>[2];
    expect(() => argon2id(new Uint8Array(1), new Uint8Array(8), loose(null))).toThrow(
      "Invalid option parameters=null",
    );
  });

  it("refuse PBKDF2 costs and lengths that are not positive integers", () => {
    const derive = (iterations: number, keyLength: number) =>
      pbkdf2(() => new Sha256Hasher(), new Uint8Array(1), {
        salt: new Uint8Array(1),
        iterations,
        keyLength,
      });
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => derive(bad, 32)).toThrow(InvalidOptionError);
      expect(() => derive(1, bad)).toThrow(InvalidOptionError);
    }
  });
});

describe("SHA-256 midstate", () => {
  it("stops before the padding block and returns independent bytes", () => {
    const block = new Uint8Array(64);
    const first = sha256Midstate(block);
    const second = sha256Midstate(block);
    first.fill(0);
    expect(second.toHex()).toBe("da5698be17b9b46962335799779fbeca8ce5d491c0d26243bafef9ea1837a9d8");
    expect(sha256(block).toHex()).toMatch(/^f5a5fd42/);
  });

  it("reads just the supplied view of an already padded message", () => {
    const bytes = new Uint8Array(66);
    const block = bytes.subarray(1, 65);
    block.set([0x61, 0x62, 0x63, 0x80]);
    block[63] = 24;
    const original = bytes.slice();
    expect(sha256Midstate(block).toHex()).toBe(createHash("sha256").update("abc").digest("hex"));
    expect(bytes).toEqual(original);
  });

  it.each([0, 63, 65, 128])("rejects a block of %i bytes", (length) => {
    expect(() => sha256Midstate(new Uint8Array(length))).toThrow("block must be 64 bytes");
  });
});

describe("SHA-256 bit lengths", () => {
  it.each(SHA256_BIT_VECTORS)("hashes %i bits like NIST CAVP and RFC 6234", (bits, hex, digest) => {
    const bytes = Uint8Array.fromHex(hex);
    const options: Sha256Options = { bitLength: bits };

    expect(sha256Bits(bytes, bits).toHex()).toBe(digest);
    expect(create("sha256").hash(bytes, options as HashOptions)).toMatchObject({
      digest,
      options: { bitLength: bits },
    });
  });

  it("keeps the digest of whole bytes, the empty input included", () => {
    for (const length of [0, 1, 55, 56, 64, 65]) {
      const bytes = Uint8Array.from({ length }, (_, i) => i * 7);

      expect(sha256Bits(bytes, length * 8)).toEqual(sha256(bytes));
    }
  });

  it("tells the seven bits 1111111 from the bytes 7f, ff and the text", () => {
    const seven = sha256Bits(Uint8Array.of(0xfe), 7).toHex();

    expect(
      [sha256(Uint8Array.of(0x7f)), sha256(Uint8Array.of(0xff))].map((d) => d.toHex()),
    ).not.toContain(seven);
    expect(create("sha256").hash("1111111").digest).not.toBe(seven);
  });

  it("refuses a bit length that doesn't describe the input", () => {
    const byte = Uint8Array.of(0xfe);

    expect(() => sha256Bits(Uint8Array.of(0xff), 7)).toThrow(
      "Invalid option bitLength=7: leaves bits set past the message in its last byte ff",
    );
    expect(() => sha256Bits(byte, 9)).toThrow("needs 2 bytes of input, not 1");
    expect(() => sha256Bits(byte, 0)).toThrow("needs 0 bytes of input, not 1");
    for (const bad of [-1, 7.5, Number.NaN, 2 ** 53]) {
      expect(() => sha256Bits(byte, bad)).toThrow("must be a whole number of bits from 0");
    }
    const text = { bitLength: "8" } as unknown as HashOptions;
    expect(() => create("sha256").hash("x", text)).toThrow("must be a whole number of bits from 0");
  });

  it("refuses a bit length for HMAC, a second round and length extension", () => {
    const options: Sha256Options = { bitLength: 7 };
    const hmac: Sha256Options = { ...options, key: "k" };
    const twice: Sha256Options = { ...options, rounds: 2 };

    expect(() => create("sha256").hash(Uint8Array.of(0xfe), hmac as HashOptions)).toThrow(
      "Invalid option bitLength=7: HMAC and length extension take whole bytes",
    );
    expect(() => create("sha256").hash(Uint8Array.of(0xfe), twice as HashOptions)).toThrow(
      "Invalid option rounds=2: a bit length measures the input, which only one round hashes",
    );
    expect(() =>
      extendDigest({
        algorithm: "sha256",
        digest: sha256Bits(Uint8Array.of(0xfe), 7),
        message: Uint8Array.of(0xfe),
        secretLength: 0,
        suffix: Uint8Array.of(1),
        parameters: { bitLength: 7 },
      }),
    ).toThrow("HMAC and length extension take whole bytes");
    expect(oneRoundOptions(create("sha256"))).toEqual([]);
  });
});

describe("byte function subpaths", () => {
  const SUBPATHS = {
    sha1: ["Sha1Hasher", "sha1"],
    md5: ["Md5Hasher", "md5"],
    sha2: [
      "Sha224Hasher",
      "Sha256Hasher",
      "Sha384Hasher",
      "Sha512Hasher",
      "sha256d",
      "sha224",
      "sha256",
      "sha256Bits",
      "sha256Midstate",
      "sha384",
      "sha512",
      "sha512Batch",
    ],
    ripemd160: ["Ripemd160Hasher", "hash160", "ripemd160"],
    keccak: [
      "Keccak256Hasher",
      "Sha3_256Hasher",
      "Sha3_512Hasher",
      "keccak256",
      "keccakF1600",
      "sha3_256",
      "sha3_512",
      "shake128",
      "shake256",
    ],
    blake2b: ["Blake2bHasher", "blake2b"],
    blake256: ["blake256"],
    crc: [
      "CRC24_VARIANTS",
      "CRC32_VARIANTS",
      "CRC64_VARIANTS",
      "crc16Xmodem",
      "crc24",
      "crc32",
      "crc32Bzip2",
      "crc32Iscsi",
      "crc32IsoHdlc",
      "crc64",
    ],
    adler32: ["adler32"],
    xxhash: ["XXHASH_BITS", "xxhash"],
    murmur: ["MURMUR_VARIANTS", "murmur"],
    hmac: ["hkdf", "hkdfExpand", "hkdfExtract", "hmac", "pbkdf2"],
    evp: ["evpBytesToKey"],
    scrypt: ["scrypt"],
    argon2: ["argon2d", "argon2i", "argon2id"],
    bcrypt: ["bcrypt", "bcryptString"],
  } as const;
  const names = Object.keys(SUBPATHS);

  it("match the exports map and the build entries", () => {
    const exported = Object.keys(pkg.exports).filter(
      (path) => !/^\.(?:\/ai|\/mcp|\/files)?$/u.test(path),
    );
    const inputs = buildConfig.entries?.flatMap((entry) =>
      typeof entry === "object" && entry.type === "bundle" ? [entry.input].flat() : [],
    );

    expect(exported).toEqual(names.map((name) => `./${name}`));
    expect(inputs).toEqual(expect.arrayContaining(names.map((name) => `./src/${name}.ts`)));
  });

  it.each(Object.entries(SUBPATHS))(
    "%s exports the root's functions and nothing else",
    async (name, expected) => {
      const module = (await import(`../src/${name}.ts`)) as Record<string, unknown>;

      expect(Object.keys(module).toSorted()).toEqual([...expected].toSorted());
      for (const key of expected) expect(module[key]).toBe(root[key]);
    },
  );
});

describe("rounds", () => {
  /* Node's digest looped as many rounds, each over the last digest's bytes or its hex. */
  function nodeRounds(
    name: string,
    input: string,
    options: Readonly<{ rounds: number; chain: "bytes" | "hex" }>,
  ) {
    const { rounds, chain } = options;
    let digest = createHash(name).update(input).digest();
    for (let round = 1; round < rounds; round++) {
      digest = createHash(name)
        .update(chain === "hex" ? digest.toString("hex") : digest)
        .digest();
    }
    return digest.toString("hex");
  }

  it("matches Node looping over the bytes or the hex of each digest", () => {
    for (const [name, node] of [
      ["sha256", "sha256"],
      ["sha512", "sha512"],
      ["sha3-256", "sha3-256"],
      ["md5", "md5"],
      ["ripemd160", "ripemd160"],
    ] as const) {
      for (const chain of ["bytes", "hex"] as const) {
        expect(create(name).hash("abc", { rounds: 1000, chain }).digest).toBe(
          nodeRounds(node, "abc", { rounds: 1000, chain }),
        );
      }
    }
  });

  it("chains bytes by default and reports rounds and chain only past one round", () => {
    const sha256 = create("sha256");
    expect(sha256.hash("abc", { rounds: 2 }).digest).toBe(
      nodeRounds("sha256", "abc", { rounds: 2, chain: "bytes" }),
    );
    expect(sha256.hash("abc", { rounds: 2 }).options).toEqual({
      encoding: "hex",
      rounds: 2,
      chain: "bytes",
    });
    expect(sha256.hash("abc", { rounds: 1, chain: "hex" })).toEqual(sha256.hash("abc"));
    expect(create("xxhash").hash("abc", { rounds: 2, seed: 1 } as XxhashOptions).options).toEqual({
      encoding: "hex",
      seed: 1,
      rounds: 2,
      chain: "bytes",
    });
  });

  it("is an option of every fixed-length digest and of no KDF", () => {
    for (const name of builtinAlgorithms) {
      const names = create(name)
        .info()
        .options.map((option) => option.name);
      const kdf = create(name).info().category === "password" || name === "hkdf";
      expect(names.includes("rounds") && names.includes("chain"), name).toBe(!kdf);
    }
  });

  it("refuses rounds that are not a positive integer and an unknown chain", () => {
    const sha256 = create("sha256");
    const loose = (value: object) => value as HashOptions;
    for (const rounds of [0, -1, 1.5, Number.NaN, 2 ** 31, "3"]) {
      expect(() => sha256.hash("abc", loose({ rounds }))).toThrow(InvalidOptionError);
    }
    expect(() => sha256.hash("abc", loose({ chain: "base64" }))).toThrow(
      "Invalid option chain=base64: use bytes or hex",
    );
  });

  it("refuses rounds for HMAC and the KDFs instead of running one", () => {
    expect(() => create("sha256").hash("abc", { key: "k", rounds: 2 })).toThrow(
      "Invalid option rounds=2: HMAC runs one round",
    );
    expect(() => create("pbkdf2").hash("abc", { salt: "00", rounds: 2 } as Pbkdf2Options)).toThrow(
      "pbkdf2 sets its cost with its own parameters",
    );
    expect(() => create("scrypt").hash("abc", { salt: "00", rounds: 2 } as ScryptOptions)).toThrow(
      "scrypt sets its cost with its own parameters",
    );
  });

  it("names only what HMAC and extension take when a parameter is unknown", () => {
    const names = (algorithm: string) => oneRoundOptions(create(algorithm)).map(({ name }) => name);
    const haval = create("haval");

    expect(names("haval")).toEqual(["passes", "bits"]);
    expect(names("sha256")).toEqual([]);
    expect(names("scrypt")).toEqual(["salt", "N", "r", "p", "keyLength"]);
    expect(() => checkedParameters(haval, { salt: "00" })).toThrow(
      /^Invalid option salt=00: haval takes passes, bits, rounds, chain$/u,
    );
    expect(() => checkedParameters(haval, { salt: "00" }, "HMAC runs one round")).toThrow(
      /^Invalid option salt=00: haval takes passes, bits$/u,
    );
    expect(() => checkedParameters(haval, { chain: "hex" }, "HMAC runs one round")).toThrow(
      /^Invalid option chain=hex: HMAC runs one round$/u,
    );
    expect(checkedParameters(haval, { rounds: "1", bits: "160" }, "HMAC runs one round")).toEqual({
      rounds: 1,
      bits: 160,
    });
  });
});

describe("key derivation", () => {
  const salt = "deadbeef00000000deadbeef00000000";

  it("matches Node's scrypt and reports the salt and cost", () => {
    const result = create("scrypt").hash("password", {
      salt,
      N: 1024,
      keyLength: 32,
    } as ScryptOptions);
    expect(result.digest).toBe(
      scryptSync("password", Buffer.from(salt, "hex"), 32, { N: 1024, r: 8, p: 1 }).toString("hex"),
    );
    expect(result.options).toMatchObject({ salt, N: 1024, r: 8, p: 1, keyLength: 32 });
  });

  it("matches Node's PBKDF2 for every digest it offers", () => {
    for (const digest of ["sha256", "sha384", "sha512", "sha3-256", "sha3-512"]) {
      const result = create("pbkdf2").hash("password", {
        salt,
        iterations: 1000,
        digest,
      } as Pbkdf2Options);
      expect(result.digest).toBe(
        pbkdf2Sync("password", Buffer.from(salt, "hex"), 1000, 64, digest).toString("hex"),
      );
    }
    // A key longer than one digest takes more than one block, and the last one is cut.
    const long = create("pbkdf2").hash("password", {
      salt,
      iterations: 3,
      digest: "sha256",
      keyLength: 100,
    } as Pbkdf2Options);
    expect(long.digest).toBe(
      pbkdf2Sync("password", Buffer.from(salt, "hex"), 3, 100, "sha256").toString("hex"),
    );
  });

  it("matches Node's HKDF for every digest it offers and reports salt and info", () => {
    const ikm = Uint8Array.fromHex("0b".repeat(22));
    const info = "f0f1f2f3f4f5f6f7f8f9";
    for (const digest of ["sha256", "sha384", "sha512", "sha3-256", "sha3-512"]) {
      const result = create("hkdf").hash(ikm, { salt, info, digest, keyLength: 42 } as HkdfOptions);
      expect(result.digest).toBe(
        Buffer.from(
          hkdfSync(digest, ikm, Buffer.from(salt, "hex"), Buffer.from(info, "hex"), 42),
        ).toString("hex"),
      );
      expect(result.options).toEqual({ encoding: "hex", digest, keyLength: 42, salt, info });
    }
  });

  it("runs PBKDF2 and HKDF over Whirlpool, which Node lacks", () => {
    /** PKCS-5 test 2 in VeraCrypt's `Tests.c`, a key longer than one Whirlpool digest. */
    const veracrypt =
      "507c366fee102e9ae28ad582727d270fe84d7f687acfb5e74367aa9893522b096e42df2c594a916d7e10aeb21a898fb98fe631a9d89f9826f4dacd7d6565de109591b48426ae43a1005b1eb83897a41e4bd26564bcfa1f3585db4f97656fbd24";
    /** PHP 8.5.11: `hash_pbkdf2("whirlpool", "password", "salt", 1000)`. */
    const php =
      "5ad7361484c7dde6b23e573c4b61d1fd16023fd6c0170d0b26d70f7ac8c683f06e767804750357b4032297c2ad36cbd84d01476c1298826b71f605dbcda9e055";
    /** PHP 8.5.11: `hash_hkdf("whirlpool", ...)` with RFC 5869's first test case. */
    const hkdf =
      "0d29f74ccd8640f44b0dd9638111c1b5766efed752af358109e2e7c9cd4a28ef2f90b2ad461fba0744d4";
    const pbkdf2 = create("pbkdf2");
    const options = { digest: "whirlpool", salt: "12345678", iterations: 5, keyLength: 96 };
    expect(pbkdf2.hash("password", options as Pbkdf2Options).digest).toBe(veracrypt);
    expect(
      pbkdf2.hash("password", {
        ...options,
        salt: "73616c74",
        iterations: 1000,
        keyLength: 64,
      } as Pbkdf2Options).digest,
    ).toBe(php);
    expect(
      create("hkdf").hash(Uint8Array.fromHex("0b".repeat(22)), {
        digest: "whirlpool",
        salt: "000102030405060708090a0b0c",
        info: "f0f1f2f3f4f5f6f7f8f9",
        keyLength: 42,
      } as HkdfOptions).digest,
    ).toBe(hkdf);
  });

  it("reads a missing HKDF salt as zeros instead of drawing one", () => {
    const result = create("hkdf").hash("secret");
    expect(result.digest).toBe(
      Buffer.from(hkdfSync("sha256", "secret", new Uint8Array(32), "", 32)).toString("hex"),
    );
    expect(result.options).toEqual({ encoding: "hex", digest: "sha256", keyLength: 32 });
  });

  it("refuses an HKDF info that is not hex and a key past 255 digests", () => {
    const hkdf = create("hkdf");
    expect(() => hkdf.hash("x", { info: "0x01" } as HkdfOptions)).toThrow(
      "Invalid option info=4 characters: must be hex digit pairs, without a 0x prefix",
    );
    expect(() => hkdf.hash("x", { keyLength: 255 * 32 + 1 } as HkdfOptions)).toThrow(
      "Invalid option keyLength=8161: must be 1 to 8160 bytes",
    );
    expect(
      hkdf.hash("x", { digest: "sha512", keyLength: 255 * 64 } as HkdfOptions).digestLength,
    ).toBe(255 * 64);
    expect(() => hkdf.hash("x", { digest: "md5" } as HkdfOptions)).toThrow(
      "Invalid option digest=md5",
    );
  });

  it("derives OpenSSL's key and IV with EVP_BytesToKey for each digest", () => {
    /** `openssl enc -aes-256-cbc -P -pass pass:password -S 0102030405060708 -md <digest>`. */
    const vectors = {
      md5: "e7b0971e52ca5cc8d0539fb3412f6316f7ba2e6ee293d9f3457b99436b51ce028d450e2ed75a84a923d4eac9fe49226b",
      sha1: "37ebd7b0dda7cbc993a9de9962e1dc2551ef134d19e96e7ce1fa3eadb854dcb504bc65de80fed6862403ff9fbb0c2f43",
      sha256:
        "2435177f1410536baad2acc155c0f94783d58384573cb0f72157443606285d3ff96efc044e0f1613bf324245c95e7411",
    };
    const evp = create("evp-bytestokey");
    for (const [digest, expected] of Object.entries(vectors)) {
      const result = evp.hash("password", {
        digest,
        salt: "0102030405060708",
      } as EvpBytesToKeyOptions);
      expect(result.digest, digest).toBe(expected);
      expect(result.options).toEqual({
        encoding: "hex",
        digest,
        iterations: 1,
        keyLength: 32,
        ivLength: 16,
        salt: "0102030405060708",
      });
    }
    /** `openssl enc -aes-128-cbc -P -pass pass:password -nosalt -md md5`. */
    expect(evp.hash("password", { keyLength: 16 } as EvpBytesToKeyOptions).digest).toBe(
      "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08",
    );
    /** `openssl enc -des-cbc -P -pass pass:secret -S a1b2c3d4e5f60718 -md sha256`. */
    const des = { digest: "sha256", salt: "a1b2c3d4e5f60718", keyLength: 8, ivLength: 8 };
    expect(evp.hash("secret", des as EvpBytesToKeyOptions).digest).toBe(
      "a7e68756e88549d2d7d6a267f1379051",
    );
  });

  it("derives CryptoJS EvpKDF output past one key and past one iteration", () => {
    const evp = create("evp-bytestokey");
    const salt = "0102030405060708";
    /** crypto-js 4.2.0: `EvpKDF.create({ keySize: 36 }).compute("password", salt)`. */
    expect(evp.hash("password", { salt, keyLength: 128 } as EvpBytesToKeyOptions).digest).toBe(
      "e7b0971e52ca5cc8d0539fb3412f6316f7ba2e6ee293d9f3457b99436b51ce028d450e2ed75a84a923d4eac9fe49226b19ebc118602201f8c0d0798d321aa279b0cccbdb6f705ffa4b672aa277fc5ea66a5dd99cedc46e0a697eccb3fa3c9176e97d1daa8f75383e402073799c137f7683d06d0838314ba64b3d2576b449433021edd225540e98ba10a6f00cd679611b",
    );
    /** crypto-js 4.2.0: `EvpKDF.create({ keySize: 12, iterations: 1000 })` over the same input. */
    expect(evp.hash("password", { salt, iterations: 1000 } as EvpBytesToKeyOptions).digest).toBe(
      "2699a412f542751988e26bb58932380585bb8c6bfa9bf3745af25d787fe80d519d89aec48c5a6e415bfd5112f3c8abbb",
    );
    expect(evp.hash("password", { salt, ivLength: 0 } as EvpBytesToKeyOptions).digest).toBe(
      "e7b0971e52ca5cc8d0539fb3412f6316f7ba2e6ee293d9f3457b99436b51ce02",
    );
  });

  it("refuses an EVP_BytesToKey salt that is not 8 bytes and a hash OpenSSL enc does not take", () => {
    const evp = create("evp-bytestokey");
    const derive = (options: Readonly<EvpBytesToKeyOptions>) => () => evp.hash("x", options);
    expect(derive({ salt: "01020304" })).toThrow("Invalid option salt=01020304: must be 8 bytes");
    expect(derive({ digest: "sha512" })).toThrow(
      "Invalid option digest=sha512: use one of md5, sha1, sha256",
    );
    expect(derive({ digest: "constructor" })).toThrow("Invalid option digest=constructor");
    for (const ivLength of [-1, 1.5, Number.NaN]) {
      expect(derive({ ivLength })).toThrow(`Invalid option ivLength=${ivLength}`);
    }
    for (const value of [0, -1, 1.5]) {
      expect(derive({ keyLength: value })).toThrow(`Invalid option keyLength=${value}`);
      expect(derive({ iterations: value })).toThrow(`Invalid option iterations=${value}`);
    }
    expect(derive({ rounds: 2 })).toThrow(HashError);
  });

  it("draws a fresh 32-byte salt when none is given and names it", () => {
    const first = create("scrypt").hash("password", { N: 1024 } as ScryptOptions);
    const second = create("scrypt").hash("password", { N: 1024 } as ScryptOptions);
    expect(first.options["salt"]).toMatch(/^[0-9a-f]{64}$/);
    expect(first.options["salt"]).not.toBe(second.options["salt"]);
  });

  it("rejects a digest name inherited from Object.prototype", () => {
    expect(() =>
      create("pbkdf2").hash("x", { salt, digest: "constructor" } as Pbkdf2Options),
    ).toThrow(/Invalid option digest=constructor/);
  });

  it("derives with a tiny N", () => {
    const result = create("scrypt").hash("pw", {
      salt,
      N: 2,
      r: 1,
      p: 1,
      keyLength: 16,
    } as ScryptOptions);
    expect(result.digest).toBe(
      scryptSync("pw", Buffer.from(salt, "hex"), 16, { N: 2, r: 1, p: 1 }).toString("hex"),
    );
  });

  it("takes an empty salt as bytes and as text, the way RFC 7914 opens its vectors", () => {
    for (const empty of [new Uint8Array(0), ""]) {
      const result = create("scrypt").hash("", {
        salt: empty,
        N: 16,
        r: 1,
        p: 1,
        keyLength: 64,
      } as ScryptOptions);
      expect(result.digest).toBe(
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
      );
      expect(result.options["salt"]).toBe("");
      expect(
        create("pbkdf2").hash("pw", { salt: empty, iterations: 1 } as Pbkdf2Options).digest,
      ).toBe(pbkdf2Sync("pw", "", 1, 64, "sha512").toString("hex"));
    }
    expect(
      create("hkdf").hash(Uint8Array.fromHex("0b".repeat(22)), {
        salt: "",
        keyLength: 42,
      } as HkdfOptions).digest,
    ).toBe("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
  });

  it("leaves the empty salt to the algorithms that set a minimum", () => {
    const salt = { salt: "" };
    expect(() => create("argon2id").hash("pw", salt as Argon2Options)).toThrow(
      "must be at least 8 bytes",
    );
    expect(() => create("bcrypt").hash("pw", salt as BcryptOptions)).toThrow("must be 16 bytes");
    expect(() => create("evp-bytestokey").hash("pw", salt as EvpBytesToKeyOptions)).toThrow(
      "must be 8 bytes",
    );
  });

  it("matches the RFC 7914 vector with p above 1", () => {
    const result = create("scrypt").hash("password", {
      salt: "NaCl",
      saltEncoding: "utf8",
      N: 1024,
      r: 8,
      p: 16,
    } as ScryptOptions);
    expect(result.digest).toBe(
      "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
    );
  });

  it("refuses the costs RFC 7914 rules out, as OpenSSL did", () => {
    expect(() => create("scrypt").hash("pw", { salt, N: 65536, r: 1 } as ScryptOptions)).toThrow(
      /Invalid option N=65536/,
    );
    expect(
      create("scrypt").hash("pw", { salt, N: 32768, r: 1, keyLength: 16 } as ScryptOptions).digest,
    ).toBe(
      scryptSync("pw", Buffer.from(salt, "hex"), 16, { N: 32768, r: 1, p: 1 }).toString("hex"),
    );
    expect(() =>
      create("scrypt").hash("pw", { salt, N: 2, r: 1, p: 2 ** 24 } as ScryptOptions),
    ).toThrow(/Invalid option p=16777216/);
  });

  it("refuses costs and key lengths above a C int before any work, as OpenSSL did", () => {
    const tooLarge = 2 ** 31;
    expect(() =>
      create("pbkdf2").hash("pw", { salt, iterations: tooLarge } as Pbkdf2Options),
    ).toThrow(/Invalid option iterations=2147483648/);
    expect(() =>
      create("pbkdf2").hash("pw", { salt, iterations: 1, keyLength: tooLarge } as Pbkdf2Options),
    ).toThrow(/Invalid option keyLength=2147483648/);
    expect(() =>
      create("scrypt").hash("pw", { salt, N: 2, r: 1, keyLength: tooLarge } as ScryptOptions),
    ).toThrow(/Invalid option keyLength=2147483648/);
  });

  it("refuses zero r, p and keyLength", () => {
    for (const cost of [{ r: 0 }, { p: 0 }, { keyLength: 0 }]) {
      expect(() =>
        create("scrypt").hash("pw", { salt, N: 1024, ...cost } as ScryptOptions),
      ).toThrow(/must be a positive integer/);
    }
    expect(() => create("pbkdf2").hash("pw", { salt, keyLength: 0 } as Pbkdf2Options)).toThrow(
      /must be a positive integer/,
    );
  });

  it("states collision and preimage strength apart", () => {
    expect(create("sha256").info().securityNote).toMatch(
      /^128-bit collision resistance, 256-bit preimage/,
    );
    expect(create("hash160").info().securityNote).toMatch(/^80-bit collision resistance/);
  });

  it("matches Node's Argon2 and reports the salt and cost, never the secret", () => {
    for (const name of ["argon2id", "argon2i", "argon2d"] as const) {
      const result = create(name).hash("password", {
        salt,
        memory: 64,
        iterations: 2,
        parallelism: 2,
        secret: "0102",
        associatedData: "ff",
      } as Argon2Options);
      expect(result.digest).toBe(
        argon2Sync(name, {
          message: "password",
          nonce: Buffer.from(salt, "hex"),
          memory: 64,
          passes: 2,
          parallelism: 2,
          tagLength: 32,
          secret: Buffer.from("0102", "hex"),
          associatedData: Buffer.from("ff", "hex"),
        }).toString("hex"),
      );
      expect(result.options).toEqual({
        encoding: "hex",
        memory: 64,
        iterations: 2,
        parallelism: 2,
        keyLength: 32,
        associatedData: "ff",
        salt,
      });
    }
  });

  it("draws an Argon2 salt that verify then needs", () => {
    const argon2 = create("argon2id");
    const cost = { memory: 8, iterations: 1, parallelism: 1 } as Argon2Options;
    const result = argon2.hash("pw", cost);
    expect(String(result.options["salt"])).toMatch(/^[0-9a-f]{64}$/);
    expect(argon2.info().options.find((option) => option.name === "salt")?.random).toBe(true);
    expect(() => argon2.hash("pw", { ...cost, salt: "00" } as Argon2Options)).toThrow(
      "Invalid option salt=1 bytes",
    );
    expect(() => argon2.hash("pw", { ...cost, secret: "abc" } as Argon2Options)).toThrow(
      InvalidOptionError,
    );
    expect(() => argon2.hash("pw", { ...cost, salt, rounds: 2 } as Argon2Options)).toThrow(
      "argon2id sets its cost with its own parameters",
    );
  });

  it("rejects bad cost parameters", () => {
    expect(() => create("scrypt").hash("x", { salt, N: 1000 } as ScryptOptions)).toThrow(
      InvalidOptionError,
    );
    expect(() => create("pbkdf2").hash("x", { salt, iterations: 0 } as Pbkdf2Options)).toThrow(
      InvalidOptionError,
    );
  });
});

describe("extendDigest", () => {
  const text = (value: string) => new TextEncoder().encode(value);
  const node = new Set(["md5", "sha1", "sha256", "sha512", "ripemd160"]);

  it("forges the digest from the issue without the secret", () => {
    const forged = extendDigest({
      algorithm: "sha256",
      digest: Uint8Array.fromHex(
        "ca2c6fe0b879f58a8afea413fef7202c94a5156ccfb5d22c4ef690af5117a081",
      ),
      message: text("data"),
      secretLength: 6,
      suffix: text("append"),
    });

    expect(forged.digest.toHex()).toBe(
      "5e6f4311f409a57a899e8e36fc5c9d27bc5fd5d5f797ad693004d34815a81214",
    );
    expect(forged.padding.toHex()).toBe(`80${"00".repeat(45)}0000000000000050`);
    expect(forged.message.toHex()).toBe(
      `${text("data").toHex()}${forged.padding.toHex()}${text("append").toHex()}`,
    );
  });

  it("lists the Merkle-Damgard hashes whose digest is the whole state", () => {
    expect(extendableAlgorithms()).toEqual([
      "sha256",
      "sha512",
      "ripemd160",
      "ripemd320",
      "whirlpool",
      "md5",
      "md4",
      "sha1",
      "sha0",
      "ripemd128",
      "ripemd256",
      "haval",
      "tiger",
    ]);
  });

  it("forges Whirlpool past its 256-bit length, the digest PHP gives for the forged message", () => {
    /* PHP 8.5.11: hash("whirlpool", "k3y" . "user=a" . $padding . "&admin=1"). */
    const forged = extendDigest({
      algorithm: "whirlpool",
      digest: Uint8Array.fromHex(
        "945d4d0498c790d2bf21ad8a821ba6f71aebb1aec83a767d1906aff6c0f37dbfb35b9cfb49cb3927330dd7672e01d6439700358c3639e19ad7666209d98d4503",
      ),
      message: text("user=a"),
      secretLength: 3,
      suffix: text("&admin=1"),
    });

    expect(forged.padding.toHex()).toBe(`80${"00".repeat(53)}48`);
    expect(forged.digest.toHex()).toBe(
      "50ac4fb64f8dd0a2425bc0fbfc994b143986e46bc9db2b73da35391c86566ff05bf06fa39cabfcddb15cd50b2c32e802c4efd6a2f29448efb53451cab3fba7b2",
    );
  });

  it("forges Tiger with its 0x01 padding, the digest PHP gives for the forged message", () => {
    /* PHP 8.5.11: hash("tiger192,3", "k3y" . "user=a" . $padding . "&admin=1"). */
    const forged = extendDigest({
      algorithm: "tiger",
      digest: Uint8Array.fromHex("d964522e774be39f8b2aa2030517c6359e0bb218a4395079"),
      message: text("user=a"),
      secretLength: 3,
      suffix: text("&admin=1"),
    });

    expect(forged.padding.toHex()).toBe(`01${"00".repeat(46)}4800000000000000`);
    expect(forged.digest.toHex()).toBe("d785c8e6b480bd9daa9cce15eef070584bedcbbc11f7a244");
  });

  it.each([
    [
      3,
      "74d434e738a3f4239f5f88ae2d66b0cf5bbe862346f8efac6924920da10ad1c7",
      "19",
      "d2cf644f40e852da1d52b32e0d5e28e75edf643c2b1273c198fe1b68baf83ee3",
    ],
    [
      4,
      "206c3be5e68bae6a479028c23a69b369bc643dc7d106260a89b4a8f4506334f2",
      "21",
      "742f315b0257b1345e7fc65dcf9fef3b963d1d3f72f19c50cec93da4676a45e0",
    ],
    [
      5,
      "b2b41bfa4b9c862f960220704f6e08af340be7e9af3489640f878ad6f0cceef4",
      "29",
      "075623c5e7211e31323794f110b5a74f774ead5d3e2c2c2f1cfeb212f66d98dd",
    ],
  ] as const)(
    "forges HAVAL-256 in %i passes past its version field, the digest PHP gives",
    (passes, known, ...forgery) => {
      const [field, expected] = forgery;
      /* PHP 8.5.11: hash("haval256,<passes>", "k3y" . "user=a" . $padding . "&admin=1"). */
      const forged = extendDigest({
        algorithm: "haval",
        parameters: { passes, bits: 256 },
        digest: Uint8Array.fromHex(known),
        message: text("user=a"),
        secretLength: 3,
        suffix: text("&admin=1"),
      });

      expect(forged.padding.toHex()).toBe(`01${"00".repeat(108)}${field}404800000000000000`);
      expect(forged.digest.toHex()).toBe(expected);
      expect(forged.parameters).toEqual({ passes, bits: 256 });
    },
  );

  it("reports HAVAL's default passes when only bits is given", () => {
    const forged = extendDigest({
      algorithm: "haval",
      parameters: { bits: 256 },
      digest: Uint8Array.fromHex(
        "74d434e738a3f4239f5f88ae2d66b0cf5bbe862346f8efac6924920da10ad1c7",
      ),
      message: text("user=a"),
      secretLength: 3,
      suffix: text("&admin=1"),
    });

    expect(forged.parameters).toEqual({ passes: 3, bits: 256 });
    expect(forged.digest.toHex()).toBe(
      "d2cf644f40e852da1d52b32e0d5e28e75edf643c2b1273c198fe1b68baf83ee3",
    );
  });

  it("forges HAVAL-256 when the padding spills into a second block, as PHP does", () => {
    /* PHP 8.5.11: hash("haval256,5", "k3y" . str_repeat("a", 116) . $padding . "&admin=1"). */
    const forged = extendDigest({
      algorithm: "haval",
      parameters: { passes: 5, bits: 256 },
      digest: Uint8Array.fromHex(
        "5058f1dc3b15a94df55d1f92348a01d01c8333b12ab90beec31c0dc469deedeb",
      ),
      message: text("a".repeat(116)),
      secretLength: 3,
      suffix: text("&admin=1"),
    });

    expect(forged.padding).toHaveLength(137);
    expect(forged.digest.toHex()).toBe(
      "78cb4c57b9c7381f248720cef1911df7fdbe2d39a656ffe53a9cf38b9e57d8dc",
    );
  });

  it.each([
    "sha256",
    "sha512",
    "ripemd160",
    "ripemd320",
    "whirlpool",
    "md5",
    "md4",
    "sha1",
    "sha0",
    "ripemd128",
    "ripemd256",
    "haval passes 3",
    "haval passes 4",
    "haval passes 5",
    "tiger",
  ])("%s matches the hash of the secret and the forged message at every block offset", (row) => {
    const [name = row, passes] = row.split(" passes ");
    const parameters: Record<string, number> =
      passes === undefined ? {} : { passes: Number(passes), bits: 256 };
    const algorithm = create(name);
    const hash = (bytes: Uint8Array) =>
      algorithm.hash(bytes, parameters as HashOptions).digest as string;
    for (let prefix = 0; prefix <= 260; prefix += 7) {
      for (const suffixLength of [0, 1, 55, 64, 129]) {
        const secretLength = prefix % 19;
        const secret = Uint8Array.from({ length: secretLength }, (_, i) => i + 1);
        const message = Uint8Array.from({ length: prefix - secretLength }, (_, i) => i ^ 0x5a);
        const suffix = Uint8Array.from({ length: suffixLength }, (_, i) => 255 - i);
        const known = new Uint8Array([...secret, ...message]);
        const forged = extendDigest({
          algorithm: name,
          parameters,
          digest: Uint8Array.fromHex(hash(known)),
          message,
          secretLength,
          suffix,
        });
        const full = new Uint8Array([...secret, ...forged.message]);

        expect(forged.digest.toHex()).toBe(hash(full));
        if (node.has(name)) {
          expect(forged.digest.toHex()).toBe(createHash(name).update(full).digest("hex"));
        }
      }
    }
  });

  it.each([
    "sha224",
    "sha384",
    "sha512-224",
    "sha512-256",
    "sha512-half",
    "sha3-256",
    "md2",
    "ntlm",
    "hash160",
  ])("refuses %s, whose digest is not a state it can resume from", (algorithm) => {
    const call = () =>
      extendDigest({
        algorithm,
        digest: new Uint8Array(32),
        message: new Uint8Array(),
        secretLength: 1,
        suffix: new Uint8Array(),
      });

    expect(call).toThrow(InvalidOptionError);
    expect(call).toThrow("cannot be extended, use one of sha256, sha512");
  });

  it("names bits 256 when HAVAL folds its state away, whatever the passes", () => {
    const base = {
      algorithm: "haval",
      digest: new Uint8Array(32),
      message: new Uint8Array(),
      secretLength: 1,
      suffix: new Uint8Array(),
    };

    expect(() => extendDigest(base)).toThrow(
      "Invalid option bits=128: haval extends with bits 256, where the digest is the whole state",
    );
    expect(() => extendDigest({ ...base, parameters: { passes: 5, bits: 224 } })).toThrow(
      "Invalid option bits=224: haval extends with bits 256",
    );
  });

  it("refuses a second round and an option the algorithm doesn't declare", () => {
    const base = {
      algorithm: "md5",
      digest: new Uint8Array(16),
      message: new Uint8Array(),
      secretLength: 1,
      suffix: new Uint8Array(),
    };

    expect(() => extendDigest({ ...base, parameters: { rounds: 2 } })).toThrow(
      "Invalid option rounds=2: a second round hides the state, so it can't be extended",
    );
    expect(() => extendDigest({ ...base, parameters: { chain: "hex" } })).toThrow(
      "Invalid option chain=hex",
    );
    expect(() => extendDigest({ ...base, algorithm: "haval", parameters: { bitz: 256 } })).toThrow(
      /^Invalid option bitz=256: haval takes passes, bits$/u,
    );
    expect(extendDigest({ ...base, parameters: { rounds: 1 } }).parameters).toEqual({});
  });

  it("refuses a digest of the wrong length, a bad secret length and anything but bytes", () => {
    const base = {
      algorithm: "md5",
      digest: new Uint8Array(16),
      message: new Uint8Array(),
      secretLength: 4,
      suffix: new Uint8Array(),
    };

    expect(() => extendDigest({ ...base, digest: new Uint8Array(20) })).toThrow(
      "md5 digests are 16 bytes",
    );
    for (const secretLength of [-1, 1.5, Number.NaN, 2 ** 53]) {
      expect(() => extendDigest({ ...base, secretLength })).toThrow(InvalidOptionError);
    }
    for (const key of ["digest", "message", "suffix"] as const) {
      expect(() => extendDigest({ ...base, [key]: "abc" as unknown as Uint8Array })).toThrow(
        `${key} must be a Uint8Array`,
      );
    }
  });

  it("lets a hasher resume only from a whole state on a block boundary", () => {
    expect(() => new Sha256Hasher().resume(new Uint8Array(31), 64)).toThrow(HashError);
    expect(() => new Sha256Hasher().resume(new Uint8Array(32), 63)).toThrow(HashError);
    expect(() => new Sha256Hasher().resume(new Uint8Array(32), Number.NaN)).toThrow(HashError);
    expect(() => new Sha224Hasher().resume(new Uint8Array(28), 64)).toThrow(HashError);
    expect(() => new HavalHasher(3, 128).resume(new Uint8Array(16), 128)).toThrow(
      "a 16-byte digest leaves part of the state out",
    );
    expect(() => new HavalHasher(3, 256).resume(new Uint8Array(32), 64)).toThrow(
      "resume takes a 32-byte digest and a multiple of 128 bytes",
    );
    expect(() => new Sha256Hasher().resume("x".repeat(32) as unknown as Uint8Array, 64)).toThrow(
      "digest must be a Uint8Array",
    );
  });
});

describe("hash with a list", () => {
  it("hashes every input with the same options, in order", () => {
    const results = create("sha256").hash(["a", new Uint8Array([0, 255])], {
      encoding: "base64",
    });

    expect(results.map((result) => result.digest)).toEqual([
      createHash("sha256").update("a").digest("base64"),
      createHash("sha256")
        .update(Buffer.from([0, 255]))
        .digest("base64"),
    ]);
  });

  it("draws a salt per password, like hashing each on its own", () => {
    const [first, second] = new Scrypt().hash(["same", "same"], { N: 1024 });

    expect(first?.options["salt"]).not.toBe(second?.options["salt"]);
    expect(first?.digest).not.toBe(second?.digest);
  });

  it("works for an algorithm registered from outside", () => {
    class Md5Again extends Md5 {}

    expect(new Md5Again().hash(["x"]).map((result) => result.digest)).toEqual([
      createHash("md5").update("x").digest("hex"),
    ]);
  });

  it("gives every KDF and HMAC the list, and a single input a single result", () => {
    const salt = "73616c7473616c74";
    for (const name of ["pbkdf2", "scrypt", "argon2id", "bcrypt", "hkdf", "evp-bytestokey"]) {
      const options = {
        salt: name === "bcrypt" ? salt.repeat(2) : salt,
        ...(name === "pbkdf2" ? { iterations: 1 } : {}),
        ...(name === "scrypt" ? { N: 16 } : {}),
        ...(name === "argon2id" ? { memory: 32, iterations: 1 } : {}),
        ...(name === "bcrypt" ? { cost: 4 } : {}),
      } as HashOptions;
      const algorithm = create(name);
      const list = algorithm.hash(["a", "b"], options).map((result) => result.digest);

      expect([name, list]).toEqual([
        name,
        [algorithm.hash("a", options).digest, algorithm.hash("b", options).digest],
      ]);
    }
    expect(create("sha1").hash(["a"], { key: "k" })[0]?.digest).toBe(
      createHmac("sha1", "k").update("a").digest("hex"),
    );
  });
});

describe("identifyDigest", () => {
  it("reads a list into one identity per hash, in order", () => {
    const md5 = createHash("md5").update("x").digest("hex");
    const found = identifyDigest([
      md5,
      "$2b$05$QsIsJOmzLmIuvm2cp78uNewLvFwT6DZugTSNTOPcOuByusi7cqLHy",
    ]);

    expect(found.map((identity) => identity.reading)).toEqual(["hex", "format"]);
    expect(found[0]).toEqual(identifyDigest(md5));
    expect(() => identifyDigest(["00", ""])).toThrow("must not be empty");
  });

  /** `password` as mkpasswd, openssl passwd, htpasswd, argon2, passlib and Django wrote it. */
  const FORMATS: readonly (readonly [string, string, string | undefined])[] = [
    ["$2b$05$QsIsJOmzLmIuvm2cp78uNewLvFwT6DZugTSNTOPcOuByusi7cqLHy", "bcrypt", "bcrypt"],
    ["$2y$10$ohjdIMwX4ixMxLrzKd3ruuMwvA1nrvwq5Fg7NGIxz7jR3vsgR93wa", "bcrypt", "bcrypt"],
    [
      "$6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/",
      "sha512crypt",
      undefined,
    ],
    ["$5$saltsalt$gOjOtoMpVhru2uyjeJSEc/JaLQWOXMNmlOnj6T4AtC.", "sha256crypt", undefined],
    ["$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/", "md5crypt", undefined],
    ["$apr1$saltsalt$yAAkm4libquA.ZWLHbSBq/", "apr1", undefined],
    [
      "$y$j9T$SvJBRoE0tLcBbw6qYN7MW/$yz2D1Q1DrXJRuWn9pNp.BYmXW7f//xLYS0HAxdTklDD",
      "yescrypt",
      undefined,
    ],
    [
      "$7$CU..../....6C.kkSqZ9FAxB678v8JRN1$qC9lVMZO0da0sYoJTQxB6OdqgtB6ihPGgjCMzm8a4H5",
      "scrypt-crypt",
      undefined,
    ],
    [
      "$argon2id$v=19$m=1024,t=2,p=2$c29tZXNhbHRzYWx0$8mkYn4qtK5HHJtQQI+FNQKE4UECfkb5diD560/y7mZs",
      "argon2id",
      "argon2id",
    ],
    [
      "$scrypt$ln=10,r=8,p=1$c2FsdHNhbHQ$AOLXEESCcPmf2DxU3D47ZJxp5ZTcHC0S2Mb2eFXc4tI",
      "scrypt",
      "scrypt",
    ],
    [
      "$pbkdf2-sha256$1000$c2FsdHNhbHQ$E196ZhRPzw.wA84EjzHwJO1cv/MFJdO6C/sxmUeTYqY",
      "pbkdf2-sha256",
      "pbkdf2",
    ],
    [
      "$pbkdf2-sha512$1000$c2FsdHNhbHQ$Q6v4xwJ8a9nWPp2BeEoAYYhHSo2xRmPWART17vTpSxt2q6iNp7BOozW557qqa95eNjUO4gKs0CyvJbYGGku1tA",
      "pbkdf2-sha512",
      "pbkdf2",
    ],
    ["$pbkdf2$1000$c2FsdHNhbHQ$6f6/9Uv85mj94wGsyFVjzJ3HHvY", "pbkdf2-sha1", undefined],
    [
      "pbkdf2_sha256$1000$saltsalt$E196ZhRPzw+wA84EjzHwJO1cv/MFJdO6C/sxmUeTYqY=",
      "django-pbkdf2",
      "pbkdf2",
    ],
    ["*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19", "mysql41", "sha1"],
  ];

  it.each(FORMATS)("names %s by its prefix", (text, name, algorithm) => {
    const found = identifyDigest(`  ${text}\n`);

    expect(found.reading).toBe("format");
    expect(found.candidates).toHaveLength(1);
    expect(found.candidates[0]).toMatchObject({ name, fit: "format" });
    expect(found.candidates[0]!.algorithm).toBe(algorithm);
  });

  it.each(FORMATS.filter(([, , algorithm]) => algorithm !== undefined))(
    "reads the salt, costs and digest out of %s so hashing the password matches",
    (text) => {
      const [candidate] = identifyDigest(text).candidates;
      const { algorithm, expected, parameters, salt } = candidate!;
      const result = create(algorithm!).hash("password", {
        ...parameters,
        ...(salt === undefined ? {} : { salt: Uint8Array.fromHex(salt) }),
      } as HashOptions);

      expect(result.digest).toBe(expected);
    },
  );

  it("reads MySQL 4.1 as SHA-1 over the SHA-1 bytes", () => {
    const inner = createHash("sha1").update("password").digest();
    const mysql = `*${createHash("sha1").update(inner).digest("hex").toUpperCase()}`;

    expect(identifyDigest(mysql).candidates[0]).toMatchObject({
      algorithm: "sha1",
      parameters: { rounds: 2 },
      expected: createHash("sha1").update(inner).digest("hex"),
    });
  });

  it("keeps a format this package cannot compute without the call", () => {
    const [bcrypt] = identifyDigest(FORMATS[0]![0].replace("$2b$", "$2x$")).candidates;
    const [sha1] = identifyDigest(
      "$pbkdf2$1000$c2FsdHNhbHQ$6f6/9Uv85mj94wGsyFVjzJ3HHvY",
    ).candidates;
    const legacy =
      "$argon2i$v=16$m=65536,t=2,p=1$c29tZXNhbHQ$9sTbSlTio3Biev89thdrlKKiCaYsjjYVJxGAL3swxpQ";
    const [old] = identifyDigest(legacy).candidates;

    expect(bcrypt).toEqual({
      name: "bcrypt",
      label: "bcrypt",
      fit: "format",
      note: "cost 5, $2x$ is crypt_blowfish's sign bug",
    });
    expect(sha1!.algorithm).toBeUndefined();
    expect(sha1!.note).toContain("over sha1, while pbkdf2 here takes sha256");
    expect(old).toMatchObject({
      name: "argon2i",
      fit: "format",
      note: "version 16, while this package runs 19",
    });
    expect(old!.algorithm).toBeUndefined();
    expect(identifyDigest(legacy.replace("v=16$", "")).candidates[0]!.note).toBe(old!.note);
  });

  it.each([
    "$pbkdf2-sha256$1000$A$E196ZhRPzw.wA84EjzHwJO1cv/MFJdO6C/sxmUeTYqY",
    "$argon2id$v=19$m=1,t=1,p=1$A$c29tZXNhbHQ",
  ])("takes %s, whose salt is not base64, for its prefix alone", (text) => {
    expect(identifyDigest(text).candidates[0]!.fit).toBe("prefix");
  });

  it("takes a cost past ten digits for a broken layout, not Infinity", () => {
    const huge = `$argon2id$v=19$m=${"9".repeat(400)},t=2,p=2$c29tZXNhbHQ$c29tZXNhbHQ`;

    expect(identifyDigest(huge).candidates).toEqual([
      { name: "argon2id", label: "Argon2id, PHC string", fit: "prefix" },
    ]);
  });

  it("names a format by its prefix when the rest does not fit", () => {
    expect(identifyDigest("$2b$05$truncated").candidates).toEqual([
      { name: "bcrypt", label: "bcrypt", fit: "prefix" },
    ]);
    expect(identifyDigest("$argon2id$v=19$m=1024").candidates[0]).toEqual({
      name: "argon2id",
      label: "Argon2id, PHC string",
      fit: "prefix",
    });
  });

  it("lists the fixed digests of that length, then those this package lacks, then the KDFs", () => {
    const md5 = createHash("md5").update("hello").digest();
    const found = identifyDigest(md5.toString("hex").toUpperCase());

    expect(found).toMatchObject({ reading: "hex", length: 16, hex: md5.toString("hex") });
    expect(
      found.candidates.map((candidate) => [candidate.name, candidate.fit, candidate.algorithm]),
    ).toEqual([
      ["md5", "length", "md5"],
      ["md4", "length", "md4"],
      ["md2", "length", "md2"],
      ["ntlm", "length", "ntlm"],
      ["ripemd128", "length", "ripemd128"],
      ["haval", "length", "haval"],
      ["haval", "length", "haval"],
      ["haval", "length", "haval"],
      ["murmur", "length", "murmur"],
      ["murmur", "length", "murmur"],
      ["lm", "length", undefined],
      ["shake128", "length", "shake128"],
      ["shake256", "length", "shake256"],
      ...["scrypt", "pbkdf2", "hkdf", "evp-bytestokey", "argon2id", "argon2i", "argon2d"].map(
        (name) => [name, "keyLength", name],
      ),
    ]);
    expect(found.candidates.at(-1)!.parameters).toEqual({ keyLength: 16 });
    const haval = (length: number): unknown[] =>
      identifyDigest("00".repeat(length))
        .candidates.filter((candidate) => candidate.name === "haval")
        .map((candidate) => candidate.parameters);
    expect(haval(16)).toEqual([undefined, { passes: 4 }, { passes: 5 }]);
    expect(haval(32)).toEqual([{ bits: 256 }, { passes: 4, bits: 256 }, { passes: 5, bits: 256 }]);
  });

  it("puts Tiger first among 24-byte digests and names Tiger2 without computing it", () => {
    const found = identifyDigest("2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93");

    expect(
      found.candidates
        .filter((candidate) => candidate.fit === "length")
        .map((candidate) => [candidate.name, candidate.algorithm]),
    ).toEqual([
      ["tiger", "tiger"],
      ["haval", "haval"],
      ["haval", "haval"],
      ["haval", "haval"],
      ["tiger2", undefined],
      ["shake128", "shake128"],
      ["shake256", "shake256"],
    ]);
  });

  it("computes Whirlpool for a 64-byte digest and names its older revisions without computing them", () => {
    const found = identifyDigest(create("whirlpool").hash("abc").digest as string);

    expect(
      found.candidates
        .filter((candidate) => candidate.fit === "length")
        .map((candidate) => [candidate.name, candidate.algorithm]),
    ).toEqual([
      ["sha512", "sha512"],
      ["sha3-512", "sha3-512"],
      ["shake256", "shake256"],
      ["blake2b", "blake2b"],
      ["whirlpool", "whirlpool"],
      ["whirlpool-t", undefined],
      ["whirlpool-0", undefined],
      ["streebog512", undefined],
      ["shake128", "shake128"],
    ]);
  });

  it("reads base64 in either alphabet, padded or not, after hex fails", () => {
    const digest = createHash("sha256").update("abc").digest();
    for (const text of [digest.toString("base64"), digest.toString("base64url")]) {
      expect(identifyDigest(text)).toMatchObject({
        reading: "base64",
        length: 32,
        hex: digest.toString("hex"),
      });
    }
    expect(identifyDigest(digest.toString("base64").replace(/=+$/, "")).length).toBe(32);
  });

  it("puts keccak256 first after 0x and leaves KDFs out below 16 bytes", () => {
    const prefixed = identifyDigest(`0x${"ab".repeat(32)}`);
    const crc = identifyDigest("cbf43926");

    expect(prefixed.candidates[0]).toMatchObject({
      name: "keccak256",
      note: "0x is how Ethereum writes Keccak-256",
    });
    expect(prefixed.candidates[1]!.name).toBe("sha256");
    expect(identifyDigest("ab".repeat(32)).candidates[0]!.name).toBe("sha256");
    expect(crc.candidates.map((candidate) => [candidate.name, candidate.parameters ?? {}])).toEqual(
      [
        ["crc32", {}],
        ["crc32", { variant: "bzip2" }],
        ["crc32", { variant: "iscsi" }],
        ["adler32", {}],
        ["xxhash", { bits: 32 }],
        ["murmur", {}],
        ["murmur", { variant: "1" }],
        ["murmur", { variant: "2" }],
        ["murmur", { variant: "2a" }],
      ],
    );
  });

  it("squeezes a SHAKE to any length from 16 bytes, so Ed448's 114 has a computable candidate", () => {
    const ed448 = createHash("shake256", { outputLength: 114 }).update("abc").digest("hex");
    const found = identifyDigest(ed448).candidates.filter((each) => each.fit === "length");

    expect(found.map((candidate) => [candidate.name, candidate.parameters])).toEqual([
      ["shake128", { outputLength: 114 }],
      ["shake256", { outputLength: 114 }],
    ]);
    const matches = found.filter(
      (candidate) =>
        create(candidate.algorithm!).hash("abc", candidate.parameters as HashOptions).digest ===
        ed448,
    );
    expect(matches.map((candidate) => candidate.name)).toEqual(["shake256"]);
    expect(
      identifyDigest("00".repeat(15)).candidates.some((each) => each.name.startsWith("shake")),
    ).toBe(false);
  });

  it("counts a registered algorithm as computable in place of the one it replaces", () => {
    class Sha3_384 extends FixedHash {
      static readonly key = "sha3-384";
      protected readonly about = {
        label: "SHA3-384",
        description: "SHA-3 family 384-bit hash",
        family: "SHA",
        category: "cryptographic",
        digestLength: 48,
      } as const;

      protected digest(bytes: Uint8Array): Uint8Array {
        return createHash("sha3-384").update(bytes).digest();
      }
    }
    register(Sha3_384);

    const names = identifyDigest("00".repeat(48)).candidates.filter(
      (candidate) => candidate.fit === "length",
    );
    expect(names.map((candidate) => [candidate.name, candidate.algorithm])).toEqual([
      ["sha384", "sha384"],
      ["sha3-384", "sha3-384"],
      ["shake128", "shake128"],
      ["shake256", "shake256"],
    ]);
  });

  it.each([
    ["abc", "an odd number of hex digits"],
    ["$zz$abc$def", "a $ prefix no known format uses"],
    ["$zz\nmd5: MD5, computable", "a $ prefix no known format uses"],
    ["hello world", "neither hex, base64 nor a known format"],
    ["00".repeat(7), "nothing known here makes 7 bytes"],
  ])("finds no candidate for %j", (text, note) => {
    expect(identifyDigest(text)).toMatchObject({ candidates: [], note });
  });

  it("refuses an empty string and anything but a string", () => {
    expect(() => identifyDigest(" \n")).toThrow("Invalid option digest=(empty): must not be empty");
    expect(() => identifyDigest(new Uint8Array(16) as unknown as string)).toThrow(
      "Invalid option digest=object: must be a string",
    );
  });
});

/* Every order of the given words. */
function ordersOf(words: readonly string[]): string[][] {
  if (words.length <= 1) return [[...words]];
  return words.flatMap((word, index) =>
    ordersOf(words.filter((_, other) => other !== index)).map((rest) => [word, ...rest]),
  );
}

/* Every text a search of these words makes, built the long way. */
function bruteTexts(words: readonly string[], joiners: readonly string[]): Set<string> {
  const cases = [
    (word: string) => word,
    (word: string) => word.toLowerCase(),
    (word: string) => word.toUpperCase(),
    (word: string) => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase(),
  ];
  const texts = new Set<string>();
  for (let mask = 1; mask < 2 ** words.length; mask++) {
    const subset = words.filter((_, index) => (mask >> index) & 1);
    for (const form of cases) {
      for (const order of ordersOf(subset.map(form))) {
        for (const joiner of order.length === 1 ? [""] : joiners) texts.add(order.join(joiner));
      }
    }
  }
  return texts;
}

describe("searchDigest", () => {
  const md5Hex = (text: string): string => createHash("md5").update(text).digest("hex");

  it("finds the GSMG phase 3.2 password from its three words in any order", () => {
    const input = "jacquefrescogiveitjustonesecondheisenbergsuncertaintyprinciple";
    const target = createHash("sha256").update(input).digest();

    expect(target.toString("hex")).toBe(
      "250f37726d6862939f723edc4f993fde9d33c6004aab4f2203d9ee489d61ce4c",
    );
    const found = searchDigest(target, {
      words: ["heisenbergsuncertaintyprinciple", "giveitjustonesecond", "jacquefresco"],
    });
    expect(found.recipe).toEqual({
      words: ["jacquefresco", "giveitjustonesecond", "heisenbergsuncertaintyprinciple"],
      joiner: "",
      case: "as-is",
      input,
      algorithm: "sha256",
      rounds: 1,
    });
    expect(found.stopped).toBe(false);
    expect(found.tried).toBeLessThanOrEqual(found.total);
  });

  it("counts exactly the distinct texts it hashes, before it starts", () => {
    const words = ["Moon", "SUN", "star", "ß"];
    const joiners = ["", "-"];
    const progress: number[][] = [];
    const found = searchDigest(Buffer.alloc(32), {
      words,
      joiners,
      algorithms: ["sha256"],
      onProgress: (tried, total) => progress.push([tried, total]),
    });

    expect(found.recipe).toBeUndefined();
    expect(found.stopped).toBe(false);
    expect(found.total).toBe(bruteTexts(words, joiners).size);
    expect(found.tried).toBe(found.total);
    expect(progress).toEqual([[0, found.total]]);
  });

  it("counts every algorithm, round and chain in the total", () => {
    const found = searchDigest(Buffer.alloc(32), { words: ["a", "b", "c"], rounds: 3 });

    expect(found.scope.algorithms).toHaveLength(16);
    expect(found.total).toBe(102 * 16 * (1 + 3 * 2));
    expect(found.tried).toBe(found.total);
  });

  it("hashes each digest again, as bytes or as hex in either case", () => {
    const abc = createHash("sha256").update("abc").digest();
    const twice = createHash("sha256").update(abc).digest();
    const upper = createHash("sha1")
      .update(createHash("sha1").update("abc").digest("hex").toUpperCase())
      .digest();
    const thrice = createHash("md5")
      .update(md5Hex(md5Hex("abc")))
      .digest();

    expect(
      searchDigest(twice, { words: ["abc"], rounds: 2, algorithms: ["sha256"] }).recipe,
    ).toMatchObject({ algorithm: "sha256", rounds: 2, chain: "bytes" });
    expect(searchDigest(upper, { words: ["abc"], rounds: 2 }).recipe).toMatchObject({
      algorithm: "sha1",
      rounds: 2,
      chain: "hex-upper",
    });
    expect(
      searchDigest(thrice, { words: ["abc"], rounds: 3, chains: ["hex"] }).recipe,
    ).toMatchObject({ algorithm: "md5", rounds: 3, chain: "hex" });
    expect(searchDigest(thrice, { words: ["abc"], rounds: 2 }).recipe).toBeUndefined();
  });

  it("leaves the bytes chain out for NTLM, which hashes UTF-8 text only, and counts it so", () => {
    const found = searchDigest(Buffer.alloc(16), {
      words: ["abc"],
      rounds: 3,
      algorithms: ["ntlm"],
    });

    expect(found.recipe).toBeUndefined();
    expect(found.scope.textOnly).toEqual(["ntlm"]);
    expect(found).toMatchObject({ stopped: false, tried: found.total });
    expect(found.total).toBe(3 * (1 + 2 * 2));
  });

  it("joins with a line feed and capitalizes each word in title case", () => {
    const target = createHash("sha256").update("Alpha\nBeta").digest();

    expect(searchDigest(target, { words: ["beta", "alpha"] }).recipe).toMatchObject({
      words: ["alpha", "beta"],
      joiner: "\n",
      case: "title",
      input: "Alpha\nBeta",
    });
    expect(
      searchDigest(target, { words: ["beta", "alpha"], cases: ["as-is", "upper"] }).recipe,
    ).toBeUndefined();
  });

  it("tries the option values that change a digest's length, as identify reads them", () => {
    const xxh32 = create("xxhash").hash("abc", { encoding: "binary", bits: 32 } as HashOptions);
    const bzip2 = create("crc32").hash("abc", {
      encoding: "binary",
      variant: "bzip2",
    } as HashOptions);
    const found = searchDigest(xxh32.digest as Uint8Array, { words: ["abc"] });

    expect(found.recipe).toMatchObject({ algorithm: "xxhash", parameters: { bits: 32 } });
    expect(found.scope.algorithms).toEqual([
      "crc32",
      "crc32 variant bzip2",
      "crc32 variant iscsi",
      "adler32",
      "xxhash bits 32",
      "murmur",
      "murmur variant 1",
      "murmur variant 2",
      "murmur variant 2a",
    ]);
    expect(
      searchDigest(bzip2.digest as Uint8Array, { words: ["abc"], algorithms: ["crc32"] }).recipe,
    ).toMatchObject({ algorithm: "crc32", parameters: { variant: "bzip2" } });
  });

  it("squeezes a SHAKE to the target's length from 16 bytes up, as identify does", () => {
    const digest = createHash("shake256", { outputLength: 20 }).update("ab").digest();
    const found = searchDigest(digest, { words: ["a", "b"] });

    expect(found.recipe).toMatchObject({
      algorithm: "shake256",
      parameters: { outputLength: 20 },
      input: "ab",
    });
    expect(found.scope.algorithms).toContain("shake128 outputLength 20");
    expect(searchDigest(Buffer.alloc(64), { words: ["a"] }).scope.algorithms).not.toContain(
      "shake256 outputLength 64",
    );
    expect(searchDigest(Buffer.alloc(4), { words: ["a"] }).scope.algorithms).not.toContain(
      "shake128 outputLength 4",
    );
  });

  it("refuses two words one of the cases turns into the same text", () => {
    const digest = Buffer.alloc(32);

    expect(() => searchDigest(digest, { words: ["a", "A"], cases: ["lower"] })).toThrow(
      'gives the same text as "a" in case lower',
    );
    expect(() => searchDigest(digest, { words: ["Moon", "moon"] })).toThrow(InvalidOptionError);
    expect(
      searchDigest(digest, {
        words: ["a", "A"],
        cases: ["as-is"],
        joiners: [""],
        algorithms: ["sha256"],
      }).total,
    ).toBe(4);
  });

  it("stops at the limit, in hashes or in bytes hashed", () => {
    const found = searchDigest(Buffer.alloc(16), { words: ["a", "b"], limit: 3 });
    const bytes = searchDigest(Buffer.alloc(32), {
      words: ["abc", "de"],
      byteLimit: 5,
      algorithms: ["sha256"],
    });

    expect(found).toMatchObject({ tried: 3, stopped: true });
    expect(found.recipe).toBeUndefined();
    expect(found.total).toBeGreaterThan(3);
    expect(bytes).toMatchObject({ tried: 1, stopped: true });
  });

  it("refuses a scope too large to count exactly, and takes it with fewer words at once", () => {
    const words = Array.from({ length: 18 }, (_, index) => String.fromCodePoint(97 + index));
    const options = { words, algorithms: ["sha256"], cases: ["lower" as const], limit: 1 };

    expect(() => searchDigest(Buffer.alloc(32), options)).toThrow("lower it to search the smaller");
    expect(searchDigest(Buffer.alloc(32), { ...options, maxWords: 12 }).stopped).toBe(true);
  });

  it("refuses what it cannot search", () => {
    const digest = Buffer.alloc(32);
    const refused =
      (options: Parameters<typeof searchDigest>[1], target = digest) =>
      () =>
        searchDigest(target, options);

    expect(refused({ words: [] })).toThrow(InvalidOptionError);
    expect(refused({ words: ["a", "a"] })).toThrow("is listed twice");
    expect(refused({ words: [""] })).toThrow("must not be empty");
    expect(refused({ words: ["a", "b"], maxWords: 3 })).toThrow(InvalidOptionError);
    expect(refused({ words: ["a", "b"], minWords: 2, maxWords: 1 })).toThrow(InvalidOptionError);
    expect(refused({ words: ["a"], algorithms: ["md5"] })).toThrow(
      "makes 16 bytes and the digest is 32",
    );
    expect(refused({ words: ["a"], algorithms: ["scrypt"] })).toThrow("is no fixed-length digest");
    expect(refused({ words: ["a"], algorithms: ["nope"] })).toThrow(UnknownAlgorithmError);
    expect(refused({ words: ["a"], joiners: [] })).toThrow(InvalidOptionError);
    expect(refused({ words: ["a"], rounds: 0 })).toThrow(InvalidOptionError);
    expect(refused({ words: ["a"], limit: 0 })).toThrow(InvalidOptionError);
    expect(refused({ words: ["a"] }, Buffer.alloc(0))).toThrow("needs at least one byte");
    expect(refused({ words: ["a"] }, Buffer.alloc(7))).toThrow("no registered digest is that long");
    const options = JSON.parse('{"words":["a"],"cases":["Lower"]}') as Parameters<
      typeof searchDigest
    >[1];
    expect(refused(options)).toThrow("use any of as-is, lower, upper, title");
  });

  describe("over a list of digests", () => {
    const sha256Of = (text: string): Buffer => createHash("sha256").update(text).digest();
    const md5Of = (text: string): Buffer => createHash("md5").update(text).digest();
    const words = ["alpha", "beta", "gamma", "delta"];

    it("hashes each text once for every digest of its length", () => {
      const first = sha256Of("gammaalpha");
      const second = sha256Of("Beta,Delta");
      const options = { words, algorithms: ["sha256"] };
      const alone = [first, second].map((target) => searchDigest(target, options));
      const together = searchDigest([first, second], options);

      expect(together.items.map((item) => item.recipe?.input)).toEqual([
        "gammaalpha",
        "Beta,Delta",
      ]);
      expect(together.items.map((item) => item.recipe)).toEqual(alone.map((found) => found.recipe));
      expect(together).toMatchObject({
        tried: Math.max(...alone.map((found) => found.tried)),
        total: alone[0]!.total,
        stopped: false,
      });
    });

    it("picks the algorithms per length and counts every length in the total", () => {
      const long = sha256Of("gammaalpha");
      const short = md5Of("beta delta");
      const found = searchDigest([long, short], { words });
      const totals = [long, short].map((target) => searchDigest(target, { words }).total);

      expect(found.items.map((item) => [item.digest, item.recipe?.algorithm])).toEqual([
        [long.toString("hex"), "sha256"],
        [short.toString("hex"), "md5"],
      ]);
      expect(found.items[0]!.scope.algorithms).toContain("sha3-256");
      expect(found.items[1]!.scope.algorithms).toContain("md4");
      expect(found.total).toBe(totals[0]! + totals[1]!);
      expect(
        searchDigest([long, short], { words, algorithms: ["md5", "sha256"] }).items.map(
          (item) => item.scope.algorithms,
        ),
      ).toEqual([["sha256"], ["md5"]]);
    });

    it("goes on after a match until every digest has a recipe, deeper rounds included", () => {
      const once = sha256Of("abc");
      const twice = createHash("sha256").update(once).digest();
      const found = searchDigest([once, twice, once], {
        words: ["abc"],
        algorithms: ["sha256"],
        rounds: 3,
        chains: ["bytes"],
      });

      expect(found.items.map((item) => [item.recipe?.rounds, item.recipe?.chain])).toEqual([
        [1, undefined],
        [2, "bytes"],
        [1, undefined],
      ]);
      expect(found).toMatchObject({ tried: 2, total: 9, stopped: false });
    });

    it("keeps the recipes it found when the limit ends the search", () => {
      const found = searchDigest([md5Of("a"), Buffer.alloc(16)], {
        words: ["a", "b", "c"],
        limit: 50,
      });

      expect(found).toMatchObject({ tried: 50, stopped: true });
      expect(found.items[0]!.recipe).toMatchObject({ input: "a", algorithm: "md5" });
      expect(found.items[1]!.recipe).toBeUndefined();
    });

    it("names the digest of the list it refuses", () => {
      const options = { words: ["a"] };
      const sha = sha256Of("a");

      expect(() => searchDigest([], options)).toThrow("needs at least one digest");
      expect(() => searchDigest([sha, Buffer.alloc(0)], options)).toThrow(
        "digest 2=(empty): needs at least one byte",
      );
      expect(() => searchDigest([sha, Buffer.alloc(7)], options)).toThrow(
        "digest 2=7 bytes: no registered digest is that long",
      );
      expect(() => searchDigest([sha, md5Of("a")], { words: ["a"], algorithms: ["md5"] })).toThrow(
        "digest 1=32 bytes: none of the algorithms makes that many bytes",
      );
      expect(() => searchDigest([sha, md5Of("a")], { words: ["a"], algorithms: ["sha1"] })).toThrow(
        "makes 20 bytes and no digest of the list is that long",
      );
      const strings = JSON.parse('["00"]') as Uint8Array[];
      expect(() => searchDigest(strings, options)).toThrow(
        "digest 1=string: must be a Uint8Array or a { bytes, bits } prefix",
      );
    });
  });
});

describe("digest prefixes", () => {
  const digest = createHash("sha256").update("Terminator 2").digest();

  it("matches the leading hex digits, an odd count included", () => {
    expect(digest.toString("hex").slice(0, 8)).toBe("cf2e502d");
    expect(prefixMatches(digest, digestPrefix("cf2e502d"))).toBe(true);
    expect(prefixMatches(digest, digestPrefix(" CF2E502D\n"))).toBe(true);
    expect(prefixMatches(digest, digestPrefix("cf2e502"))).toBe(true);
    expect(prefixMatches(digest, digestPrefix("c"))).toBe(true);
    expect(digestPrefix("cf2e502")).toEqual({
      bytes: Uint8Array.of(0xcf, 0x2e, 0x50, 0x20),
      bits: 28,
    });
  });

  /* 0xcf starts 110, so with 3 bits 0xdf passes and 0xef doesn't. */
  it("tells the last half digit apart and ignores what follows it", () => {
    expect(prefixMatches(digest, digestPrefix("cf2e503"))).toBe(false);
    expect(prefixMatches(digest, digestPrefix("d"))).toBe(false);
    expect(prefixMatches(digest, { bytes: Uint8Array.of(0xdf), bits: 3 })).toBe(true);
    expect(prefixMatches(digest, { bytes: Uint8Array.of(0xef), bits: 3 })).toBe(false);
  });

  it("misses on a digest shorter than the prefix and refuses bits its bytes can't hold", () => {
    expect(prefixMatches(digest.subarray(0, 3), digestPrefix("cf2e502d"))).toBe(false);
    expect(() => prefixMatches(digest, { bytes: Uint8Array.of(0xcf), bits: 9 })).toThrow(
      "bits must be a whole number from 1 to 8",
    );
    expect(() => prefixMatches(digest, { bytes: Uint8Array.of(0xcf), bits: 0 })).toThrow(
      InvalidOptionError,
    );
  });

  it("refuses digits that are no hex", () => {
    expect(() => digestPrefix("0xcf")).toThrow("a prefix must be hex digits, without a 0x prefix");
    expect(() => digestPrefix("")).toThrow(InvalidOptionError);
  });

  it("finds the words behind a prefix with every algorithm long enough", () => {
    const found = searchDigest(digestPrefix("cf2e502d"), { words: ["Terminator", "2"] });

    expect(found.bits).toBe(32);
    expect(found.recipe).toMatchObject({
      input: "Terminator 2",
      algorithm: "sha256",
      digest: digest.toString("hex"),
    });
    expect(found.scope.algorithms).toContain("sha256");
    expect(found.scope.algorithms).toContain("crc32");
    expect(found.scope.algorithms).not.toContain("crc24");
    expect(found.scope.algorithms).not.toContain("shake128 outputLength 4");
    expect(found.scope.algorithms).toContain("xxhash bits 32");
  });

  it("names the whole digest of a matched prefix in a list and keeps a full one as it was", () => {
    const full = createHash("md5").update("2").digest();
    const found = searchDigest([digestPrefix("cf2"), full], {
      words: ["Terminator", "2"],
      algorithms: ["sha256", "md5"],
    });

    expect(found.items[0]).toMatchObject({ digest: "cf2", bits: 12 });
    expect(found.items[0]?.recipe?.digest).toMatch(/^cf2/);
    expect(found.items[1]?.digest).toBe(full.toString("hex"));
    expect(found.items[1]?.bits).toBeUndefined();
    expect(found.items[1]?.recipe).toMatchObject({ input: "2", algorithm: "md5" });
    expect(found.items[1]?.recipe?.digest).toBeUndefined();
  });

  it("hashes each algorithm once when a prefix and a whole digest share it", () => {
    const words = { words: ["a", "b"] };
    const prefix = digestPrefix("cf2e502d");
    const alone = searchDigest(prefix, words);
    const mixed = searchDigest(
      [prefix, createHash("md5").update("x").digest().subarray(0, 4)],
      words,
    );

    expect(mixed.total).toBe(alone.total);
    expect(mixed.tried).toBe(mixed.total);
  });

  it("refuses an algorithm shorter than the prefix", () => {
    const options = { words: ["a"], algorithms: ["crc32"] };
    expect(() => searchDigest(digestPrefix("cf2e502dff"), options)).toThrow(
      "makes 4 bytes and the prefix needs 5",
    );
    expect(() => searchDigest({ bytes: Uint8Array.of(1), bits: 9 }, options)).toThrow(
      "digest=9: bits must be a whole number from 1 to 8",
    );
  });
});

describe("digestMatches", () => {
  const sha256 = create("sha256");

  it("ignores case in hex only", () => {
    const hex = sha256.hash("abc");
    expect(digestMatches(hex, String(hex.digest).toUpperCase())).toBe(true);
    expect(digestMatches(hex, ` ${String(hex.digest)}\n`)).toBe(true);

    const base64 = sha256.hash("abc", { encoding: "base64" });
    expect(digestMatches(base64, String(base64.digest))).toBe(true);
    // Lowercasing base64 changes the bytes it names; the old comparison called this a match.
    expect(digestMatches(base64, String(base64.digest).toLowerCase())).toBe(false);
  });

  it("rejects a digest that is not valid in the encoding or has another length", () => {
    const hex = sha256.hash("abc");
    expect(digestMatches(hex, "zz")).toBe(false);
    expect(digestMatches(hex, String(hex.digest).slice(0, 62))).toBe(false);
    expect(digestMatches(sha256.hash("abc", { encoding: "base64url" }), "+/")).toBe(false);
  });

  it("refuses a binary result", () => {
    expect(() => digestMatches(sha256.hash("abc", { encoding: "binary" }), "00")).toThrow(
      InvalidOptionError,
    );
  });
});

describe("errors", () => {
  it("keeps one hierarchy under HashError", () => {
    for (const error of [
      new UnknownAlgorithmError("fnv99", ["fnv1a"]),
      new InvalidOptionError("encoding", "junk", "unknown format"),
      new MissingOptionError("key"),
      new DependencyError("argon2id", "argon2"),
    ]) {
      expect(error).toBeInstanceOf(HashError);
      expect(error.name).toBe(error.constructor.name);
    }
  });

  it("carries its fields and names them in the message", () => {
    const unknown = new UnknownAlgorithmError("fnv99", ["fnv1a"]);
    expect(unknown).toMatchObject({ algorithm: "fnv99", available: ["fnv1a"] });
    expect(unknown.message).toBe("Unknown algorithm: fnv99. Available: fnv1a");
    const suggested = new UnknownAlgorithmError(
      "crc",
      ["crc32"],
      [{ algorithm: "crc32" }, { algorithm: "crc32", parameters: { variant: "bzip2" } }],
    );
    expect(suggested.suggestions).toHaveLength(2);
    expect(suggested.message).toBe(
      "Unknown algorithm: crc. Did you mean crc32 or crc32 with variant=bzip2?",
    );

    const invalid = new InvalidOptionError("encoding", "junk", "unknown format");
    expect(invalid).toMatchObject({ option: "encoding", value: "junk", reason: "unknown format" });
    expect(invalid.message).toContain("encoding=junk");

    expect(new MissingOptionError("key").option).toBe("key");
    expect(new DependencyError("argon2id", "argon2").message).toContain("argon2");
  });

  it("normalizes foreign errors", () => {
    const own = new UnknownAlgorithmError("foo");
    expect(normalizeError(own)).toBe(own);
    expect(normalizeError(new Error("disk full")).message).toBe("disk full");
    expect(normalizeError("oops")).toBeInstanceOf(HashError);
    expect(normalizeError(new Error("bad input"), "fnv1a").message).toBe("[fnv1a] bad input");
  });

  /* `String()` throws on an object with no prototype, so the error explaining it has to cope. */
  it("names a value that has no text form", () => {
    const bare = Object.create(null) as never;
    const unknown = /^Unknown algorithm: a value with no text form\. /;
    expect(() => create(bare)).toThrow(unknown);
    for (const [algorithm, option] of [
      ["sha256", "rounds"],
      ["crc32", "variant"],
      ["xxhash", "seed"],
      ["pbkdf2", "digest"],
      ["hkdf", "digest"],
      ["evp-bytestokey", "digest"],
    ] as const) {
      const options = { salt: "00", [option]: bare } as HashOptions;
      expect(() => create(algorithm).hash("abc", options)).toThrow(
        `Invalid option ${option}=a value with no text form: `,
      );
    }
    expect(() => xxhash(new Uint8Array(1), 64, bare)).toThrow(
      "Invalid option seed=a value with no text form: ",
    );
    expect(normalizeError(bare, "fnv1a").message).toBe("[fnv1a] a value with no text form");
  });
});

describe("bcrypt", () => {
  /* Password, cost, salt and digest in hex, and the string Python's bcrypt 5.0 or htpasswd wrote. */
  const vectors = [
    [
      "",
      4,
      "8a64bcb03836ac9de3f650e56173a9ae",
      "e3e4c4f9a900a39c8c22133636aae317835d8234c652f1",
      "$2b$04$gkQ6qBe0pH1h7jBjWVMnpe28RC8Yi.m3wKGfK0LophD2LbehREStC",
    ],
    [
      "correct horse battery staple",
      5,
      "2e7ed086ccb9791c5c5d9bcb0bbc6451",
      "137363bf774cbe38a775f466f5975c593234fa503f2d77",
      "$2b$05$Jl5Ofqw3cPvaVXtJA5viSOC1Lht1bKthglbdPk7XbaURGy8j.9JVa",
    ],
    [
      "zażółć gęślą jaźń",
      4,
      "1f7bd8f4f8118335cc9d9100b0667590",
      "d19062c66bc987d2637d69b2484838f4ac1849312775ab",
      "$2b$04$F1tW7NePexVKlXC.qEXzi.yX/gvktHf7HhdUkwQCe27IuWQRClbYq",
    ],
    [
      "x".repeat(72),
      4,
      "eacf682dc42a966054c59bdeb1e39646",
      "18a9c15e00992b432868be8df9f111d42cb7fef9155e6e",
      "$2b$04$4q7mJaOojk/SvXtcqcMUPeEIl/VeAXIyKmYJ4L8dCPzAw19tiTVk2",
    ],
    [
      "ProbablyFine-2026",
      4,
      "6789a16455a136b8a4b2add0ec3b3cd4",
      "1a3468800371d3214970cdd239fdf82d8ac06665a92aaf",
      "$2y$04$X2kfXDUfLpgiqo1O5Bq6z.EhPme.LvywDHaK1QMd12JWp.XkUnIo6",
    ],
  ] as const;

  it.each(vectors)("hashes %j at cost %i as the reference does", (password, cost, ...hashed) => {
    const [salt, digest, crypt] = hashed;
    const result = create("bcrypt").hash(password, { salt, cost } as BcryptOptions);

    expect(result.digest).toBe(digest);
    expect(result.options["crypt"]).toBe(`$2b$${crypt.slice(4)}`);
    expect(bcrypt(new TextEncoder().encode(password), Uint8Array.fromHex(salt), cost).toHex()).toBe(
      digest,
    );
  });

  it("writes the $2b$ string from the salt, cost and digest", () => {
    const [, cost, salt, digest, crypt] = vectors[1];

    expect(bcryptString(Uint8Array.fromHex(salt), cost, Uint8Array.fromHex(digest))).toBe(crypt);
    expect(() => bcryptString(Uint8Array.fromHex(salt), cost, new Uint8Array(24))).toThrow(
      "must be 23 bytes",
    );
    expect(() => bcryptString(Uint8Array.fromHex(salt), cost, "b".repeat(23) as never)).toThrow(
      HashError,
    );
    expect(() => bcryptString("a".repeat(16) as never, cost, Uint8Array.fromHex(digest))).toThrow(
      HashError,
    );
  });

  it.each(vectors)("reads the salt, cost and digest of %j out of its string", (...vector) => {
    const [, cost, salt, digest, crypt] = vector;

    expect(identifyDigest(crypt).candidates).toEqual([
      {
        name: "bcrypt",
        label: "bcrypt",
        fit: "format",
        algorithm: "bcrypt",
        salt,
        parameters: { cost },
        expected: digest,
      },
    ]);
  });

  it("warns that an old $2a$ of a non-ASCII password may run the sign bug", () => {
    const [, cost, salt, digest, crypt] = vectors[2];

    expect(identifyDigest(crypt.replace("$2b$", "$2a$")).candidates[0]).toMatchObject({
      algorithm: "bcrypt",
      salt,
      parameters: { cost },
      expected: digest,
      note: "crypt_blowfish before 1.1 wrote $2a$ with the sign bug for non-ASCII passwords",
    });
  });

  it("reads a string htpasswd refuses to match only by its prefix", () => {
    const [, , , , crypt] = vectors[4];
    const spareSalt = `${crypt.slice(0, 28)}/${crypt.slice(29)}`;
    const spareDigest = `${crypt.slice(0, -1)}7`;

    expect(identifyDigest(spareSalt).candidates[0]!.fit).toBe("prefix");
    expect(identifyDigest(spareDigest).candidates[0]!.fit).toBe("prefix");
    expect(identifyDigest(crypt.replace("$04$", "$03$")).candidates[0]).toEqual({
      name: "bcrypt",
      label: "bcrypt",
      fit: "format",
      note: "cost 3, while bcrypt takes 4 to 31",
    });
  });

  it("draws 16 bytes of salt and defaults to cost 12", () => {
    const result = create("bcrypt").hash("pw", { cost: 4 } as BcryptOptions);

    expect(String(result.options["salt"])).toMatch(/^[0-9a-f]{32}$/u);
    expect(
      create("bcrypt")
        .info()
        .options.find((option) => option.name === "cost")?.default,
    ).toBe(12);
  });

  it("refuses a password past 72 bytes instead of ignoring the rest", () => {
    const salt = new Uint8Array(16);

    expect(bcrypt(new Uint8Array(72), salt, 4)).toHaveLength(23);
    expect(() => bcrypt(new Uint8Array(73), salt, 4)).toThrow(
      "Invalid option password=73 bytes: bcrypt reads at most 72 bytes and would ignore the rest",
    );
    expect(() => create("bcrypt").hash("ż".repeat(37), { cost: 4 } as BcryptOptions)).toThrow(
      "password=74 bytes",
    );
  });

  it("refuses a salt that is not 16 bytes and a cost outside 4 to 31", () => {
    const salt = "00".repeat(16);

    expect(() => create("bcrypt").hash("pw", { salt: "00".repeat(15) } as BcryptOptions)).toThrow(
      "Invalid option salt=000000000000000000000000000000: must be 16 bytes",
    );
    for (const cost of [3, 32, 4.5]) {
      expect(() => create("bcrypt").hash("pw", { salt, cost } as BcryptOptions)).toThrow(
        "must be an integer from 4 to 31",
      );
    }
    expect(() =>
      create("bcrypt").hash("pw", { salt, cost: 4, rounds: 2 } as BcryptOptions),
    ).toThrow("bcrypt sets its cost with its own parameter");
  });
});

describe("runtime", () => {
  it("imports the library and runs every algorithm with node:* blocked", () => {
    const entry = new URL("../src/index.ts", import.meta.url).href;
    const script = `
      import { builtinModules, registerHooks } from "node:module";
      const builtin = new Set(builtinModules);
      registerHooks({
        resolve(specifier, context, next) {
          if (specifier.startsWith("node:") || builtin.has(specifier)) {
            throw new Error("blocked " + specifier + " from " + context.parentURL);
          }
          return next(specifier, context);
        },
      });
      await import("node:fs").then(
        () => { throw new Error("the hook let node:fs through"); },
        () => {},
      );
      const { algorithms, create, digestMatches } = await import(${JSON.stringify(entry)});
      const argon2 = { memory: 8, iterations: 1, parallelism: 1 };
      const costs = {
        scrypt: { N: 16 },
        pbkdf2: { iterations: 1 },
        argon2id: argon2,
        argon2i: argon2,
        argon2d: argon2,
        bcrypt: { cost: 4 },
      };
      for (const name of algorithms()) {
        const hash = create(name);
        const result = hash.hash("abc", costs[name]);
        if (!digestMatches(result, result.digest)) throw new Error(name + " does not match itself");
        if (hash.info().hmac) hash.hash("abc", { key: "key" });
      }
      console.log(algorithms().join(","));
    `;
    const output = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
      encoding: "utf8",
    });
    expect(output.trim()).toBe(builtinAlgorithms.join(","));
  });
});
