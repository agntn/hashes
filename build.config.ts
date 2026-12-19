import { cp } from "node:fs/promises";
import { join } from "node:path";
import { defineBuildConfig } from "obuild/config";

/** Byte function subpaths, so plain Node loads one digest without the registry. */
const byteEntries = [
  "sha1",
  "md5",
  "sha2",
  "ripemd160",
  "keccak",
  "blake2b",
  "blake256",
  "crc",
  "adler32",
  "xxhash",
  "murmur",
  "hmac",
  "evp",
  "scrypt",
  "argon2",
  "bcrypt",
] as const;

/** Every output directory of this build, so each gets the `.sql` files. */
const outDirs = new Set<string>();

/** The small digests share one chunk, since every file Node loads costs more than its bytes. */
const smallDigests =
  /\/src\/core\/(?:errors|hasher|wasm|sha1|md5|sha2|ripemd160|hmac|evp|crc|adler32|seed|xxhash|murmur|scrypt|bcrypt|pi)\.ts$/u;

export default defineBuildConfig({
  entries: [
    {
      /** One bundle, so every entry shares the registry the MCP server reads. */
      type: "bundle",
      input: [
        "./src/index.ts",
        "./src/cli.ts",
        "./src/ai.ts",
        "./src/mcp.ts",
        "./src/tools.ts",
        "./src/record.ts",
        "./src/files.ts",
        ...byteEntries.map((name) => `./src/${name}.ts`),
      ],
      /** No maps: the JS ones point at the wrong lines, the d.ts ones at a src/ we don't ship. */
      dts: { sourcemap: false },
    },
  ],
  hooks: {
    /**
     * Notes where each entry lands.
     * @param entries - The entries obuild builds.
     */
    entries(entries) {
      for (const entry of entries) outDirs.add(entry.outDir ?? "dist");
    },
    /** `_chunks/record.mjs` reads its `.sql` files from `../migrations`, so they go there. */
    async end() {
      for (const dir of outDirs)
        await cp("migrations", join(dir, "migrations"), { recursive: true });
    },
    /**
     * Adds the digests chunk to the groups obuild sets for inlined libraries.
     * @param config - Rolldown output options obuild built.
     */
    rolldownOutput(config) {
      if (typeof config.codeSplitting !== "object") return;
      config.codeSplitting.groups = [
        ...(config.codeSplitting.groups ?? []),
        { name: "digests", test: smallDigests },
      ];
    },
  },
});
