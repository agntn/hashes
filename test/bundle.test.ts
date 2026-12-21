import { execFileSync, spawnSync } from "node:child_process";
import { globSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import { rolldown } from "vite/rolldown";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { wasm as blake2bWasm } from "../src/core/blake2b-generated.ts";

const root = join(import.meta.dirname, "..");
let packed = "";

/** Packages Pi supplies to extensions, per `HOST_PROVIDED_EXTENSION_PACKAGES` in Pi 0.99. */
const hostProvidedPackages = [
  "@earendil-works/pi-agent-core",
  "@earendil-works/pi-ai",
  "@earendil-works/pi-coding-agent",
  "@earendil-works/pi-tui",
  "@mariozechner/pi-agent-core",
  "@mariozechner/pi-ai",
  "@mariozechner/pi-coding-agent",
  "@mariozechner/pi-tui",
  "@sinclair/typebox",
  "typebox",
];

/**
 * Builds the current source with `build.config.ts` into a temporary directory, never an old `dist`.
 * The child process keeps obuild's report out of the test output.
 */
beforeAll(() => {
  packed = mkdtempSync(join(tmpdir(), "hashes-bundle-"));
  const script = `
    import { build } from "obuild";
    import config from "./build.config.ts";
    const outDir = ${JSON.stringify(packed)};
    await build({
      ...config,
      cwd: ${JSON.stringify(root)},
      entries: config.entries.map((entry) => ({ ...entry, outDir })),
    });
  `;
  const { status, stderr } = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    cwd: root,
    encoding: "utf8",
  });
  if (status !== 0) throw new Error(`obuild failed:\n${stderr}`);
});

afterAll(() => {
  if (packed) rmSync(packed, { recursive: true, force: true });
});

/**
 * Bundles a consumer of one export from the packed package the way Wrangler does, with esbuild.
 * The root entry loads the registry's chunk, so only the module-level code esbuild can prove pure
 * drops out of it.
 *
 * @param name - The export to import.
 * @returns {Promise<string>} The minified bundle.
 */
async function bundle(name: string): Promise<string> {
  const entry = join(packed, "index.mjs");
  const { outputFiles } = await build({
    stdin: {
      contents: `import { ${name} } from ${JSON.stringify(entry)}; console.log(${name});`,
      resolveDir: root,
    },
    bundle: true,
    minify: true,
    format: "esm",
    platform: "browser",
    write: false,
    logLevel: "silent",
  });
  return outputFiles[0]!.text;
}

describe("calls migrations in the build", () => {
  it("sit where the bundled calls module looks for them", () => {
    const readers = globSync("**/*.mjs", { cwd: packed }).filter((file) =>
      readFileSync(join(packed, file), "utf8").includes('new URL("../migrations"'),
    );
    expect(readers).toHaveLength(1);
    const found = globSync("*.sql", {
      cwd: join(packed, readers[0] ?? "", "..", "..", "migrations"),
    });
    expect(found).toEqual(globSync("*.sql", { cwd: join(root, "migrations") }));
  });
});

describe("one byte function bundled with esbuild", () => {
  // Every one of these came out near 20 kB with all 18 constant tables before the fix. The count
  // catches one table coming back, which is too small to show in the size.
  it.each([
    ["md5", 3, 4_100],
    ["sha1", 1, 3_500],
    ["sha256", 2, 4_000],
    /* SHA-256's two tables plus its own initial value, and still no registry. */
    ["Sha224Hasher", 3, 4_500],
    ["sha224", 3, 4_500],
    /** Neither scalar digest needs the SIMD module. */
    ["sha384", 3, 11_000],
    ["sha512", 3, 11_000],
    ["sha512Batch", 3, 16_000],
    ["keccak256", 1, 9_000],
    ["keccakF1600", 1, 8_000],
    ["shake256", 1, 9_000],
    ["ripemd160", 5, 5_000],
    ["blake2b", 3, 10_400],
    /* CRC-32 carries every variant and the error a wrong one throws, whatever the value. */
    ["crc32", 0, 2_700],
    ["scrypt", 2, 8_600],
    ["argon2id", 3, 14_500],
    ["bcrypt", 0, 4_000],
  ])("%s leaves the other algorithms out", async (name, tables, limit) => {
    const code = await bundle(name);
    expect(code.includes(blake2bWasm)).toBe(name === "blake2b" || name === "argon2id");
    expect(code.match(/new (?:Int32|Uint32|Uint8)Array\(\[/g)?.length ?? 0).toBe(tables);
    // PBKDF2's digest list and the tool contract's argument descriptions.
    expect(["sha3-512", "case-insensitive"].filter((text) => code.includes(text))).toEqual([]);
    expect(code.length).toBeLessThan(limit);
  });
});

describe("one CRC-32 variant bundled with Rolldown", () => {
  it.each([
    ["crc32IsoHdlc", "cbf43926"],
    ["crc32Bzip2", "fc891918"],
    ["crc32Iscsi", "e3069283"],
  ])("%s keeps only its own variant", async (name, expected) => {
    for (const entry of ["crc", "index"]) {
      const source = `import { ${name} } from ${JSON.stringify(join(packed, `${entry}.mjs`))}; console.log(${name}(new TextEncoder().encode("123456789")).toHex());`;
      const consumer = await rolldown({
        input: "consumer",
        platform: "browser",
        plugins: [
          {
            name: "consumer",
            resolveId(id) {
              return id === "consumer" ? id : null;
            },
            load(id) {
              return id === "consumer" ? source : null;
            },
          },
        ],
      });
      try {
        const { output } = await consumer.generate({ format: "esm", minify: true });
        const code = output[0]!.code;
        expect(code.length).toBeLessThan(1200);
        expect(code).not.toContain("use one of");
        expect(code).not.toContain("bzip2");
        expect(code).not.toContain("iso-hdlc");
        expect(code).not.toContain("iscsi");
        expect(
          execFileSync(process.execPath, ["--input-type=module", "-e", code], {
            encoding: "utf8",
          }).trim(),
        ).toBe(expected);
      } finally {
        await consumer.close();
      }
    }
  });
});

describe("one byte function subpath in plain Node", () => {
  it.each([
    ["sha1", []],
    ["md5", []],
    ["sha2", []],
    ["ripemd160", []],
    ["crc", []],
    ["adler32", []],
    ["xxhash", []],
    ["murmur", []],
    ["hmac", []],
    ["evp", []],
    ["scrypt", []],
    ["bcrypt", []],
    ["keccak", ["_chunks/keccak.mjs"]],
    ["blake2b", ["_chunks/blake2b.mjs"]],
    ["blake256", ["_chunks/blake256.mjs"]],
    ["argon2", ["_chunks/argon2.mjs", "_chunks/blake2b.mjs"]],
  ])("%s loads the digests chunk and nothing of the registry", (name, own) => {
    const script = `
      import { registerHooks } from "node:module";
      const loaded = [];
      registerHooks({
        load(url, context, next) {
          if (url.startsWith(${JSON.stringify(pathToFileURL(packed).href + "/")})) {
            loaded.push(url.slice(${JSON.stringify(pathToFileURL(packed).href.length + 1)}));
          }
          return next(url, context);
        },
      });
      await import(${JSON.stringify(pathToFileURL(join(packed, `${name}.mjs`)).href)});
      console.log(JSON.stringify(loaded));
    `;
    const output = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
      encoding: "utf8",
    });

    expect((JSON.parse(output) as string[]).toSorted()).toEqual(
      [`${name}.mjs`, "_chunks/digests.mjs", ...own].toSorted(),
    );
  });
});

describe("source maps", () => {
  /** obuild strips comments without updating the map, so a shipped one sends a trace astray. */
  it("ships none, and no file points at one", () => {
    const pointers = globSync("**/*.{mjs,d.mts}", { cwd: packed }).filter((file) =>
      readFileSync(join(packed, file), "utf8").includes("sourceMappingURL"),
    );

    expect([...globSync("**/*.map", { cwd: packed }), ...pointers]).toEqual([]);
  });
});

describe("typebox left to @agntn/tools", () => {
  it("keeps the packages Pi supplies out of dependencies", () => {
    const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
      readonly dependencies: Readonly<Record<string, string>>;
    };

    expect(
      Object.keys(manifest.dependencies).filter((name) => hostProvidedPackages.includes(name)),
    ).toEqual([]);
  });

  /** A checkout's node_modules resolves a bare import anyway, so only the files prove it. */
  it("imports typebox nowhere in the build", () => {
    const importers = globSync("**/*.mjs", { cwd: packed }).filter((file) =>
      /(?:from|import)\s*\(?\s*["']typebox(?:\/[^"']*)?["']/u.test(
        readFileSync(join(packed, file), "utf8"),
      ),
    );

    expect(importers).toEqual([]);
  });
});
