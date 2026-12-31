import { createHash, createHmac } from "node:crypto";
import { crc32 } from "node:zlib";
import { execFile } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { applyMigrations, open } from "@agntn/databases";
import { read } from "@agntn/databases/sqlite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import {
  builtinAlgorithms,
  create,
  type Argon2Options,
  type ScryptOptions,
  type ShakeOptions,
} from "../src/index.ts";
import { OPTION_COLUMNS, type RecordedTools, type Source } from "../src/record.ts";
import { loadPiExtension } from "./fixtures/pi-host.ts";

const run = promisify(execFile);
const cli = fileURLToPath(new URL("../dist/cli.mjs", import.meta.url));
const mcp = new URL("../dist/mcp.mjs", import.meta.url).href;
const piExtension = fileURLToPath(new URL("../extensions/pi/hashes.ts", import.meta.url));
/* SHA-256 from Node, the oracle every row is checked against. */
const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
const abc = sha256("abc");

let data: string;

/* The table under this test's data directory. */
const tableFile = (): string => join(data, "agntn", "hashes.db");

/* Rows of the table, oldest first, without id and time. */
async function rows(where = ""): Promise<Record<string, unknown>[]> {
  const sql = `SELECT digest, sources, algorithm, operation, input, input_encoding, key, key_encoding, rounds, chain, salt FROM hashes ${where} ORDER BY id`;
  const { columns, rows: values } = await read(tableFile(), { sql });
  return values.map((row) =>
    Object.fromEntries(columns.map((column, at) => [column.name, row[at]])),
  );
}

/* The library from a fresh module graph, and the wait for the rows it queued. */
const library = async (): Promise<{
  create: typeof create;
  identifyDigest: typeof import("../src/index.ts").identifyDigest;
  searchDigest: typeof import("../src/index.ts").searchDigest;
  recorded: typeof import("../src/core/recording.ts").recorded;
}> => {
  const { create: fresh, identifyDigest, searchDigest } = await import("../src/index.ts");
  const { recorded } = await import("../src/core/recording.ts");
  return { create: fresh, identifyDigest, searchDigest, recorded };
};

/* A fresh copy of the module, so each test opens its own file. */
const tools = async (source: Source = "api"): Promise<RecordedTools> =>
  (await import("../src/record.ts")).recordedTools(source);

beforeEach(async () => {
  data = await mkdtemp(join(tmpdir(), "hashes-record-"));
  vi.stubEnv("XDG_DATA_HOME", data);
  vi.stubEnv("HASHES_RECORD", "");
  vi.resetModules();
});

afterEach(async () => {
  vi.unstubAllEnvs();
  await rm(data, { recursive: true, force: true });
});

describe("local lookup", () => {
  it("finds queued hashes with their first dates without adding a source or a row", async () => {
    const { create: fresh } = await library();
    const { callTool } = await import("../src/mcp.ts");
    fresh("sha256").hash("abc", { encoding: "base64" });
    fresh("md5").hash("abc");
    const result = await callTool("hashes_lookup", { input: "abc" }, { maxMemory: 1024 });

    const { rows: saved } = await read(tableFile(), { sql: "SELECT at FROM hashes ORDER BY id" });
    const [shaDate, md5Date] = saved.map(([at]) => String(at));
    const md5 = createHash("md5").update("abc").digest("hex");
    expect(result.content).toEqual([
      { type: "text", text: `${shaDate}  sha256  ${abc}\n${md5Date}  md5  ${md5}` },
    ]);
    const env = { ...process.env, XDG_DATA_HOME: data, HASHES_RECORD: "" };
    const { stdout } = await run(process.execPath, [cli, "lookup", "abc", "--json"], { env });
    expect(JSON.parse(stdout)).toEqual({
      items: [
        { algorithm: "sha256", digest: abc, at: shaDate },
        { algorithm: "md5", digest: md5, at: md5Date },
      ],
    });
    expect(await rows()).toMatchObject([{ sources: '["api"]' }, { sources: '["api"]' }]);
  });

  it("finds the saved input and its recipe from a digest", async () => {
    const { create: fresh } = await library();
    const { callTool } = await import("../src/mcp.ts");
    const { hashLookupTool } = await import("../src/ai.ts");
    const options = { toolCallId: "lookup", messages: [], context: undefined };
    fresh("sha256").hash("abc");
    fresh("sha256").hash(new TextEncoder().encode("abc"));
    const twice = createHash("sha256").update(Buffer.from(abc, "hex")).digest("hex");
    fresh("sha256").hash("abc", { rounds: 2 });
    const miss = await callTool("hashes_lookup", { digest: "00".repeat(32) });
    expect(miss.content).toEqual([{ type: "text", text: "No saved input for this digest." }]);

    const env = { ...process.env, XDG_DATA_HOME: data, HASHES_RECORD: "" };
    const args = [cli, "lookup", "--digest", abc.toUpperCase(), "--json"];
    const { stdout } = await run(process.execPath, args, { env });
    expect(JSON.parse(stdout)).toMatchObject({
      items: [
        { algorithm: "sha256", input: "abc", inputEncoding: "utf8" },
        { algorithm: "sha256", input: "616263", inputEncoding: "hex" },
      ],
    });
    expect(await hashLookupTool.execute?.({ digest: twice }, options)).toMatchObject({
      items: [{ algorithm: "sha256", options: { rounds: 2, chain: "bytes" }, input: "abc" }],
    });
    const text = await callTool("hashes_lookup", { digest: twice });
    expect(text.content[0]).toHaveProperty(
      "text",
      expect.stringMatching(/^\S+Z {2}sha256 rounds=2 chain=bytes {2}utf8 {2}"abc"$/u),
    );
    expect(await rows()).toHaveLength(3);
  });

  it("keeps a saved input on one line and long ones out of the answer", async () => {
    const { create: fresh } = await library();
    const { callTool } = await import("../src/mcp.ts");
    const forged = "a\n2026-01-01T00:00:00.000Z  md5\u202E";
    const lines = fresh("sha256").hash(forged).digest;
    const long = fresh("sha256").hash("é".repeat(2049)).digest;

    const quotedLine = await callTool("hashes_lookup", { digest: lines });
    expect(quotedLine.content[0]).toHaveProperty(
      "text",
      expect.stringMatching(/^[^\n]+"a\\n2026-01-01T00:00:00\.000Z {2}md5\\u202e"$/u),
    );
    const tooLong = await callTool("hashes_lookup", { digest: long });
    expect(tooLong.content[0]).toHaveProperty(
      "text",
      expect.stringContaining("(input exceeds 4096 bytes)"),
    );
  });

  it("leaves keyed and derived rows out of a search by digest", async () => {
    const [compute, , hmac] = await tools();
    await hmac.execute({ algorithm: "sha256", input: "abc", key: "not for lookup" }, {});
    await compute.execute({ algorithm: "hkdf", input: "abc" }, {});
    await compute.execute({ algorithm: "ntlm", input: "abc" }, {});
    const { rows: saved } = await read(tableFile(), { sql: "SELECT digest FROM hashes" });
    expect(saved).toHaveLength(3);
    const lookup = (await tools()).find((tool) => tool.name === "hashes_lookup")!;
    for (const [digest] of saved) {
      const { details } = await lookup.execute({ digest: String(digest) }, {});
      expect(details).toEqual({ items: [] });
    }
  });

  it("does not create even a directory on a miss", async () => {
    const { callTool } = await import("../src/mcp.ts");
    const result = await callTool("hashes_lookup", { input: "" });

    expect(result.content).toEqual([{ type: "text", text: "No saved hashes for this input." }]);
    await callTool("hashes_lookup", { digest: abc });
    await expect(stat(dirname(tableFile()))).rejects.toThrow("ENOENT");
  });

  it("matches the recorded spelling and encoding, never a pattern or a keyed result", async () => {
    const [compute, , hmac] = await tools();
    await compute.execute({ algorithm: "sha256", input: "616263", inputEncoding: "hex" }, {});
    await compute.execute({ algorithm: "md5", input: "616263" }, {});
    await hmac.execute({ algorithm: "sha256", input: "616263", key: "not for lookup" }, {});
    await compute.execute({ algorithm: "hkdf", input: "616263" }, {});
    await compute.execute({ algorithm: "ntlm", input: "616263" }, {});
    const { hashLookupTool } = await import("../src/ai.ts");
    const options = { toolCallId: "lookup", messages: [], context: undefined };
    const lookup = async (input: string, inputEncoding: "utf8" | "hex" = "utf8") =>
      hashLookupTool.execute?.({ input, inputEncoding }, options);

    expect(await lookup("616263", "hex")).toMatchObject({
      items: [{ algorithm: "sha256", digest: abc }],
    });
    expect(await lookup("616263")).toMatchObject({ items: [{ algorithm: "md5" }] });
    for (const miss of [" 616263", "616263 ", "%", "' OR 1=1 --", "abc"]) {
      expect(await lookup(miss)).toMatchObject({ items: [] });
    }
  });

  it("keeps oversized SHAKE results out of answers without hiding the row", async () => {
    const { create: fresh } = await library();
    const { hashLookupTool } = await import("../src/ai.ts");
    const options: ShakeOptions = { outputLength: 1025 };
    fresh("shake128").hash("abc", options);

    const answer = await hashLookupTool.execute?.(
      { input: "abc" },
      { toolCallId: "lookup", messages: [], context: undefined },
    );
    expect(answer).toMatchObject({ items: [{ algorithm: "shake128", digest: null }] });
    expect(answer).toHaveProperty("text", expect.stringContaining("digest exceeds 1024 bytes"));
  });

  it("rejects malformed arguments even without a host validator", async () => {
    const lookup = (await tools()).find((tool) => tool.name === "hashes_lookup")!;
    await expect(lookup.execute({ input: "a", inputEncoding: "hex" }, {})).rejects.toThrow(
      "hex digit pairs",
    );
    await expect(lookup.execute({ input: "abc", after: 0 }, {})).rejects.toThrow("after");
    await expect(lookup.execute({}, {})).rejects.toThrow("input or digest");
    await expect(lookup.execute({ digest: `0x${abc}` }, {})).rejects.toThrow("0x prefix");
    await expect(lookup.execute({ digest: " " }, {})).rejects.toThrow("must not be empty");
    await expect(lookup.execute({ input: "abc", digest: abc }, {})).rejects.toThrow("either");
    expect(await lookup.execute({ input: "", digest: abc }, {})).toMatchObject({
      details: { items: [] },
    });
    await expect(lookup.execute({ input: "a".repeat(1_000_001) }, {})).rejects.toThrow(
      "at most 1000000",
    );
    await expect(stat(dirname(tableFile()))).rejects.toThrow("ENOENT");
  });

  it("pages past unrelated rows and leaves no cursor on the last page", async () => {
    const { create: fresh } = await library();
    const { hashLookupTool } = await import("../src/ai.ts");
    const options = { toolCallId: "lookup", messages: [], context: undefined };
    fresh("md5").hash("unrelated");
    for (let rounds = 1; rounds <= 10; rounds++) fresh("sha256").hash("abc", { rounds });
    fresh("md5").hash("abc");

    const first = await hashLookupTool.execute?.({ input: "abc" }, options);
    const plain = { algorithm: "sha256", digest: abc };
    const repeated = Array.from({ length: 9 }, (_, i) => ({
      algorithm: "sha256",
      options: { rounds: i + 2, chain: "bytes" },
    }));
    expect(first).toMatchObject({ items: [plain, ...repeated] });
    expect(first).toHaveProperty("nextAfter", 11);
    expect(first).toHaveProperty("text", expect.stringContaining("after=11"));
    const last = await hashLookupTool.execute?.({ input: "abc", after: 11 }, options);
    expect(last).toMatchObject({ items: [{ algorithm: "md5" }] });
    expect(last).not.toHaveProperty("nextAfter");
  });

  it("refuses a disabled surface even when another one saved the input", async () => {
    const [compute] = await tools("cli");
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});
    const { callTool } = await import("../src/mcp.ts");
    vi.stubEnv("HASHES_RECORD_API", "0");
    const disabled = await callTool("hashes_lookup", { input: "abc" });
    expect(disabled.isError).toBe(true);
    expect(disabled.content[0]).toHaveProperty(
      "text",
      expect.stringContaining("HASHES_RECORD_API"),
    );
    vi.stubEnv("HASHES_RECORD_API", "");
    const enabled = await callTool("hashes_lookup", { input: "abc" });
    expect(enabled.content[0]).toHaveProperty("text", expect.stringContaining(abc));
    vi.stubEnv("HASHES_RECORD", "0");
    expect(await callTool("hashes_lookup", { input: "abc" })).toEqual(disabled);
  });

  it("distinguishes an unreadable database from an empty result without exposing its path", async () => {
    await mkdir(dirname(tableFile()));
    await writeFile(tableFile(), "not a database");
    const { callTool } = await import("../src/mcp.ts");
    const result = await callTool("hashes_lookup", { input: "private input" });

    expect(result.isError).toBe(true);
    expect(result.content[0]).toHaveProperty("text", expect.stringContaining("Cannot read"));
    expect(JSON.stringify(result)).not.toContain(data);
    expect(JSON.stringify(result)).not.toContain("private input");
  });
});

describe("hashes table", () => {
  it("answers which input gave a digest", async () => {
    const [compute] = await tools();
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(await rows(`WHERE digest = '${abc}'`)).toEqual([
      {
        digest: abc,
        sources: '["api"]',
        algorithm: "sha256",
        operation: "hash",
        input: "abc",
        input_encoding: "utf8",
        key: null,
        key_encoding: null,
        rounds: null,
        chain: null,
        salt: null,
      },
    ]);
  });

  it("keeps the digest in hex whatever the answer was encoded in", async () => {
    const [compute] = await tools();
    await compute.execute({ algorithm: "sha256", input: "abc", encoding: "base64url" }, {});

    expect(await rows()).toMatchObject([{ digest: abc }]);
  });

  it("gives each input of a batch its own row, past one statement's worth", async () => {
    const words = Array.from({ length: 64 }, (_value, at) => `word ${at}`);
    const [, computeMany] = await tools();
    await computeMany.execute({ algorithm: "sha256", inputs: words }, {});

    const stored = await rows();
    expect(stored.map((row) => [row["input"], row["digest"]])).toEqual(
      words.map((word) => [word, sha256(word)]),
    );
  });

  it("keeps the HMAC key beside its digest", async () => {
    const [, , hmac, hmacMany] = await tools();
    await hmac.execute({ algorithm: "sha256", input: "message", key: "secret" }, {});
    await hmacMany.execute({ algorithm: "sha256", inputs: ["one", "two"], key: "secret" }, {});

    expect(await rows()).toMatchObject(
      ["message", "one", "two"].map((input) => ({
        digest: createHmac("sha256", "secret").update(input).digest("hex"),
        operation: "hmac",
        input,
        key: "secret",
        key_encoding: "utf8",
      })),
    );
  });

  it("keeps every candidate a verify list hashed", async () => {
    const [, , , , , verifyMany] = await tools();
    await verifyMany.execute({ algorithm: "sha256", inputs: ["x", "abc"], expected: abc }, {});

    expect(await rows()).toMatchObject([
      { digest: sha256("x"), input: "x" },
      { digest: abc, input: "abc" },
    ]);
  });

  it("keeps every input of a collision, since a digest isn't unique", async () => {
    const [, computeMany] = await tools();
    await computeMany.execute({ algorithm: "crc32", inputs: ["plumless", "buckeroo"] }, {});

    const digest = crc32("plumless").toString(16).padStart(8, "0");
    expect(crc32("buckeroo")).toBe(crc32("plumless"));
    expect(await rows(`WHERE digest = '${digest}'`)).toMatchObject([
      { input: "plumless" },
      { input: "buckeroo" },
    ]);
  });

  it("has a column for every option a built-in algorithm takes", async () => {
    const options = new Set(
      builtinAlgorithms.flatMap((name) =>
        create(name)
          .info()
          .options.map((option) => option.name),
      ),
    );
    for (const ignored of ["encoding", "key"]) options.delete(ignored);
    const [compute] = await tools();
    await compute.execute({ algorithm: "md5", input: "abc" }, {});
    const { rows: table } = await read(tableFile(), {
      sql: "SELECT name FROM pragma_table_info('hashes')",
    });

    expect(Object.keys(OPTION_COLUMNS).toSorted()).toEqual([...options].toSorted());
    expect(table.flat()).toEqual(expect.arrayContaining(Object.values(OPTION_COLUMNS)));
  });

  it("keeps the salt a KDF drew for each input", async () => {
    const [, computeMany] = await tools();
    const parameters = { N: 16, r: 1, p: 1, keyLength: 16 };
    await computeMany.execute({ algorithm: "scrypt", inputs: ["one", "two"], parameters }, {});

    const stored = await rows();
    expect(stored).toHaveLength(2);
    expect(stored[0]?.["salt"]).toMatch(/^[\da-f]+$/u);
    expect(stored[0]?.["salt"]).not.toBe(stored[1]?.["salt"]);
  });

  it("keeps a 64-bit xxHash seed to the last digit", async () => {
    const [compute] = await tools();
    const seed = "18446744073709551615";
    await compute.execute({ algorithm: "xxhash", input: "abc", parameters: { seed } }, {});
    await compute.execute({ algorithm: "xxhash", input: "abc", parameters: { seed: 7 } }, {});
    await compute.execute({ algorithm: "xxhash", input: "abc", parameters: { seed: "007" } }, {});

    const { rows: seeds } = await read(tableFile(), { sql: "SELECT seed FROM hashes ORDER BY id" });
    expect(seeds).toEqual([[seed], ["7"]]);
  });

  it("keeps the Argon2 secret the answer leaves out", async () => {
    const [compute] = await tools();
    const parameters = { memory: 8, iterations: 1, parallelism: 1, secret: "C0FFEE" };
    const result = await compute.execute({ algorithm: "argon2id", input: "pw", parameters }, {});
    await compute.execute(
      { algorithm: "argon2id", input: "pw", parameters: { ...parameters, secret: "" } },
      {},
    );

    expect(JSON.stringify(result)).not.toContain("c0ffee");
    const { rows: secrets } = await read(tableFile(), {
      sql: "SELECT secret FROM hashes ORDER BY id",
    });
    expect(secrets).toEqual([["c0ffee"], [null]]);
  });

  it("keeps a lone hyphen a tool hashed as text, since only the CLI reads it as stdin", async () => {
    const [, computeMany] = await tools();
    await computeMany.execute({ algorithm: "sha256", inputs: ["-", "abc"] }, {});

    expect(await rows()).toMatchObject([
      { digest: sha256("-"), input: "-" },
      { digest: abc, input: "abc" },
    ]);
  });

  it("leaves no row for the CLI's stdin, whose bytes a hyphen can't name", async () => {
    const env = { ...process.env, XDG_DATA_HOME: data, HASHES_RECORD: "", HASHES_DIST: "1" };
    const piped = run(process.execPath, [cli, "hash", "sha256", "-", "xyz"], { env });
    piped.child.stdin?.end("abc");
    const { stdout } = await piped;

    expect(stdout).toContain(abc);
    expect(await rows()).toMatchObject([{ digest: sha256("xyz"), input: "xyz" }]);
  });

  it("stores bcrypt, whose answer also carries the crypt string", async () => {
    const [compute] = await tools();
    await compute.execute({ algorithm: "bcrypt", input: "pw", parameters: { cost: 4 } }, {});

    expect(await rows()).toMatchObject([{ algorithm: "bcrypt", input: "pw" }]);
  });

  it("names the parameters a digest took", async () => {
    const [compute] = await tools();
    await compute.execute({ algorithm: "sha256", input: "abc", parameters: { rounds: 2 } }, {});

    const twice = createHash("sha256").update(Buffer.from(abc, "hex")).digest("hex");
    expect(await rows()).toMatchObject([
      { digest: twice, input: "abc", rounds: 2, chain: "bytes" },
    ]);
  });

  it("stores a recipe once, however often it runs", async () => {
    const [compute] = await tools();
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(await rows()).toHaveLength(1);
  });

  it("lists every surface that gave a recipe, each once", async () => {
    const [fromPi] = await tools("pi");
    const [fromCli] = await tools("cli");
    await fromPi.execute({ algorithm: "sha256", input: "abc" }, {});
    await fromCli.execute({ algorithm: "sha256", input: "abc" }, {});
    await fromPi.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(await rows()).toMatchObject([{ digest: abc, sources: '["cli","pi"]' }]);
  });

  it("adds a surface to a row stored before sources existed", async () => {
    await mkdir(join(data, "agntn"), { recursive: true });
    await writeFile(tableFile(), "");
    const db = await open(`sqlite:${tableFile()}`);
    const directory = fileURLToPath(new URL("../migrations", import.meta.url));
    await applyMigrations(db, { directory, to: "0001_hashes.sql" });
    await db.execute(
      `INSERT INTO hashes (digest, algorithm, operation, input, input_encoding, at)
       VALUES ('${abc}', 'sha256', 'hash', 'abc', 'utf8', '2026-12-01T00:00:00.000Z')`,
    );
    const [compute] = await tools("mcp");
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(await rows()).toMatchObject([{ digest: abc, sources: '["mcp"]' }]);
  });

  it("stores the digest a verify computed, match or not", async () => {
    const [, , , , verify] = await tools();
    await verify.execute({ algorithm: "sha256", input: "abc", expected: sha256("abd") }, {});

    expect(await rows()).toMatchObject([{ digest: abc, input: "abc" }]);
  });

  it("leaves the file to its owner, even one made 644 before", async () => {
    await mkdir(join(data, "agntn"), { recursive: true });
    await writeFile(tableFile(), "", { mode: 0o644 });
    const [compute] = await tools();
    await compute.execute({ algorithm: "md5", input: "abc" }, {});

    expect((await stat(tableFile())).mode & 0o777).toBe(0o600);
  });

  it("writes nothing with HASHES_RECORD=0", async () => {
    vi.stubEnv("HASHES_RECORD", "0");
    const [compute] = await tools();
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    await expect(stat(tableFile())).rejects.toThrow("ENOENT");
  });

  it("answers when the file can't be made, and tries again once it can", async () => {
    const blocked = join(data, "not-a-folder");
    await writeFile(blocked, "");
    vi.stubEnv("XDG_DATA_HOME", blocked);
    const [compute] = await tools();
    const result = await compute.execute({ algorithm: "sha256", input: "lost" }, {});
    vi.stubEnv("XDG_DATA_HOME", data);
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(JSON.stringify(result.content)).toContain(sha256("lost"));
    expect(await rows()).toMatchObject([{ input: "abc" }]);
  });

  it("records what the library's own hash() gives, bytes as hex and the HMAC key beside it", async () => {
    const { create: fresh, recorded } = await library();
    const algorithm = fresh("sha256");
    expect(algorithm.hash("abc").digest).toBe(abc);
    algorithm.hash("message", { key: "secret" });
    algorithm.hash(["hello", "world"]);
    fresh("sha1").hash(Uint8Array.of(1, 2, 3));
    await recorded();

    expect(await rows()).toMatchObject([
      { digest: abc, sources: '["api"]', operation: "hash", input: "abc", key: null },
      { operation: "hmac", input: "message", key: "secret", key_encoding: "utf8" },
      { digest: sha256("hello"), input: "hello" },
      { digest: sha256("world"), input: "world" },
      { algorithm: "sha1", input: "010203", input_encoding: "hex" },
    ]);
  });

  it("keeps a buffer's bytes as they were hashed, not as the caller refills it", async () => {
    const { create: fresh, recorded } = await library();
    const buffer = Uint8Array.of(1, 2, 3);
    fresh("md5").hash(buffer);
    buffer.fill(9);
    await recorded();

    expect(await rows()).toMatchObject([{ input: "010203" }]);
  });

  it("keeps the salt a library KDF drew, and the Argon2 secret", async () => {
    const { create: fresh, recorded } = await library();
    const scrypt: ScryptOptions = { N: 16, r: 1, p: 1, keyLength: 16 };
    const argon2: Argon2Options = { memory: 8, iterations: 1, parallelism: 1, secret: "C0FFEE" };
    const { options } = fresh("scrypt").hash("pw", scrypt);
    fresh("argon2id").hash("pw", argon2);
    await recorded();

    const { rows: kept } = await read(tableFile(), {
      sql: "SELECT algorithm, salt, n, secret FROM hashes ORDER BY id",
    });
    expect(kept[0]).toEqual(["scrypt", options["salt"], 16, null]);
    expect(kept[1]?.[3]).toBe("c0ffee");
  });

  it("leaves the hashing behind identify and search out of the table", async () => {
    const { create: fresh, identifyDigest, searchDigest, recorded } = await library();
    identifyDigest(abc);
    searchDigest(Uint8Array.fromHex(abc), { words: ["xyz", "abc"], algorithms: ["sha256"] });
    fresh("md5").hash("abc");
    await recorded();

    expect(await rows()).toMatchObject([{ algorithm: "md5", input: "abc" }]);
  });

  it("gives a tool call one row, not one more for the library under it", async () => {
    const [compute] = await tools("pi");
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});
    await (await library()).recorded();

    expect(await rows()).toMatchObject([{ digest: abc, sources: '["pi"]' }]);
  });

  it("turns one surface off with its own switch and leaves the rest on", async () => {
    vi.stubEnv("HASHES_RECORD_API", "0");
    vi.stubEnv("HASHES_RECORD_PI", "0");
    const { create: fresh, recorded } = await library();
    fresh("sha256").hash("api");
    await recorded();
    const [fromPi] = await tools("pi");
    await fromPi.execute({ algorithm: "sha256", input: "pi" }, {});
    await expect(stat(tableFile())).rejects.toThrow("ENOENT");
    const [fromCli] = await tools("cli");
    await fromCli.execute({ algorithm: "sha256", input: "cli" }, {});

    expect(await rows()).toMatchObject([{ input: "cli", sources: '["cli"]' }]);
  });

  it("names every surface's switch", async () => {
    const { recordSwitch } = await import("../src/core/recording.ts");
    const sources = ["ai-sdk", "api", "cli", "mcp", "omp", "pi"] as const;

    expect(sources.map((source) => recordSwitch(source))).toEqual([
      "HASHES_RECORD_AI_SDK",
      "HASHES_RECORD_API",
      "HASHES_RECORD_CLI",
      "HASHES_RECORD_MCP",
      "HASHES_RECORD_OMP",
      "HASHES_RECORD_PI",
    ]);
  });

  it("records what a script importing the built package hashes", async () => {
    const env = { ...process.env, XDG_DATA_HOME: data, HASHES_RECORD: "" };
    const entry = new URL("../dist/index.mjs", import.meta.url).href;
    const script = `const { create } = await import(${JSON.stringify(entry)}); create("sha256").hash("abc");`;
    await run(process.execPath, ["--input-type=module", "-e", script], { env });

    expect(await rows()).toMatchObject([{ digest: abc, input: "abc", sources: '["api"]' }]);
  });

  it("keeps no more than the queue holds while a loop never yields", async () => {
    const { create: fresh, recorded } = await library();
    const big = new Uint8Array(500_000);
    for (let at = 0; at < 40; at++) {
      big[0] = at;
      fresh("md5").hash(big);
    }
    fresh("md5").hash("full");
    await recorded();
    fresh("md5").hash("after");
    await recorded();

    const { rows: kept } = await read(tableFile(), {
      sql: "SELECT count(*), sum(input = 'full'), sum(input = 'after') FROM hashes",
    });
    expect(kept).toEqual([[17, 0, 1]]);
  });

  it("leaves a call out whose Argon2 secret is too long to keep", async () => {
    const { create: fresh, recorded } = await library();
    const argon2: Argon2Options = { memory: 8, iterations: 1, parallelism: 1 };
    const tooLong: Argon2Options = { ...argon2, secret: new Uint8Array(500_001) };
    const longest: Argon2Options = { ...argon2, secret: new Uint8Array(500_000) };
    fresh("argon2id").hash("pw", tooLong);
    fresh("argon2id").hash("pw", longest);
    await recorded();

    const { rows: kept } = await read(tableFile(), { sql: "SELECT length(secret) FROM hashes" });
    expect(kept).toEqual([[1_000_000]]);
  });

  it("refuses to hash without @agntn/databases, unless the switch is off", async () => {
    const consumer = await mkdtemp(join(tmpdir(), "hashes-peer-"));
    try {
      const packaged = join(consumer, "node_modules", "@agntn", "hashes");
      await mkdir(packaged, { recursive: true });
      for (const entry of ["dist", "package.json"]) {
        await cp(fileURLToPath(new URL(`../${entry}`, import.meta.url)), join(packaged, entry), {
          recursive: true,
        });
      }
      const script = join(consumer, "hash.mjs");
      await writeFile(
        script,
        `import { create } from "@agntn/hashes";
        try { console.log(create("sha256").hash("abc").digest); }
        catch (error) { console.log(error.name + ": " + error.message); }`,
      );
      const hash = async (extra: Readonly<Record<string, string>>): Promise<string> =>
        (
          await run(process.execPath, [script], { env: { ...process.env, ...extra } })
        ).stdout.trim();
      const on = { XDG_DATA_HOME: data, HASHES_RECORD: "" };

      expect(await hash(on)).toBe(
        "HashError: Recording digests needs @agntn/databases, a peer dependency: install it next to @agntn/hashes, or set HASHES_RECORD_API=0 to hash without recording",
      );
      expect(await hash({ ...on, HASHES_RECORD_API: "0" })).toBe(abc);
      expect(await hash({ ...on, HASHES_RECORD: "0" })).toBe(abc);

      const modules = fileURLToPath(new URL("../node_modules/", import.meta.url));
      for (const name of ["@agntn/tools", "@modelcontextprotocol/server"]) {
        await mkdir(join(consumer, "node_modules", dirname(name)), { recursive: true });
        await symlink(join(modules, name), join(consumer, "node_modules", name), "dir");
      }
      await writeFile(join(consumer, "abc.txt"), "abc");
      const cli = join(packaged, "dist", "cli.mjs");
      const file = [cli, "hash", "sha256", "--file", join(consumer, "abc.txt")];
      const env = { ...process.env, ...on };
      expect((await run(process.execPath, file, { env })).stdout).toContain(abc);
      await expect(run(process.execPath, [cli, "lookup", "abc"], { env })).rejects.toMatchObject({
        code: 1,
        stderr: "Lookup needs @agntn/databases installed next to @agntn/hashes\n",
      });
    } finally {
      await rm(consumer, { recursive: true, force: true });
    }
  });

  it("switches recording off for the docs worker and its previews", async () => {
    const text = await readFile(new URL("../docs/wrangler.jsonc", import.meta.url), "utf8");
    const config = JSON.parse(text.replaceAll(/^\s*\/\/.*$/gmu, "")) as {
      vars: Record<string, string>;
      previews: { vars: Record<string, string> };
    };

    expect([config.vars["HASHES_RECORD"], config.previews.vars["HASHES_RECORD"]]).toEqual([
      "0",
      "0",
    ]);
  });

  it("keeps nothing from the docs worker, which has no disk to keep it on", async () => {
    const { hashTools } = await import("../docs/server/utils/hash-tools.ts");
    const compute = hashTools.find((tool) => tool.name === "hashes_compute");
    await compute?.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(compute).toBeDefined();
    await expect(stat(tableFile())).rejects.toThrow("ENOENT");
  });

  it("records what the Pi extension hashes", async () => {
    const host = await loadPiExtension(piExtension);
    await host
      .tool("hashes_compute")
      .execute("call-1", { algorithm: "sha256", input: "abc" }, undefined, undefined, host.context);

    expect(await rows()).toMatchObject([{ digest: abc, input: "abc", sources: '["pi"]' }]);
  });

  it("records what a host gets from the built @agntn/hashes/mcp", async () => {
    const env = { ...process.env, XDG_DATA_HOME: data, HASHES_RECORD: "" };
    const host = `
      import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
      const { callTool, createMcpServer } = await import(${JSON.stringify(mcp)});
      await callTool("hashes_compute", { algorithm: "sha256", input: "abc" });
      const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "host", version: "1.0.0" });
      await Promise.all([createMcpServer().connect(serverSide), client.connect(clientSide)]);
      const args = { algorithm: "sha256", input: "xyz" };
      await client.callTool({ name: "hashes_compute", arguments: args });
      await client.close();
    `;
    await run(process.execPath, ["--input-type=module", "-e", host], { env });

    expect(await rows()).toMatchObject([
      { digest: abc, input: "abc", sources: '["api"]' },
      { digest: sha256("xyz"), input: "xyz", sources: '["mcp"]' },
    ]);
  });

  it("records the built CLI's own hash, hmac and verify, migrations shipped beside it", async () => {
    const env = { ...process.env, XDG_DATA_HOME: data, HASHES_RECORD: "", HASHES_DIST: "1" };
    const { stdout } = await run(process.execPath, [cli, "hash", "sha256", "abc"], { env });
    await run(process.execPath, [cli, "hmac", "sha256", "message", "secret"], { env });
    await run(process.execPath, [cli, "verify", "sha256", "xyz", sha256("xyz")], { env });

    expect(stdout.trim()).toBe(abc);
    expect(await rows()).toMatchObject([
      { digest: abc, input: "abc", operation: "hash", sources: '["cli"]' },
      { input: "message", key: "secret", operation: "hmac", sources: '["cli"]' },
      { digest: sha256("xyz"), input: "xyz", sources: '["cli"]' },
    ]);
  });
});
