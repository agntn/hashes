import { createHash, createHmac } from "node:crypto";
import { crc32 } from "node:zlib";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { applyMigrations, open } from "@agntn/databases";
import { read } from "@agntn/databases/sqlite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import { builtinAlgorithms, create } from "../src/index.ts";
import { OPTION_COLUMNS } from "../src/record.ts";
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

/* A fresh copy of the module, so each test opens its own file. */
const tools = async (
  source: import("../src/record.ts").Source = "api",
): Promise<ReturnType<typeof import("../src/record.ts").recordedTools>> =>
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
    const [compute] = await tools();
    await compute.execute({ algorithm: "sha256", input: words }, {});

    const stored = await rows();
    expect(stored.map((row) => [row["input"], row["digest"]])).toEqual(
      words.map((word) => [word, sha256(word)]),
    );
  });

  it("keeps the HMAC key beside its digest", async () => {
    const [, hmac] = await tools();
    await hmac.execute({ algorithm: "sha256", input: "message", key: "secret" }, {});

    const digest = createHmac("sha256", "secret").update("message").digest("hex");
    expect(await rows()).toMatchObject([
      { digest, operation: "hmac", input: "message", key: "secret", key_encoding: "utf8" },
    ]);
  });

  it("keeps every input of a collision, since a digest isn't unique", async () => {
    const [compute] = await tools();
    await compute.execute({ algorithm: "crc32", input: ["plumless", "buckeroo"] }, {});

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
    const [compute] = await tools();
    const parameters = { N: 16, r: 1, p: 1, keyLength: 16 };
    await compute.execute({ algorithm: "scrypt", input: ["one", "two"], parameters }, {});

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
    const [compute] = await tools();
    await compute.execute({ algorithm: "sha256", input: ["-", "abc"] }, {});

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
    const [, , verify] = await tools();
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
