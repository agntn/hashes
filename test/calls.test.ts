import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { read } from "@agntn/databases/sqlite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";
import pkg from "../package.json" with { type: "json" };
import { loadPiExtension } from "./fixtures/pi-host.ts";

const run = promisify(execFile);
const cli = fileURLToPath(new URL("../dist/cli.mjs", import.meta.url));
const piExtension = fileURLToPath(new URL("../extensions/pi/hashes.ts", import.meta.url));
const abc = createHash("sha256").update("abc").digest("hex");

let data: string;

/**
 * The calls file under this test's data directory.
 *
 * @returns {string} Its path.
 */
const callsFile = (): string => join(data, "agntn", "hashes", "calls.db");

/**
 * Every stored call, oldest first.
 *
 * @returns {Promise<Record<string, unknown>[]>} One object per row.
 */
async function rows(): Promise<Record<string, unknown>[]> {
  const { columns, rows: values } = await read(callsFile(), {
    sql: "SELECT * FROM calls ORDER BY id",
  });
  return values.map((row) =>
    Object.fromEntries(columns.map((column, at) => [column.name, row[at]])),
  );
}

/**
 * A fresh copy of the module, so each test opens its own file.
 *
 * @returns {Promise<typeof import("../src/calls.ts")>} The module.
 */
const calls = async (): Promise<typeof import("../src/calls.ts")> =>
  await import("../src/calls.ts");

beforeEach(async () => {
  data = await mkdtemp(join(tmpdir(), "hashes-calls-"));
  vi.stubEnv("XDG_DATA_HOME", data);
  vi.stubEnv("HASHES_CALLS", "");
  vi.resetModules();
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("calls log", () => {
  it("keeps the arguments, the answer and where the call came from", async () => {
    const [compute] = (await calls()).recordedTools("mcp");
    const result = await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(result.content[0]).toEqual({ type: "text", text: `${abc}\nsha256, hex, 32 bytes` });
    const [row] = await rows();
    expect(row).toMatchObject({
      version: pkg.version,
      surface: "mcp",
      tool: "hashes_compute",
      input: JSON.stringify({ algorithm: "sha256", input: "abc" }),
      output: `${abc}\nsha256, hex, 32 bytes`,
      error: 0,
    });
    expect(JSON.parse(String(row?.["details"]))).toMatchObject({ digest: abc });
    expect(Date.parse(String(row?.["at"]))).not.toBeNaN();
  });

  it("leaves the file and its folder to their owner, even one made 644 before", async () => {
    await mkdir(join(data, "agntn", "hashes"), { recursive: true });
    await writeFile(callsFile(), "", { mode: 0o644 });
    const [compute] = (await calls()).recordedTools("ai");
    await compute.execute({ algorithm: "md5", input: "abc" }, {});

    expect((await stat(callsFile())).mode & 0o777).toBe(0o600);
    expect((await stat(join(data, "agntn", "hashes"))).mode & 0o777).toBe(0o700);
  });

  it("stores a refusal and still throws it", async () => {
    const [, hmac] = (await calls()).recordedTools("omp");
    const call = hmac.execute({ algorithm: "blake3", input: "m", key: "k" }, {});

    await expect(call).rejects.toThrow("has no HMAC mode");
    const [row] = await rows();
    expect(row).toMatchObject({ tool: "hashes_hmac_compute", error: 1, details: null });
    expect(String(row?.["output"])).toContain("has no HMAC mode");
  });

  it("writes nothing with HASHES_CALLS=0", async () => {
    vi.stubEnv("HASHES_CALLS", "0");
    const [compute] = (await calls()).recordedTools("pi");
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    await expect(stat(callsFile())).rejects.toThrow("ENOENT");
  });

  it("answers when the file can't be made", async () => {
    const blocked = join(data, "not-a-folder");
    await writeFile(blocked, "");
    vi.stubEnv("XDG_DATA_HOME", blocked);
    const [compute] = (await calls()).recordedTools("mcp");

    const result = await compute.execute({ algorithm: "sha256", input: "abc" }, {});
    expect(JSON.stringify(result.content)).toContain(abc);
  });

  it("tries the file again once it can be made", async () => {
    const blocked = join(data, "later");
    await writeFile(blocked, "");
    vi.stubEnv("XDG_DATA_HOME", blocked);
    const [compute] = (await calls()).recordedTools("mcp");
    await compute.execute({ algorithm: "sha256", input: "lost" }, {});
    vi.stubEnv("XDG_DATA_HOME", data);
    await compute.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(await rows()).toMatchObject([
      { input: JSON.stringify({ algorithm: "sha256", input: "abc" }) },
    ]);
  });

  it("records the Pi extension's calls as pi", async () => {
    const host = await loadPiExtension(piExtension);
    await host
      .tool("hashes_compute")
      .execute("call-1", { algorithm: "sha256", input: "abc" }, undefined, undefined, host.context);

    expect(await rows()).toMatchObject([{ surface: "pi", tool: "hashes_compute" }]);
  });

  it("keeps no calls from the docs worker, which has no disk to keep them on", async () => {
    const { hashTools } = await import("../docs/server/utils/hash-tools.ts");
    const compute = hashTools.find((tool) => tool.name === "hashes_compute");
    await compute?.execute({ algorithm: "sha256", input: "abc" }, {});

    expect(compute).toBeDefined();
    await expect(stat(callsFile())).rejects.toThrow("ENOENT");
  });

  it("records the built CLI's own commands, migrations shipped beside it", async () => {
    const env = { ...process.env, XDG_DATA_HOME: data, HASHES_CALLS: "", HASHES_DIST: "1" };
    const { stdout } = await run(process.execPath, [cli, "hash", "sha256", "abc"], { env });

    expect(stdout.trim()).toBe(abc);
    expect(await rows()).toMatchObject([{ surface: "cli", tool: "hashes_hash", output: abc }]);
  });
});
