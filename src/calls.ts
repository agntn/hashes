/**
 * Every tool call, kept in a SQLite file for later: arguments, answer, tool, surface and version.
 * On by default, `HASHES_CALLS=0` turns it off. Node modules load on the first call, so the AI SDK
 * entry still imports anywhere, and a host without a disk just keeps no rows.
 */

import { resultText, type ToolDefinition, type ToolResult } from "@agntn/tools";
import { hashesTools } from "./tools.ts";
import { version } from "./version.ts";

/** Where a call came in. */
export type CallSurface = "ai" | "cli" | "mcp" | "omp" | "pi";

/** `migrations/` beside `src/`, or `dist/migrations` in the package. */
const MIGRATIONS = new URL("../migrations", import.meta.url);

const INSERT =
  "INSERT INTO calls (at, version, surface, tool, input, output, details, error, ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";

/** One call, as a row. */
interface Call {
  readonly at: string;
  readonly surface: CallSurface;
  readonly tool: string;
  readonly input: unknown;
  readonly result: ToolResult | undefined;
  readonly failure: unknown;
  readonly ms: number;
}

type Writer = (call: Readonly<Call>) => Promise<void>;

/** Opened once per process. A failed open tries again on the next call. */
let writer: Promise<Writer | undefined> | undefined;

/**
 * An environment variable, where the host has an environment at all.
 *
 * @param name - The variable.
 * @returns {string | undefined} Its value.
 */
function env(name: string): string | undefined {
  return globalThis.process?.env[name];
}

/**
 * JSON text, a bigint as its digits.
 *
 * @param value - What to store.
 * @returns {string | null} The JSON, SQL `NULL` for nothing.
 */
function json(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  return JSON.stringify(value, (_key, item: unknown) =>
    typeof item === "bigint" ? item.toString() : item,
  );
}

/**
 * Creates the file readable by its owner alone, migrates it and returns the insert.
 *
 * @returns {Promise<Writer>} Writes one row.
 */
async function openWriter(): Promise<Writer> {
  const { chmod, mkdir, open: openFile } = await import("node:fs/promises");
  const { homedir } = await import("node:os");
  const { dirname, join } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const data = env("XDG_DATA_HOME");
  const root = data === undefined || data === "" ? join(homedir(), ".local", "share") : data;
  const path = join(root, "agntn", "hashes", "calls.db");
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await chmod(dirname(path), 0o700);
  await (await openFile(path, "a", 0o600)).close();
  await chmod(path, 0o600);
  const { applyMigrations, open } = await import("@agntn/databases");
  const db = await open(`sqlite:${path}`);
  await applyMigrations(db, { directory: fileURLToPath(MIGRATIONS) });
  return async (call) => {
    const output = call.result === undefined ? String(call.failure) : resultText(call.result);
    const error = call.result === undefined || call.result.isError === true ? 1 : 0;
    const params = [call.at, version, call.surface, call.tool, json(call.input) ?? "{}", output];
    await db.execute(INSERT, {
      params: [...params, json(call.result?.details), error, call.ms],
    });
  };
}

/**
 * Stores one call. A file that can't be written loses the row, never the answer.
 *
 * @param call - The call.
 * @returns {Promise<void>} Once the row is in, or given up on.
 */
async function record(call: Readonly<Call>): Promise<void> {
  writer ??= openWriter().catch(() => {
    writer = undefined;
    return undefined;
  });
  try {
    const write = await writer;
    await write?.(call);
  } catch {
    /* A locked or full disk drops this row. The next call tries again. */
  }
}

/**
 * Tools whose every call is stored after it answers, unless `HASHES_CALLS` is `0`.
 *
 * @param tools - The definitions, such as `hashesTools` or the CLI's own commands.
 * @param surface - Where the calls come in.
 * @returns {T} The same tools in the same order, each `execute` wrapped.
 */
export function recordCalls<const T extends readonly ToolDefinition[]>(
  tools: T,
  surface: CallSurface,
): T {
  /** Widened: over the union, tsc can't see each wrapper hands its own tool's input back. */
  const list: readonly ToolDefinition[] = tools;
  const wrapped = list.map((tool): ToolDefinition => ({
    ...tool,
    execute: async (input, context) => {
      if (env("HASHES_CALLS") === "0") return await tool.execute(input, context);
      const at = new Date().toISOString();
      const start = performance.now();
      const finish = (result: ToolResult | undefined, failure?: unknown): Promise<void> =>
        record({
          at,
          surface,
          tool: tool.name,
          input,
          result,
          failure,
          ms: performance.now() - start,
        });
      try {
        const result = await tool.execute(input, context);
        await finish(result);
        return result;
      } catch (error) {
        await finish(undefined, error instanceof Error ? error.message : error);
        throw error;
      }
    },
  }));
  return wrapped as unknown as T;
}

/**
 * The hash tools, recorded.
 *
 * @param surface - Where the calls come in.
 * @returns {typeof hashesTools} `hashesTools`, each call stored.
 */
export function recordedTools(surface: CallSurface): typeof hashesTools {
  return recordCalls(hashesTools, surface);
}
