/**
 * Every digest the hash tools and the library give, kept in a SQLite table with the recipe behind
 * it, so a digest can be looked up later. On by default: `HASHES_RECORD=0` turns all of it off,
 * `HASHES_RECORD_<SURFACE>=0` one surface. Node modules load on the first digest, so the AI SDK
 * entry still imports anywhere, and a host without a disk keeps none.
 */

import { defineTool, type ToolDefinition, type ToolResult } from "@agntn/tools";
import { TOOL_DESCRIPTIONS, TOOL_TITLES } from "../extensions/shared/tool-contract.ts";
import { hashLookupSchema } from "../extensions/shared/tool-schemas.ts";
import { HashError } from "./core/errors.ts";
import {
  recordingOn,
  recordingReady,
  recordSwitch,
  unrecorded,
  type LibraryDigest,
  type Source,
} from "./core/recording.ts";
import type { LookupDetails } from "./lookup.ts";
import { hashesTools } from "./tools.ts";

export type { Source } from "./core/recording.ts";

/** `migrations/` beside `src/`, or `dist/migrations` in the package. */
const MIGRATIONS = new URL("../migrations", import.meta.url);

/** The column of every option a built-in algorithm takes, besides `encoding` and `key`. */
export const OPTION_COLUMNS: Readonly<Record<string, string>> = {
  bitLength: "bit_length",
  rounds: "rounds",
  chain: "chain",
  outputLength: "output_length",
  passes: "passes",
  bits: "bits",
  variant: "variant",
  seed: "seed",
  salt: "salt",
  N: "n",
  r: "r",
  p: "p",
  keyLength: "key_length",
  iterations: "iterations",
  digest: "digest_algorithm",
  info: "info",
  ivLength: "iv_length",
  memory: "memory",
  parallelism: "parallelism",
  secret: "secret",
  associatedData: "associated_data",
  cost: "cost",
};

/** Options that tell nothing about the digest's bytes; bcrypt's `crypt` is its cost, salt and digest again. */
const IGNORED = new Set(["encoding", "key", "hmac", "crypt"]);

/** Characters of JSON one statement carries, so a batch of long inputs goes in pieces. */
const STATEMENT_JSON = 8_000_000;

/** Where a digest came from, beyond the digest itself. */
interface Recipe {
  readonly inputs: readonly string[];
  readonly inputEncoding: string;
  readonly key: string | null;
  readonly keyEncoding: string | null;
  /** Whether `-` means stdin, as on the CLI, whose bytes no row could name. Elsewhere it is text. */
  readonly stdin: boolean;
  /** Argon2's secret in lowercase hex, which its answer leaves out, so it comes from the call. */
  readonly secret: string | null;
  /** The surface the call came through. */
  readonly source: Source;
}

/** A digest the way the tools report it. */
interface Digest {
  readonly algorithm: string;
  readonly operation: string;
  readonly encoding: string;
  readonly digest: string;
  readonly options: Readonly<Record<string, unknown>>;
}

/** One row, by column. Every column name comes from this file, never from a caller. */
type Row = Readonly<Record<string, unknown>>;

type Writer = (rows: readonly Row[]) => Promise<void>;

/** A recipe seen again keeps its row and adds the new surface, sorted, each once. */
const MERGE_SOURCES = `ON CONFLICT DO UPDATE SET sources = (
  SELECT json_group_array(value ORDER BY value) FROM (
    SELECT value FROM json_each(hashes.sources) UNION SELECT value FROM json_each(excluded.sources)
  ))`;

/** Opened once per process. A failed open tries again on the next digest. */
let writer: Promise<Writer | undefined> | undefined;

/**
 * A string argument, or the fallback.
 *
 * @param value - The argument.
 * @param fallback - Its default.
 * @returns {string} The value.
 */
function text(value: unknown, fallback: string): string {
  return typeof value === "string" ? value : fallback;
}

/** Which of the tool's own inputs gave its digests, and where the HMAC key sits. */
type Shape = "all" | "cli" | "key" | "keyLast" | "verify";

/** The shape of each recorded tool; `cli` and `keyLast` are the CLI's commands. */
const SHAPES: Readonly<Record<string, Shape>> = {
  hashes_compute: "all",
  hashes_compute_many: "all",
  hashes_hash: "cli",
  hashes_hmac_compute: "key",
  hashes_hmac_compute_many: "key",
  hashes_hmac: "keyLast",
  hashes_verify: "verify",
  hashes_verify_many: "verify",
};

/**
 * Whether a call can give a row at all; a file's path names no bytes, so it needs no table.
 *
 * @param name - The tool.
 * @param args - Its arguments.
 * @returns {boolean} Whether to check for the table before it runs.
 */
function keepsRows(name: string, args: Readonly<Record<string, unknown>>): boolean {
  return Object.hasOwn(SHAPES, name) && args["file"] !== true;
}

/** One tool call, as the wrapper saw it. */
interface Call {
  readonly name: string;
  readonly args: Readonly<Record<string, unknown>>;
  readonly source: Source;
}

/** The part of a recipe the shape decides. */
type Parts = Pick<Recipe, "inputs" | "key" | "stdin">;

/**
 * Splits the inputs of a call by its shape. The `_many` tools name theirs `inputs`. The CLI's
 * `verify` takes the expected digest last instead of in `expected`, and the CLI alone reads `-` as
 * stdin.
 *
 * @param shape - How the tool takes its inputs.
 * @param args - Its arguments.
 * @returns {Parts} Inputs, key and whether `-` was stdin.
 */
function partsOf(shape: Shape, args: Readonly<Record<string, unknown>>): Parts {
  const given = args["inputs"] ?? args["input"];
  const list = Array.isArray(given) ? given.map(String) : [text(given, "")];
  if (shape === "key") return { inputs: list, key: text(args["key"], ""), stdin: false };
  if (shape === "keyLast")
    return { inputs: list.slice(0, -1), key: list.at(-1) ?? "", stdin: true };
  if (shape === "verify" && args["expected"] === undefined) {
    return { inputs: list.slice(0, -1), key: null, stdin: true };
  }
  return { inputs: list, key: null, stdin: shape === "cli" };
}

/**
 * Inputs and key of a call that hashes text, from the tool's own arguments.
 *
 * @param call - The tool, its arguments and the surface it came through.
 * @returns {Recipe | undefined} The recipe, none for a tool that gives no digest of a known input.
 */
function recipeOf(call: Readonly<Call>): Recipe | undefined {
  const { name, args, source } = call;
  const shape = SHAPES[name];
  if (shape === undefined || args["file"] === true) return undefined;
  const parts = partsOf(shape, args);
  return {
    ...parts,
    inputEncoding: text(args["inputEncoding"], "utf8"),
    keyEncoding: parts.key === null ? null : text(args["keyEncoding"], "utf8"),
    secret: secretOf(args),
    source,
  };
}

/**
 * The secret a call gave, in `parameters` for the tools or as a flag of its own on the CLI. Only an
 * algorithm that takes one answers without an error, so a secret here is Argon2's.
 *
 * @param args - The call's arguments.
 * @returns {string | null} Hex in lowercase, none when left out or empty, which Argon2 reads alike.
 */
function secretOf(args: Readonly<Record<string, unknown>>): string | null {
  const parameters = args["parameters"];
  const nested =
    typeof parameters === "object" && parameters !== null && "secret" in parameters
      ? parameters.secret
      : undefined;
  const given = nested ?? args["secret"];
  const hex = typeof given === "string" ? given.trim().toLowerCase() : "";
  return hex === "" ? null : hex;
}

/**
 * Whether a value is a digest the tools report.
 *
 * @param value - Anything from `details`.
 * @returns {value is Digest} Whether it carries a digest and its recipe.
 */
function isDigest(value: unknown): value is Digest {
  if (typeof value !== "object" || value === null) return false;
  const fields: Readonly<Record<string, unknown>> = { ...value };
  return ["algorithm", "operation", "encoding", "digest"].every(
    (field) => typeof fields[field] === "string",
  );
}

/**
 * A digest in lowercase hex, whatever encoding the call asked for.
 *
 * @param digest - The reported digest.
 * @returns {string} Hex.
 */
function hexOf(digest: Digest): string {
  if (digest.encoding === "hex") return digest.digest.toLowerCase();
  const alphabet = digest.encoding === "base64url" ? "base64url" : "base64";
  return Uint8Array.fromBase64(digest.digest, { alphabet }).toHex();
}

/**
 * The digests of a result, one per input, anything else where an input gave none.
 *
 * @param details - The result's details.
 * @returns {unknown[]} One entry per input.
 */
function digestsOf(details: unknown): unknown[] {
  if (typeof details === "object" && details !== null && "items" in details) {
    return Array.isArray(details.items) ? details.items : [];
  }
  return [details];
}

/**
 * A seed in decimal, so `7`, `"007"` and `7n` share one recipe and a 64-bit seed keeps its digits.
 *
 * @param value - The seed the answer reported.
 * @returns {unknown} Decimal text, or the value itself when it is no integer.
 */
function seedText(value: unknown): unknown {
  if (typeof value === "bigint" || (typeof value === "number" && Number.isSafeInteger(value))) {
    return value.toString();
  }
  return typeof value === "string" && /^\d+$/u.test(value) ? BigInt(value).toString() : value;
}

/**
 * The option columns of a digest, salt apart, or nothing when one has no column.
 *
 * @param options - The options it ran with.
 * @returns {[string, unknown][] | undefined} Column and value pairs.
 */
function optionColumns(
  options: Readonly<Record<string, unknown>>,
): [string, unknown][] | undefined {
  const pairs: [string, unknown][] = [];
  for (const [name, value] of Object.entries(options)) {
    if (IGNORED.has(name) || name === "salt") continue;
    const column = OPTION_COLUMNS[name];
    if (column === undefined) return undefined;
    pairs.push([column, column === "seed" ? seedText(value) : value]);
  }
  return pairs;
}

/**
 * The file in the shared agntn data folder: `$XDG_DATA_HOME/agntn/hashes.db`.
 *
 * @returns {Promise<string>} Absolute path.
 */
async function tablePath(): Promise<string> {
  const { homedir } = await import("node:os");
  const { join } = await import("node:path");
  const data = globalThis.process?.env["XDG_DATA_HOME"];
  const root = data === undefined || data === "" ? join(homedir(), ".local", "share") : data;
  return join(root, "agntn", "hashes.db");
}

/**
 * Creates the file readable by its owner alone, migrates it and returns the insert.
 *
 * @returns {Promise<Writer>} Writes one batch of rows.
 */
async function openWriter(): Promise<Writer> {
  const { chmod, mkdir, open: openFile } = await import("node:fs/promises");
  const { dirname } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const path = await tablePath();
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  await (await openFile(path, "a", 0o600)).close();
  await chmod(path, 0o600);
  const { applyMigrations, open } = await import("@agntn/databases");
  const db = await open(`sqlite:${path}`);
  await applyMigrations(db, { directory: fileURLToPath(MIGRATIONS) });
  return async (rows) => {
    for (const chunk of chunksOf(rows)) {
      await db.execute(insertOf(chunk), { params: [JSON.stringify(chunk)] });
    }
  };
}

/**
 * Splits rows into statements of about `STATEMENT_JSON` characters each, one row at least.
 *
 * @param rows - The rows.
 * @returns {Row[][]} The rows of each statement, in order.
 */
function chunksOf(rows: readonly Row[]): Row[][] {
  const chunks: Row[][] = [];
  let size = STATEMENT_JSON;
  for (const row of rows) {
    const length = JSON.stringify(row).length;
    if (size + length > STATEMENT_JSON) {
      chunks.push([]);
      size = 0;
    }
    chunks.at(-1)?.push(row);
    size += length;
  }
  return chunks;
}

/**
 * One insert for many rows, read from a JSON array, since each statement starts a process.
 *
 * @param rows - The rows; a column a row leaves out stays empty.
 * @returns {string} The statement, its one parameter the rows as JSON.
 */
function insertOf(rows: readonly Row[]): string {
  const columns = [...new Set(rows.flatMap((row) => Object.keys(row)))];
  const values = columns.map((column) => `value ->> '$.${column}'`);
  return `INSERT INTO hashes (${columns.join(", ")}) SELECT ${values.join(", ")} FROM json_each(?1) WHERE true ${MERGE_SOURCES}`;
}

/**
 * The option columns of a digest, with the secret the call gave, or nothing when one has none.
 *
 * @param recipe - Where the secret comes from.
 * @param digest - The digest and its options.
 * @returns {[string, unknown][] | undefined} Column and value pairs.
 */
function recipeColumns(recipe: Readonly<Recipe>, digest: Digest): [string, unknown][] | undefined {
  const { options } = digest;
  return optionColumns(recipe.secret === null ? options : { ...options, secret: recipe.secret });
}

/**
 * The rows of one answer, one per input that gave a digest.
 *
 * @param recipe - Inputs, key and surface.
 * @param digests - What the answer reported, one per input.
 * @returns {Row[]} The rows.
 */
function rowsOf(recipe: Readonly<Recipe>, digests: readonly unknown[]): Row[] {
  const at = new Date().toISOString();
  return digests.flatMap((digest, position) => {
    const input = recipe.inputs[position];
    if (!isDigest(digest) || input === undefined || (recipe.stdin && input === "-")) return [];
    const options = recipeColumns(recipe, digest);
    if (options === undefined) return [];
    const salt = digest.options["salt"];
    return [
      {
        at,
        sources: JSON.stringify([recipe.source]),
        algorithm: digest.algorithm,
        operation: digest.operation,
        input_encoding: recipe.inputEncoding,
        key: recipe.key,
        key_encoding: recipe.keyEncoding,
        ...Object.fromEntries(options),
        digest: hexOf(digest),
        input,
        salt: typeof salt === "string" ? salt : null,
      },
    ];
  });
}

/**
 * Stores rows. A file that can't be written loses them, never the answer.
 *
 * @param rows - The rows.
 * @returns {Promise<void>} Once they're in, or given up on.
 */
async function write(rows: readonly Row[]): Promise<void> {
  if (rows.length === 0) return;
  writer ??= openWriter().catch(() => {
    writer = undefined;
    return undefined;
  });
  try {
    await (
      await writer
    )?.(rows);
  } catch {
    /* A locked or full disk drops these rows. The next digest tries again. */
  }
}

/**
 * Stores the digests of one answer.
 *
 * @param call - The tool, its arguments and the surface.
 * @param result - Its answer.
 * @returns {Promise<void>} Once the rows are in, or given up on.
 */
async function record(call: Readonly<Call>, result: ToolResult): Promise<void> {
  const recipe = recipeOf(call);
  if (recipe === undefined || result.isError === true) return;
  await write(rowsOf(recipe, digestsOf(result.details)));
}

/**
 * Stores what the library's own `hash()` calls gave, each digest with its own input and key.
 *
 * @param digests - Copies taken as each call returned.
 * @returns {Promise<void>} Once the rows are in, or given up on.
 */
export async function keepDigests(digests: readonly LibraryDigest[]): Promise<void> {
  await write(
    digests.flatMap((digest) =>
      rowsOf(
        {
          inputs: [digest.input],
          inputEncoding: digest.inputEncoding,
          key: digest.key,
          keyEncoding: digest.keyEncoding,
          stdin: false,
          secret: digest.secret,
          source: "api",
        },
        [digest],
      ),
    ),
  );
}

/**
 * Tools whose every digest is stored after they answer, unless `HASHES_RECORD` or the surface's
 * own switch is `0`. A digest tool refuses to run when it would record and can't.
 *
 * @param tools - The definitions, such as `hashesTools` or the CLI's own commands.
 * @param source - The surface they serve.
 * @returns {T} The same tools in the same order, each `execute` wrapped.
 */
export function recordHashes<const T extends readonly ToolDefinition[]>(
  tools: T,
  source: Source,
): T {
  /** Widened: over the union, tsc can't see each wrapper hands its own tool's input back. */
  const list: readonly ToolDefinition[] = tools;
  const wrapped = list.map((tool): ToolDefinition => ({
    ...tool,
    execute: async (input, context) => {
      const records = keepsRows(tool.name, input) && recordingReady(source);
      const result = await unrecorded(() => tool.execute(input, context));
      if (records) await record({ name: tool.name, args: input, source }, result);
      return result;
    },
  }));
  return wrapped as unknown as T;
}

/** Local tools keep their literal names and result types for the AI SDK. */
export type RecordedTools = readonly [
  ...typeof hashesTools,
  ToolDefinition<typeof hashLookupSchema, LookupDetails, "hashes_lookup">,
];

/**
 * Binds local lookup to the surface's recording switch.
 *
 * @param source - The surface they serve.
 * @param tools - The host may have tightened the KDF memory limit.
 * @returns {RecordedTools} The recorded tools and the read-only lookup.
 */
export function recordedTools(
  source: Source,
  tools: readonly ToolDefinition[],
): readonly ToolDefinition[];
export function recordedTools(source: Source): RecordedTools;
export function recordedTools(
  source: Source,
  tools: readonly ToolDefinition[] = hashesTools,
): readonly ToolDefinition[] {
  const lookup = defineTool({
    name: "hashes_lookup",
    title: TOOL_TITLES.hashes_lookup,
    description: TOOL_DESCRIPTIONS.hashes_lookup,
    snippet:
      "Use hashes_lookup to find a saved digest by its input, or a saved input by its digest.",
    effect: "read",
    input: hashLookupSchema,
    cli: {
      positional: ["input"],
      description: "Look up saved hashes by input, or saved inputs with --digest",
    },
    execute: async (params, { signal }) => {
      if (!recordingOn(source)) {
        throw new HashError(
          `Lookup needs local recording. Check HASHES_RECORD and ${recordSwitch(source)}.`,
        );
      }
      if (!globalThis.process?.getBuiltinModule?.("node:fs")) {
        throw new HashError("Lookup needs a local filesystem");
      }
      /** Bun can read SQLite without the writer's findPackageJSON check. */
      const { hashLookup } = await import("./lookup.ts");
      return hashLookup(params, { path: await tablePath(), signal });
    },
  });
  return [...recordHashes(tools, source), lookup];
}
