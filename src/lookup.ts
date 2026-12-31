/** Opening the writer on a miss would create or migrate hashes.db. */

import { stat } from "node:fs/promises";
import type { ReadResult, SqliteValue } from "@agntn/databases/sqlite";
import { builtins, Ntlm } from "./algorithms/index.ts";
import { HashError, quoted } from "./core/errors.ts";
import { FixedHash } from "./core/fixed-hash.ts";
import { recorded } from "./core/recording.ts";
import { OPTION_COLUMNS } from "./record.ts";
import {
  PARAMETER_LIMITS,
  lookupQuery,
  type HashLookupParams,
  type LookupQuery,
  type ToolResult,
} from "./tool-operations.ts";

/** KDFs also record their operation as `hash`. */
const algorithms = JSON.stringify(
  builtins
    .filter((hash) => hash !== Ntlm && hash.prototype instanceof FixedHash)
    .map((hash) => hash.key),
);

/** The library can squeeze a much longer SHAKE digest than a tool can return. */
const maxHex = 2 * PARAMETER_LIMITS["outputLength"]!;

/** Ten saved inputs of a million characters would swamp a model. */
const maxInput = 4096;

const optionsJson = `json_object(${Object.entries(OPTION_COLUMNS)
  .map(([name, column]) => `'${name}', ${column}`)
  .join(", ")})`;

interface LookupContext {
  readonly path: string;
  readonly signal: Readonly<AbortSignal> | undefined;
}

interface Recipe {
  readonly algorithm: string;
  /** Stored options, `rounds` among them, when the row has any. */
  readonly options?: Readonly<Record<string, number | string>>;
  readonly at: string;
}

interface DigestMatch extends Recipe {
  readonly digest: string | null;
}

interface InputMatch extends Recipe {
  readonly input: string | null;
  readonly inputEncoding: string;
}

export interface LookupDetails {
  readonly items: readonly (DigestMatch | InputMatch)[];
  readonly nextAfter?: number;
}

/**
 * An id, unlike a date, separates rows from the same batch.
 *
 * @param query - What to look for and after which row.
 * @param context - Where to read and when to stop.
 * @returns {Promise<ReadResult>} Only the columns a caller can see and the pagination key.
 */
async function page(query: LookupQuery, context: LookupContext): Promise<ReadResult> {
  const { path, signal } = context;
  /** A missing peer mustn't stop the other tools from loading. */
  const { read } = await import("@agntn/databases/sqlite").catch(() => {
    throw new HashError("Lookup needs @agntn/databases installed next to @agntn/hashes");
  });
  const byDigest = "digest" in query;
  const [answer, limit] = byDigest ? ["input", maxInput] : ["digest", maxHex];
  try {
    if (!(await stat(path, { throwIfNoEntry: false })))
      return { columns: [], rows: [], more: false };
    return await read(`sqlite:${path}`, {
      sql: `SELECT id, algorithm, at, ${optionsJson}, input_encoding,
              CASE WHEN octet_length(${answer}) <= ? THEN ${answer} END
            FROM hashes
            WHERE id > ? AND ${byDigest ? "digest = ?" : "input = ? AND input_encoding = ?"}
              AND operation = 'hash' AND key IS NULL AND secret IS NULL
              AND algorithm IN (SELECT value FROM json_each(?))
            ORDER BY id`,
      params: [
        limit,
        query.after,
        ...(byDigest ? [query.digest] : [query.input, query.inputEncoding]),
        algorithms,
      ],
      limit: 10,
      ...(signal && { signal }),
    });
  } catch {
    signal?.throwIfAborted();
    throw new HashError("Cannot read the local hashes table. Check hashes.db and its permissions.");
  }
}

/**
 * Drops the options a row leaves out.
 *
 * @param json - The option columns as one JSON object.
 * @returns {Pick<Recipe, "options">} Nothing when the row has no options.
 */
function optionsOf(json: SqliteValue): Pick<Recipe, "options"> {
  const all = JSON.parse(String(json)) as Record<string, number | string | null>;
  const set = Object.entries(all).filter(
    (entry): entry is [string, number | string] => entry[1] !== null,
  );
  return set.length === 0 ? {} : { options: Object.fromEntries(set) };
}

/**
 * Database text mustn't add lines to a tool answer.
 *
 * @param row - A row of the projection above.
 * @param byDigest - Whether the row answers with its input.
 * @returns {DigestMatch | InputMatch} The other half of the pair, or null when it's too long.
 */
function matchOf(row: readonly SqliteValue[], byDigest: boolean): DigestMatch | InputMatch {
  const [, algorithm, at, options, inputEncoding, value] = row;
  if (
    typeof algorithm !== "string" ||
    typeof at !== "string" ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/u.test(at) ||
    !(value === null || typeof value === "string")
  ) {
    throw new HashError("Invalid row in the local hashes table");
  }
  const recipe = { algorithm, ...optionsOf(options!), at };
  if (byDigest) return { ...recipe, input: value, inputEncoding: String(inputEncoding) };
  if (value !== null && !/^(?:[0-9a-f]{2})*$/u.test(value)) {
    throw new HashError("Invalid row in the local hashes table");
  }
  return { ...recipe, digest: value };
}

/**
 * Leaves plain words such as `bytes` bare.
 *
 * @param value - Text from the table.
 * @returns {string} The word, or the text quoted.
 */
function wordOf(value: string): string {
  return /^[\w-]+$/u.test(value) ? value : quoted(value);
}

/**
 * Quotes a saved input, since it may hold line breaks.
 *
 * @param match - The row to print.
 * @returns {string} One line.
 */
function lineOf(match: DigestMatch | InputMatch): string {
  const options = Object.entries(match.options ?? {}).map(
    ([name, value]) => ` ${name}=${wordOf(String(value))}`,
  );
  const head = `${match.at}  ${match.algorithm}${options.join("")}`;
  if ("digest" in match) {
    return `${head}  ${match.digest ?? `(digest exceeds ${maxHex / 2} bytes)`}`;
  }
  const input = match.input === null ? `(input exceeds ${maxInput} bytes)` : quoted(match.input);
  return `${head}  ${wordOf(match.inputEncoding)}  ${input}`;
}

/**
 * Waits for the caller's queued hashes before reading.
 *
 * @param params - The arguments as the host passed them.
 * @param context - The local file and the caller's signal.
 * @returns {Promise<ToolResult<LookupDetails>>} One page and how to ask for the next.
 */
export async function hashLookup(
  params: HashLookupParams,
  context: LookupContext,
): Promise<ToolResult<LookupDetails>> {
  const query = lookupQuery(params);
  const byDigest = "digest" in query;
  context.signal?.throwIfAborted();
  await recorded();
  const { rows, more } = await page(query, context);
  context.signal?.throwIfAborted();
  const items = rows.map((row) => matchOf(row, byDigest));
  const lines = items.map(lineOf);
  if (items.length === 0) {
    lines.push(byDigest ? "No saved input for this digest." : "No saved hashes for this input.");
  }
  const nextAfter = more ? Number(rows.at(-1)![0]) : undefined;
  if (nextAfter !== undefined) lines.push(`More saved rows: repeat with after=${nextAfter}`);
  return {
    content: [{ type: "text", text: lines.join("\n") }],
    details: nextAfter === undefined ? { items } : { items, nextAfter },
  };
}
