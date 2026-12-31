import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { sanitizeLine } from "@agntn/tools";
import { registerOmpTools, type OmpRenderers, type OmpResultView } from "@agntn/tools/omp";

import type * as HashRecord from "../../dist/record.d.mts";

const sourceModulePath = fileURLToPath(new URL("../../src/record.ts", import.meta.url));

/**
 * Both specifiers stay literal: compiled OMP resolves bare imports only where it sees them.
 *
 * @returns {Promise<typeof HashRecord>} The tool definitions, each digest recorded.
 */
function loadTools(): Promise<typeof HashRecord> {
  return (
    existsSync(sourceModulePath) ? import("../../src/record.ts") : import("../../dist/record.mjs")
  ) as Promise<typeof HashRecord>;
}

/** Longest input preview a status line shows. */
const PREVIEW_LENGTH = 40;

/**
 * Shortens a value for a status line after sanitizing it.
 *
 * @param value - Any argument value.
 * @returns {string} The clean value, cut to `PREVIEW_LENGTH` characters.
 */
export function preview(value: unknown): string {
  const clean = sanitizeLine(value);
  return clean.length > PREVIEW_LENGTH ? `${clean.slice(0, PREVIEW_LENGTH - 1)}…` : clean;
}

/**
 * Names the algorithm and previews the input or counts a list. The HMAC key stays off the terminal.
 *
 * @param args - Call arguments.
 * @returns {string} The call summary.
 */
function describeDigestCall(args: Readonly<Record<string, unknown>>): string {
  const inputs = args["inputs"];
  const what = Array.isArray(inputs) ? `${inputs.length} inputs` : preview(args["input"]);
  return `${sanitizeLine(args["algorithm"])} ${what}`;
}

/**
 * Reads the entries of a list result.
 *
 * @param result - Tool result from the host.
 * @returns {unknown[] | undefined} The entries, or nothing for a single answer.
 */
function listItems(result: OmpResultView): unknown[] | undefined {
  const items = (result.details as { items?: unknown } | undefined)?.items;
  return Array.isArray(items) ? items : undefined;
}

/**
 * Summarizes a digest result: the algorithm and the digest, or how many digests a list got.
 *
 * @param result - Tool result from the host.
 * @returns {string[]} The summary, or nothing without a digest.
 */
function describeDigest(result: OmpResultView): string[] {
  const items = listItems(result);
  if (items !== undefined) return [`${items.length} digests`];
  const { details } = result;
  if (typeof details !== "object" || details === null || !("digest" in details)) return [];
  const { algorithm, digest } = details as { algorithm?: unknown; digest?: unknown };
  return [`${sanitizeLine(algorithm)} ${preview(digest)}`];
}

/**
 * Summarizes a verdict: match or mismatch.
 *
 * @param result - Tool result from the host.
 * @returns {string[]} The verdict, or nothing without one.
 */
function describeVerdict(result: OmpResultView): string[] {
  const items = listItems(result);
  if (items !== undefined) {
    const matches = (result.details as { matches?: unknown }).matches;
    return [`${typeof matches === "number" ? matches : 0} of ${items.length} match`];
  }
  const { details } = result;
  if (typeof details !== "object" || details === null || !("match" in details)) return [];
  return [details.match ? "match" : "mismatch"];
}

/**
 * Counts the algorithms a listing returned.
 *
 * @param result - Tool result from the host.
 * @returns {string[]} The count, or nothing without a listing.
 */
function describeListing(result: OmpResultView): string[] {
  const algorithms = (result.details as { algorithms?: unknown } | undefined)?.algorithms;
  return Array.isArray(algorithms) ? [`${algorithms.length} algorithms`] : [];
}

const digestRenderers: OmpRenderers = {
  describeCall: describeDigestCall,
  describeResult: describeDigest,
};
const verdictRenderers: OmpRenderers = {
  describeCall: describeDigestCall,
  describeResult: describeVerdict,
};

const renderers: Readonly<Record<string, OmpRenderers>> = {
  hashes_compute: digestRenderers,
  hashes_compute_many: digestRenderers,
  hashes_hmac_compute: digestRenderers,
  hashes_hmac_compute_many: digestRenderers,
  hashes_verify: verdictRenderers,
  hashes_verify_many: verdictRenderers,
  hashes_lookup: {
    describeCall: (args) => args["digest"] ?? args["inputEncoding"] ?? "utf8",
    describeResult: (result) => {
      const items = listItems(result);
      return items === undefined ? [] : [`saved: ${items.length}`];
    },
  },
  hashes_algorithms: {
    describeCall: (args) => args["algorithm"] ?? args["family"] ?? args["category"] ?? "",
    describeResult: describeListing,
  },
};

/**
 * Registers the hash tools; the executors load on the first call.
 *
 * @param pi - OMP extension API supplied by the host.
 */
export default async function hashesExtension(pi: ExtensionAPI): Promise<void> {
  pi.setLabel("Hashes");
  const { recordedTools } = await loadTools();
  registerOmpTools(pi, recordedTools("omp"), { renderers });
}
