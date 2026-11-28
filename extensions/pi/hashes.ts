import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { registerPiTools } from "@agntn/tools/pi";

import type * as HashCalls from "../../dist/calls.d.mts";

const sourceModuleUrl = new URL("../../src/calls.ts", import.meta.url);
const distributionModuleUrl = new URL("../../dist/calls.mjs", import.meta.url);

/**
 * Registers the hash tools, from the source in a checkout and the build in the package.
 *
 * @param pi - Pi extension API.
 */
export default async function hashesExtension(pi: ExtensionAPI): Promise<void> {
  const { recordedTools } = (await import(
    existsSync(fileURLToPath(sourceModuleUrl)) ? sourceModuleUrl.href : distributionModuleUrl.href
  )) as typeof HashCalls;
  registerPiTools(pi, recordedTools("pi"));
}
