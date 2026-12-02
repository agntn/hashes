import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { registerPiTools } from "@agntn/tools/pi";

import type * as HashRecord from "../../dist/record.d.mts";

const sourceModuleUrl = new URL("../../src/record.ts", import.meta.url);
const distributionModuleUrl = new URL("../../dist/record.mjs", import.meta.url);

/**
 * Registers the hash tools, from the source in a checkout and the build in the package.
 *
 * @param pi - Pi extension API.
 */
export default async function hashesExtension(pi: ExtensionAPI): Promise<void> {
  const { recordedTools } = (await import(
    existsSync(fileURLToPath(sourceModuleUrl)) ? sourceModuleUrl.href : distributionModuleUrl.href
  )) as typeof HashRecord;
  registerPiTools(pi, recordedTools("pi"));
}
