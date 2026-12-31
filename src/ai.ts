/** Vercel AI SDK tool surface over the shared hash tool definitions. */

import { toAiTools, type AiTools } from "@agntn/tools/ai";
import { recordedTools, type RecordedTools } from "./record.ts";

/** Every hash tool, keyed by the name MCP, Pi and OMP use for it, so a new tool can't miss it. */
export const hashTools: AiTools<RecordedTools> = toAiTools(recordedTools("ai-sdk"));

export const hashComputeTool = hashTools.hashes_compute;
export const hashComputeManyTool = hashTools.hashes_compute_many;
export const hashHmacTool = hashTools.hashes_hmac_compute;
export const hashHmacManyTool = hashTools.hashes_hmac_compute_many;
export const hashVerifyTool = hashTools.hashes_verify;
export const hashVerifyManyTool = hashTools.hashes_verify_many;
export const hashDigestExtendTool = hashTools.hashes_digest_extend;
export const hashDigestIdentifyTool = hashTools.hashes_digest_identify;
export const hashDigestIdentifyManyTool = hashTools.hashes_digest_identify_many;
export const hashDigestSearchTool = hashTools.hashes_digest_search;
export const hashDigestSearchManyTool = hashTools.hashes_digest_search_many;
export const hashAlgorithmsTool = hashTools.hashes_algorithms;
export const hashLookupTool = hashTools.hashes_lookup;
