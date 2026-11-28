import { serverCardHook } from "@agntn/tools/toolkit";
import { serverInfo } from "../../../src/server-info.ts";
import { hashTools } from "../utils/hash-tools.ts";

/** Docus alone puts two page tools on the card and not one hash. */
export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook("agent-discovery:mcp-server-card", serverCardHook(serverInfo, hashTools));
});
