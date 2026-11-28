import { memoryCappedTools } from "../../../src/mcp.ts";

/** Most bytes a KDF may fill here, half the 128 MB a Workers isolate gets. */
const WORKER_MEMORY = 64 * 1024 * 1024;

/** The tools `/mcp` serves and the discovery card lists, KDFs held to the isolate. */
export const hashTools = memoryCappedTools(WORKER_MEMORY);
