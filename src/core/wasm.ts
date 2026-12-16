/**
 * WASM reads little-endian words. If the host disagrees, stick with TypeScript.
 * @param encoded - Module bytes in base64.
 * @returns {WebAssembly.Exports | null} The kernel's exports, or null if it can't compile here.
 */
export function loadKernel(encoded: string): WebAssembly.Exports | null {
  if (typeof WebAssembly === "undefined" || typeof atob === "undefined") return null;
  const probe = new Uint32Array(1);
  probe[0] = 1;
  if (new Uint8Array(probe.buffer)[0] !== 1) return null;
  const binary = atob(encoded);
  const code = new Uint8Array(binary.length);
  for (let i = 0; i < code.length; i++) code[i] = binary.codePointAt(i)!;
  let module;
  try {
    module = new WebAssembly.Module(code);
  } catch (error) {
    if (error instanceof WebAssembly.CompileError) return null;
    throw error;
  }
  return new WebAssembly.Instance(module).exports;
}
