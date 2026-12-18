import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

let shimmed = false;

/**
 * Node >= 22 `fetch()` rejects `file://` URLs used by `@anomaorg/arm-bindings`'s
 * `initArmBindings()`. Installing this tiny shim in Node CLI/tests lets the unmodified
 * browser-shared SDK modules load the local `.wasm` binary cleanly.
 */
export function installNodeWasmFetchShim() {
  if (shimmed) return;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = input instanceof URL ? input : new URL(String(input), 'http://localhost');
    if (url.protocol === 'file:') {
      const wasmBytes = await readFile(fileURLToPath(url));
      return new Response(wasmBytes, {
        status: 200,
        headers: { 'content-type': 'application/wasm' },
      });
    }
    return originalFetch(input, init);
  };
  shimmed = true;
}
