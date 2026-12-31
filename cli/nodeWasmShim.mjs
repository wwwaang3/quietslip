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
    const raw =
      input instanceof URL ? input : input instanceof Request ? input.url : String(input);
    const url = raw instanceof URL ? raw : new URL(raw, 'http://localhost');
    if (url.protocol === 'file:') {
      if (!url.pathname.toLowerCase().endsWith('.wasm')) {
        throw new Error(`Refusing to read non-WASM file URL in fetch shim: ${url.pathname}`);
      }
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
