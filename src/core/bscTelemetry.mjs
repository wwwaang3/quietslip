/**
 * Verified read-only BNB Smart Chain RPC telemetry snapshot ($0.00 spend, zero live deployments).
 * Refreshed via `node scripts/refresh-rpc-snapshot.mjs`.
 */
export const BSC_RPC_SNAPSHOT = Object.freeze({
  capturedAt: '2026-12-31T11:30:53.788Z',
  mode: 'read-only-live-rpc',
  walletSpendUsd: '0.00',
  mainnet: Object.freeze({
    network: 'bsc-mainnet',
    endpoint: 'https://bsc-dataseed.binance.org',
    capturedAt: '2026-12-31T11:30:52.359Z',
    chainId: 56,
    chainIdHex: '0x38',
    blockNumber: 142551930,
    blockNumberHex: '0x87f2b7a',
    gasPriceWei: '50000000',
    gasPriceGwei: '0.0500',
    verifiedTokenContracts: Object.freeze({
      USDT: Object.freeze({ address: '0x55d398326f99059fF775485246999027B3197955', bytecodeBytes: 4413 }),
      USDC: Object.freeze({ address: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d', bytecodeBytes: 1596 }),
      WBNB: Object.freeze({ address: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c', bytecodeBytes: 3124 }),
    }),
  }),
  testnet: Object.freeze({
    network: 'bsc-testnet',
    endpoint: 'https://bsc-testnet-rpc.publicnode.com',
    capturedAt: '2026-12-31T11:30:53.788Z',
    chainId: 97,
    chainIdHex: '0x61',
    blockNumber: 151677241,
    blockNumberHex: '0x90a6939',
    gasPriceWei: '100000000',
    gasPriceGwei: '0.1000',
  }),
});

export const BSC_MAINNET_ENDPOINTS = Object.freeze([
  'https://bsc-dataseed.binance.org',
  'https://bsc-rpc.publicnode.com',
]);

export const BSC_TESTNET_ENDPOINTS = Object.freeze([
  'https://bsc-testnet-rpc.publicnode.com',
  'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
]);

/**
 * Performs a read-only JSON-RPC call (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`)
 * against public BSC endpoints without touching any wallet or private key.
 */
export async function probeReadOnlyBscNetwork(label, urls, timeoutMs = 6000) {
  let lastError = null;
  for (const url of urls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const call = async (method) => {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: [] }),
          signal: controller.signal,
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();
        if (json.error) throw new Error(json.error.message || 'RPC error');
        return json.result;
      };
      const [chainIdHex, blockNumberHex, gasPriceHex] = await Promise.all([
        call('eth_chainId'),
        call('eth_blockNumber'),
        call('eth_gasPrice'),
      ]);
      const gasPriceWei = BigInt(gasPriceHex);
      return {
        network: label,
        endpoint: url,
        capturedAt: new Date().toISOString(),
        chainId: parseInt(chainIdHex, 16),
        chainIdHex,
        blockNumber: parseInt(blockNumberHex, 16),
        blockNumberHex,
        gasPriceWei: gasPriceWei.toString(),
        gasPriceGwei: (Number(gasPriceWei) / 1e9).toFixed(4),
      };
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error(`All read-only endpoints failed for ${label}`);
}
