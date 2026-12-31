#!/usr/bin/env node
/**
 * Read-only BSC Mainnet (56) / Testnet (97) RPC snapshot refresher.
 * Zero private keys, zero wallet spend ($0.00), zero broadcasts.
 */
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const TOKENS = {
  USDT: '0x55d398326f99059fF775485246999027B3197955',
  USDC: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d',
  WBNB: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c',
};

async function rpc(url, method, params = [], timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
    const json = await res.json();
    if (json.error) throw new Error(JSON.stringify(json.error));
    return json.result;
  } finally {
    clearTimeout(timer);
  }
}

async function captureNetwork(label, urls, tokens = {}) {
  let lastErr;
  for (const url of urls) {
    try {
      const [chainIdHex, blockNumberHex, gasPriceHex] = await Promise.all([
        rpc(url, 'eth_chainId'),
        rpc(url, 'eth_blockNumber'),
        rpc(url, 'eth_gasPrice'),
      ]);
      const result = {
        network: label,
        endpoint: url,
        capturedAt: new Date().toISOString(),
        chainId: parseInt(chainIdHex, 16),
        chainIdHex,
        blockNumber: parseInt(blockNumberHex, 16),
        blockNumberHex,
        gasPriceWei: BigInt(gasPriceHex).toString(),
        gasPriceGwei: (Number(BigInt(gasPriceHex)) / 1e9).toFixed(4),
      };
      if (Object.keys(tokens).length > 0) {
        result.verifiedTokenContracts = {};
        for (const [symbol, address] of Object.entries(tokens)) {
          const code = await rpc(url, 'eth_getCode', [address, 'latest']);
          result.verifiedTokenContracts[symbol] = {
            address,
            bytecodeBytes: Math.max(0, (code.length - 2) / 2),
          };
        }
      }
      return result;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

const [mainnet, testnet] = await Promise.all([
  captureNetwork(
    'bsc-mainnet',
    ['https://bsc-dataseed.binance.org', 'https://bsc-rpc.publicnode.com'],
    TOKENS,
  ),
  captureNetwork(
    'bsc-testnet',
    ['https://bsc-testnet-rpc.publicnode.com', 'https://data-seed-prebsc-1-s1.bnbchain.org:8545'],
  ),
]);

const snapshot = {
  capturedAt: new Date().toISOString(),
  mode: 'read-only-live-rpc',
  walletSpendUsd: '0.00',
  mainnetDeployments: 0,
  testnetDeployments: 0,
  networks: { mainnet, testnet },
};

const outPath = path.join(ROOT_DIR, 'telemetry', 'bsc-rpc-snapshot.json');
await writeFile(outPath, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
console.log(JSON.stringify(snapshot, null, 2));
