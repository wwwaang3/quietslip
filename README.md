# QuietSlip — Shielded Invoice, Private Payroll & Selective-Disclosure Receipt Studio

**Built for the `$10,000 USD AnomaPay — Onchain Privacy Made Easy` track at the BNB Privacy Hackathon.**

[![Live Demo](https://img.shields.io/badge/Live%20Studio-GitHub%20Pages-0F766E?style=flat-square)](https://wwwaang3.github.io/quietslip/)
[![Demo Video](https://img.shields.io/badge/Demo%20Video-74s%20MP4-D93829?style=flat-square)](https://wwwaang3.github.io/quietslip/media/quietslip_demo.mp4)
[![JS/WASM Tests](https://img.shields.io/badge/JS%2FWASM%20Tests-54%2F54-0F766E?style=flat-square)](#quickstart)
[![Hardhat 3 Tests](https://img.shields.io/badge/Hardhat%203%20Escrow-33%2F33-111827?style=flat-square)](#quickstart)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](./LICENSE)

- **Live Demo (GitHub Pages):** https://wwwaang3.github.io/quietslip/
- **Narrated Demo Video (`1280×720` H.264 + AAC, 74s):** https://wwwaang3.github.io/quietslip/media/quietslip_demo.mp4 ([`media/quietslip_demo.mp4`](./media/quietslip_demo.mp4))
- **Repository:** https://github.com/wwwaang3/quietslip

QuietSlip lets BNB Smart Chain (`chainId: 56`) DAOs, merchants, and grant collectives issue shareable `#pay=` shielded invoices, plan multi-recipient BEP-20 (`USDT`, `USDC`, `WBNB`) payroll splits using AnomaPay's Rust-WASM UTXO engine, and seal AES-GCM encrypted `QSLIP-v1` selective-disclosure audit receipts for accountants—without exposing salaries, treasury balances, or supplier graphs on public BscScan.

---

## Privacy Made Easy — 3-Step User Journey

| Step 1 · Create PayAddress | Step 2 · Share `#pay=` & Split UTXOs | Step 3 · Seal Selective-Disclosure Slip |
| --- | --- | --- |
| Boot `@anomaorg/arm-bindings@2.0.0` Rust-WASM locally and derive a **135-byte CRC32 Base58 PayAddress** (`33B Auth + 33B Disc + 33B Enc + 32B Nullifier Cmt + 4B CRC32`) with an ISO 18004 QR code. | Send a serverless **`#pay=` invoice link** (click **`Try #pay=`** in the live header) and plan multi-recipient `USDT` / `USDC` / `WBNB` payrolls via `selectUTXOs()` with exact `BigInt` conservation. | Encrypt itemized payroll metadata into a **`QSLIP-v1` AES-256-GCM receipt** bound by SHA-256 digest and optional maker-sealed `anchorReceiptDigest()` on `QuietSlipIntentEscrow.sol`. |

---

## Architecture

```mermaid
flowchart LR
    U["DAO / Merchant Browser<br/>or Node >= 22 CLI"] -->|"1. Passkey IKM / CSPRNG<br/>(5-Domain PRF)"| V["AnomaPay Keyring &<br/>135B PayAddress Codec"]
    V -->|"2. Base58 + CRC32<br/>+ ISO 18004 QR"| P["Shareable #pay= Invoice<br/>(No Backend Needed)"]
    P -->|"3. selectUTXOs() +<br/>BigInt conservation"| A["ARM Rust-WASM Engine<br/>(@anomaorg/arm-bindings)"]
    A -->|"4. LabelRef, ValueRef,<br/>Resource.commitment()"| E["QuietSlipIntentEscrow.sol<br/>(EIP-712 + Nullifiers + Merkle)"]
    A -->|"5. encryptJson / decryptJson<br/>(256-bit storageKey)"| Q["QSLIP-v1 AES-GCM<br/>Selective-Disclosure Receipt"]
    Q -.->|"Authorized viewing key<br/>+ SHA-256 binding"| AU["Accountant / Auditor"]
    E -.->|"Zero plaintext memos/names;<br/>local Hardhat 3 (33/33)"| BSC["BNB Smart Chain (56/97)<br/>Read-Only RPC Telemetry"]
```

---

## Screenshots

| 1. 135-Byte PayAddress & PRF Vault | 2. Shielded Invoice & UTXO Payroll |
| --- | --- |
| ![PayAddress and Vault](./media/01-vault-payaddress.jpg) | ![Invoice and Payroll](./media/02-invoice-payroll.jpg) |

| 3. BscScan Leakage Simulator | 4. ARM WASM, Escrow & BSC RPC Inspector |
| --- | --- |
| ![BscScan Leakage Simulator](./media/03-bscscan-simulator.jpg) | ![ARM WASM and CLI Inspector](./media/04-arm-wasm-cli.jpg) |

---

## Key Capabilities

- **135-Byte AnomaPay PayAddresses & 5-Domain PRF Vault (`src/core/anomaVault.mjs`)**:
  - Boots `@anomaorg/arm-bindings@2.0.0` Rust-WASM via idempotent `initSdk()`.
  - Derives deterministic passkey-style IKM vaults (`createUserKeyringFromIkm`) or random vaults (`createUserKeyring`), with `toUserKeyringJson` / `fromUserKeyringJson` round-trip verification.
  - Decodes any 135-byte Base58 PayAddress (`isValidPayAddress`, `decodePayAddress`) into its 4 constituent public keys (`33B Authority + 33B Discovery + 33B Encryption + 32B Nullifier Commitment`) plus `4B` IEEE CRC32 checksum, with client-rendered ISO 18004 SVG QR codes (`src/qr.mjs`).
- **Shielded BNB Chain Invoice & UTXO Payroll Planner (`src/core/invoicePayroll.mjs`)**:
  - Canonical BSC (`chainId: 56`) registry for 18-decimal `USDT` (`0x55d398326f99059fF775485246999027B3197955`), `USDC` (`0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d`), and `WBNB` (`0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c`).
  - Runs real `selectUTXOs()` coin selection (`exact-match` vs `min-cover + shielded change`) with strict `BigInt` conservation (`sum(inputs) === sum(outputs) + change`).
  - Computes real ARM WASM `calculateLabelRef`, `calculateValueRefFromAuth`, and `Resource.create().commitment()`, plus `buildUnwrapNativeCalls` calldata for `WBNB -> BNB` native delivery and `#pay=<base64url>` shareable invoice links.
- **Selective-Disclosure Audit Slips (`src/core/auditReceipts.mjs`)**:
  - Encrypts BigInt-safe payroll & invoice audit records using SDK `encryptJson` / `decryptJson` (`aesEncrypt` / `aesDecrypt`) under the vault's 256-bit `storageKey` (`QSLIP-v1:...`) bound to a Web Crypto SHA-256 commitment digest.
  - Rejects unauthorized viewing keys and tampered ciphertexts via AES-GCM authentication.
- **BscScan Leakage Simulator (`src/core/privacySimulator.mjs`)**:
  - Quantifies Public BNB Chain BEP-20 exposure vs AnomaPay Shielded Pool across 3 workflows (`DAO Contractor Payroll (8)`, `OTC Supplier Invoice`, `Creator & Grant Split (4)`) and 4 privacy dimensions.
- **Companion Solidity Contract (`contracts/QuietSlipIntentEscrow.sol`)**:
  - Commitment-based shielded invoice & batch payroll escrow companion contract (`Solidity ^0.8.24`, OpenZeppelin `EIP712`, `ECDSA`, `MerkleProof`, `SafeERC20`, `ReentrancyGuard`).
  - Zero plaintext invoice line items, names, roles, memos, or PayAddress strings on-chain — only `bytes32` commitments (`invoiceCommitment`, `payrollRoot`, `labelRef`, `resourceCommitment`, `nullifier`, `auditorViewKeyHash`, `receiptDigest`).
  - Supports full single-fill settlement, progressive partial fills, atomic `settleBatch()`, EIP-712 maker-signed relayer intents with per-maker nonce replay resistance, global AnomaPay-style double-nullifier protection, maker-only expiry clawback, trustless immutable design (zero admin/owner key), and maker-attested selective auditor view-key/receipt binding (`anchorReceiptDigest()` prevents relayer/frontrunner `receiptDigest` poisoning and post-hoc equivocation) matching `src/core/escrowIntent.mjs` bit-for-bit.
  - Verified strictly in an isolated local **Hardhat 3** workspace (`hardhat/`, **33/33 tests passing**, keeping Vite builds clean and green).
- **Live Read-Only BSC Telemetry (`telemetry/bsc-rpc-snapshot.json`, `src/core/bscTelemetry.mjs`)**:
  - Verified read-only JSON-RPC checks (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getCode`) against BSC Mainnet (`chainId: 56`) and BSC Testnet (`chainId: 97`) — **$0.00 real wallet spend, zero mainnet/testnet deployments**.
- **Interactive Studio UI + Node >= 22 CLI (`cli/quietslip.mjs`)**:
  - Responsive Light Editorial Fintech Atelier web interface built with Vite into static `docs/` (`docs/assets/index_bg-Weirz-tA.wasm`).

---

## Live Read-Only BSC RPC Snapshot (`$0.00` Spend)

Refreshed on `2026-12-31T20:15:37.846Z` via `npm run rpc:refresh` (read-only public RPCs only — zero private keys, zero transactions, zero deployments):

| Network | Chain ID | Endpoint | Head Block | Gas Price | Verified Mainnet BEP-20 Bytecode |
|---|---:|---|---:|---:|---|
| BSC Mainnet | `56` (`0x38`) | `https://bsc-dataseed.binance.org` | `142,621,859` | `0.0500 gwei` | USDT `4,413 B` · USDC `1,596 B` · WBNB `3,124 B` |
| BSC Testnet | `97` (`0x61`) | `https://bsc-testnet-rpc.publicnode.com` | `151,747,081` | `0.1000 gwei` | Read-only chain check |

---

## Project Structure

```text
quietslip/
├── index.html                   # OpenGraph/Twitter meta + Studio root
├── vite.config.js               # base: './', optimizeDeps exclude arm-bindings, outDir: 'docs'
├── public/.nojekyll             # Preserves static asset serving on GitHub Pages
├── contracts/
│   ├── QuietSlipIntentEscrow.sol # Companion EIP-712 + nullifier + Merkle partial-fill escrow
│   └── mocks/MockBEP20.sol       # Local test-only 18-decimal BEP-20 mock
├── hardhat/
│   ├── hardhat.config.js         # Isolated Hardhat 3 config (zero Vite interference)
│   ├── sync-contracts.mjs        # Copies canonical contracts/ into gitignored hardhat/contracts/
│   ├── test/QuietSlipIntentEscrow.test.mjs # 33 local Hardhat unit & adversarial security tests
├── src/
│   ├── app.mjs                  # 4-tab interactive Studio UI + Companion & BSC RPC cards
│   ├── styles.css               # Light Editorial Fintech Atelier theme (375px-1280px responsive)
│   ├── qr.mjs                   # Pure-JS ISO 18004 QR SVG encoder (V1-V20)
│   └── core/
│       ├── anomaVault.mjs       # initSdk, IKM/random vaults, 135B PayAddress codec & telemetry
│       ├── invoicePayroll.mjs   # BNB token registry, selectUTXOs, ARM digests, WBNB unwrap, #pay= links
│       ├── auditReceipts.mjs    # QSLIP-v1 AES-GCM encryptJson/decryptJson + SHA-256 binding
│       ├── escrowIntent.mjs     # EIP-712 types, double-hashed fill leaves, sorted Merkle tree
│       ├── bscTelemetry.mjs     # Read-only BSC Mainnet/Testnet snapshot + browser RPC probe
│       ├── privacySimulator.mjs # Public BscScan vs AnomaPay exposure simulator
│       └── presets.mjs          # Deterministic DAO, OTC & Creator presets
├── scripts/
│   ├── refresh-rpc-snapshot.mjs # Refreshes telemetry/bsc-rpc-snapshot.json (read-only)
│   └── verify-headless.mjs      # Headless Chrome 1280x720 console & overflow check
├── telemetry/
│   └── bsc-rpc-snapshot.json    # Verified read-only BSC Mainnet (56) / Testnet (97) snapshot
├── cli/
│   ├── nodeWasmShim.mjs         # Node >= 22 file:// WASM fetch shim
│   └── quietslip.mjs            # CLI: keygen, decode, payroll, receipt-encrypt/decrypt, audit, --json
├── test/
│   └── quietslip.test.mjs       # 54 automated JS/WASM/CLI/security tests via node --test
├── docs/                        # Vite production bundle + assets/*.wasm + media/
├── media/                       # Verified 1280x720 JPEGs + 4.95 MB 74s demo MP4
├── PRIVACY_DESIGN.md            # Threat model, PRF hierarchy & ARM cryptographic flow
└── LICENSE                      # MIT
```

---

## Quickstart

### Install & Run All Automated Tests

```bash
npm install
npm test                  # 54/54 JS, ARM Rust-WASM, security & CLI tests

npm --prefix hardhat install
npm run test:contracts    # 33/33 local Hardhat 3 tests ($0.00 spend)
```

### Build, Refresh Telemetry & Preview Studio

```bash
npm run rpc:refresh       # Optional: refresh read-only BSC Mainnet/Testnet snapshot
npm run build             # Outputs static bundle + .wasm into docs/
npm run dev               # Starts local Vite dev server
```

### CLI Usage (Node >= 22)

```bash
node cli/quietslip.mjs keygen --seed "treasury-2026" --salt "quietslip-bnb-v1" --json
node cli/quietslip.mjs decode <payAddress>
node cli/quietslip.mjs payroll --preset creator --json
node cli/quietslip.mjs receipt-encrypt --preset dao --seed "treasury-2026" --json
node cli/quietslip.mjs receipt-decrypt --slip "QSLIP-v1:0x..." --seed "treasury-2026"
node cli/quietslip.mjs audit --preset dao
```

---

## Security Hardening & Self-Audit Summary

- **Escrow Contract Hardening (`contracts/QuietSlipIntentEscrow.sol`)**:
  - Blocked relayer/frontrunner `receiptDigest` poisoning: `fillReceiptDigests` and `lastReceiptDigest` are written only by `escrow.maker` (during settlement or once post-settlement via `anchorReceiptDigest()`), scoped to `intentNullifierSettled[intentId][nullifier]` with immutability guard `ReceiptDigestAlreadyAnchored`.
  - Rejected EOA token addresses (`TokenNotContract`), self-referential `maker`/`token`/`receiver` (`SelfAddressNotAllowed`), and underflow panics on downward-rebasing tokens in `_pullExact`.
  - Added fail-fast `maxFills` check in `settleBatch()`, explicit zero-nullifier guard in `verifyAuditorReceiptBinding()`, and adversarial tests for high-`s`/64-byte/bad-`v` signatures, cross-`chainId`/cross-contract domains, fee-on-transfer, false-return, short-pull, void-return (USDT-style), and reentrancy mocks.
- **JS/WASM, CLI & UI Hardening (`src/`, `cli/`)**:
  - `escrowIntent.mjs`: strict `bytes32`, non-zero address, `uint256` bounds, and `Number.isInteger` leaf index check (fixed `NaN`/float bypass in `getProof`).
  - `invoicePayroll.mjs`: rejected `0` invoice amounts, negative `bigint`/non-finite/over-precision amounts, zero-address forwarders/unwrap receivers, non-base64url/oversized/invalid-UTF-8 `#pay=` hashes, and mismatched versions; wrapped WASM handle allocations in `try/finally`.
  - `anomaVault.mjs`, `auditReceipts.mjs`, `presets.mjs`, `bscTelemetry.mjs`, `qr.mjs`, `cli/`: tightened keyring schema & input caps, even-length hex & schema validation for `QSLIP-v1`/memos, `Object.hasOwn` preset lookup, RPC `chainId` & hex validation, QR SVG hex-color/sizePx anti-injection guards, `.wasm`-only `file://` fetch shim, strict CLI flag parsing, and safe UI error display when typing invalid quick-invoice amounts.

## Honest Execution & Testing Disclosure

- **Client-Side Cryptography (`54/54` passing)**: All keyring derivation, 135-byte PayAddress codecs, UTXO coin selection, GenericCall builders, ARM WASM resource commitments, Merkle proof helpers, and AES-GCM selective disclosure run genuinely client-side using `@anomaorg/anoma-app-sdk@2.0.1` and `@anomaorg/arm-bindings@2.0.0`.
- **Companion Smart Contract (`33/33` passing, Local Hardhat Only)**: `contracts/QuietSlipIntentEscrow.sol` is compiled with `solc 0.8.28` and tested exclusively on a local in-memory Hardhat 3 EVM network. **Zero mainnet or testnet deployments were broadcast.**
- **Live Network Checks (`$0.00` Spend)**: BSC Mainnet (`chainId: 56`) and Testnet (`chainId: 97`) checks are strictly read-only (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getCode`). No live wallet funds were spent, and this repository contains zero fabricated transaction hashes.

## License

[MIT](./LICENSE)
