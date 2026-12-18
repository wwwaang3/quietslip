# QuietSlip — Shielded Invoice, Private Payroll & Selective-Disclosure Receipt Studio

**Built for the `$10,000 USD AnomaPay — Onchain Privacy Made Easy` track at the BNB Privacy Hackathon.**

QuietSlip lets BNB Smart Chain (`chainId: 56`) DAOs, merchants, and grant collectives issue shareable `#pay=` shielded invoices, plan multi-recipient BEP-20 (`USDT`, `USDC`, `WBNB`) payroll splits using AnomaPay's Rust-WASM UTXO engine, and seal AES-GCM encrypted `QSLIP-v1` selective-disclosure audit receipts for accountants—without exposing salaries, treasury balances, or supplier graphs on public BscScan.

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
- **Interactive Studio UI + Node >= 22 CLI (`cli/quietslip.mjs`)**:
  - Responsive Light Editorial Fintech Atelier web interface built with Vite into static `docs/` (`docs/assets/index_bg-Weirz-tA.wasm`).

---

## Project Structure

```text
quietslip/
├── index.html                   # OpenGraph/Twitter meta + Studio root
├── vite.config.js               # base: './', optimizeDeps exclude arm-bindings, outDir: 'docs'
├── public/.nojekyll             # Preserves static asset serving on GitHub Pages
├── src/
│   ├── app.mjs                  # 4-tab interactive Studio UI
│   ├── styles.css               # Light Editorial Fintech Atelier theme (375px-1280px responsive)
│   ├── qr.mjs                   # Pure-JS ISO 18004 QR SVG encoder (V1-V20)
│   └── core/
│       ├── anomaVault.mjs       # initSdk, IKM/random vaults, 135B PayAddress codec & telemetry
│       ├── invoicePayroll.mjs   # BNB token registry, selectUTXOs, ARM digests, WBNB unwrap, #pay= links
│       ├── auditReceipts.mjs    # QSLIP-v1 AES-GCM encryptJson/decryptJson + SHA-256 binding
│       ├── privacySimulator.mjs # Public BscScan vs AnomaPay exposure simulator
│       └── presets.mjs          # Deterministic DAO, OTC & Creator presets
├── cli/
│   ├── nodeWasmShim.mjs         # Node >= 22 file:// WASM fetch shim
│   └── quietslip.mjs            # CLI: keygen, decode, payroll, receipt-encrypt/decrypt, audit, --json
├── test/
│   └── quietslip.test.mjs       # 24 automated tests via node --test
├── docs/                        # Vite production bundle + assets/*.wasm + media/
├── media/                       # Verified 1280x720 screenshots + 74s narrated demo video
├── PRIVACY_DESIGN.md            # Threat model, PRF hierarchy & ARM cryptographic flow
└── LICENSE                      # MIT
```

---

## Quickstart

### Install & Run Tests

```bash
npm install
npm test
```

All 24 tests in `test/quietslip.test.mjs` execute real `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0` Rust-WASM primitives and CLI commands.

### Build & Preview Studio

```bash
npm run build   # Outputs static bundle + .wasm into docs/
npm run dev     # Starts local Vite dev server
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

## Architecture Disclosure

All keyring derivation, 135-byte PayAddress codecs, UTXO coin selection, GenericCall builders, ARM WASM resource commitments, and AES-GCM selective disclosure execute client-side using `@anomaorg/anoma-app-sdk@2.0.1` and `@anomaorg/arm-bindings@2.0.0`. On-chain BNB Smart Chain settlement routes through AnomaPay's `ERC20Forwarder`, `GenericCallForwarder`, and `ProtocolAdapter` contracts; this repository contains zero fabricated transaction hashes.

## License

[MIT](./LICENSE)
