# QuietSlip Privacy & Cryptographic Architecture

## 1. Threat Model on BNB Smart Chain (`chainId: 56`)

Standard BEP-20 invoice and payroll workflows emit public `Transfer(address indexed from, address indexed to, uint256 value)` logs across immutable BNB Chain state. Anyone monitoring BscScan or running off-the-shelf clustering heuristics can immediately infer:

- **Treasury Balances & Runway**: Reading `balanceOf(treasury)` before and after every invoice settlement.
- **Counterparty Graphs**: Clustering recurring payroll recipients (`from -> [r1..rN]`) or B2B vendor relationships (`buyer -> supplier`).
- **Amount & Compensation Fingerprinting**: Inferring individual salaries, retainer bands, or equity split ratios from plaintext amounts.
- **All-or-Nothing Auditability**: Exposing commercial receipts to every observer instead of only authorized auditors.

## 2. How QuietSlip Uses `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0`

QuietSlip runs the real AnomaPay TypeScript SDK and compiled Rust-WASM Anoma Resource Machine (`arm-bindings`) client-side:

### A. 5-Domain PRF Key Hierarchy & 135-Byte PayAddresses
`src/core/anomaVault.mjs` initializes Rust-WASM (`initSdk()`) and derives a `UserKeyring` via `createUserKeyringFromIkm(ikmBytes, salt)` (HKDF-SHA256 -> HMAC-SHA256 per `PRFDomainMap` separator) or `createUserKeyring()` (CSPRNG):

| PRF Domain | Separator (`PRFDomainMap`) | Role |
|---|---|---|
| `Authority` | `ANOMA_AUTHORITY_KEY` | 33-byte compressed secp256k1 verifying key for action-tree authorization |
| `Discovery` | `ANOMA_STATIC_DISCOVERY_KEY` | 33-byte public key enabling shielded resource discovery without EOA reuse |
| `Encryption` | `ANOMA_STATIC_ENCRYPTION_KEY` | 33-byte public key for encrypting/decrypting resource payloads |
| `Nullifier` | `ANOMA_NULLIFIER_KEY` | 32-byte nullifier key `nk` + commitment `cnk = SHA-256(nk)` |
| `Storage` | `ANOMA_STATIC_STORAGE_KEY` | 256-bit symmetric KEK for AES-GCM encrypted `QSLIP-v1` receipts |

`getPayAddressFromKeyring` / `encodePayAddress` pack `33 + 33 + 33 + 32` bytes + `4`-byte IEEE CRC32 big-endian checksum (`PAY_ADDRESS_BYTE_LENGTH = 135`) into a Base58 string. `decodePayAddress` and `isValidPayAddress` verify length and CRC32 before any recipient payload is constructed.

### B. Shielded UTXO Coin Selection & ARM Resource Bindings
`src/core/invoicePayroll.mjs` implements BNB Chain BEP-20 invoice and payroll planning (`USDT`, `USDC`, `WBNB`, 18 decimals):

- **Minimum-Change UTXO Selection**: Runs SDK `selectUTXOs(inventoryNotes, totalNeeded)` over `ResourceQuantity`-compatible notes (`{ quantity: bigint }`), preferring exact-match combinations (`0` change output) over remainder splits.
- **Strict `BigInt` Conservation**: Asserts `sum(selectedInputs) === sum(recipientOutputs) + changeAmount` before deriving outputs.
- **ARM Digest & Commitment Construction**: Calls Rust-WASM `calculateLabelRef(forwarder, tokenAddress)`, `calculateValueRefFromAuth(AuthorityVerifyingKey, encryptionPubHex)`, and `Resource.create(...).commitment()` for every recipient output and treasury change note.
- **Native BNB Unwrap via `GenericCallForwarder`**: For `WBNB` payouts with a target EVM receiver, calls `buildUnwrapNativeCalls`, `encodeGenericCalls`, `calculateGenericCallLabelRef`, and `calculateGenericCallValueRef` to generate the 2-step `WBNB.withdraw(amount)` + native BNB transfer bundle.
- **Shareable Hash Invoices (`#pay=`)**: `encodeInvoiceHash` / `decodeInvoiceHash` serialize invoices into URL-safe Base64URL `#pay=...` hash links with zero backend storage.

### C. Selective-Disclosure Audit Slips (`QSLIP-v1`)
`src/core/auditReceipts.mjs` allows treasuries and merchants to prove exact settlement details exclusively to authorized CPAs or counterparties:

1. Computes a deterministic Web Crypto SHA-256 `commitmentDigest` binding `invoiceId`, `treasuryPayAddress`, `tokenAddress`, `labelRef`, `totalAmount`, `changeAmount`, and every output's `valueRef` and `resourceCommitment`.
2. Encrypts the full BigInt-preserving receipt JSON with the vault's 256-bit `storageKey` via SDK `encryptJson` (HKDF-SHA256 + AES-256-GCM) into `QSLIP-v1:<ciphertextHex>`.
3. Decryption via `decryptAuditReceipt` uses `decryptJson` + `buildBigIntReviver`, automatically rejecting any wrong viewing key or tampered ciphertext via AES-GCM tag verification, and re-verifies the SHA-256 digest.

## 3. Companion Contract (`contracts/QuietSlipIntentEscrow.sol`)

Alongside the client-side ARM WASM studio, QuietSlip ships a commitment-only Solidity companion contract (`Solidity ^0.8.24`, OpenZeppelin v5) tested strictly on an isolated local Hardhat 3 EVM (`hardhat/`):

- **Zero Plaintext On-Chain**: No merchant names, contractor labels, invoice memos, line items, or Base58 PayAddress strings exist in contract storage, function parameters, or events (only OpenZeppelin's standard EIP-5267 `eip712Domain()` metadata returns static name/version strings).
- **EIP-712 Maker Intents & Replay Protection**: Treasuries sign typed `PayrollIntent` structs (`invoiceCommitment`, `payrollRoot`, `auditorViewKeyHash`, `labelRef`, `totalAmount`, `maxFills`, `expiry`, `nonce`) verified via `ECDSA.recover`, enabling gasless relayer submission while locking exact `SafeERC20` balance deltas and burning `usedNonces[maker][nonce]`.
- **AnomaPay-Style Nullifiers & Partial-Fill Merkle Proofs**: Each fill verifies a double-hashed leaf `keccak256(bytes.concat(keccak256(abi.encode(invoiceCommitment, labelRef, receiver, fillAmount, nullifier, resourceCommitment))))` against `payrollRoot` using `MerkleProof.verify`, and globally burns `nullifierSpent[nullifier]` across all escrows.
- **Expiry Clawback & Selective Auditor Disclosure**: Unfilled principal can be reclaimed solely by `escrow.maker` strictly after `expiry`. Auditors verify viewing-key ownership via domain-separated `keccak256(abi.encode(AUDITOR_VIEW_KEY_DOMAIN, invoiceCommitment, viewKeyDigest))` and confirm `QSLIP-v1` SHA-256 `receiptDigest` binding without exposing plaintext keys. On-chain `fillReceiptDigests` bindings are writable only by `escrow.maker` (either during settlement or once post-settlement via `anchorReceiptDigest()`) so unauthenticated relayers/frontrunners cannot poison audit records.
- **Token & Participant Safety**: Rejects EOA token addresses (`TokenNotContract`), self-referential `maker`/`token`/`receiver` (`SelfAddressNotAllowed`), fee-on-transfer / short-pull / downward-rebase balance mismatches (`UnexpectedTransferAmount`), and high-`s` / malformed signatures via OpenZeppelin `ECDSA`. Trustless immutable contract with zero admin/owner key.

## 4. Honest Execution Boundary

All key derivation, PayAddress encoding/decoding, UTXO coin selection, GenericCall encoding, ARM WASM resource commitments, Merkle proof helpers, and AES-GCM receipt sealing run genuinely client-side in Node >= 22 and Chromium. `QuietSlipIntentEscrow.sol` is validated on local Hardhat (`33/33` tests; `54/54` JS/WASM/CLI tests) and paired with read-only BSC Mainnet (`56`) / Testnet (`97`) RPC checks (`$0.00` live wallet spend; zero mainnet/testnet deployments; zero fabricated transaction hashes).
