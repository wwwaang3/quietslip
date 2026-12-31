import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import { installNodeWasmFetchShim } from '../cli/nodeWasmShim.mjs';
import {
  PAY_ADDRESS_BYTE_LENGTH,
  PRFDomainMap,
  createDeterministicVault,
  createRandomVault,
  ensureAnomaSdk,
  getArmWasmTelemetry,
  inspectPayAddress,
  isSdkInitialized,
  restoreVaultFromJson,
} from '../src/core/anomaVault.mjs';
import {
  BNB_CHAIN_ID,
  BNB_TOKEN_REGISTRY,
  DEFAULT_ERC20_FORWARDER,
  createSampleInventoryNotes,
  decodeInvoiceHash,
  encodeInvoiceHash,
  formatTokenDisplay,
  parseTokenAmount,
  planShieldedPayroll,
} from '../src/core/invoicePayroll.mjs';
import {
  AUDITOR_VIEW_KEY_DOMAIN,
  buildSortedMerkleTree,
  computeAuditorViewKeyHash,
  computeFillLeaf,
} from '../src/core/escrowIntent.mjs';
import { BSC_RPC_SNAPSHOT } from '../src/core/bscTelemetry.mjs';
import {
  AUDIT_SLIP_PREFIX,
  createEncryptedAuditReceipt,
  decryptAuditReceipt,
  openConfidentialMemo,
  sealConfidentialMemo,
} from '../src/core/auditReceipts.mjs';
import { loadPayrollPreset } from '../src/core/presets.mjs';
import {
  listPrivacyScenarios,
  simulatePrivacyScenario,
} from '../src/core/privacySimulator.mjs';
import { renderQrSvg } from '../src/qr.mjs';
import {
  AuthorityVerifyingKey,
  InsufficientResourcesError,
  calculateLabelRef,
  calculateValueRefFromAuth,
  decodePayAddress,
  isValidPayAddress,
} from '@anomaorg/anoma-app-sdk';
import { toHex } from '@anomaorg/anoma-app-sdk/primitives';

installNodeWasmFetchShim();

const execFileAsync = promisify(execFile);
const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('01. ensureAnomaSdk() boots Rust-WASM idempotently and produces live telemetry', async () => {
  await Promise.all([ensureAnomaSdk(), ensureAnomaSdk()]);
  assert.equal(isSdkInitialized(), true);
  const tel = await getArmWasmTelemetry();
  assert.equal(tel.sdkInitialized, true);
  assert.equal(tel.payAddressByteLength, 135);
  assert.match(tel.probeDigestHex, /^0x[0-9a-f]{64}$/);
  assert.equal(tel.prfDomains.length, 5);
});

test('02. createDeterministicVault() derives reproducible 135-byte PayAddresses for identical IKM & salt', async () => {
  const a = await createDeterministicVault('passkey-seed-alpha', 'quietslip-salt-1');
  const b = await createDeterministicVault('passkey-seed-alpha', 'quietslip-salt-1');
  assert.equal(a.payAddress, b.payAddress);
  assert.equal(a.keyringJson.storageKey, b.keyringJson.storageKey);
  assert.equal(isValidPayAddress(a.payAddress), true);
  assert.equal(a.roundTripVerified, true);
});

test('03. createDeterministicVault() enforces PRF salt domain separation', async () => {
  const a = await createDeterministicVault('shared-ikm-secret', 'treasury-bnb');
  const b = await createDeterministicVault('shared-ikm-secret', 'payroll-auditor');
  assert.notEqual(a.payAddress, b.payAddress);
  assert.notEqual(a.keyringJson.storageKey, b.keyringJson.storageKey);
});

test('04. createRandomVault() generates unique CSPRNG vaults each call', async () => {
  const v1 = await createRandomVault();
  const v2 = await createRandomVault();
  assert.notEqual(v1.payAddress, v2.payAddress);
  assert.equal(v1.derivationMode, 'random-csprng');
  assert.equal(v2.roundTripVerified, true);
});

test('05. toUserKeyringJson / fromUserKeyringJson round-trip restores identical keys and PayAddress', async () => {
  const original = await createDeterministicVault('roundtrip-vault', 'salt-v2');
  const restored = await restoreVaultFromJson(original.keyringJson);
  assert.equal(restored.payAddress, original.payAddress);
  assert.equal(toHex(restored.keyring.storageKey), toHex(original.keyring.storageKey));
  assert.equal(toHex(restored.keyring.nullifierKeyPair.nk), toHex(original.keyring.nullifierKeyPair.nk));
});

test('06. inspectPayAddress() extracts exact 33+33+33+32+4 = 135-byte segment map and PRF domains', async () => {
  const vault = await createDeterministicVault('inspect-target', 'salt-v1');
  const info = inspectPayAddress(vault.payAddress);
  assert.equal(info.valid, true);
  assert.equal(info.canonicalMatch, true);
  assert.equal(info.expectedByteLength, PAY_ADDRESS_BYTE_LENGTH);
  assert.equal(info.byteMap.length, 5);
  assert.equal(info.byteMap[0].bytes, 33);
  assert.equal(info.byteMap[0].domain, PRFDomainMap.Authority);
  assert.equal(info.byteMap[1].bytes, 33);
  assert.equal(info.byteMap[1].domain, PRFDomainMap.Discovery);
  assert.equal(info.byteMap[2].bytes, 33);
  assert.equal(info.byteMap[2].domain, PRFDomainMap.Encryption);
  assert.equal(info.byteMap[3].bytes, 32);
  assert.equal(info.byteMap[3].domain, PRFDomainMap.Nullifier);
  assert.equal(info.byteMap[4].bytes, 4);
  assert.match(info.crc32Hex, /^0x[0-9a-f]{8}$/);
});

test('07. inspectPayAddress() and isValidPayAddress() reject CRC32 corruption and invalid inputs', async () => {
  const vault = await createDeterministicVault('crc-check', 'salt-v1');
  const mid = Math.floor(vault.payAddress.length / 2);
  const mutated =
    vault.payAddress.slice(0, mid) +
    (vault.payAddress[mid] === 'A' ? 'B' : 'A') +
    vault.payAddress.slice(mid + 1);

  assert.equal(isValidPayAddress(mutated), false);
  const bad = inspectPayAddress(mutated);
  assert.equal(bad.valid, false);
  assert.equal(inspectPayAddress('').valid, false);
});

test('08. browser-shared src/core/*.mjs modules have zero Node-only fs or node:crypto imports', async () => {
  const coreDir = path.join(ROOT_DIR, 'src', 'core');
  const files = await readdir(coreDir);
  assert.ok(files.length >= 4);
  for (const file of files) {
    const content = await readFile(path.join(coreDir, file), 'utf8');
    assert.equal(/\bfrom\s+['"](?:node:)?(?:fs|crypto|path|child_process)['"]/.test(content), false, `${file} must remain browser-pure`);
  }
});

test('09. BNB Chain Token Registry defines exact BSC chainId 56 BEP-20 contracts', () => {
  assert.equal(BNB_CHAIN_ID, 56);
  assert.equal(BNB_TOKEN_REGISTRY.USDT.address, '0x55d398326f99059fF775485246999027B3197955');
  assert.equal(BNB_TOKEN_REGISTRY.USDC.address, '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d');
  assert.equal(BNB_TOKEN_REGISTRY.WBNB.address, '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c');
  assert.equal(BNB_TOKEN_REGISTRY.USDT.decimals, 18);
  assert.equal(BNB_TOKEN_REGISTRY.WBNB.nativeSymbol, 'BNB');
});

test('10. selectUTXOs() finds exact-match (0 change) on Creator WBNB split (12.5 + 6.0 = 18.5 WBNB)', async () => {
  const preset = await loadPayrollPreset('creator');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: 'WBNB',
    treasuryPayAddress: preset.treasuryPayAddress,
  });

  assert.equal(plan.selectionStrategy, 'exact-match (0 change output)');
  assert.equal(plan.selectedInputs.length, 2);
  assert.equal(plan.changeAmount, 0n);
  assert.equal(plan.changeOutput, null);
  assert.equal(plan.selectedTotal, plan.totalNeeded + plan.changeAmount);
  assert.equal(plan.conservationValid, true);
});

test('11. selectUTXOs() finds exact-match on OTC USDT invoice (100,000 + 25,000 = 125,000 USDT)', async () => {
  const preset = await loadPayrollPreset('otc');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: 'USDT',
    treasuryPayAddress: preset.treasuryPayAddress,
  });

  assert.equal(plan.selectionStrategy, 'exact-match (0 change output)');
  assert.equal(plan.selectedInputs.length, 2);
  assert.equal(plan.totalNeeded, parseTokenAmount('125000', 18));
  assert.equal(plan.changeAmount, 0n);
  assert.equal(plan.conservationValid, true);
});

test('12. planShieldedPayroll() handles DAO 8-recipient split with shielded change & strict BigInt conservation', async () => {
  const preset = await loadPayrollPreset('dao');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: 'USDT',
    treasuryPayAddress: preset.treasuryPayAddress,
  });

  assert.equal(plan.recipientOutputs.length, 8);
  assert.equal(plan.selectedInputs.length, 1);
  assert.equal(plan.selectedTotal, parseTokenAmount('100000', 18));
  assert.equal(plan.totalNeeded, parseTokenAmount('42500', 18));
  assert.equal(plan.changeAmount, parseTokenAmount('57500', 18));
  assert.equal(plan.selectedTotal, plan.totalNeeded + plan.changeAmount);
  assert.equal(plan.conservationValid, true);
  assert.ok(plan.changeOutput);
  assert.equal(plan.changeOutput.payAddress, preset.treasuryPayAddress);
  assert.match(plan.changeOutput.resourceCommitment, /^0x[0-9a-f]{64}$/);
});

test('13. planShieldedPayroll() throws InsufficientResourcesError when UTXO inventory falls short', async () => {
  const preset = await loadPayrollPreset('otc');
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: [{ id: 'tiny', quantity: parseTokenAmount('1000', 18) }],
        recipients: preset.recipients,
        tokenSymbol: 'USDT',
        treasuryPayAddress: preset.treasuryPayAddress,
      }),
    (err) => err instanceof InsufficientResourcesError,
  );
});

test('14. planShieldedPayroll() rejects invalid recipient PayAddress and invalid forwarder', async () => {
  const vault = await createDeterministicVault('treasury-err', 'salt-1');
  const notes = createSampleInventoryNotes('USDC');
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: notes,
        recipients: [{ name: 'Bad', payAddress: 'not-a-pay-address', amount: '100' }],
        tokenSymbol: 'USDC',
        treasuryPayAddress: vault.payAddress,
      }),
    /invalid PayAddress/i,
  );
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: notes,
        recipients: [{ name: 'Good', payAddress: vault.payAddress, amount: '100' }],
        tokenSymbol: 'USDC',
        treasuryPayAddress: vault.payAddress,
        forwarderAddress: '0x123',
      }),
    /Invalid ERC20Forwarder/i,
  );
});

test('15. calculateLabelRef and calculateValueRefFromAuth compute valid 32-byte ARM WASM digests', async () => {
  await ensureAnomaSdk();
  const vault = await createDeterministicVault('arm-digest-test', 'salt-1');
  const pub = decodePayAddress(vault.payAddress);

  const label = calculateLabelRef(DEFAULT_ERC20_FORWARDER, BNB_TOKEN_REGISTRY.USDC.address);
  const authVk = new AuthorityVerifyingKey(pub.authorityPublicKey);
  const valueRef = calculateValueRefFromAuth(authVk, toHex(pub.encryptionPublicKey));

  assert.match(label.toHex(), /^[0-9a-f]{64}$/);
  assert.match(valueRef.toHex(), /^[0-9a-f]{64}$/);
  assert.notEqual(label.toHex(), valueRef.toHex());

  label.uniffiDestroy?.();
  valueRef.uniffiDestroy?.();
  authVk.uniffiDestroy?.();
});

test('16. buildUnwrapNativeCalls builds 2-step WBNB withdraw + native BNB transfer calldata', async () => {
  const preset = await loadPayrollPreset('creator');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: 'WBNB',
    treasuryPayAddress: preset.treasuryPayAddress,
    unwrapWbnbToEvmReceiver: preset.unwrapReceiver,
  });

  assert.ok(plan.unwrapCallBundle);
  assert.equal(plan.unwrapCallBundle.calls.length, 2);
  assert.equal(plan.unwrapCallBundle.calls[0].to, BNB_TOKEN_REGISTRY.WBNB.address);
  assert.equal(plan.unwrapCallBundle.calls[0].value, 0n);
  assert.equal(plan.unwrapCallBundle.calls[0].data.startsWith('0x2e1a7d4d'), true); // withdraw(uint256)
  assert.equal(plan.unwrapCallBundle.calls[1].to, preset.unwrapReceiver);
  assert.equal(plan.unwrapCallBundle.calls[1].value, plan.totalNeeded);
  assert.equal(plan.unwrapCallBundle.calls[1].data, '0x');
  assert.match(plan.unwrapCallBundle.genericCallLabelRef, /^0x[0-9a-f]{64}$/);
  assert.match(plan.unwrapCallBundle.genericCallValueRef, /^0x[0-9a-f]{64}$/);
  assert.equal(plan.unwrapCallBundle.encodedCallsHex.startsWith('0x'), true);
});

test('17. encodeInvoiceHash / decodeInvoiceHash round-trip #pay= shareable links cleanly', async () => {
  const vault = await createDeterministicVault('invoice-hash-vault', 'salt-1');
  const hash = encodeInvoiceHash({
    invoiceId: 'INV-2026-88',
    merchantName: 'QuietSlip Supplier',
    payAddress: vault.payAddress,
    tokenSymbol: 'USDT',
    amount: '3250.75',
    memo: 'Q4 audit invoice',
  });
  assert.equal(hash.startsWith('#pay='), true);

  const decoded = decodeInvoiceHash(`https://example.github.io/quietslip/${hash}`);
  assert.equal(decoded.invoiceId, 'INV-2026-88');
  assert.equal(decoded.merchantName, 'QuietSlip Supplier');
  assert.equal(decoded.payAddress, vault.payAddress);
  assert.equal(decoded.tokenSymbol, 'USDT');
  assert.equal(decoded.amount, '3250.75');
});

test('18. createEncryptedAuditReceipt / decryptAuditReceipt round-trips BigInt values and verifies SHA-256 digest', async () => {
  const preset = await loadPayrollPreset('dao');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: preset.tokenSymbol,
    treasuryPayAddress: preset.treasuryPayAddress,
  });

  const slipBundle = await createEncryptedAuditReceipt({
    storageKey: preset.treasuryVault.keyring.storageKey,
    payrollPlan: plan,
    invoiceId: preset.invoiceId,
    issuerName: preset.issuerName,
    memo: preset.memo,
  });

  assert.equal(slipBundle.slip.startsWith(AUDIT_SLIP_PREFIX), true);
  const verified = await decryptAuditReceipt(
    preset.treasuryVault.keyring.storageKey,
    slipBundle.slip,
  );
  assert.equal(verified.verified, true);
  assert.equal(verified.digestMatches, true);
  assert.equal(typeof verified.receipt.totalAmount, 'bigint');
  assert.equal(verified.receipt.totalAmount, plan.totalNeeded);
  assert.equal(verified.receipt.changeAmount, plan.changeAmount);
  assert.equal(verified.receipt.outputs.length, 8);
});

test('19. decryptAuditReceipt rejects when given an unauthorized viewing key', async () => {
  const preset = await loadPayrollPreset('otc');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: preset.tokenSymbol,
    treasuryPayAddress: preset.treasuryPayAddress,
  });
  const slipBundle = await createEncryptedAuditReceipt({
    storageKey: preset.treasuryVault.keyring.storageKey,
    payrollPlan: plan,
    invoiceId: preset.invoiceId,
    issuerName: preset.issuerName,
  });

  const wrongVault = await createDeterministicVault('unrelated-auditor-key', 'salt-wrong');
  await assert.rejects(
    () => decryptAuditReceipt(wrongVault.keyring.storageKey, slipBundle.slip),
    /decryption failed/i,
  );
});

test('20. decryptAuditReceipt rejects tampered ciphertext', async () => {
  const preset = await loadPayrollPreset('creator');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: preset.tokenSymbol,
    treasuryPayAddress: preset.treasuryPayAddress,
  });
  const slipBundle = await createEncryptedAuditReceipt({
    storageKey: preset.treasuryVault.keyring.storageKey,
    payrollPlan: plan,
    invoiceId: preset.invoiceId,
    issuerName: preset.issuerName,
  });

  const tampered =
    slipBundle.slip.slice(0, -4) + (slipBundle.slip.endsWith('0000') ? 'ffff' : '0000');
  await assert.rejects(
    () => decryptAuditReceipt(preset.treasuryVault.keyring.storageKey, tampered),
    /decryption failed/i,
  );
});

test('21. sealConfidentialMemo / openConfidentialMemo exercises aesEncrypt / aesDecrypt with wrong-key failure', async () => {
  const vault = await createDeterministicVault('memo-vault', 'salt-1');
  const wrong = await createDeterministicVault('memo-wrong', 'salt-1');
  const encrypted = await sealConfidentialMemo(vault.keyring.storageKey, 'Contractor Tax ID: SG-88412');
  const decrypted = await openConfidentialMemo(vault.keyring.storageKey, encrypted);
  assert.equal(decrypted, 'Contractor Tax ID: SG-88412');
  await assert.rejects(() => openConfidentialMemo(wrong.keyring.storageKey, encrypted));
});

test('22. simulatePrivacyScenario covers dao, otc, and creator with 4 dimensions & >80% risk reduction', () => {
  const list = listPrivacyScenarios();
  assert.equal(list.length, 3);
  for (const item of list) {
    const sim = simulatePrivacyScenario(item.id);
    assert.equal(sim.dimensions.length, 4);
    assert.ok(sim.metrics.publicExposureScore >= 85);
    assert.ok(sim.metrics.anomaShieldedExposureScore <= 12);
    assert.ok(sim.metrics.riskReductionPercent >= 85);
  }
});

test('23. renderQrSvg() emits valid crisp SVG matrices for 135-byte PayAddresses and #pay= links', async () => {
  const vault = await createDeterministicVault('qr-svg-test', 'salt-1');
  const addrSvg = renderQrSvg(vault.payAddress);
  assert.match(addrSvg, /^<svg[^>]+viewBox="0 0 \d+ \d+"/);
  assert.ok(addrSvg.includes('<rect'));

  const hash = encodeInvoiceHash({
    invoiceId: 'INV-QR-1',
    merchantName: 'QR Merchant',
    payAddress: vault.payAddress,
    tokenSymbol: 'USDC',
    amount: '450.25',
  });
  const urlSvg = renderQrSvg(`https://wwwaang3.github.io/quietslip/${hash}`);
  assert.match(urlSvg, /^<svg[^>]+viewBox="0 0 \d+ \d+"/);
});

test('24. CLI smoke execution (keygen, decode, payroll, receipt-encrypt/decrypt, audit)', async () => {
  const cliPath = path.join(ROOT_DIR, 'cli', 'quietslip.mjs');

  const { stdout: keygenOut } = await execFileAsync('node', [
    cliPath,
    'keygen',
    '--seed',
    'cli-smoke-seed',
    '--json',
  ]);
  const keygen = JSON.parse(keygenOut);
  assert.equal(keygen.byteLength, 135);
  assert.equal(keygen.roundTripVerified, true);

  const { stdout: decodeOut } = await execFileAsync('node', [
    cliPath,
    'decode',
    keygen.payAddress,
    '--json',
  ]);
  const decoded = JSON.parse(decodeOut);
  assert.equal(decoded.valid, true);
  assert.equal(decoded.byteMap.length, 5);

  const { stdout: encOut } = await execFileAsync('node', [
    cliPath,
    'receipt-encrypt',
    '--preset',
    'creator',
    '--seed',
    'cli-smoke-seed',
    '--json',
  ]);
  const enc = JSON.parse(encOut);
  assert.equal(enc.slip.startsWith('QSLIP-v1:'), true);

  const { stdout: decOut } = await execFileAsync('node', [
    cliPath,
    'receipt-decrypt',
    '--slip',
    enc.slip,
    '--seed',
    'cli-smoke-seed',
    '--json',
  ]);
  const dec = JSON.parse(decOut);
  assert.equal(dec.verified, true);
  assert.equal(dec.digestMatches, true);

  const { stdout: auditOut } = await execFileAsync('node', [
    cliPath,
    'audit',
    '--preset',
    'dao',
    '--json',
  ]);
  const audit = JSON.parse(auditOut);
  assert.equal(audit.conservationValid, true);
  assert.equal(audit.receiptDigestMatches, true);
  assert.equal(audit.telemetry.sdkInitialized, true);
});

test('25. parseTokenAmount() and formatTokenDisplay() handle dust, whitespace, institutional sums, and invalid inputs', () => {
  assert.equal(parseTokenAmount('  0.000000000000000001  ', 18), 1n);
  assert.equal(parseTokenAmount('1000000', 18), 1000000n * 10n ** 18n);
  assert.equal(parseTokenAmount(42n, 18), 42n);
  assert.throws(() => parseTokenAmount('-5', 18), /Invalid token amount/i);
  assert.throws(() => parseTokenAmount('abc', 18), /Invalid token amount/i);
  assert.throws(() => parseTokenAmount('', 18), /Invalid token amount/i);

  const dust = formatTokenDisplay(1n, 18, 2);
  assert.equal(dust.raw, 1n);
  assert.equal(dust.exactDecimal, '0.000000000000000001');

  const big = formatTokenDisplay(125000n * 10n ** 18n, 18, 2);
  assert.equal(big.exactDecimal, '125000');
  assert.ok(big.formatted.includes('125,000'));
});

test('26. encodeInvoiceHash / decodeInvoiceHash validates schemas and supports pay= prefix and malformed rejection', async () => {
  const vault = await createDeterministicVault('hash-edge-vault', 'salt-1');
  const hash = encodeInvoiceHash({
    invoiceId: 'INV-EDGE-01',
    merchantName: 'Edge Supplier',
    payAddress: vault.payAddress,
    tokenSymbol: 'USDC',
    amount: '99.123456',
    memo: 'Net-15 confidential retainer',
    dueDate: '2027-01-15',
  });
  const withoutHash = hash.slice(1); // pay=...
  const decoded = decodeInvoiceHash(withoutHash);
  assert.equal(decoded.invoiceId, 'INV-EDGE-01');
  assert.equal(decoded.dueDate, '2027-01-15');

  assert.throws(() => encodeInvoiceHash({
    invoiceId: 'BAD-ADDR',
    merchantName: 'Bad',
    payAddress: 'invalid-address',
    tokenSymbol: 'USDT',
    amount: '10',
  }));
  assert.throws(() => encodeInvoiceHash({
    invoiceId: 'BAD-AMT',
    merchantName: 'Bad',
    payAddress: vault.payAddress,
    tokenSymbol: 'USDT',
    amount: '-10',
  }));
  assert.throws(() => decodeInvoiceHash(''));
});

test('27. createEncryptedAuditReceipt / decryptAuditReceipt rejects malformed slips and bad key lengths', async () => {
  const badKey = new Uint8Array(16).fill(1);
  await assert.rejects(() => decryptAuditReceipt(badKey, 'QSLIP-v1:0xabcd'), /32-byte Uint8Array/i);

  const vault = await createDeterministicVault('malformed-slip', 'salt-1');
  await assert.rejects(
    () => decryptAuditReceipt(vault.keyring.storageKey, 'QSLIP-v1:not-hex!!'),
    /Malformed QSLIP-v1/i,
  );
  await assert.rejects(
    () => decryptAuditReceipt(vault.keyring.storageKey, '0xdeadbeef'),
    /decryption failed/i,
  );
});

test('28. planShieldedPayroll() rejects empty inputs, zero-value notes, and bad WBNB unwrap address', async () => {
  const vault = await createDeterministicVault('edge-payroll', 'salt-1');
  const notes = createSampleInventoryNotes('WBNB');

  await assert.rejects(
    () => planShieldedPayroll({ inventoryNotes: notes, recipients: [], tokenSymbol: 'WBNB', treasuryPayAddress: vault.payAddress }),
    /At least one recipient/i,
  );
  await assert.rejects(
    () => planShieldedPayroll({ inventoryNotes: [], recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }], tokenSymbol: 'WBNB', treasuryPayAddress: vault.payAddress }),
    /At least one shielded UTXO note/i,
  );
  await assert.rejects(
    () => planShieldedPayroll({ inventoryNotes: [{ id: 'z', quantity: 0n }], recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }], tokenSymbol: 'WBNB', treasuryPayAddress: vault.payAddress }),
    /positive quantity/i,
  );
  await assert.rejects(
    () => planShieldedPayroll({
      inventoryNotes: notes,
      recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }],
      tokenSymbol: 'WBNB',
      treasuryPayAddress: vault.payAddress,
      unwrapWbnbToEvmReceiver: '0xBAD_EVM',
    }),
    /Invalid EVM receiver address/i,
  );
});

test('29. planShieldedPayroll() achieves exact conservation on USDC with multi-recipient split', async () => {
  const treasury = await createDeterministicVault('usdc-treasury', 'salt-1');
  const r1 = await createDeterministicVault('usdc-r1', 'salt-1');
  const r2 = await createDeterministicVault('usdc-r2', 'salt-1');
  const plan = await planShieldedPayroll({
    inventoryNotes: createSampleInventoryNotes('USDC'),
    recipients: [
      { name: 'R1', payAddress: r1.payAddress, amount: '10000' },
      { name: 'R2', payAddress: r2.payAddress, amount: '5000' },
    ],
    tokenSymbol: 'USDC',
    treasuryPayAddress: treasury.payAddress,
  });
  assert.equal(plan.conservationValid, true);
  assert.equal(plan.changeAmount, 0n);
  assert.equal(plan.selectedTotal, parseTokenAmount('15000', 18));
});

test('30. createDeterministicVault() and restoreVaultFromJson() enforce input schema validation', async () => {
  await assert.rejects(() => createDeterministicVault('   ', 'salt-1'));
  await assert.rejects(() => createDeterministicVault('seed-ok', '   '));
  await assert.rejects(() => restoreVaultFromJson({ storageKey: '0x1234' }));
});

test('31. escrowIntent helpers produce deterministic sorted Merkle proofs and domain-separated auditor view-key hashes', () => {
  assert.match(AUDITOR_VIEW_KEY_DOMAIN, /^0x[0-9a-f]{64}$/);
  const invA = `0x${'11'.repeat(32)}`;
  const invB = `0x${'22'.repeat(32)}`;
  const label = `0x${'33'.repeat(32)}`;
  const viewKey = `0x${'44'.repeat(32)}`;

  const hA = computeAuditorViewKeyHash(invA, viewKey);
  const hB = computeAuditorViewKeyHash(invB, viewKey);
  assert.notEqual(hA, hB); // domain-bound to invoiceCommitment

  const leaves = [0, 1, 2].map((i) =>
    computeFillLeaf({
      invoiceCommitment: invA,
      labelRef: label,
      receiver: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
      fillAmount: BigInt(i + 1) * 10n ** 18n,
      nullifier: `0x${String(i + 5).repeat(64)}`,
      resourceCommitment: `0x${String(i + 6).repeat(64)}`,
    }),
  );
  const tree = buildSortedMerkleTree(leaves);
  assert.match(tree.root, /^0x[0-9a-f]{64}$/);
  assert.equal(tree.getProof(0).length, 2);
  assert.equal(tree.getProof(2).length, 1);
  assert.throws(() => tree.getProof(9), /out of range/i);
  assert.throws(() => buildSortedMerkleTree([]), /At least one leaf/i);
});

test('32. BSC read-only RPC snapshot verifies Mainnet (56), Testnet (97), and canonical BEP-20 bytecode', () => {
  assert.equal(BSC_RPC_SNAPSHOT.mode, 'read-only-live-rpc');
  assert.equal(BSC_RPC_SNAPSHOT.walletSpendUsd, '0.00');
  assert.equal(BSC_RPC_SNAPSHOT.mainnet.chainId, 56);
  assert.equal(BSC_RPC_SNAPSHOT.mainnet.chainIdHex, '0x38');
  assert.ok(BSC_RPC_SNAPSHOT.mainnet.blockNumber > 100000000);
  assert.ok(BigInt(BSC_RPC_SNAPSHOT.mainnet.gasPriceWei) > 0n);
  assert.ok(BSC_RPC_SNAPSHOT.mainnet.verifiedTokenContracts.USDT.bytecodeBytes > 0);
  assert.ok(BSC_RPC_SNAPSHOT.mainnet.verifiedTokenContracts.USDC.bytecodeBytes > 0);
  assert.ok(BSC_RPC_SNAPSHOT.mainnet.verifiedTokenContracts.WBNB.bytecodeBytes > 0);

  assert.equal(BSC_RPC_SNAPSHOT.testnet.chainId, 97);
  assert.equal(BSC_RPC_SNAPSHOT.testnet.chainIdHex, '0x61');
  assert.ok(BSC_RPC_SNAPSHOT.testnet.blockNumber > 100000000);
  assert.ok(BigInt(BSC_RPC_SNAPSHOT.testnet.gasPriceWei) > 0n);
});

test('33. parseTokenAmount() rejects negative bigint, NaN, Infinity, non-primitives, and excessive decimals', () => {
  assert.throws(() => parseTokenAmount(-1n, 18), /negative bigint/i);
  assert.throws(() => parseTokenAmount(NaN, 18), /Invalid token amount/i);
  assert.throws(() => parseTokenAmount(Infinity, 18), /Invalid token amount/i);
  assert.throws(() => parseTokenAmount(-Infinity, 18), /Invalid token amount/i);
  assert.throws(() => parseTokenAmount(-2.5, 18), /Invalid token amount/i);
  assert.throws(() => parseTokenAmount({}, 18), /expected string, number, or bigint/i);
  assert.throws(() => parseTokenAmount('1.1234567890123456789', 18), /exceeds 18 decimal/i);
  assert.throws(() => parseTokenAmount('10', -1), /Invalid decimals/i);
  assert.throws(() => parseTokenAmount('10', 1.5), /Invalid decimals/i);
  assert.throws(() => parseTokenAmount('10', 40), /Invalid decimals/i);
  assert.throws(() => parseTokenAmount('1e6', 18), /Invalid token amount/i);
  assert.equal(parseTokenAmount('0.000000000000000000', 18), 0n);
});

test('34. formatTokenDisplay() rejects negative, decimal-string, and unsafe quantities', () => {
  assert.throws(() => formatTokenDisplay(-10n, 18), /negative/i);
  assert.throws(() => formatTokenDisplay('12.5', 18), /Invalid quantity/i);
  assert.throws(() => formatTokenDisplay(NaN, 18), /Invalid quantity/i);
  assert.throws(() => formatTokenDisplay(1.5, 18), /Invalid quantity/i);
  assert.equal(formatTokenDisplay('1000000000000000000', 18).exactDecimal, '1');
});

test('35. encodeInvoiceHash() rejects zero amounts and mismatched version fields', async () => {
  const vault = await createDeterministicVault('zero-inv-vault', 'salt-1');
  assert.throws(() =>
    encodeInvoiceHash({
      invoiceId: 'INV-ZERO-1',
      merchantName: 'Zero',
      payAddress: vault.payAddress,
      tokenSymbol: 'USDT',
      amount: '0',
    }),
  );
  assert.throws(() =>
    encodeInvoiceHash({
      invoiceId: 'INV-ZERO-2',
      merchantName: 'Zero',
      payAddress: vault.payAddress,
      tokenSymbol: 'USDT',
      amount: '0.000000000000000000',
    }),
  );
  assert.throws(
    () =>
      encodeInvoiceHash({
        version: 'quietslip-invoice-v99',
        invoiceId: 'INV-BADVER',
        merchantName: 'Ver',
        payAddress: vault.payAddress,
        tokenSymbol: 'USDT',
        amount: '10',
      }),
    /Unsupported invoice version/i,
  );
  assert.throws(() => encodeInvoiceHash(null), /must be an object/i);
  assert.throws(() => encodeInvoiceHash([]), /must be an object/i);
});

test('36. decodeInvoiceHash() rejects invalid base64url, oversized payloads, invalid UTF-8, and non-object JSON', () => {
  assert.throws(() => decodeInvoiceHash('#pay=!!!invalid!!!'), /invalid base64url/i);
  assert.throws(() => decodeInvoiceHash('#pay=a'), /invalid base64url length/i);
  assert.throws(() => decodeInvoiceHash(`#pay=${'A'.repeat(9000)}`), /maximum length/i);

  const nonObj = Buffer.from(JSON.stringify(['not', 'an', 'object'])).toString('base64url');
  assert.throws(() => decodeInvoiceHash(`#pay=${nonObj}`), /must be a JSON object/i);

  const badUtf8 = Buffer.from([0xff, 0xfe, 0xfd]).toString('base64url');
  assert.throws(() => decodeInvoiceHash(`#pay=${badUtf8}`));

  const extraProto = Buffer.from(
    '{"version":"quietslip-invoice-v1","invoiceId":"X","merchantName":"M","payAddress":"bad","tokenSymbol":"USDT","amount":"1","__proto__":{"polluted":true}}',
  ).toString('base64url');
  assert.throws(() => decodeInvoiceHash(`#pay=${extraProto}`));
  assert.equal(({}).polluted, undefined);
});

test('37. escrowIntent computeAuditorViewKeyHash() enforces strict 32-byte non-zero hex inputs', () => {
  const valid = `0x${'ab'.repeat(32)}`;
  const zero = `0x${'00'.repeat(32)}`;
  assert.throws(() => computeAuditorViewKeyHash(zero, valid), /zero bytes32/i);
  assert.throws(() => computeAuditorViewKeyHash(valid, zero), /zero bytes32/i);
  assert.throws(() => computeAuditorViewKeyHash('0x1234', valid), /32-byte hex/i);
  assert.throws(() => computeAuditorViewKeyHash(valid, 'not-hex'), /32-byte hex/i);
  assert.throws(() => computeAuditorViewKeyHash(null, valid), /32-byte hex/i);
});

test('38. escrowIntent computeFillLeaf() rejects zero address, zero/negative/overflow amounts, and invalid bytes32', () => {
  const b32 = `0x${'11'.repeat(32)}`;
  const zeroB32 = `0x${'00'.repeat(32)}`;
  const goodAddr = '0x71C7656EC7ab88b098defB751B7401B5f6d8976F';
  const zeroAddr = '0x0000000000000000000000000000000000000000';
  const base = {
    invoiceCommitment: b32,
    labelRef: b32,
    receiver: goodAddr,
    fillAmount: 100n,
    nullifier: b32,
    resourceCommitment: b32,
  };

  assert.throws(() => computeFillLeaf({ ...base, receiver: zeroAddr }), /zero address/i);
  assert.throws(() => computeFillLeaf({ ...base, receiver: '0xBAD' }), /valid EVM address/i);
  assert.throws(() => computeFillLeaf({ ...base, fillAmount: 0n }), /1\.\.uint256\.max/i);
  assert.throws(() => computeFillLeaf({ ...base, fillAmount: -5n }), /1\.\.uint256\.max/i);
  assert.throws(() => computeFillLeaf({ ...base, fillAmount: 1n << 256n }), /1\.\.uint256\.max/i);
  assert.throws(() => computeFillLeaf({ ...base, fillAmount: 1.5 }), /safe integer/i);
  assert.throws(() => computeFillLeaf({ ...base, fillAmount: '12.5' }), /canonical integer/i);
  assert.throws(() => computeFillLeaf({ ...base, nullifier: zeroB32 }), /zero bytes32/i);
  assert.throws(() => computeFillLeaf({ ...base, resourceCommitment: '0xdead' }), /32-byte hex/i);
  assert.throws(() => computeFillLeaf({ ...base, invoiceCommitment: zeroB32 }), /zero bytes32/i);
  assert.throws(() => computeFillLeaf({ ...base, labelRef: zeroB32 }), /zero bytes32/i);
});

test('39. buildSortedMerkleTree() rejects NaN, float, negative, and malformed leaf inputs', () => {
  const leafA = `0x${'aa'.repeat(32)}`;
  const leafB = `0x${'bb'.repeat(32)}`;
  assert.throws(() => buildSortedMerkleTree(['0x1234']), /32-byte hex/i);
  assert.throws(() => buildSortedMerkleTree([null]), /32-byte hex/i);

  const tree = buildSortedMerkleTree([leafA, leafB]);
  assert.throws(() => tree.getProof(NaN), /out of range/i);
  assert.throws(() => tree.getProof(0.5), /out of range/i);
  assert.throws(() => tree.getProof(-1), /out of range/i);
  assert.throws(() => tree.getProof(2), /out of range/i);
  assert.throws(() => tree.getProof('0'), /out of range/i);
  assert.deepEqual(tree.getProof(0), [leafB]);
});

test('40. buildSortedMerkleTree() handles 1-leaf tree with empty proof and 4-leaf balanced tree', () => {
  const leaf0 = `0x${'01'.repeat(32)}`;
  const single = buildSortedMerkleTree([leaf0]);
  assert.equal(single.root, leaf0);
  assert.deepEqual(single.getProof(0), []);

  const four = buildSortedMerkleTree([0, 1, 2, 3].map((i) => `0x${String(i + 1).padStart(2, '0').repeat(32)}`));
  for (let i = 0; i < 4; i++) {
    assert.equal(four.getProof(i).length, 2);
  }
});

test('41. createDeterministicVault() rejects oversized IKM/salt and restoreVaultFromJson() rejects malformed keypairs', async () => {
  await assert.rejects(() => createDeterministicVault('a'.repeat(5000), 'salt-1'), /4096/);
  await assert.rejects(() => createDeterministicVault('seed-ok', 's'.repeat(600)), /512/);

  const good = await createDeterministicVault('schema-strict', 'salt-1');
  const badOddHex = structuredClone(good.keyringJson);
  badOddHex.authorityKeyPair.publicKey = '0xabc';
  await assert.rejects(() => restoreVaultFromJson(badOddHex));

  const missingField = structuredClone(good.keyringJson);
  delete missingField.nullifierKeyPair.cnk;
  await assert.rejects(() => restoreVaultFromJson(missingField));

  const emptyPair = structuredClone(good.keyringJson);
  emptyPair.encryptionKeyPair = {};
  await assert.rejects(() => restoreVaultFromJson(emptyPair));
});

test('42. inspectPayAddress() rejects oversized strings and non-string inputs without stalling', () => {
  assert.equal(inspectPayAddress('A'.repeat(2000)).valid, false);
  assert.match(inspectPayAddress('A'.repeat(2000)).error, /maximum expected length/i);
  assert.equal(inspectPayAddress(null).valid, false);
  assert.equal(inspectPayAddress(12345).valid, false);
  assert.equal(inspectPayAddress({}).valid, false);
});

test('43. planShieldedPayroll() rejects zero-address forwarders, zero WBNB unwrap receiver, and decimal-string quantity', async () => {
  const vault = await createDeterministicVault('zero-addr-payroll', 'salt-1');
  const zeroAddr = '0x0000000000000000000000000000000000000000';
  const notes = createSampleInventoryNotes('WBNB');

  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: notes,
        recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }],
        tokenSymbol: 'WBNB',
        treasuryPayAddress: vault.payAddress,
        forwarderAddress: zeroAddr,
      }),
    /zero address/i,
  );
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: notes,
        recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }],
        tokenSymbol: 'WBNB',
        treasuryPayAddress: vault.payAddress,
        unwrapWbnbToEvmReceiver: zeroAddr,
      }),
    /zero address/i,
  );
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: notes,
        recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }],
        tokenSymbol: 'WBNB',
        treasuryPayAddress: vault.payAddress,
        unwrapWbnbToEvmReceiver: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
        genericCallForwarderAddress: '0xBAD',
      }),
    /Invalid GenericCallForwarder/i,
  );
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: [{ id: 'n1', quantity: '12.5' }],
        recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }],
        tokenSymbol: 'WBNB',
        treasuryPayAddress: vault.payAddress,
      }),
    /invalid base-unit quantity/i,
  );
});

test('44. planShieldedPayroll() rejects null note/recipient entries and unknown token symbols', async () => {
  const vault = await createDeterministicVault('null-entry', 'salt-1');
  const notes = createSampleInventoryNotes('USDT');

  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: [null],
        recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }],
        tokenSymbol: 'USDT',
        treasuryPayAddress: vault.payAddress,
      }),
    /must be an object/i,
  );
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: notes,
        recipients: [null],
        tokenSymbol: 'USDT',
        treasuryPayAddress: vault.payAddress,
      }),
    /must be an object/i,
  );
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: notes,
        recipients: [{ name: 'A', payAddress: vault.payAddress, amount: '1' }],
        tokenSymbol: 'FAKE',
        treasuryPayAddress: vault.payAddress,
      }),
  );
});

test('45. planShieldedPayroll() rejects invalid treasuryPayAddress when change output is required', async () => {
  const recipient = await createDeterministicVault('rec-change-err', 'salt-1');
  await assert.rejects(
    () =>
      planShieldedPayroll({
        inventoryNotes: [{ id: 'big', quantity: parseTokenAmount('100', 18) }],
        recipients: [{ name: 'A', payAddress: recipient.payAddress, amount: '10' }],
        tokenSymbol: 'USDC',
        treasuryPayAddress: 'not-valid',
      }),
    /valid treasuryPayAddress/i,
  );
});

test('46. createEncryptedAuditReceipt() validates payrollPlan shape and treasury PayAddress', async () => {
  const vault = await createDeterministicVault('audit-validate', 'salt-1');
  await assert.rejects(
    () =>
      createEncryptedAuditReceipt({
        storageKey: vault.keyring.storageKey,
        payrollPlan: null,
        invoiceId: 'INV-1',
        issuerName: 'Test',
      }),
    /valid planned payroll object/i,
  );
  const preset = await loadPayrollPreset('otc');
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: preset.tokenSymbol,
    treasuryPayAddress: preset.treasuryPayAddress,
  });
  await assert.rejects(
    () =>
      createEncryptedAuditReceipt({
        storageKey: vault.keyring.storageKey,
        payrollPlan: plan,
        invoiceId: 'INV-1',
        issuerName: 'Test',
        treasuryPayAddress: 'not-a-pay-address',
      }),
    /valid 135-byte AnomaPay PayAddress/i,
  );
});

test('47. decryptAuditReceipt() rejects odd-length hex, oversized ciphertext, and tampered schema/digest', async () => {
  const vault = await createDeterministicVault('audit-strict', 'salt-1');
  await assert.rejects(
    () => decryptAuditReceipt(vault.keyring.storageKey, 'QSLIP-v1:0xabc'),
    /even-length/i,
  );
  await assert.rejects(
    () => decryptAuditReceipt(vault.keyring.storageKey, `QSLIP-v1:0x${'aa'.repeat(600000)}`),
    /maximum allowed size/i,
  );

  // Valid AES-GCM ciphertext produced with same key, but wrong schema inside JSON
  const { encryptJson } = await import('@anomaorg/anoma-app-sdk');
  const badSchemaHex = await encryptJson(vault.keyring.storageKey, {
    schema: 'other-v9',
    commitmentDigest: 'a'.repeat(64),
  });
  await assert.rejects(
    () => decryptAuditReceipt(vault.keyring.storageKey, `QSLIP-v1:${badSchemaHex}`),
    /schema verification failed/i,
  );

  const badDigestHex = await encryptJson(vault.keyring.storageKey, {
    schema: 'quietslip-audit-v1',
    invoiceId: 'INV-TAMPER',
    commitmentDigest: '0'.repeat(64),
  });
  await assert.rejects(
    () => decryptAuditReceipt(vault.keyring.storageKey, `QSLIP-v1:${badDigestHex}`),
    /digest verification failed/i,
  );
});

test('48. openConfidentialMemo() rejects odd-length and non-hex inputs cleanly', async () => {
  const vault = await createDeterministicVault('memo-strict', 'salt-1');
  await assert.rejects(() => openConfidentialMemo(vault.keyring.storageKey, '0xabc'), /even-length/i);
  await assert.rejects(() => openConfidentialMemo(vault.keyring.storageKey, 'not-hex'), /even-length/i);
  await assert.rejects(() => openConfidentialMemo(vault.keyring.storageKey, null), /even-length/i);
});

test('49. loadPayrollPreset() rejects unknown and prototype-property preset keys', async () => {
  await assert.rejects(() => loadPayrollPreset('nonexistent'), /Unknown payroll preset/i);
  await assert.rejects(() => loadPayrollPreset('__proto__'), /Unknown payroll preset/i);
  await assert.rejects(() => loadPayrollPreset('toString'), /Unknown payroll preset/i);
  await assert.rejects(() => loadPayrollPreset('constructor'), /Unknown payroll preset/i);
});

test('50. renderQrSvg() blocks SVG attribute injection on colors, invalid sizePx, empty text, and >858B payloads', () => {
  assert.throws(() => renderQrSvg(''), /non-empty string/i);
  assert.throws(() => renderQrSvg('hello', { darkColor: '#000" onload="alert(1)' }), /valid hex color/i);
  assert.throws(() => renderQrSvg('hello', { lightColor: 'javascript:alert(1)' }), /valid hex color/i);
  assert.throws(() => renderQrSvg('hello', { sizePx: 10 }), /between 32 and 2048/i);
  assert.throws(() => renderQrSvg('hello', { sizePx: 192.5 }), /between 32 and 2048/i);
  assert.throws(() => renderQrSvg('hello', { sizePx: 99999 }), /between 32 and 2048/i);
  assert.throws(() => renderQrSvg('X'.repeat(900)), /too long/i);
});

test('51. nodeWasmShim refuses to read non-WASM file:// URLs', async () => {
  await assert.rejects(
    () => fetch('file:///etc/hosts'),
    /Refusing to read non-WASM file URL/i,
  );
});

test('52. simulatePrivacyScenario() rejects unknown scenario keys', () => {
  assert.throws(() => simulatePrivacyScenario('invalid-scenario'));
  assert.throws(() => simulatePrivacyScenario('__proto__'));
});

test('53. CLI rejects unknown commands, missing flag values, bad --key, bad --preset, and empty --seed', async () => {
  const cliPath = path.join(ROOT_DIR, 'cli', 'quietslip.mjs');

  await assert.rejects(
    () => execFileAsync('node', [cliPath, 'does-not-exist']),
    (err) => err.code === 1 && /Unknown command/i.test(err.stderr),
  );
  await assert.rejects(
    () => execFileAsync('node', [cliPath, 'keygen', '--seed', '--json']),
    (err) => err.code === 1 && /requires a non-empty value/i.test(err.stderr),
  );
  await assert.rejects(
    () => execFileAsync('node', [cliPath, 'keygen', '--seed=']),
    (err) => err.code === 1 && /requires a non-empty value/i.test(err.stderr),
  );
  await assert.rejects(
    () => execFileAsync('node', [cliPath, 'payroll', '--preset', 'toString']),
    (err) => err.code === 1 && /Unknown payroll preset/i.test(err.stderr),
  );
  await assert.rejects(
    () =>
      execFileAsync('node', [
        cliPath,
        'receipt-decrypt',
        '--slip',
        'QSLIP-v1:0xdeadbeef',
        '--key',
        '0x1234',
      ]),
    (err) => err.code === 1 && /32-byte/i.test(err.stderr),
  );
});

test('54. CLI decode exits 1 cleanly on corrupted PayAddress and payroll handles creator WBNB unwrap', async () => {
  const cliPath = path.join(ROOT_DIR, 'cli', 'quietslip.mjs');

  await assert.rejects(
    () => execFileAsync('node', [cliPath, 'decode', 'corrupted-address', '--json']),
    (err) => err.code === 1 && JSON.parse(err.stdout).valid === false,
  );

  const { stdout } = await execFileAsync('node', [cliPath, 'payroll', '--preset', 'creator', '--json']);
  const payroll = JSON.parse(stdout);
  assert.equal(payroll.conservationValid, true);
  assert.equal(payroll.changeAmount, '0');
  assert.equal(payroll.unwrapCallBundle.calls.length, 2);
  assert.equal(payroll.decodedInvoiceCheck, true);
});
