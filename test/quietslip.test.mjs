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
  parseTokenAmount,
  planShieldedPayroll,
} from '../src/core/invoicePayroll.mjs';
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
