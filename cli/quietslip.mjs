#!/usr/bin/env node
import { installNodeWasmFetchShim } from './nodeWasmShim.mjs';
import {
  createDeterministicVault,
  createRandomVault,
  ensureAnomaSdk,
  getArmWasmTelemetry,
  inspectPayAddress,
} from '../src/core/anomaVault.mjs';
import {
  planShieldedPayroll,
  encodeInvoiceHash,
  decodeInvoiceHash,
} from '../src/core/invoicePayroll.mjs';
import {
  createEncryptedAuditReceipt,
  decryptAuditReceipt,
} from '../src/core/auditReceipts.mjs';
import { loadPayrollPreset } from '../src/core/presets.mjs';
import { simulatePrivacyScenario } from '../src/core/privacySimulator.mjs';
import { bigIntReplacer, fromHex } from '@anomaorg/anoma-app-sdk/primitives';

installNodeWasmFetchShim();

function parseCliArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 2) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { command: positional[0] || 'help', args: positional.slice(1), flags };
}

function printOutput(data, asJson, humanLines) {
  if (asJson) {
    console.log(JSON.stringify(data, bigIntReplacer, 2));
  } else {
    console.log(humanLines.join('\n'));
  }
}

function printHelp() {
  console.log(`QuietSlip CLI — AnomaPay Shielded Invoice, Payroll & Audit Receipt Studio (BNB Chain)

Usage:
  quietslip keygen [--seed <text>] [--salt <text>] [--json]
  quietslip decode <payAddress> [--json]
  quietslip payroll [--preset dao|otc|creator] [--json]
  quietslip receipt-encrypt [--preset dao|otc|creator] [--seed <text>] [--salt <text>] [--invoice <id>] [--issuer <name>] [--memo <text>] [--json]
  quietslip receipt-decrypt --slip <QSLIP-v1:...> [--seed <text> --salt <text> | --key <0xhex>] [--json]
  quietslip audit [--preset dao|otc|creator] [--json]
`);
}

function requireStringFlag(flags, key) {
  if (!Object.hasOwn(flags, key)) return undefined;
  const val = flags[key];
  if (typeof val !== 'string' || val.trim().length === 0) {
    throw new Error(`Flag --${key} requires a non-empty value`);
  }
  return val;
}

async function runKeygen(flags) {
  const seed = requireStringFlag(flags, 'seed');
  const salt = requireStringFlag(flags, 'salt') ?? 'quietslip-bnb-v1';
  const vault = seed !== undefined
    ? await createDeterministicVault(seed, salt)
    : await createRandomVault();

  const payload = {
    derivationMode: vault.derivationMode,
    metadata: vault.metadata,
    payAddress: vault.payAddress,
    byteLength: vault.addressInspection.expectedByteLength,
    roundTripVerified: vault.roundTripVerified,
    prfHierarchy: vault.prfHierarchy.map((k) => ({
      role: k.role,
      domain: k.domain,
      publicHex: k.publicHex,
    })),
    storageKeyHex: vault.keyringJson.storageKey,
  };

  printOutput(payload, Boolean(flags.json), [
    `QuietSlip Vault (${vault.derivationMode})`,
    `PayAddress (135B Base58): ${vault.payAddress}`,
    `JSON Round-Trip Verified: ${vault.roundTripVerified}`,
    `Storage KEK: ${vault.keyringJson.storageKey}`,
    ...vault.prfHierarchy.map((k) => `  - ${k.role} (${k.domain}): ${k.publicHex}`),
  ]);
}

async function runDecode(args, flags) {
  await ensureAnomaSdk();
  const target = args[0] ?? requireStringFlag(flags, 'address');
  if (!target || !String(target).trim()) {
    throw new Error('Missing PayAddress argument: quietslip decode <payAddress>');
  }
  const inspected = inspectPayAddress(target);
  if (!inspected.valid) {
    printOutput(inspected, Boolean(flags.json), [`INVALID PayAddress: ${inspected.error}`]);
    process.exitCode = 1;
    return;
  }

  printOutput(
    {
      valid: inspected.valid,
      expectedByteLength: inspected.expectedByteLength,
      encodedLength: inspected.encodedLength,
      crc32Hex: inspected.crc32Hex,
      keys: inspected.keys,
      byteMap: inspected.byteMap,
    },
    Boolean(flags.json),
    [
      `Valid AnomaPay PayAddress (${inspected.expectedByteLength} bytes, CRC32=${inspected.crc32Hex})`,
      ...inspected.byteMap.map(
        (seg) => `  [${seg.offset}] ${seg.label} (${seg.bytes}B / ${seg.domain}): ${seg.hex}`,
      ),
    ],
  );
}

async function runPayroll(flags) {
  const presetKey = requireStringFlag(flags, 'preset') ?? 'dao';
  const preset = await loadPayrollPreset(presetKey);
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: preset.tokenSymbol,
    treasuryPayAddress: preset.treasuryPayAddress,
    unwrapWbnbToEvmReceiver: preset.unwrapReceiver,
  });

  const invoiceHash = encodeInvoiceHash({
    invoiceId: preset.invoiceId,
    merchantName: preset.issuerName,
    payAddress: preset.treasuryPayAddress,
    tokenSymbol: preset.tokenSymbol,
    amount: plan.totalNeeded.toString() === '0' ? '0' : preset.recipients[0].amount,
    memo: preset.memo,
  });
  const decodedInvoice = decodeInvoiceHash(invoiceHash);

  const output = {
    preset: preset.id,
    title: preset.title,
    chainId: plan.chainId,
    token: plan.token,
    labelRef: plan.labelRef,
    selectionStrategy: plan.selectionStrategy,
    selectedInputs: plan.selectedInputs,
    totalNeeded: plan.totalNeeded,
    totalNeededFormatted: plan.totalNeededFormatted,
    selectedTotal: plan.selectedTotal,
    selectedTotalFormatted: plan.selectedTotalFormatted,
    changeAmount: plan.changeAmount,
    changeAmountFormatted: plan.changeAmountFormatted,
    conservationValid: plan.conservationValid,
    recipientOutputs: plan.recipientOutputs.map((o) => ({
      name: o.name,
      role: o.role,
      quantity: o.quantity,
      formatted: o.formatted,
      valueRef: o.valueRef,
      resourceCommitment: o.resourceCommitment,
    })),
    unwrapCallBundle: plan.unwrapCallBundle,
    sampleInvoiceHash: invoiceHash,
    decodedInvoiceCheck: decodedInvoice.invoiceId === preset.invoiceId,
  };

  printOutput(output, Boolean(flags.json), [
    `QuietSlip Shielded Payroll — ${preset.title}`,
    `Token: ${plan.token.symbol} (${plan.token.address}) on BSC (chainId ${plan.chainId})`,
    `LabelRef: ${plan.labelRef}`,
    `Strategy: ${plan.selectionStrategy}`,
    `Selected Inputs (${plan.selectedInputs.length}): ${plan.selectedTotalFormatted} ${plan.token.symbol}`,
    `Recipients Total (${plan.recipientOutputs.length}): ${plan.totalNeededFormatted} ${plan.token.symbol}`,
    `Shielded Change: ${plan.changeAmountFormatted} ${plan.token.symbol} (Conservation: ${plan.conservationValid})`,
    ...plan.recipientOutputs.map(
      (o) => `  -> ${o.name}: ${o.formatted} ${plan.token.symbol} | commitment=${o.resourceCommitment}`,
    ),
    ...(plan.unwrapCallBundle
      ? [
          `WBNB Native Unwrap GenericCall (${plan.unwrapCallBundle.calls.length} calls):`,
          ...plan.unwrapCallBundle.calls.map((c) => `  Step ${c.step}: ${c.description}`),
        ]
      : []),
  ]);
}

async function runReceiptEncrypt(flags) {
  const presetKey = requireStringFlag(flags, 'preset') ?? 'dao';
  const preset = await loadPayrollPreset(presetKey);
  const seed = requireStringFlag(flags, 'seed');
  const salt = requireStringFlag(flags, 'salt') ?? 'quietslip-bnb-v1';
  const vault = seed !== undefined
    ? await createDeterministicVault(seed, salt)
    : preset.treasuryVault;

  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: preset.tokenSymbol,
    treasuryPayAddress: vault.payAddress,
    unwrapWbnbToEvmReceiver: preset.unwrapReceiver,
  });

  const receiptBundle = await createEncryptedAuditReceipt({
    storageKey: vault.keyring.storageKey,
    payrollPlan: plan,
    invoiceId: requireStringFlag(flags, 'invoice') ?? preset.invoiceId,
    issuerName: requireStringFlag(flags, 'issuer') ?? preset.issuerName,
    memo: Object.hasOwn(flags, 'memo') && typeof flags.memo === 'string' ? flags.memo : preset.memo,
  });

  printOutput(
    {
      slip: receiptBundle.slip,
      commitmentDigest: receiptBundle.commitmentDigest,
      storageKeyHex: vault.keyringJson.storageKey,
      invoiceId: receiptBundle.receipt.invoiceId,
      totalAmount: receiptBundle.receipt.totalAmount,
    },
    Boolean(flags.json),
    [
      `Encrypted Selective-Disclosure Audit Slip:`,
      `  Invoice: ${receiptBundle.receipt.invoiceId}`,
      `  SHA-256 Digest: 0x${receiptBundle.commitmentDigest}`,
      `  Viewing Key (storageKey): ${vault.keyringJson.storageKey}`,
      `  Slip: ${receiptBundle.slip}`,
    ],
  );
}

async function runReceiptDecrypt(flags) {
  await ensureAnomaSdk();
  const slip = requireStringFlag(flags, 'slip')?.trim() || '';
  if (!slip) {
    throw new Error('Missing --slip <QSLIP-v1:...> argument');
  }

  let storageKey;
  const keyHex = requireStringFlag(flags, 'key');
  const seed = requireStringFlag(flags, 'seed');
  if (keyHex !== undefined) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(keyHex.trim())) {
      throw new Error('Flag --key must be a 0x-prefixed 32-byte (64-hex-char) viewing key');
    }
    storageKey = fromHex(keyHex.trim());
  } else if (seed !== undefined) {
    const salt = requireStringFlag(flags, 'salt') ?? 'quietslip-bnb-v1';
    const vault = await createDeterministicVault(seed, salt);
    storageKey = vault.keyring.storageKey;
  } else {
    const presetKey = requireStringFlag(flags, 'preset') ?? 'dao';
    const preset = await loadPayrollPreset(presetKey);
    storageKey = preset.treasuryVault.keyring.storageKey;
  }

  const verified = await decryptAuditReceipt(storageKey, slip);
  printOutput(verified, Boolean(flags.json), [
    `Verified QSLIP-v1 Audit Receipt:`,
    `  Invoice: ${verified.receipt.invoiceId} (${verified.receipt.issuerName})`,
    `  Token: ${verified.receipt.tokenSymbol} | Total: ${verified.receipt.totalAmount.toString()}`,
    `  SHA-256 Digest Match: ${verified.digestMatches}`,
    `  Outputs: ${verified.receipt.outputs.length}`,
  ]);
}

async function runAudit(flags) {
  const telemetry = await getArmWasmTelemetry();
  const presetKey = requireStringFlag(flags, 'preset') ?? 'dao';
  const preset = await loadPayrollPreset(presetKey);
  const plan = await planShieldedPayroll({
    inventoryNotes: preset.inventoryNotes,
    recipients: preset.recipients,
    tokenSymbol: preset.tokenSymbol,
    treasuryPayAddress: preset.treasuryPayAddress,
    unwrapWbnbToEvmReceiver: preset.unwrapReceiver,
  });
  const receipt = await createEncryptedAuditReceipt({
    storageKey: preset.treasuryVault.keyring.storageKey,
    payrollPlan: plan,
    invoiceId: preset.invoiceId,
    issuerName: preset.issuerName,
    memo: preset.memo,
  });
  const verified = await decryptAuditReceipt(
    preset.treasuryVault.keyring.storageKey,
    receipt.slip,
  );
  const sim = simulatePrivacyScenario(preset.id);

  const summary = {
    telemetry,
    preset: preset.id,
    treasuryPayAddress: preset.treasuryPayAddress,
    payAddressBytes: preset.treasuryVault.addressInspection.expectedByteLength,
    conservationValid: plan.conservationValid,
    selectedInputs: plan.selectedInputs.length,
    recipientOutputs: plan.recipientOutputs.length,
    receiptDigestMatches: verified.digestMatches,
    privacySimulation: sim.metrics,
  };

  printOutput(summary, Boolean(flags.json), [
    `QuietSlip End-to-End Privacy Audit (${preset.title})`,
    `  ARM WASM Initialized: ${telemetry.sdkInitialized} (probe=${telemetry.probeDigestHex})`,
    `  Treasury PayAddress: ${preset.treasuryPayAddress} (135B verified)`,
    `  UTXO Selection: ${plan.selectedInputs.length} inputs -> ${plan.recipientOutputs.length} outputs + ${plan.changeAmountFormatted} ${plan.token.symbol} change`,
    `  Audit Slip Round-Trip: ${verified.digestMatches ? 'VERIFIED' : 'FAILED'}`,
    `  BscScan Exposure Reduction: ${sim.metrics.publicExposureScore}/100 -> ${sim.metrics.anomaShieldedExposureScore}/100 (-${sim.metrics.riskReductionPercent}%)`,
  ]);
}

async function main() {
  const { command, args, flags } = parseCliArgs(process.argv.slice(2));
  switch (command) {
    case 'keygen':
      await runKeygen(flags);
      break;
    case 'decode':
      await runDecode(args, flags);
      break;
    case 'payroll':
      await runPayroll(flags);
      break;
    case 'receipt-encrypt':
      await runReceiptEncrypt(flags);
      break;
    case 'receipt-decrypt':
      await runReceiptDecrypt(flags);
      break;
    case 'audit':
      await runAudit(flags);
      break;
    case 'help':
    case '--help':
    case '-h':
      printHelp();
      break;
    default:
      printHelp();
      throw new Error(`Unknown command "${command}"`);
  }
}

main().catch((err) => {
  console.error(`QuietSlip CLI error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
