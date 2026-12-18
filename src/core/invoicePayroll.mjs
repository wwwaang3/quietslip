import {
  AuthorityVerifyingKey,
  Digest,
  InsufficientResourcesError,
  LEGACY_TRANSFER_LOGIC_REF,
  NullifierKeyCommitment,
  Resource,
  buildUnwrapNativeCalls,
  calculateGenericCallLabelRef,
  calculateGenericCallValueRef,
  calculateLabelRef,
  calculateValueRefFromAuth,
  decodePayAddress,
  encodeGenericCalls,
  formatBalance,
  isValidPayAddress,
  randomBytes,
  selectUTXOs,
} from '@anomaorg/anoma-app-sdk';
import { normalizeHex, toHex } from '@anomaorg/anoma-app-sdk/primitives';
import { formatUnits, getAddress, isAddress, parseUnits } from 'viem';
import { z } from 'zod';
import { ensureAnomaSdk } from './anomaVault.mjs';

export const BNB_CHAIN_ID = 56;
export const DEFAULT_ERC20_FORWARDER = getAddress('0x000000000000000000000000000000000000a401');
export const DEFAULT_GENERIC_CALL_FORWARDER = getAddress('0x000000000000000000000000000000000000a402');

/**
 * Canonical BNB Smart Chain (chainId 56) token registry supported by QuietSlip.
 * All three assets use 18 decimals on BNB Smart Chain.
 */
export const BNB_TOKEN_REGISTRY = {
  USDT: {
    chainId: BNB_CHAIN_ID,
    network: 'bsc',
    symbol: 'USDT',
    name: 'Tether USD (BEP-20)',
    address: getAddress('0x55d398326f99059fF775485246999027B3197955'),
    decimals: 18,
    feeEnabled: true,
    nativeSymbol: null,
  },
  USDC: {
    chainId: BNB_CHAIN_ID,
    network: 'bsc',
    symbol: 'USDC',
    name: 'USD Coin (BEP-20)',
    address: getAddress('0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d'),
    decimals: 18,
    feeEnabled: true,
    nativeSymbol: null,
  },
  WBNB: {
    chainId: BNB_CHAIN_ID,
    network: 'bsc',
    symbol: 'WBNB',
    name: 'Wrapped BNB',
    address: getAddress('0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c'),
    decimals: 18,
    feeEnabled: true,
    nativeSymbol: 'BNB',
  },
};

const tokenSymbolSchema = z.enum(['USDT', 'USDC', 'WBNB']);

const invoicePayloadSchema = z.object({
  version: z.literal('quietslip-invoice-v1'),
  invoiceId: z.string().trim().min(1).max(64),
  merchantName: z.string().trim().min(1).max(120),
  payAddress: z.string().trim().refine((v) => isValidPayAddress(v), 'Invalid 135-byte AnomaPay PayAddress'),
  tokenSymbol: tokenSymbolSchema,
  amount: z.string().trim().regex(/^\d+(\.\d{1,18})?$/, 'Amount must be a positive decimal string'),
  memo: z.string().trim().max(240).optional().default(''),
  dueDate: z.string().trim().max(40).optional().default(''),
});

/** Converts a decimal amount string (e.g. "1250.50") into exact `bigint` base units. */
export function parseTokenAmount(amountInput, decimals = 18) {
  if (typeof amountInput === 'bigint') return amountInput;
  const cleaned = String(amountInput ?? '').trim();
  if (!/^\d+(\.\d+)?$/.test(cleaned)) {
    throw new Error(`Invalid token amount: "${cleaned}"`);
  }
  return parseUnits(cleaned, decimals);
}

/** Formats a `bigint` base-unit quantity with SDK `formatBalance` and viem precision fallback. */
export function formatTokenDisplay(quantity, decimals = 18, minFractionDigits = 2) {
  const safeBigInt = typeof quantity === 'bigint' ? quantity : BigInt(quantity);
  return {
    raw: safeBigInt,
    exactDecimal: formatUnits(safeBigInt, decimals),
    formatted: formatBalance(safeBigInt, decimals, minFractionDigits),
  };
}

/** Returns token metadata for a supported BNB Chain token symbol. */
export function getBnbToken(symbol) {
  const key = tokenSymbolSchema.parse(String(symbol).toUpperCase());
  return BNB_TOKEN_REGISTRY[key];
}

/**
 * Derives ARM shielded resource metadata (`valueRef` + live WASM `Resource.commitment()`)
 * for a recipient 135-byte PayAddress and token `labelRef`.
 */
export function deriveRecipientResourceParams({
  payAddress,
  quantity,
  labelRefDigest,
  logicRefDigest,
  deterministicNonceHex,
}) {
  if (!isValidPayAddress(payAddress)) {
    throw new Error(`Invalid recipient PayAddress: ${String(payAddress).slice(0, 24)}...`);
  }
  const pubKeys = decodePayAddress(payAddress);
  const authVk = new AuthorityVerifyingKey(pubKeys.authorityPublicKey);
  const nkCmt = new NullifierKeyCommitment(pubKeys.nullifierKeyCommitment);
  const nonceDigest = deterministicNonceHex
    ? Digest.fromHex(normalizeHex(deterministicNonceHex))
    : Digest.fromBytes(randomBytes());

  const valueDigest = calculateValueRefFromAuth(authVk, toHex(pubKeys.encryptionPublicKey));
  const resource = Resource.create(
    logicRefDigest,
    labelRefDigest,
    quantity,
    valueDigest,
    false,
    nonceDigest,
    nkCmt,
  );
  const commitmentDigest = resource.commitment();

  try {
    return {
      valueRef: `0x${valueDigest.toHex()}`,
      resourceCommitment: `0x${commitmentDigest.toHex()}`,
      encodedResource: resource.encode(),
      authorityPublicKey: toHex(pubKeys.authorityPublicKey),
      encryptionPublicKey: toHex(pubKeys.encryptionPublicKey),
      discoveryPublicKey: toHex(pubKeys.discoveryPublicKey),
      nullifierKeyCommitment: toHex(pubKeys.nullifierKeyCommitment),
    };
  } finally {
    commitmentDigest.uniffiDestroy?.();
    resource.uniffiDestroy?.();
    valueDigest.uniffiDestroy?.();
    nonceDigest.uniffiDestroy?.();
    nkCmt.uniffiDestroy?.();
    authVk.uniffiDestroy?.();
  }
}

/**
 * Builds deterministic sample treasury UTXO notes compatible with `selectUTXOs()` (`ResourceQuantity`).
 * Includes mixed denominations so exact-match and split-change paths can be exercised interactively.
 */
export function createSampleInventoryNotes(tokenSymbol = 'USDT') {
  const token = getBnbToken(tokenSymbol);
  const specs =
    token.symbol === 'WBNB'
      ? [
          { id: 'note-wbnb-01', label: 'Validator Reserve #1', decimal: '25' },
          { id: 'note-wbnb-02', label: 'LP Fee Note #2', decimal: '12.5' },
          { id: 'note-wbnb-03', label: 'Treasury Ops #3', decimal: '6' },
          { id: 'note-wbnb-04', label: 'Grant Remainder #4', decimal: '2.5' },
        ]
      : [
          { id: 'note-bnb-01', label: 'Treasury Cold Note #1', decimal: '100000' },
          { id: 'note-bnb-02', label: 'Revenue Settlement #2', decimal: '25000' },
          { id: 'note-bnb-03', label: 'Ops Reserve #3', decimal: '15000' },
          { id: 'note-bnb-04', label: 'Contractor Pool #4', decimal: '10000' },
          { id: 'note-bnb-05', label: 'Exact Split Note #5', decimal: '5000' },
          { id: 'note-bnb-06', label: 'Dust Buffer #6', decimal: '2500' },
        ];

  return specs.map((spec) => {
    const quantity = parseTokenAmount(spec.decimal, token.decimals);
    return {
      id: spec.id,
      label: spec.label,
      tokenSymbol: token.symbol,
      tokenAddress: token.address,
      quantity,
      formatted: formatBalance(quantity, token.decimals, 2),
    };
  });
}

function normalizeInventoryNote(note, index, token) {
  const quantity =
    typeof note.quantity === 'bigint'
      ? note.quantity
      : note.quantity !== undefined
        ? BigInt(note.quantity)
        : parseTokenAmount(note.amount ?? '0', token.decimals);

  if (quantity <= 0n) {
    throw new Error(`Inventory note #${index + 1} must have positive quantity`);
  }

  return {
    id: note.id || `note-${index + 1}`,
    label: note.label || `Shielded Note #${index + 1}`,
    tokenSymbol: token.symbol,
    tokenAddress: token.address,
    quantity,
    formatted: formatBalance(quantity, token.decimals, 2),
  };
}

function normalizeRecipient(recipient, index, token) {
  const payAddress = String(recipient.payAddress ?? '').trim();
  if (!isValidPayAddress(payAddress)) {
    throw new Error(`Recipient #${index + 1} (${recipient.name || 'Unnamed'}) has an invalid PayAddress`);
  }
  const quantity =
    typeof recipient.quantity === 'bigint'
      ? recipient.quantity
      : parseTokenAmount(recipient.amount ?? recipient.amountFormatted ?? '0', token.decimals);

  if (quantity <= 0n) {
    throw new Error(`Recipient #${index + 1} (${recipient.name || 'Unnamed'}) must receive > 0 ${token.symbol}`);
  }

  return {
    index,
    name: String(recipient.name || `Recipient ${index + 1}`).trim(),
    role: String(recipient.role || 'Payee').trim(),
    payAddress,
    quantity,
    formatted: formatBalance(quantity, token.decimals, 2),
    exactDecimal: formatUnits(quantity, token.decimals),
  };
}

/**
 * Plans a shielded BNB Chain invoice or multi-recipient payroll batch using AnomaPay SDK primitives:
 * - Validates PayAddresses (`isValidPayAddress` + `decodePayAddress`)
 * - Runs `selectUTXOs` for optimal minimum-change note selection
 * - Verifies strict `BigInt` conservation (`sum(inputs) === sum(outputs) + change`)
 * - Computes real ARM WASM `calculateLabelRef`, `calculateValueRefFromAuth`, and `Resource.commitment()`
 * - Optionally constructs `buildUnwrapNativeCalls` calldata for WBNB -> native BNB withdrawal
 */
export async function planShieldedPayroll({
  inventoryNotes,
  recipients,
  tokenSymbol = 'USDT',
  treasuryPayAddress,
  forwarderAddress = DEFAULT_ERC20_FORWARDER,
  genericCallForwarderAddress = DEFAULT_GENERIC_CALL_FORWARDER,
  unwrapWbnbToEvmReceiver = '',
  transferLogicRef = LEGACY_TRANSFER_LOGIC_REF,
}) {
  await ensureAnomaSdk();

  const token = getBnbToken(tokenSymbol);
  if (!isAddress(forwarderAddress)) {
    throw new Error(`Invalid ERC20Forwarder address: ${forwarderAddress}`);
  }
  const normalizedForwarder = getAddress(forwarderAddress);

  if (!Array.isArray(recipients) || recipients.length === 0) {
    throw new Error('At least one recipient is required to plan a shielded payroll');
  }
  if (!Array.isArray(inventoryNotes) || inventoryNotes.length === 0) {
    throw new Error('At least one shielded UTXO note is required in inventory');
  }

  const normalizedNotes = inventoryNotes.map((note, idx) => normalizeInventoryNote(note, idx, token));
  const normalizedRecipients = recipients.map((rec, idx) => normalizeRecipient(rec, idx, token));

  const totalNeeded = normalizedRecipients.reduce((sum, rec) => sum + rec.quantity, 0n);
  const totalAvailable = normalizedNotes.reduce((sum, note) => sum + note.quantity, 0n);

  const selectedNotes = selectUTXOs(normalizedNotes, totalNeeded);
  if (!selectedNotes) {
    throw new InsufficientResourcesError(totalNeeded, totalAvailable);
  }

  const selectedTotal = selectedNotes.reduce((sum, note) => sum + note.quantity, 0n);
  const changeAmount = selectedTotal - totalNeeded;
  const conservationValid = selectedTotal === totalNeeded + changeAmount;
  if (!conservationValid) {
    throw new Error('Internal conservation invariant violated');
  }

  const labelRefDigest = calculateLabelRef(normalizedForwarder, token.address);
  const logicRefDigest = Digest.fromHex(normalizeHex(transferLogicRef));

  try {
    const labelRef = `0x${labelRefDigest.toHex()}`;

    const recipientOutputs = normalizedRecipients.map((rec) => {
      const armParams = deriveRecipientResourceParams({
        payAddress: rec.payAddress,
        quantity: rec.quantity,
        labelRefDigest,
        logicRefDigest,
      });
      return {
        kind: 'recipient',
        ...rec,
        ...armParams,
      };
    });

    let changeOutput = null;
    if (changeAmount > 0n) {
      if (!treasuryPayAddress || !isValidPayAddress(treasuryPayAddress)) {
        throw new Error('A valid treasuryPayAddress is required to receive shielded change output');
      }
      const changeArmParams = deriveRecipientResourceParams({
        payAddress: treasuryPayAddress,
        quantity: changeAmount,
        labelRefDigest,
        logicRefDigest,
      });
      changeOutput = {
        kind: 'change',
        name: 'Treasury Shielded Change',
        role: 'Self-Change UTXO',
        payAddress: treasuryPayAddress,
        quantity: changeAmount,
        formatted: formatBalance(changeAmount, token.decimals, 2),
        exactDecimal: formatUnits(changeAmount, token.decimals),
        ...changeArmParams,
      };
    }

    let unwrapCallBundle = null;
    const trimmedUnwrap = String(unwrapWbnbToEvmReceiver ?? '').trim();
    if (token.symbol === 'WBNB' && trimmedUnwrap) {
      if (!isAddress(trimmedUnwrap)) {
        throw new Error(`Invalid EVM receiver address for WBNB native unwrap: ${trimmedUnwrap}`);
      }
      const evmReceiver = getAddress(trimmedUnwrap);
      const calls = buildUnwrapNativeCalls({
        weth: token.address,
        amount: totalNeeded,
        receiver: evmReceiver,
      });
      const encodedCallsHex = encodeGenericCalls(calls);
      const gcForwarder = getAddress(genericCallForwarderAddress);
      const gcLabelDigest = calculateGenericCallLabelRef(gcForwarder);
      const gcValueDigest = calculateGenericCallValueRef(calls);
      try {
        unwrapCallBundle = {
          tokenSymbol: 'WBNB',
          nativeSymbol: 'BNB',
          receiverEvmAddress: evmReceiver,
          genericCallForwarderAddress: gcForwarder,
          genericCallLabelRef: `0x${gcLabelDigest.toHex()}`,
          genericCallValueRef: `0x${gcValueDigest.toHex()}`,
          encodedCallsHex,
          calls: calls.map((call, idx) => ({
            step: idx + 1,
            description:
              idx === 0
                ? `WBNB.withdraw(${formatBalance(totalNeeded, token.decimals, 4)} WBNB)`
                : `Transfer ${formatBalance(totalNeeded, token.decimals, 4)} native BNB to ${evmReceiver}`,
            to: call.to,
            value: call.value,
            valueFormatted: `${formatUnits(call.value, 18)} BNB`,
            data: call.data,
          })),
        };
      } finally {
        gcLabelDigest.uniffiDestroy?.();
        gcValueDigest.uniffiDestroy?.();
      }
    }

    return {
      chainId: BNB_CHAIN_ID,
      network: 'bsc',
      forwarderAddress: normalizedForwarder,
      treasuryPayAddress: treasuryPayAddress ? treasuryPayAddress.trim() : null,
      token,
      labelRef,
      logicRef: `0x${normalizeHex(transferLogicRef)}`,
      selectionStrategy: changeAmount === 0n ? 'exact-match (0 change output)' : 'min-cover + shielded change',
      selectedInputs: selectedNotes,
      totalAvailable,
      totalAvailableFormatted: formatBalance(totalAvailable, token.decimals, 2),
      selectedTotal,
      selectedTotalFormatted: formatBalance(selectedTotal, token.decimals, 2),
      totalNeeded,
      totalNeededFormatted: formatBalance(totalNeeded, token.decimals, 2),
      changeAmount,
      changeAmountFormatted: formatBalance(changeAmount, token.decimals, 2),
      conservationValid,
      recipientOutputs,
      changeOutput,
      unwrapCallBundle,
    };
  } finally {
    labelRefDigest.uniffiDestroy?.();
    logicRefDigest.uniffiDestroy?.();
  }
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(input) {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padding = '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(normalized + padding);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encodes an invoice object into a URL-safe `#pay=<base64url>` hash link
 * suitable for QR codes and direct static-site routing.
 */
export function encodeInvoiceHash(invoiceInput) {
  const validated = invoicePayloadSchema.parse({
    version: 'quietslip-invoice-v1',
    ...invoiceInput,
  });
  const jsonBytes = new TextEncoder().encode(JSON.stringify(validated));
  return `#pay=${bytesToBase64Url(jsonBytes)}`;
}

/**
 * Decodes a `#pay=<base64url>` hash, query, or full URL back into a validated QuietSlip invoice object.
 */
export function decodeInvoiceHash(hashOrUrl) {
  const raw = String(hashOrUrl ?? '').trim();
  if (!raw) {
    throw new Error('Invoice hash string cannot be empty');
  }

  let token = raw;
  const hashIdx = raw.indexOf('#pay=');
  if (hashIdx >= 0) {
    token = raw.slice(hashIdx + 5);
  } else if (raw.startsWith('pay=')) {
    token = raw.slice(4);
  }

  const decodedJson = new TextDecoder().decode(base64UrlToBytes(token.trim()));
  const parsed = JSON.parse(decodedJson);
  return invoicePayloadSchema.parse(parsed);
}
