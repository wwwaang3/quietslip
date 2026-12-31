import { aesDecrypt, aesEncrypt, decryptJson, encryptJson, isValidPayAddress } from '@anomaorg/anoma-app-sdk';
import { bigIntReplacer, buildBigIntReviver, toHex } from '@anomaorg/anoma-app-sdk/primitives';
import { z } from 'zod';

export const AUDIT_SLIP_PREFIX = 'QSLIP-v1:';
const AUDIT_BIGINT_KEYS = ['totalAmount', 'selectedTotal', 'changeAmount', 'quantity'];
const EVEN_HEX_RE = /^0x(?:[0-9a-fA-F]{2})+$/;
const MAX_ENCRYPTED_HEX_LENGTH = 1_048_576;

const createReceiptInputSchema = z.object({
  invoiceId: z.string().trim().min(1).max(64),
  issuerName: z.string().trim().min(1).max(120),
  memo: z.string().trim().max(280).optional().default(''),
  treasuryPayAddress: z
    .string()
    .trim()
    .min(1)
    .refine((v) => isValidPayAddress(v), 'treasuryPayAddress must be a valid 135-byte AnomaPay PayAddress'),
  timestamp: z.string().trim().optional(),
});

/**
 * Computes a deterministic SHA-256 commitment digest via Web Crypto binding
 * the compliance receipt payload to the treasury PayAddress and invoice ID.
 */
export async function computeReceiptCommitmentDigest(receiptCore) {
  if (!receiptCore || typeof receiptCore !== 'object' || Array.isArray(receiptCore)) {
    throw new Error('receiptCore must be a non-null object');
  }
  const canonicalPayload = JSON.stringify(receiptCore, bigIntReplacer);
  const encoded = new TextEncoder().encode(canonicalPayload);
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', encoded);
  return toHex(new Uint8Array(hashBuffer));
}

function assertStorageKey(storageKey) {
  if (!(storageKey instanceof Uint8Array) || storageKey.length !== 32) {
    throw new Error('Viewing/storage key must be a 32-byte Uint8Array');
  }
}

/**
 * Generates an encrypted Selective-Disclosure Audit Receipt (`QSLIP-v1:<aes-gcm-hex>`)
 * using the vault's `storageKey` via `@anomaorg/anoma-app-sdk` `encryptJson`.
 */
export async function createEncryptedAuditReceipt({
  storageKey,
  payrollPlan,
  invoiceId,
  issuerName,
  treasuryPayAddress,
  memo = '',
  timestamp,
}) {
  assertStorageKey(storageKey);
  if (
    !payrollPlan ||
    typeof payrollPlan !== 'object' ||
    !payrollPlan.token ||
    !Array.isArray(payrollPlan.selectedInputs) ||
    !Array.isArray(payrollPlan.recipientOutputs)
  ) {
    throw new Error('payrollPlan must be a valid planned payroll object');
  }
  const resolvedTreasury =
    treasuryPayAddress ||
    payrollPlan.treasuryPayAddress ||
    payrollPlan.changeOutput?.payAddress ||
    '';
  const meta = createReceiptInputSchema.parse({
    invoiceId,
    issuerName,
    memo,
    treasuryPayAddress: resolvedTreasury,
    timestamp,
  });

  const createdAt = meta.timestamp || new Date().toISOString();

  const receiptCore = {
    schema: 'quietslip-audit-v1',
    invoiceId: meta.invoiceId,
    issuerName: meta.issuerName,
    memo: meta.memo,
    createdAt,
    chainId: payrollPlan.chainId,
    network: payrollPlan.network,
    tokenSymbol: payrollPlan.token.symbol,
    tokenAddress: payrollPlan.token.address,
    forwarderAddress: payrollPlan.forwarderAddress,
    labelRef: payrollPlan.labelRef,
    treasuryPayAddress: meta.treasuryPayAddress,
    selectionStrategy: payrollPlan.selectionStrategy,
    totalAmount: payrollPlan.totalNeeded,
    selectedTotal: payrollPlan.selectedTotal,
    changeAmount: payrollPlan.changeAmount,
    inputs: payrollPlan.selectedInputs.map((note) => ({
      id: note.id,
      label: note.label,
      quantity: note.quantity,
      formatted: note.formatted,
    })),
    outputs: payrollPlan.recipientOutputs.map((out) => ({
      name: out.name,
      role: out.role,
      payAddress: out.payAddress,
      quantity: out.quantity,
      formatted: out.formatted,
      valueRef: out.valueRef,
      resourceCommitment: out.resourceCommitment,
    })),
    changeOutput: payrollPlan.changeOutput
      ? {
          payAddress: payrollPlan.changeOutput.payAddress,
          quantity: payrollPlan.changeOutput.quantity,
          formatted: payrollPlan.changeOutput.formatted,
          valueRef: payrollPlan.changeOutput.valueRef,
          resourceCommitment: payrollPlan.changeOutput.resourceCommitment,
        }
      : null,
  };

  const commitmentDigest = await computeReceiptCommitmentDigest(receiptCore);
  const fullReceipt = {
    ...receiptCore,
    commitmentDigest,
  };

  const encryptedHex = await encryptJson(storageKey, fullReceipt);
  const slip = `${AUDIT_SLIP_PREFIX}${encryptedHex}`;
  const encryptedMemoNote = meta.memo ? await aesEncrypt(storageKey, meta.memo) : null;

  return {
    slip,
    encryptedHex,
    encryptedMemoNote,
    commitmentDigest,
    receipt: fullReceipt,
  };
}

/**
 * Decrypts a `QSLIP-v1:...` audit slip using the authorized viewing/storage key
 * via `@anomaorg/anoma-app-sdk` `decryptJson` and verifies its SHA-256 commitment digest.
 * Rejects on viewing key mismatch or ciphertext tampering.
 */
export async function decryptAuditReceipt(storageKey, slipInput) {
  assertStorageKey(storageKey);
  const raw = String(slipInput ?? '').trim();
  const encryptedHex = raw.startsWith(AUDIT_SLIP_PREFIX)
    ? raw.slice(AUDIT_SLIP_PREFIX.length).trim()
    : raw;

  if (!EVEN_HEX_RE.test(encryptedHex)) {
    throw new Error('Malformed QSLIP-v1 payload: expected even-length 0x-prefixed hex ciphertext');
  }
  if (encryptedHex.length > MAX_ENCRYPTED_HEX_LENGTH) {
    throw new Error('Malformed QSLIP-v1 payload: ciphertext exceeds maximum allowed size');
  }

  let decrypted;
  try {
    decrypted = await decryptJson(
      storageKey,
      encryptedHex,
      buildBigIntReviver(AUDIT_BIGINT_KEYS),
    );
  } catch (err) {
    throw new Error(
      `Audit slip decryption failed (wrong viewing key or corrupted ciphertext): ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (
    !decrypted ||
    typeof decrypted !== 'object' ||
    Array.isArray(decrypted) ||
    decrypted.schema !== 'quietslip-audit-v1'
  ) {
    throw new Error('Audit slip payload schema verification failed');
  }

  const { commitmentDigest, ...receiptCore } = decrypted;
  if (typeof commitmentDigest !== 'string' || !/^(?:0x)?[0-9a-f]{64}$/.test(commitmentDigest)) {
    throw new Error('Audit slip commitment digest verification failed');
  }
  const expectedDigest = await computeReceiptCommitmentDigest(receiptCore);
  const digestMatches = commitmentDigest === expectedDigest;
  if (!digestMatches) {
    throw new Error('Audit slip commitment digest verification failed');
  }

  return {
    verified: true,
    digestMatches,
    commitmentDigest,
    receipt: decrypted,
  };
}

/** Encrypts and decrypts an auxiliary confidential memo line using SDK `aesEncrypt` / `aesDecrypt`. */
export async function sealConfidentialMemo(storageKey, memoText) {
  assertStorageKey(storageKey);
  return aesEncrypt(storageKey, String(memoText ?? ''));
}

/** Decrypts an auxiliary confidential memo sealed by `sealConfidentialMemo`. */
export async function openConfidentialMemo(storageKey, encryptedHex) {
  assertStorageKey(storageKey);
  if (typeof encryptedHex !== 'string' || !EVEN_HEX_RE.test(encryptedHex.trim())) {
    throw new Error('Malformed encrypted memo payload: expected even-length 0x-prefixed hex');
  }
  return aesDecrypt(storageKey, encryptedHex.trim());
}
