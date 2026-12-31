import { encodeAbiParameters, keccak256, stringToBytes, getAddress, isAddress } from 'viem';

export const AUDITOR_VIEW_KEY_DOMAIN = keccak256(stringToBytes('QUIETSLIP_AUDITOR_VIEW_KEY_V1'));
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_BYTES32 = `0x${'00'.repeat(32)}`;
const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const MAX_UINT256 = (1n << 256n) - 1n;

function assertBytes32(value, label, { allowZero = false } = {}) {
  if (typeof value !== 'string' || !BYTES32_RE.test(value)) {
    throw new Error(`Invalid ${label}: expected 0x-prefixed 32-byte hex string`);
  }
  if (!allowZero && value.toLowerCase() === ZERO_BYTES32) {
    throw new Error(`Invalid ${label}: zero bytes32 is not allowed`);
  }
  return value.toLowerCase();
}

function assertPositiveUint256(value, label) {
  let bn;
  if (typeof value === 'bigint') {
    bn = value;
  } else if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(`Invalid ${label}: expected non-negative safe integer or bigint`);
    }
    bn = BigInt(value);
  } else if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
    bn = BigInt(value.trim());
  } else {
    throw new Error(`Invalid ${label}: expected canonical integer or bigint`);
  }
  if (bn <= 0n || bn > MAX_UINT256) {
    throw new Error(`Invalid ${label}: must be in range 1..uint256.max`);
  }
  return bn;
}

export const PAYROLL_INTENT_EIP712_TYPES = Object.freeze({
  PayrollIntent: [
    { name: 'maker', type: 'address' },
    { name: 'token', type: 'address' },
    { name: 'totalAmount', type: 'uint256' },
    { name: 'maxFills', type: 'uint256' },
    { name: 'expiry', type: 'uint64' },
    { name: 'nonce', type: 'uint256' },
    { name: 'invoiceCommitment', type: 'bytes32' },
    { name: 'payrollRoot', type: 'bytes32' },
    { name: 'auditorViewKeyHash', type: 'bytes32' },
    { name: 'labelRef', type: 'bytes32' },
  ],
});

/**
 * Computes the domain-separated auditor view-key commitment matching
 * `QuietSlipIntentEscrow.computeAuditorViewKeyHash(invoiceCommitment, viewKeyDigest)`.
 */
export function computeAuditorViewKeyHash(invoiceCommitment, viewKeyDigest) {
  const safeInv = assertBytes32(invoiceCommitment, 'invoiceCommitment');
  const safeKey = assertBytes32(viewKeyDigest, 'viewKeyDigest');
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }],
      [AUDITOR_VIEW_KEY_DOMAIN, safeInv, safeKey],
    ),
  );
}

/**
 * Computes the double-hashed Merkle leaf matching
 * `QuietSlipIntentEscrow.computeFillLeaf(...)`.
 */
export function computeFillLeaf({
  invoiceCommitment,
  labelRef,
  receiver,
  fillAmount,
  nullifier,
  resourceCommitment,
}) {
  const safeInv = assertBytes32(invoiceCommitment, 'invoiceCommitment');
  const safeLabel = assertBytes32(labelRef, 'labelRef');
  if (typeof receiver !== 'string' || !isAddress(receiver)) {
    throw new Error('Invalid receiver: expected valid EVM address');
  }
  const normalizedReceiver = getAddress(receiver);
  if (normalizedReceiver === ZERO_ADDRESS) {
    throw new Error('Invalid receiver: zero address is not allowed');
  }
  const safeAmount = assertPositiveUint256(fillAmount, 'fillAmount');
  const safeNullifier = assertBytes32(nullifier, 'nullifier');
  const safeCommitment = assertBytes32(resourceCommitment, 'resourceCommitment');

  const inner = keccak256(
    encodeAbiParameters(
      [
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'address' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
      ],
      [
        safeInv,
        safeLabel,
        normalizedReceiver,
        safeAmount,
        safeNullifier,
        safeCommitment,
      ],
    ),
  );
  return keccak256(inner);
}

function hashPairSorted(a, b) {
  return BigInt(a) <= BigInt(b)
    ? keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }], [a, b]))
    : keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }], [b, a]));
}

/**
 * Builds an OpenZeppelin `MerkleProof.verify`-compatible sorted-pair Merkle tree
 * over `bytes32` leaves (zero plaintext invoice line items stored in root or proofs).
 */
export function buildSortedMerkleTree(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error('At least one leaf is required to build payrollRoot');
  }
  const normalizedLeaves = leaves.map((leaf, i) =>
    assertBytes32(leaf, `leaf[${i}]`, { allowZero: true }),
  );
  const layers = [normalizedLeaves];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) {
        next.push(hashPairSorted(prev[i], prev[i + 1]));
      } else {
        next.push(prev[i]);
      }
    }
    layers.push(next);
  }
  const root = layers[layers.length - 1][0];
  return {
    root,
    getProof(index) {
      if (!Number.isInteger(index) || index < 0 || index >= normalizedLeaves.length) {
        throw new Error(`Leaf index out of range: ${String(index)}`);
      }
      const proof = [];
      let idx = index;
      for (let level = 0; level < layers.length - 1; level++) {
        const layer = layers[level];
        const sibling = idx % 2 === 0 ? idx + 1 : idx - 1;
        if (sibling < layer.length) {
          proof.push(layer[sibling]);
        }
        idx = Math.floor(idx / 2);
      }
      return proof;
    },
  };
}
