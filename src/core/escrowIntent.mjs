import { encodeAbiParameters, keccak256, stringToBytes, getAddress } from 'viem';

export const AUDITOR_VIEW_KEY_DOMAIN = keccak256(stringToBytes('QUIETSLIP_AUDITOR_VIEW_KEY_V1'));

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
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'bytes32' }],
      [AUDITOR_VIEW_KEY_DOMAIN, invoiceCommitment, viewKeyDigest],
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
        invoiceCommitment,
        labelRef,
        getAddress(receiver),
        BigInt(fillAmount),
        nullifier,
        resourceCommitment,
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
  const layers = [leaves.slice()];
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
      if (index < 0 || index >= leaves.length) {
        throw new Error(`Leaf index out of range: ${index}`);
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
