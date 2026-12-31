import {
  PRFDomainMap,
  PAY_ADDRESS_BYTE_LENGTH,
  createUserKeyring,
  createUserKeyringFromIkm,
  decodePayAddress,
  encodePayAddress,
  fromUserKeyringJson,
  getPayAddressFromKeyring,
  getUserPublicKeysFromKeyring,
  hashBytes,
  initSdk,
  isValidPayAddress,
  toUserKeyringJson,
} from '@anomaorg/anoma-app-sdk';
import { toHex } from '@anomaorg/anoma-app-sdk/primitives';
import { z } from 'zod';

let sdkInitPromise = null;
let sdkInitialized = false;
let sdkInitDurationMs = null;

const keyPairJsonSchema = z.object({
  privateKey: z.string().regex(/^0x(?:[0-9a-fA-F]{2})+$/),
  publicKey: z.string().regex(/^0x(?:[0-9a-fA-F]{2})+$/),
});

const nullifierKeyPairJsonSchema = z.object({
  nk: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
  cnk: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
});

const userKeyringJsonSchema = z.object({
  authorityKeyPair: keyPairJsonSchema,
  discoveryKeyPair: keyPairJsonSchema,
  encryptionKeyPair: keyPairJsonSchema,
  nullifierKeyPair: nullifierKeyPairJsonSchema,
  storageKey: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
});

const MAX_PAY_ADDRESS_STRING_LEN = 512;

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let crc = i;
    for (let j = 0; j < 8; j++) {
      crc = (crc & 1) !== 0 ? (0xedb88320 ^ (crc >>> 1)) >>> 0 : crc >>> 1;
    }
    table[i] = crc >>> 0;
  }
  return table;
})();

/** Computes big-endian IEEE CRC32 bytes matching AnomaPay's PayAddress checksum. */
function computeCrc32Bytes(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, (crc ^ 0xffffffff) >>> 0);
  return out;
}

/**
 * Boots the underlying Rust-WASM `@anomaorg/arm-bindings` module once.
 * Concurrent callers share the same initialization promise.
 */
export async function ensureAnomaSdk() {
  if (sdkInitialized) return true;
  if (!sdkInitPromise) {
    const started = performance.now();
    sdkInitPromise = initSdk()
      .then(() => {
        sdkInitialized = true;
        sdkInitDurationMs = Math.max(1, Math.round(performance.now() - started));
        return true;
      })
      .catch((error) => {
        sdkInitPromise = null;
        throw error;
      });
  }
  return sdkInitPromise;
}

/** Returns whether `initSdk()` has completed in the current runtime. */
export function isSdkInitialized() {
  return sdkInitialized;
}

/** Returns live Rust-WASM binding status and a real `hashBytes` probe digest. */
export async function getArmWasmTelemetry() {
  await ensureAnomaSdk();
  const probeInput = new TextEncoder().encode('quietslip:arm-wasm:v2');
  const probeDigest = hashBytes(probeInput);
  try {
    return {
      sdkInitialized,
      initDurationMs: sdkInitDurationMs,
      sdkVersion: '2.0.1',
      armBindingsVersion: '2.0.0',
      payAddressByteLength: PAY_ADDRESS_BYTE_LENGTH,
      probeDigestHex: `0x${probeDigest.toHex()}`,
      prfDomains: Object.entries(PRFDomainMap).map(([role, domain]) => ({ role, domain })),
    };
  } finally {
    probeDigest.uniffiDestroy?.();
  }
}

function buildPrfHierarchy(keyring) {
  return [
    {
      role: 'Authority',
      domain: PRFDomainMap.Authority,
      purpose: 'Authorizes resource actions via secp256k1 action-tree signatures',
      publicBytes: keyring.authorityKeyPair.publicKey.length,
      publicHex: toHex(keyring.authorityKeyPair.publicKey),
      privateHex: toHex(keyring.authorityKeyPair.privateKey),
    },
    {
      role: 'Nullifier',
      domain: PRFDomainMap.Nullifier,
      purpose: 'Spending right (nk) & public commitment (cnk = SHA-256(nk)) preventing double-spends',
      publicBytes: keyring.nullifierKeyPair.cnk.length,
      publicHex: toHex(keyring.nullifierKeyPair.cnk),
      privateHex: toHex(keyring.nullifierKeyPair.nk),
    },
    {
      role: 'Encryption',
      domain: PRFDomainMap.Encryption,
      purpose: 'Decrypts shielded resource payloads directed to this recipient',
      publicBytes: keyring.encryptionKeyPair.publicKey.length,
      publicHex: toHex(keyring.encryptionKeyPair.publicKey),
      privateHex: toHex(keyring.encryptionKeyPair.privateKey),
    },
    {
      role: 'Discovery',
      domain: PRFDomainMap.Discovery,
      purpose: 'Allows shielded pool indexers to route encrypted notes without leaking identity',
      publicBytes: keyring.discoveryKeyPair.publicKey.length,
      publicHex: toHex(keyring.discoveryKeyPair.publicKey),
      privateHex: toHex(keyring.discoveryKeyPair.privateKey),
    },
    {
      role: 'Storage',
      domain: PRFDomainMap.Storage,
      purpose: '256-bit symmetric KEK for AES-GCM encrypted audit receipts & local notes',
      publicBytes: keyring.storageKey.length,
      publicHex: '(symmetric 256-bit viewing KEK)',
      privateHex: toHex(keyring.storageKey),
    },
  ];
}

function formatVaultBundle(keyring, derivationMode, metadata = {}) {
  const payAddress = getPayAddressFromKeyring(keyring);
  const publicKeys = getUserPublicKeysFromKeyring(keyring);
  const keyringJson = toUserKeyringJson(keyring);
  const restored = fromUserKeyringJson(keyringJson);
  const roundTripPayAddress = getPayAddressFromKeyring(restored);

  return {
    derivationMode,
    metadata,
    keyring,
    keyringJson,
    payAddress,
    publicKeys,
    roundTripVerified: roundTripPayAddress === payAddress,
    prfHierarchy: buildPrfHierarchy(keyring),
    addressInspection: inspectPayAddress(payAddress),
  };
}

/**
 * Derives a deterministic AnomaPay `UserKeyring` from human/passkey-style IKM
 * and a domain-separation salt using `createUserKeyringFromIkm`.
 */
export async function createDeterministicVault(ikmText, salt = 'quietslip-bnb-v1') {
  const parsed = z
    .object({
      ikmText: z.string().trim().min(1, 'Seed / IKM text must not be empty').max(4096, 'Seed / IKM text exceeds 4096 characters'),
      salt: z.string().trim().min(1, 'Derivation salt must not be empty').max(512, 'Derivation salt exceeds 512 characters'),
    })
    .parse({ ikmText, salt });

  await ensureAnomaSdk();
  const ikmBytes = new TextEncoder().encode(parsed.ikmText);
  const keyring = createUserKeyringFromIkm(ikmBytes, parsed.salt);
  return formatVaultBundle(keyring, 'deterministic-ikm', {
    salt: parsed.salt,
    ikmPreview: parsed.ikmText.length > 24 ? `${parsed.ikmText.slice(0, 24)}...` : parsed.ikmText,
  });
}

/** Creates a fresh CSPRNG-backed AnomaPay `UserKeyring`. */
export async function createRandomVault() {
  await ensureAnomaSdk();
  const keyring = createUserKeyring();
  return formatVaultBundle(keyring, 'random-csprng', {
    entropySource: 'CSPRNG (256-bit per keypair)',
  });
}

/** Restores a `UserKeyring` from serialized `UserKeyringJson` produced by `toUserKeyringJson`. */
export async function restoreVaultFromJson(keyringJson) {
  const validated = userKeyringJsonSchema.parse(keyringJson);
  await ensureAnomaSdk();
  const keyring = fromUserKeyringJson(validated);
  return formatVaultBundle(keyring, 'restored-json');
}

/**
 * Validates and decodes an AnomaPay 135-byte PayAddress (`encodePayAddress` / `decodePayAddress`),
 * returning all 4 constituent public keys as hex plus the exact byte-offset layout.
 */
export function inspectPayAddress(payAddress) {
  const trimmed = typeof payAddress === 'string' ? payAddress.trim() : '';
  if (!trimmed) {
    return {
      valid: false,
      payAddress: trimmed,
      expectedByteLength: PAY_ADDRESS_BYTE_LENGTH,
      error: 'PayAddress cannot be empty',
      byteMap: [],
    };
  }
  if (trimmed.length > MAX_PAY_ADDRESS_STRING_LEN) {
    return {
      valid: false,
      payAddress: trimmed.slice(0, 64),
      expectedByteLength: PAY_ADDRESS_BYTE_LENGTH,
      error: `PayAddress exceeds maximum expected length (${MAX_PAY_ADDRESS_STRING_LEN} chars)`,
      byteMap: [],
    };
  }

  if (!isValidPayAddress(trimmed)) {
    return {
      valid: false,
      payAddress: trimmed,
      expectedByteLength: PAY_ADDRESS_BYTE_LENGTH,
      error: 'Invalid Base58 encoding, raw byte length (!= 135), or CRC32 integrity checksum',
      byteMap: [],
    };
  }

  const decoded = decodePayAddress(trimmed);
  const rawKeyBytes = new Uint8Array([
    ...decoded.authorityPublicKey,
    ...decoded.discoveryPublicKey,
    ...decoded.encryptionPublicKey,
    ...decoded.nullifierKeyCommitment,
  ]);
  const crc32Bytes = computeCrc32Bytes(rawKeyBytes);
  const canonicalAddress = encodePayAddress(decoded);

  const keys = {
    authorityPublicKey: toHex(decoded.authorityPublicKey),
    discoveryPublicKey: toHex(decoded.discoveryPublicKey),
    encryptionPublicKey: toHex(decoded.encryptionPublicKey),
    nullifierKeyCommitment: toHex(decoded.nullifierKeyCommitment),
  };

  return {
    valid: true,
    payAddress: trimmed,
    canonicalMatch: canonicalAddress === trimmed,
    expectedByteLength: PAY_ADDRESS_BYTE_LENGTH,
    encodedLength: trimmed.length,
    crc32Hex: toHex(crc32Bytes),
    publicKeys: decoded,
    keys,
    byteMap: [
      {
        field: 'authorityPublicKey',
        label: 'Authority Public Key',
        domain: PRFDomainMap.Authority,
        offset: '0..32',
        bytes: decoded.authorityPublicKey.length,
        hex: keys.authorityPublicKey,
      },
      {
        field: 'discoveryPublicKey',
        label: 'Discovery Public Key',
        domain: PRFDomainMap.Discovery,
        offset: '33..65',
        bytes: decoded.discoveryPublicKey.length,
        hex: keys.discoveryPublicKey,
      },
      {
        field: 'encryptionPublicKey',
        label: 'Encryption Public Key',
        domain: PRFDomainMap.Encryption,
        offset: '66..98',
        bytes: decoded.encryptionPublicKey.length,
        hex: keys.encryptionPublicKey,
      },
      {
        field: 'nullifierKeyCommitment',
        label: 'Nullifier Key Commitment (cnk)',
        domain: PRFDomainMap.Nullifier,
        offset: '99..130',
        bytes: decoded.nullifierKeyCommitment.length,
        hex: keys.nullifierKeyCommitment,
      },
      {
        field: 'crc32Checksum',
        label: 'CRC32 Integrity Checksum',
        domain: 'IEEE_CRC32_BE',
        offset: '131..134',
        bytes: crc32Bytes.length,
        hex: toHex(crc32Bytes),
      },
    ],
  };
}

export { PRFDomainMap, PAY_ADDRESS_BYTE_LENGTH };
