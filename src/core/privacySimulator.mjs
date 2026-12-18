import { z } from 'zod';

/**
 * Interactive BscScan Leakage Simulator comparing Public BNB Chain ERC-20 transfers
 * against AnomaPay Shielded Pool + 135-byte PayAddresses across 3 canonical workflows.
 */
export const PRIVACY_SCENARIOS = {
  dao: {
    id: 'dao',
    title: 'DAO Contractor Payroll (8 recipients)',
    badge: 'Monthly Treasury Ops',
    tokenSymbol: 'USDT',
    nominalVolume: '42,500.00 USDT',
    recipientCount: 8,
    summary:
      'A BNB Chain DAO treasury pays 8 full-time protocol engineers, security auditors, and designers on the 1st of every month in BEP-20 USDT.',
    publicBscScanArtifacts: [
      {
        field: 'ERC-20 Transfer(from, to, value)',
        exposedValue: '0x71C...9A4 -> 8 fixed 0x contractor wallets ($3,200 to $8,500 each)',
        risk: 'High: Links every contributor wallet directly to the DAO multisig and exposes individual compensation.',
      },
      {
        field: 'Treasury Balance & Runway',
        exposedValue: 'Exact multisig BEP-20 balances publicly queryable via BscScan tokenholdings',
        risk: 'High: Competitors and adversaries see total cash runway and upcoming payroll timing.',
      },
      {
        field: 'Temporal Graph Clustering',
        exposedValue: 'Recurring 30-day cadence clusters 8 recipients into one entity graph',
        risk: 'High: Chainalysis/Arkham-style heuristics deanonymize off-ramps when any contractor uses a CEX.',
      },
      {
        field: 'Tax & Audit Compliance',
        exposedValue: 'All-or-nothing public ledger (even unrelated third parties read salaries)',
        risk: 'Medium: Forces sensitive compensation data onto a permanent public ledger.',
      },
    ],
    anomaPayArtifacts: [
      {
        field: 'Shielded PayAddress Routing',
        exposedValue: '8 distinct 135-byte Base58 PayAddresses (no reusable 0x address on BscScan)',
        protection: 'Eliminates counterparty address reuse and wallet clustering on public explorers.',
      },
      {
        field: 'ARM Resource Commitments & Nullifiers',
        exposedValue: 'Opaque 32-byte commitment digests + unlinkable nullifiers per spent UTXO',
        protection: 'Hides sender-to-recipient flow, individual pay rates, and remaining treasury change.',
      },
      {
        field: 'Encrypted Resource Payloads',
        exposedValue: 'Encrypted to recipient discovery & encryption public keys',
        protection: 'Only the designated recipient decrypts their note quantity and token reference.',
      },
      {
        field: 'QSLIP-v1 Selective Disclosure',
        exposedValue: 'AES-GCM encrypted audit slip shared solely with DAO CPA / auditor',
        protection: 'Satisfies bookkeeping & compliance without leaking salaries to the public mempool.',
      },
    ],
    dimensions: [
      {
        key: 'treasuryBalanceVisibility',
        label: 'Treasury Balance Visibility',
        publicLeakageScore: 96,
        shieldedLeakageScore: 6,
        explanation:
          'Public BEP-20 balances sit directly on the treasury 0x address; AnomaPay stores value in shielded UTXO notes whose commitments reveal zero balance.',
      },
      {
        key: 'counterpartyGraphLinkability',
        label: 'Counterparty Graph Linkability',
        publicLeakageScore: 94,
        shieldedLeakageScore: 8,
        explanation:
          '8 recurring ERC-20 transfers create an unmistakable star graph on BscScan; shielded ARM actions expose only anonymous nullifiers and output commitments.',
      },
      {
        key: 'amountFingerprinting',
        label: 'Amount & Payroll Fingerprinting',
        publicLeakageScore: 92,
        shieldedLeakageScore: 10,
        explanation:
          'Exact monthly amounts ($5,400 / $8,500) fingerprint roles and salaries; AnomaPay splits & change notes stay inside private resource payloads.',
      },
      {
        key: 'privateAuditability',
        label: 'Private Auditability Control',
        publicLeakageScore: 88,
        shieldedLeakageScore: 5,
        explanation:
          'Public ERC-20 leaks payroll to everyone; QuietSlip issues viewing-key AES-GCM receipts (QSLIP-v1) restricted strictly to authorized auditors.',
      },
    ],
  },

  otc: {
    id: 'otc',
    title: 'OTC Supplier Invoice (BEP-20 USDT)',
    badge: 'B2B Settlement',
    tokenSymbol: 'USDT',
    nominalVolume: '125,000.00 USDT',
    recipientCount: 1,
    summary:
      'An ecosystem protocol settles a $125,000 BEP-20 USDT hardware & market-making invoice with an institutional supplier without broadcasting vendor identity or treasury liquidity.',
    publicBscScanArtifacts: [
      {
        field: 'Large Single BEP-20 Transfer',
        exposedValue: '125,000 USDT Transfer event from Treasury to Supplier 0x99F...21E',
        risk: 'High: Alerts MEV observers, competitors, and vendor customers to commercial pricing.',
      },
      {
        field: 'Treasury Change Trail',
        exposedValue: 'Post-payment remaining treasury balance exposed immediately after tx confirmation',
        risk: 'High: Reveals available liquidity for negotiations or protocol operations.',
      },
      {
        field: 'Supplier Bank/CEX Mapping',
        exposedValue: 'Supplier wallet history reveals every other client paying the same vendor',
        risk: 'High: Leaks B2B commercial relationships across the supplier’s entire customer base.',
      },
      {
        field: 'Invoice Memo & PO Binding',
        exposedValue: 'Calldata / external off-chain PDF cannot selectively authenticate without revealing addresses',
        risk: 'Medium: Hard to verify settlement privately for external accounting.',
      },
    ],
    anomaPayArtifacts: [
      {
        field: 'Single-Action UTXO Consumption',
        exposedValue: 'Optimal UTXO note selection (or split + shielded change back to treasury PayAddress)',
        protection: 'Observers see shielded state transitions rather than a $125k ERC-20 whale transfer.',
      },
      {
        field: 'ValueRef & LabelRef Binding',
        exposedValue: 'ARM digest binding token contract + forwarder + supplier authority/encryption keys',
        protection: 'Cryptographically enforces exact asset & ownership inside the ZK action without plaintext.',
      },
      {
        field: 'Confidential Invoice Link (#pay=...)',
        exposedValue: 'Self-contained URL hash carrying supplier PayAddress & invoice metadata off-chain',
        protection: 'No supplier EOA address ever appears in an on-chain Transfer event.',
      },
      {
        field: 'SHA-256 Bound Audit Receipt',
        exposedValue: 'Encrypted QSLIP-v1 receipt binds invoiceId, PayAddress, and UTXO commitments',
        protection: 'Both buyer CFO and supplier auditor verify exact $125,000 settlement privately.',
      },
    ],
    dimensions: [
      {
        key: 'treasuryBalanceVisibility',
        label: 'Treasury Balance Visibility',
        publicLeakageScore: 95,
        shieldedLeakageScore: 5,
        explanation:
          'Paying $125k from a public wallet reveals remaining reserves immediately; shielded change outputs return invisibly to the treasury’s PayAddress.',
      },
      {
        key: 'counterpartyGraphLinkability',
        label: 'Counterparty Graph Linkability',
        publicLeakageScore: 91,
        shieldedLeakageScore: 7,
        explanation:
          'One B2B payment links buyer and supplier permanently on BscScan; PayAddresses decouple discovery and encryption keys from any EOA trail.',
      },
      {
        key: 'amountFingerprinting',
        label: 'Amount & Payroll Fingerprinting',
        publicLeakageScore: 97,
        shieldedLeakageScore: 9,
        explanation:
          'Round institutional amounts ($125,000.00) are trivial to match against off-chain deals; ARM value commitments conceal transferred amounts.',
      },
      {
        key: 'privateAuditability',
        label: 'Private Auditability Control',
        publicLeakageScore: 84,
        shieldedLeakageScore: 4,
        explanation:
          'Public tx hashes force commercial counterparties to expose wallet graphs; QSLIP-v1 proves invoice settlement under viewing-key encryption.',
      },
    ],
  },

  creator: {
    id: 'creator',
    title: 'Creator & Grant Revenue Split (4 recipients)',
    badge: 'Royalty & Native BNB Unwrap',
    tokenSymbol: 'WBNB',
    nominalVolume: '18.50 WBNB',
    recipientCount: 4,
    summary:
      'A hackathon team distributes an 18.5 WBNB prize & protocol revenue pool across 4 co-creators, including optional GenericCallForwarder WBNB->BNB native unwrapping.',
    publicBscScanArtifacts: [
      {
        field: 'Multi-Send Split Percentages',
        exposedValue: 'Public split ratios (40% / 25% / 20% / 15%) visible in batch contract logs',
        risk: 'High: Exposes internal co-founder/team equity and grant-sharing agreements.',
      },
      {
        field: 'Creator Identity Correlation',
        exposedValue: 'Direct EOA payouts link ENS/BscScan profiles across collaborators',
        risk: 'High: Ties pseudonymous contributors together permanently on-chain.',
      },
      {
        field: 'Unwrap Timing Correlation',
        exposedValue: 'Immediate WBNB.withdraw() calls from known creator addresses pinpoint cashouts',
        risk: 'Medium: Exposes liquidity exit behavior on public explorers.',
      },
      {
        field: 'Grant Reporting Overhead',
        exposedValue: 'Sponsor auditing requires exposing every personal wallet',
        risk: 'Medium: Forces contributors to reveal personal savings wallets for grant verification.',
      },
    ],
    anomaPayArtifacts: [
      {
        field: 'Multi-Recipient Shielded Outputs',
        exposedValue: '4 PayAddress transfer resources + shielded remainder note in 1 ARM action',
        protection: 'Split ratios (40/25/20/15) remain hidden inside private resource notes.',
      },
      {
        field: 'GenericCallForwarder Unwrap',
        exposedValue: 'buildUnwrapNativeCalls() executes weth.withdraw(amount) + native BNB forward via forwarder',
        protection: 'Creators who want native BNB gas do not expose the upstream shielded pool note graph.',
      },
      {
        field: 'Distinct Per-Recipient PayAddresses',
        exposedValue: 'Each 135-byte PayAddress carries isolated authority, discovery, encryption & cnk keys',
        protection: 'No shared public wallet graph connects the 4 co-creators.',
      },
      {
        field: 'Grant Sponsor Audit Slip',
        exposedValue: 'QSLIP-v1 slip proves 18.50 WBNB allocation to grant auditors via shared storageKey',
        protection: 'Demonstrates full grant distribution accountability without doxxing creator balances.',
      },
    ],
    dimensions: [
      {
        key: 'treasuryBalanceVisibility',
        label: 'Treasury Balance Visibility',
        publicLeakageScore: 90,
        shieldedLeakageScore: 7,
        explanation:
          'Shared multisig pots expose all remaining team funds publicly; shielded notes conceal undistributed creator reserves.',
      },
      {
        key: 'counterpartyGraphLinkability',
        label: 'Counterparty Graph Linkability',
        publicLeakageScore: 93,
        shieldedLeakageScore: 9,
        explanation:
          'Batch payouts cluster all 4 co-creators as linked addresses; shielded PayAddress outputs break public cluster graphs.',
      },
      {
        key: 'amountFingerprinting',
        label: 'Amount & Payroll Fingerprinting',
        publicLeakageScore: 95,
        shieldedLeakageScore: 11,
        explanation:
          'Exact 40/25/20/15 splits reveal team governance dynamics; shielded transfer commitments conceal split weights.',
      },
      {
        key: 'privateAuditability',
        label: 'Private Auditability Control',
        publicLeakageScore: 86,
        shieldedLeakageScore: 6,
        explanation:
          'Grant sponsors only need verifiable distribution proof, not public visibility into contributors’ personal wallets.',
      },
    ],
  },
};

const scenarioSchema = z.enum(['dao', 'otc', 'creator']);

/**
 * Computes quantified public-vs-shielded privacy exposure scores and returns
 * detailed BscScan vs AnomaPay comparison data for the chosen scenario.
 */
export function simulatePrivacyScenario(scenarioKey = 'dao') {
  const key = scenarioSchema.parse(scenarioKey);
  const scenario = PRIVACY_SCENARIOS[key];

  const count = scenario.dimensions.length;
  const publicAverageRisk = Math.round(
    scenario.dimensions.reduce((sum, d) => sum + d.publicLeakageScore, 0) / count,
  );
  const shieldedAverageRisk = Math.round(
    scenario.dimensions.reduce((sum, d) => sum + d.shieldedLeakageScore, 0) / count,
  );
  const riskReductionPercent = Math.round(
    ((publicAverageRisk - shieldedAverageRisk) / publicAverageRisk) * 100,
  );

  return {
    ...scenario,
    metrics: {
      publicExposureScore: publicAverageRisk,
      anomaShieldedExposureScore: shieldedAverageRisk,
      privacyGainPoints: publicAverageRisk - shieldedAverageRisk,
      riskReductionPercent,
    },
  };
}

/** Lists all scenario keys and summary metadata for UI/CLI selectors. */
export function listPrivacyScenarios() {
  return Object.values(PRIVACY_SCENARIOS).map((item) => ({
    id: item.id,
    title: item.title,
    badge: item.badge,
    tokenSymbol: item.tokenSymbol,
    nominalVolume: item.nominalVolume,
    recipientCount: item.recipientCount,
  }));
}
