import { createDeterministicVault } from './anomaVault.mjs';
import { createSampleInventoryNotes } from './invoicePayroll.mjs';

const PRESET_DEFINITIONS = {
  dao: {
    id: 'dao',
    title: 'DAO Contractor Payroll (8 recipients)',
    invoiceId: 'INV-DAO-2026-12',
    issuerName: 'AnomaBNB Treasury Guild',
    memo: 'December 2026 contributor retainers — shielded BEP-20 USDT',
    tokenSymbol: 'USDT',
    treasurySeed: 'quietslip-bnb-treasury-dao',
    unwrapReceiver: '',
    recipients: [
      { name: 'Alice Lin', role: 'Core ZK Engineer', amount: '8500', seed: 'dao-alice-lin' },
      { name: 'Marcus Vega', role: 'Protocol Security', amount: '7200', seed: 'dao-marcus-vega' },
      { name: 'Priya Nair', role: 'Rust / WASM Lead', amount: '6800', seed: 'dao-priya-nair' },
      { name: 'Jonas Meyer', role: 'Smart Contract Dev', amount: '5400', seed: 'dao-jonas-meyer' },
      { name: 'Elena K.', role: 'Product & UX Design', amount: '4800', seed: 'dao-elena-k' },
      { name: 'Tariq Hassan', role: 'DevRel & Docs', amount: '3600', seed: 'dao-tariq-hassan' },
      { name: 'Mei Chen', role: 'Indexer Ops', amount: '3400', seed: 'dao-mei-chen' },
      { name: 'Lucas Costa', role: 'QA & Audits', amount: '2800', seed: 'dao-lucas-costa' },
    ],
  },
  otc: {
    id: 'otc',
    title: 'OTC Supplier Invoice (BEP-20 USDT)',
    invoiceId: 'INV-OTC-9042',
    issuerName: 'Helios Liquidity Desk',
    memo: 'Q4 Hardware & Liquidity Settlement — Confidential PO#9042',
    tokenSymbol: 'USDT',
    treasurySeed: 'quietslip-bnb-treasury-otc',
    unwrapReceiver: '',
    recipients: [
      { name: 'Apex Node Systems Ltd.', role: 'OTC Institutional Vendor', amount: '125000', seed: 'otc-apex-vendor' },
    ],
  },
  creator: {
    id: 'creator',
    title: 'Creator & Grant Revenue Split (4 recipients)',
    invoiceId: 'INV-GRANT-408',
    issuerName: 'BNB Builders Collective',
    memo: 'Hackathon Prize & WBNB Unwrap Distribution',
    tokenSymbol: 'WBNB',
    treasurySeed: 'quietslip-bnb-treasury-creator',
    unwrapReceiver: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
    recipients: [
      { name: 'Sora Takahashi', role: 'Lead Architect (40%)', amount: '7.4', seed: 'creator-sora' },
      { name: 'Nadia Okafor', role: 'Cryptography (25%)', amount: '4.625', seed: 'creator-nadia' },
      { name: 'Liam Brooks', role: 'Frontend Studio (20%)', amount: '3.7', seed: 'creator-liam' },
      { name: 'Chloe Martin', role: 'Security Review (15%)', amount: '2.775', seed: 'creator-chloe' },
    ],
  },
};

/**
 * Materializes a complete preset with real deterministic 135-byte AnomaPay PayAddresses
 * and matching BNB Chain UTXO inventory notes.
 */
export async function loadPayrollPreset(presetKey = 'dao') {
  const key = String(presetKey ?? 'dao').trim();
  if (!Object.hasOwn(PRESET_DEFINITIONS, key)) {
    throw new Error(
      `Unknown payroll preset "${key}". Expected one of: ${Object.keys(PRESET_DEFINITIONS).join(', ')}`,
    );
  }
  const def = PRESET_DEFINITIONS[key];
  const treasuryVault = await createDeterministicVault(def.treasurySeed, 'quietslip-bnb-v1');

  const recipients = [];
  for (const r of def.recipients) {
    const recipientVault = await createDeterministicVault(r.seed, 'quietslip-bnb-v1');
    recipients.push({
      name: r.name,
      role: r.role,
      amount: r.amount,
      payAddress: recipientVault.payAddress,
    });
  }

  return {
    id: def.id,
    title: def.title,
    invoiceId: def.invoiceId,
    issuerName: def.issuerName,
    memo: def.memo,
    tokenSymbol: def.tokenSymbol,
    treasuryVault,
    treasuryPayAddress: treasuryVault.payAddress,
    unwrapReceiver: def.unwrapReceiver,
    inventoryNotes: createSampleInventoryNotes(def.tokenSymbol),
    recipients,
  };
}

export const PAYROLL_PRESET_KEYS = Object.keys(PRESET_DEFINITIONS);
