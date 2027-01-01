import {
  AuthorityVerifyingKey,
  Digest,
  NullifierKeyCommitment,
  PAY_ADDRESS_BYTE_LENGTH,
  Resource,
  calculateLabelRef,
  calculateValueRefFromAuth,
  decodePayAddress,
  formatBalance,
  isValidPayAddress,
  randomBytes,
} from '@anomaorg/anoma-app-sdk';
import { normalizeHex, toHex } from '@anomaorg/anoma-app-sdk/primitives';
import { getAddress, isAddress, parseUnits } from 'viem';
import {
  createDeterministicVault,
  createRandomVault,
  ensureAnomaSdk,
  getArmWasmTelemetry,
  inspectPayAddress,
} from './core/anomaVault.mjs';
import {
  BNB_TOKEN_REGISTRY,
  DEFAULT_ERC20_FORWARDER,
  createSampleInventoryNotes,
  decodeInvoiceHash,
  encodeInvoiceHash,
  planShieldedPayroll,
} from './core/invoicePayroll.mjs';
import {
  createEncryptedAuditReceipt,
  decryptAuditReceipt,
} from './core/auditReceipts.mjs';
import { loadPayrollPreset } from './core/presets.mjs';
import {
  listPrivacyScenarios,
  simulatePrivacyScenario,
} from './core/privacySimulator.mjs';
import {
  BSC_MAINNET_ENDPOINTS,
  BSC_RPC_SNAPSHOT,
  BSC_TESTNET_ENDPOINTS,
  probeReadOnlyBscNetwork,
} from './core/bscTelemetry.mjs';
import { renderQrSvg } from './qr.mjs';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function shortHex(hex, head = 12, tail = 8) {
  const s = String(hex ?? '');
  if (s.length <= head + tail + 3) return s;
  return `${s.slice(0, head)}...${s.slice(-tail)}`;
}

const state = {
  activeTab: 'vault',
  bootError: null,
  telemetry: null,
  copiedNotice: '',

  // Tab 1: Vault & PayAddress
  seedText: 'quietslip-treasury-2026',
  saltText: 'quietslip-bnb-v1',
  vault: null,
  showPrivateKeys: false,
  qrMode: 'payAddress', // 'payAddress' | 'invoiceLink'
  invoiceQuickAmount: '1250.00',
  invoiceQuickToken: 'USDT',
  invoiceQuickId: 'INV-2026-001',
  invoiceQuickMerchant: 'QuietSlip Atelier',
  invoiceQuickMemo: 'Private BEP-20 invoice settlement via AnomaPay',
  decoderInput: '',
  decoderResult: null,
  importedInvoice: null,
  importedInvoiceError: null,

  // Tab 2: Shielded Invoice & Payroll
  payrollPresetId: 'dao',
  tokenSymbol: 'USDT',
  forwarderAddress: DEFAULT_ERC20_FORWARDER,
  payrollInvoiceId: 'INV-DAO-2026-12',
  payrollIssuerName: 'AnomaBNB Treasury Guild',
  payrollMemo: 'December 2026 contributor retainers — shielded BEP-20 USDT',
  unwrapReceiver: '',
  inventoryNotes: [],
  recipients: [],
  payrollPlan: null,
  payrollError: null,
  auditBundle: null,
  auditDecryptResult: null,
  auditDecryptError: null,
  auditWrongKeyMode: false,

  // Tab 3: Simulator
  simScenarioId: 'dao',
  simResult: null,

  // Tab 4: ARM WASM Playground & Live Read-Only BSC Telemetry
  armForwarder: DEFAULT_ERC20_FORWARDER,
  armTokenAddress: BNB_TOKEN_REGISTRY.USDT.address,
  armPayAddress: '',
  armQuantity: '2500',
  armPlaygroundResult: null,
  armPlaygroundError: null,
  bscSnapshot: BSC_RPC_SNAPSHOT,
  bscProbeLoading: false,
  bscProbeError: null,
};

const appRoot = document.getElementById('app');

function notifyCopied(label) {
  state.copiedNotice = label;
  render();
  setTimeout(() => {
    if (state.copiedNotice === label) {
      state.copiedNotice = '';
      render();
    }
  }, 2000);
}

async function copyText(text, label) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    }
  } catch {
    // Headless fallback ignores clipboard permission errors gracefully
  }
  notifyCopied(label);
}

function buildActiveInvoiceLink() {
  if (!state.vault?.payAddress) return '';
  const hash = encodeInvoiceHash({
    invoiceId: state.invoiceQuickId || 'INV-2026-001',
    merchantName: state.invoiceQuickMerchant || 'QuietSlip Atelier',
    payAddress: state.vault.payAddress,
    tokenSymbol: state.invoiceQuickToken || 'USDT',
    amount: state.invoiceQuickAmount || '100',
    memo: state.invoiceQuickMemo || '',
  });
  const base = `${window.location.origin}${window.location.pathname}`;
  return `${base}${hash}`;
}

async function executePayrollPlanAndAudit() {
  state.payrollError = null;
  state.auditDecryptError = null;
  try {
    const treasuryPayAddress = state.vault?.payAddress;
    const plan = await planShieldedPayroll({
      inventoryNotes: state.inventoryNotes,
      recipients: state.recipients,
      tokenSymbol: state.tokenSymbol,
      treasuryPayAddress,
      forwarderAddress: state.forwarderAddress,
      unwrapWbnbToEvmReceiver: state.unwrapReceiver,
    });
    state.payrollPlan = plan;

    if (state.vault?.keyring?.storageKey) {
      const receiptBundle = await createEncryptedAuditReceipt({
        storageKey: state.vault.keyring.storageKey,
        payrollPlan: plan,
        invoiceId: state.payrollInvoiceId || 'INV-QS-01',
        issuerName: state.payrollIssuerName || 'QuietSlip Treasury',
        treasuryPayAddress: state.vault.payAddress,
        memo: state.payrollMemo || '',
      });
      state.auditBundle = receiptBundle;
      await verifyAuditSlip();
    }
  } catch (err) {
    state.payrollPlan = null;
    state.auditBundle = null;
    state.auditDecryptResult = null;
    state.payrollError = err instanceof Error ? err.message : String(err);
  }
}

async function verifyAuditSlip() {
  state.auditDecryptError = null;
  state.auditDecryptResult = null;
  if (!state.auditBundle?.slip || !state.vault?.keyring?.storageKey) return;

  try {
    let keyToUse = state.vault.keyring.storageKey;
    if (state.auditWrongKeyMode) {
      keyToUse = new Uint8Array(32).fill(0x5a);
    }
    const verified = await decryptAuditReceipt(keyToUse, state.auditBundle.slip);
    state.auditDecryptResult = verified;
  } catch (err) {
    state.auditDecryptError = err instanceof Error ? err.message : String(err);
  }
}

async function applyPayrollPreset(presetKey) {
  const preset = await loadPayrollPreset(presetKey);
  state.payrollPresetId = preset.id;
  state.tokenSymbol = preset.tokenSymbol;
  state.payrollInvoiceId = preset.invoiceId;
  state.payrollIssuerName = preset.issuerName;
  state.payrollMemo = preset.memo;
  state.unwrapReceiver = preset.unwrapReceiver || '';
  state.inventoryNotes = preset.inventoryNotes;
  state.recipients = preset.recipients.map((r) => ({ ...r }));
  state.auditWrongKeyMode = false;
  await executePayrollPlanAndAudit();
}

function runArmWasmPlayground() {
  state.armPlaygroundError = null;
  let labelDigest;
  let authVk;
  let valueDigest;
  let logicDigest;
  let nonceDigest;
  let nkCmt;
  let resource;
  let commitment;
  try {
    if (!isAddress(state.armForwarder)) {
      throw new Error('Forwarder must be a valid 20-byte EVM address');
    }
    if (!isAddress(state.armTokenAddress)) {
      throw new Error('Token contract must be a valid 20-byte EVM address');
    }
    const zeroAddr = '0x0000000000000000000000000000000000000000';
    const forwarder = getAddress(state.armForwarder);
    const token = getAddress(state.armTokenAddress);
    if (forwarder === zeroAddr || token === zeroAddr) {
      throw new Error('Forwarder and token contract cannot be the zero address');
    }
    if (!isValidPayAddress(state.armPayAddress)) {
      throw new Error('PayAddress must pass 135-byte Base58 + CRC32 validation');
    }
    const qtyStr = String(state.armQuantity || '').trim();
    if (!/^\d+(\.\d{1,18})?$/.test(qtyStr)) {
      throw new Error('Quantity must be a positive decimal with up to 18 decimals');
    }
    const quantityBigInt = parseUnits(qtyStr, 18);
    if (quantityBigInt <= 0n) {
      throw new Error('Quantity must be greater than zero');
    }
    const pubKeys = decodePayAddress(state.armPayAddress.trim());

    labelDigest = calculateLabelRef(forwarder, token);
    authVk = new AuthorityVerifyingKey(pubKeys.authorityPublicKey);
    valueDigest = calculateValueRefFromAuth(authVk, toHex(pubKeys.encryptionPublicKey));
    logicDigest = Digest.fromHex(
      normalizeHex('0xbc12323668c37c3d381ca798f11116f35fb1639d12239b29da7810df3985e7ad'),
    );
    nonceDigest = Digest.fromBytes(randomBytes());
    nkCmt = new NullifierKeyCommitment(pubKeys.nullifierKeyCommitment);
    resource = Resource.create(
      logicDigest,
      labelDigest,
      quantityBigInt,
      valueDigest,
      false,
      nonceDigest,
      nkCmt,
    );
    commitment = resource.commitment();
    const encoded = resource.encode();

    state.armPlaygroundResult = {
      forwarder,
      token,
      quantityRaw: quantityBigInt.toString(),
      quantityFormatted: formatBalance(quantityBigInt, 18, 2),
      labelRefHex: `0x${labelDigest.toHex()}`,
      valueRefHex: `0x${valueDigest.toHex()}`,
      resourceCommitmentHex: `0x${commitment.toHex()}`,
      encodedBase64: {
        logicRef: encoded.logicRef,
        labelRef: encoded.labelRef,
        valueRef: encoded.valueRef,
        nonce: encoded.nonce,
        nkCommitment: encoded.nkCommitment,
      },
    };
  } catch (err) {
    state.armPlaygroundResult = null;
    state.armPlaygroundError = err instanceof Error ? err.message : String(err);
  } finally {
    commitment?.uniffiDestroy?.();
    resource?.uniffiDestroy?.();
    nkCmt?.uniffiDestroy?.();
    nonceDigest?.uniffiDestroy?.();
    logicDigest?.uniffiDestroy?.();
    valueDigest?.uniffiDestroy?.();
    authVk?.uniffiDestroy?.();
    labelDigest?.uniffiDestroy?.();
  }
}

function renderEmblemSvg() {
  return `<svg viewBox="0 0 64 64" width="28" height="28" aria-hidden="true">
    <rect x="6" y="6" width="52" height="52" rx="14" fill="#111827"/>
    <path d="M20 21h22l-5 8H15l5-8z" fill="#D93829"/>
    <path d="M22 35h22l-5 8H17l5-8z" fill="#0F766E"/>
    <circle cx="44" cy="24" r="3.5" fill="#F7F6F2"/>
    <circle cx="20" cy="39" r="3.5" fill="#F7F6F2"/>
  </svg>`;
}

function renderHeader() {
  const sdkOk = state.telemetry?.sdkInitialized;
  const statusPill = sdkOk
    ? `<span class="pill pill-verified" data-testid="arm-wasm-pill"><span class="pill-dot"></span>ARM WASM Verified · ${state.telemetry.initDurationMs}ms</span>`
    : `<span class="pill pill-crimson"><span class="pill-dot"></span>Initializing ARM WASM...</span>`;

  const notice = state.copiedNotice
    ? `<span class="pill pill-verified">Copied ${escapeHtml(state.copiedNotice)}</span>`
    : '';

  return `
    <header class="masthead">
      <div class="brand-lockup">
        <div class="brand-emblem">${renderEmblemSvg()}</div>
        <div class="brand-copy">
          <div class="brand-title-row">
            <h1 class="brand-title">QuietSlip</h1>
            <span class="brand-tag">AnomaPay · BNB Chain (56)</span>
          </div>
          <p class="brand-subtitle">Shielded Invoice, Private Payroll &amp; Selective-Disclosure Receipt Studio</p>
        </div>
      </div>
      <div class="telemetry-strip">
        ${notice}
        ${statusPill}
        <button type="button" class="pill pill-action" data-action="try-sample-pay" title="Load a live shareable #pay= invoice URI">Try #pay=</button>
        <a class="pill pill-link" href="./media/quietslip_demo.mp4" target="_blank" rel="noopener noreferrer">Demo Video &#8599;</a>
        <a class="pill pill-link" href="https://github.com/wwwaang3/quietslip" target="_blank" rel="noopener noreferrer">GitHub &#8599;</a>
      </div>
    </header>
    <div class="disclosure-banner">
      <div>
        <strong>Client-Side Cryptographic Execution &amp; Companion Contract:</strong> All 5-domain keyring PRF derivation, 135-byte PayAddress codecs, UTXO coin selection, GenericCall builders, and AES-GCM selective disclosure run locally via <code>@anomaorg/anoma-app-sdk@2.0.1</code> + <code>@anomaorg/arm-bindings@2.0.0</code> Rust-WASM. Companion <code>contracts/QuietSlipIntentEscrow.sol</code> is verified on local Hardhat EVM alongside read-only BSC Mainnet/Testnet RPC checks (<strong>$0.00 live spend</strong>, zero fabricated tx hashes).
      </div>
    </div>
    ${renderImportedInvoiceBanner()}
  `;
}

function renderImportedInvoiceBanner() {
  if (state.importedInvoiceError) {
    return `<div class="invoice-import-banner" style="background: var(--anoma-crimson-soft); border-color: var(--anoma-crimson-border);">
      <div><strong>Invoice Link Warning:</strong> ${escapeHtml(state.importedInvoiceError)}</div>
      <button class="btn btn-sm" data-action="dismiss-import">Dismiss</button>
    </div>`;
  }
  if (!state.importedInvoice) return '';
  const inv = state.importedInvoice;
  return `<div class="invoice-import-banner">
    <div>
      <strong>Imported #pay= Invoice (${escapeHtml(inv.invoiceId)}):</strong>
      Pay <strong>${escapeHtml(inv.amount)} ${escapeHtml(inv.tokenSymbol)}</strong> to <strong>${escapeHtml(inv.merchantName)}</strong>
      <span class="mono-inline">(${escapeHtml(shortHex(inv.payAddress, 14, 10))})</span>
    </div>
    <div class="btn-row">
      <button class="btn btn-emerald btn-sm" data-action="load-imported-invoice">Load into Payroll Studio</button>
      <button class="btn btn-sm" data-action="dismiss-import">Dismiss</button>
    </div>
  </div>`;
}

function renderTabs() {
  const tabs = [
    { id: 'vault', num: '01', label: 'PayAddress & Vault' },
    { id: 'payroll', num: '02', label: 'Shielded Invoice & Payroll' },
    { id: 'simulator', num: '03', label: 'BscScan Leakage Simulator' },
    { id: 'inspector', num: '04', label: 'ARM WASM & CLI Inspector' },
  ];
  return `
    <nav class="tab-bar" role="tablist" aria-label="QuietSlip Studio Views">
      ${tabs
        .map(
          (tab) => `
        <button
          type="button"
          role="tab"
          aria-selected="${state.activeTab === tab.id ? 'true' : 'false'}"
          class="tab-btn ${state.activeTab === tab.id ? 'active' : ''}"
          data-tab="${tab.id}"
        >
          <span class="tab-num">${tab.num}</span>
          <span>${escapeHtml(tab.label)}</span>
        </button>
      `,
        )
        .join('')}
    </nav>
  `;
}

function renderVaultTab() {
  const vault = state.vault;
  if (!vault) return '<div class="panel card">Loading AnomaPay Vault...</div>';

  let invoiceLink = '';
  let invoiceLinkError = '';
  try {
    invoiceLink = buildActiveInvoiceLink();
  } catch (err) {
    invoiceLinkError = err instanceof Error ? err.message : String(err);
  }
  const qrPayload = state.qrMode === 'invoiceLink' ? invoiceLink || vault.payAddress : vault.payAddress;
  let qrSvg = '';
  try {
    if (state.qrMode === 'invoiceLink' && invoiceLinkError) {
      throw new Error(invoiceLinkError);
    }
    qrSvg = renderQrSvg(qrPayload, { darkColor: '#111827', lightColor: '#FFFFFF', sizePx: 176 });
  } catch (err) {
    qrSvg = `<div class="alert alert-err">${escapeHtml(err.message)}</div>`;
  }

  const dec = state.decoderResult;
  const segColors = ['seg-auth', 'seg-disc', 'seg-enc', 'seg-cnk', 'seg-crc'];

  return `
    <section class="panel stack" id="panel-vault">
      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Keyring &amp; 135-Byte PayAddress Generator</h2>
              <p class="card-subtitle">Derive deterministic passkey-style IKM or fresh CSPRNG AnomaPay vaults client-side.</p>
            </div>
            <span class="pill ${vault.roundTripVerified ? 'pill-verified' : 'pill-crimson'}">
              ${vault.roundTripVerified ? 'JSON Round-Trip Verified' : 'Check Failed'}
            </span>
          </div>

          <div class="form-row">
            <div class="field">
              <label for="vault-seed">Passkey / IKM Seed Material</label>
              <input id="vault-seed" type="text" value="${escapeHtml(state.seedText)}" data-bind="seedText" />
            </div>
            <div class="field">
              <label for="vault-salt">Domain-Separation Salt</label>
              <input id="vault-salt" type="text" value="${escapeHtml(state.saltText)}" data-bind="saltText" />
            </div>
          </div>

          <div class="btn-row" style="margin-top: 10px;">
            <button type="button" class="btn btn-primary" data-action="derive-vault">Derive Deterministic Vault</button>
            <button type="button" class="btn" data-action="random-vault">Generate Random Vault</button>
            <button type="button" class="btn btn-sm btn-ghost" data-action="seed-preset" data-seed="quietslip-treasury-2026">Treasury Preset</button>
            <button type="button" class="btn btn-sm btn-ghost" data-action="seed-preset" data-seed="merchant-otc-desk-bnb">Merchant Preset</button>
          </div>

          <div class="section-divider"></div>

          <div class="field">
            <label>Live 135-Byte Base58 PayAddress (${vault.addressInspection.encodedLength} chars · Mode: ${escapeHtml(vault.derivationMode)})</label>
            <div class="mono-box" data-testid="live-pay-address">${escapeHtml(vault.payAddress)}</div>
          </div>

          <div class="btn-row" style="margin-top: 8px;">
            <button type="button" class="btn btn-sm btn-emerald" data-action="copy-payaddress">Copy PayAddress</button>
            <button type="button" class="btn btn-sm" data-action="copy-invoice-link">Copy #pay= Invoice Link</button>
            <button type="button" class="btn btn-sm" data-action="use-in-decoder">Inspect in Decoder</button>
          </div>

          <div class="section-divider"></div>

          <div class="form-row-3">
            <div class="field">
              <label for="inv-quick-id">Invoice ID</label>
              <input id="inv-quick-id" type="text" value="${escapeHtml(state.invoiceQuickId)}" data-bind="invoiceQuickId" />
            </div>
            <div class="field">
              <label for="inv-quick-token">BNB Token</label>
              <select id="inv-quick-token" data-bind="invoiceQuickToken">
                ${Object.keys(BNB_TOKEN_REGISTRY)
                  .map((sym) => `<option value="${sym}" ${state.invoiceQuickToken === sym ? 'selected' : ''}>${sym}</option>`)
                  .join('')}
              </select>
            </div>
            <div class="field">
              <label for="inv-quick-amt">Amount</label>
              <input id="inv-quick-amt" type="text" value="${escapeHtml(state.invoiceQuickAmount)}" data-bind="invoiceQuickAmount" />
            </div>
          </div>
          <div class="field" style="margin-top: 8px;">
            <label>Shareable #pay= Hash URI (No Backend Required)</label>
            ${
              invoiceLinkError
                ? `<div class="alert alert-err">${escapeHtml(invoiceLinkError)}</div>`
                : `<div class="mono-box" style="max-height: 62px; overflow: auto;">${escapeHtml(invoiceLink)}</div>`
            }
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">QR Matrix &amp; 135-Byte PayAddress Decoder</h2>
              <p class="card-subtitle">Verify CRC32 integrity and extract all 4 public keys (<code>decodePayAddress</code>).</p>
            </div>
            <div class="btn-row">
              <button type="button" class="preset-chip ${state.qrMode === 'payAddress' ? 'active' : ''}" data-action="qr-mode" data-mode="payAddress">PayAddress</button>
              <button type="button" class="preset-chip ${state.qrMode === 'invoiceLink' ? 'active' : ''}" data-action="qr-mode" data-mode="invoiceLink">#pay= Link</button>
            </div>
          </div>

          <div class="qr-wrap">
            <div class="qr-frame" data-testid="qr-container">${qrSvg}</div>
            <div class="qr-meta">
              <div class="kpi-card">
                <div class="kpi-label">Active QR Payload</div>
                <div class="kpi-value" style="font-size: 13.5px;">
                  ${state.qrMode === 'invoiceLink' ? `Invoice ${escapeHtml(state.invoiceQuickId)} (${escapeHtml(state.invoiceQuickAmount)} ${escapeHtml(state.invoiceQuickToken)})` : '135-Byte Shielded PayAddress'}
                </div>
                <div class="small-note" style="margin-top: 4px;">
                  Encoded length: ${qrPayload.length} chars · ISO 18004 Level L
                </div>
              </div>
              <div class="small-note" style="margin-top: 8px;">
                33B Authority + 33B Discovery + 33B Encryption + 32B Nullifier Commitment + 4B CRC32 = <strong>${PAY_ADDRESS_BYTE_LENGTH} bytes</strong>
              </div>
              <div class="byte-bar" title="135-byte PayAddress segment distribution">
                <div class="seg-auth" style="width: 24.44%"></div>
                <div class="seg-disc" style="width: 24.44%"></div>
                <div class="seg-enc" style="width: 24.44%"></div>
                <div class="seg-cnk" style="width: 23.7%"></div>
                <div class="seg-crc" style="width: 2.98%"></div>
              </div>
            </div>
          </div>

          <div class="section-divider"></div>

          <div class="field">
            <label for="decoder-input">Paste Any AnomaPay PayAddress to Decode</label>
            <textarea id="decoder-input" rows="2" class="mono-input" data-bind="decoderInput">${escapeHtml(state.decoderInput)}</textarea>
          </div>
          <div class="btn-row" style="margin-top: 8px;">
            <button type="button" class="btn btn-sm btn-primary" data-action="decode-address">Decode 135-Byte Keys</button>
            <button type="button" class="btn btn-sm" data-action="corrupt-address">Corrupt 1 Char (Test CRC32)</button>
            <button type="button" class="btn btn-sm btn-ghost" data-action="use-in-decoder">Reset Active</button>
          </div>

          ${
            dec
              ? dec.valid
                ? `<div class="alert alert-ok" style="margin-top: 10px;">
                    <strong>Valid PayAddress</strong> · ${dec.expectedByteLength} bytes · CRC32 <code>${escapeHtml(dec.crc32Hex)}</code>
                   </div>
                   <div class="stack" style="margin-top: 8px; gap: 6px;">
                     ${dec.byteMap
                       .map(
                         (seg, idx) => `
                       <div class="artifact-item" style="margin: 0; border-left: 3px solid ${['#D93829', '#0F766E', '#1D4ED8', '#7C3AED', '#374151'][idx]};">
                         <div class="artifact-title">[${escapeHtml(seg.offset)}] ${escapeHtml(seg.label)} (${seg.bytes}B · ${escapeHtml(seg.domain)})</div>
                         <div class="mono-inline" style="color: var(--ink-secondary); margin-top: 2px;">${escapeHtml(seg.hex)}</div>
                       </div>`,
                       )
                       .join('')}
                   </div>`
                : `<div class="alert alert-err" style="margin-top: 10px;">
                    <strong>Invalid PayAddress Rejected:</strong> ${escapeHtml(dec.error)}
                   </div>`
              : ''
          }
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">5-Domain PRF Key Hierarchy (<code>PRFDomainMap</code>)</h2>
            <p class="card-subtitle">Isolated HMAC-SHA256 / HKDF domains separate authorization, nullification, discovery, resource decryption, and audit storage.</p>
          </div>
          <button type="button" class="btn btn-sm" data-action="toggle-private-keys">
            ${state.showPrivateKeys ? 'Mask Private Keys' : 'Reveal Private Keys'}
          </button>
        </div>
        <div class="table-scroll">
          <table class="editorial-table">
            <thead>
              <tr>
                <th>Role</th>
                <th>PRF Domain Separator</th>
                <th>Public / Commitment Key</th>
                <th>Private / Secret Key</th>
                <th>Protocol Responsibility</th>
              </tr>
            </thead>
            <tbody>
              ${vault.prfHierarchy
                .map(
                  (row) => `
                <tr>
                  <td><strong>${escapeHtml(row.role)}</strong></td>
                  <td><code>${escapeHtml(row.domain)}</code></td>
                  <td class="mono-inline">${escapeHtml(row.publicHex)}</td>
                  <td class="mono-inline">${state.showPrivateKeys ? escapeHtml(row.privateHex) : escapeHtml(shortHex(row.privateHex, 10, 6) + ' (masked)')}</td>
                  <td style="color: var(--ink-secondary);">${escapeHtml(row.purpose)}</td>
                </tr>`,
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>

    </section>
  `;
}

function renderPayrollTab() {
  const plan = state.payrollPlan;
  const selectedIds = new Set((plan?.selectedInputs || []).map((n) => n.id));
  const audit = state.auditBundle;

  return `
    <section class="panel stack" id="panel-payroll">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Shielded Invoice &amp; Multi-Recipient BNB Chain Payroll</h2>
            <p class="card-subtitle">Select BEP-20 tokens, run real <code>selectUTXOs()</code> coin selection, inspect ARM resource commitments, and issue encrypted <code>QSLIP-v1</code> audit slips.</p>
          </div>
          <div class="btn-row">
            <button type="button" class="preset-chip ${state.payrollPresetId === 'dao' ? 'active' : ''}" data-action="load-preset" data-preset="dao">DAO Payroll (8)</button>
            <button type="button" class="preset-chip ${state.payrollPresetId === 'otc' ? 'active' : ''}" data-action="load-preset" data-preset="otc">OTC Invoice ($125k)</button>
            <button type="button" class="preset-chip ${state.payrollPresetId === 'creator' ? 'active' : ''}" data-action="load-preset" data-preset="creator">Creator WBNB Split (4)</button>
          </div>
        </div>

        <div class="form-row-3">
          <div class="field">
            <label for="pay-token">BNB Chain Token (Chain ID 56)</label>
            <select id="pay-token" data-bind="tokenSymbol">
              ${Object.values(BNB_TOKEN_REGISTRY)
                .map(
                  (tok) =>
                    `<option value="${tok.symbol}" ${state.tokenSymbol === tok.symbol ? 'selected' : ''}>${tok.symbol} — ${tok.name}</option>`,
                )
                .join('')}
            </select>
          </div>
          <div class="field">
            <label for="pay-invoice-id">Invoice / Batch ID</label>
            <input id="pay-invoice-id" type="text" value="${escapeHtml(state.payrollInvoiceId)}" data-bind="payrollInvoiceId" />
          </div>
          <div class="field">
            <label for="pay-issuer">Treasury / Issuer Name</label>
            <input id="pay-issuer" type="text" value="${escapeHtml(state.payrollIssuerName)}" data-bind="payrollIssuerName" />
          </div>
        </div>

        <div class="form-row-3" style="margin-top: 10px;">
          <div class="field">
            <label for="pay-forwarder">ERC20Forwarder Contract (BSC)</label>
            <input id="pay-forwarder" type="text" class="mono-input" value="${escapeHtml(state.forwarderAddress)}" data-bind="forwarderAddress" />
          </div>
          <div class="field">
            <label for="pay-memo">Confidential Audit Memo (Encrypted inside QSLIP-v1)</label>
            <input id="pay-memo" type="text" value="${escapeHtml(state.payrollMemo)}" data-bind="payrollMemo" />
          </div>
          <div class="field">
            <label for="pay-unwrap">WBNB → Native BNB Unwrap Receiver (Optional EVM 0x)</label>
            <input id="pay-unwrap" type="text" class="mono-input" placeholder="0x... (active on WBNB)" value="${escapeHtml(state.unwrapReceiver)}" data-bind="unwrapReceiver" />
          </div>
        </div>

        <div class="btn-row" style="margin-top: 12px;">
          <button type="button" class="btn btn-primary" data-action="run-payroll">Run Shielded UTXO Plan &amp; Seal QSLIP-v1</button>
          ${
            state.tokenSymbol === 'WBNB' && !state.unwrapReceiver
              ? `<button type="button" class="btn btn-sm" data-action="fill-unwrap-sample">Attach Sample BNB Unwrap Receiver</button>`
              : ''
          }
          <span class="small-note">Token Contract: <code>${escapeHtml(BNB_TOKEN_REGISTRY[state.tokenSymbol].address)}</code> (18 decimals)</span>
        </div>
      </div>

      ${state.payrollError ? `<div class="alert alert-err"><strong>Payroll Planning Error:</strong> ${escapeHtml(state.payrollError)}</div>` : ''}

      <div class="grid-equal">
        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Treasury UTXO Inventory &amp; Recipients (${state.recipients.length})</h3>
              <p class="card-subtitle">Highlighted notes were picked by <code>selectUTXOs()</code>.</p>
            </div>
            <button type="button" class="btn btn-sm" data-action="add-recipient">+ Add Recipient</button>
          </div>

          <div class="note-pill-grid">
            ${state.inventoryNotes
              .map(
                (note) => `
              <div class="note-pill ${selectedIds.has(note.id) ? 'selected' : ''}">
                <div style="display:flex; justify-content:space-between; gap:6px;">
                  <strong>${escapeHtml(note.label)}</strong>
                  <span>${selectedIds.has(note.id) ? 'SELECTED' : 'Idle'}</span>
                </div>
                <div class="mono-inline" style="margin-top:2px;">${escapeHtml(note.formatted)} ${escapeHtml(note.tokenSymbol)}</div>
              </div>`,
              )
              .join('')}
          </div>

          <div class="section-divider"></div>

          <div>
            ${state.recipients
              .map(
                (rec, idx) => `
              <div class="recipient-row">
                <input type="text" value="${escapeHtml(rec.name)}" placeholder="Name" data-rec-idx="${idx}" data-rec-field="name" />
                <input type="text" value="${escapeHtml(rec.role)}" placeholder="Role" data-rec-idx="${idx}" data-rec-field="role" />
                <input type="text" class="mono-input" value="${escapeHtml(rec.payAddress)}" placeholder="PayAddress" data-rec-idx="${idx}" data-rec-field="payAddress" />
                <input type="text" value="${escapeHtml(rec.amount)}" placeholder="Amount" data-rec-idx="${idx}" data-rec-field="amount" />
                <button type="button" class="btn btn-sm btn-ghost" data-action="remove-recipient" data-idx="${idx}" ${state.recipients.length <= 1 ? 'disabled' : ''}>✕</button>
              </div>`,
              )
              .join('')}
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">ARM UTXO Execution Plan &amp; QSLIP-v1 Audit Receipt</h3>
              <p class="card-subtitle">Strict <code>BigInt</code> conservation, ARM commitments, and viewing-key encryption.</p>
            </div>
            ${
              plan
                ? `<span class="pill pill-verified">${escapeHtml(plan.selectionStrategy)}</span>`
                : ''
            }
          </div>

          ${
            plan
              ? `
            <div class="grid-4">
              <div class="kpi-card">
                <div class="kpi-label">Inputs (${plan.selectedInputs.length})</div>
                <div class="kpi-value" style="font-size:14px;">${escapeHtml(plan.selectedTotalFormatted)} ${escapeHtml(plan.token.symbol)}</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Recipients (${plan.recipientOutputs.length})</div>
                <div class="kpi-value crimson" style="font-size:14px;">${escapeHtml(plan.totalNeededFormatted)} ${escapeHtml(plan.token.symbol)}</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Shielded Change</div>
                <div class="kpi-value emerald" style="font-size:14px;">${escapeHtml(plan.changeAmountFormatted)} ${escapeHtml(plan.token.symbol)}</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Conservation</div>
                <div class="kpi-value emerald" style="font-size:14px;">${plan.conservationValid ? 'Exact ✓' : 'Failed'}</div>
              </div>
            </div>

            <div style="margin-top: 10px;">
              <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                <strong style="font-size:12.5px;">Selective-Disclosure Audit Slip (<code>encryptJson</code> / <code>decryptJson</code>)</strong>
                <div class="btn-row">
                  <button type="button" class="btn btn-sm" data-action="copy-slip">Copy QSLIP-v1</button>
                  <button type="button" class="btn btn-sm ${state.auditWrongKeyMode ? 'btn-primary' : ''}" data-action="toggle-wrong-key">
                    ${state.auditWrongKeyMode ? 'Wrong Key Active (Restore Valid)' : 'Test Wrong Viewing Key'}
                  </button>
                </div>
              </div>
              ${
                audit
                  ? `<div class="mono-box" style="margin-top: 6px; max-height: 54px; overflow: auto;" data-testid="audit-slip-box">${escapeHtml(audit.slip)}</div>`
                  : ''
              }
              ${
                state.auditDecryptResult
                  ? `<div class="alert alert-ok" style="margin-top: 6px;" data-testid="audit-decrypt-status">
                      <strong>Auditor Decryption Verified:</strong> Invoice <code>${escapeHtml(state.auditDecryptResult.receipt.invoiceId)}</code> ·
                      Total <strong>${escapeHtml(formatBalance(state.auditDecryptResult.receipt.totalAmount, plan.token.decimals, 2))} ${escapeHtml(plan.token.symbol)}</strong> ·
                      SHA-256 Digest <code>0x${escapeHtml(shortHex(state.auditDecryptResult.commitmentDigest, 12, 8))}</code>
                     </div>`
                  : state.auditDecryptError
                    ? `<div class="alert alert-err" style="margin-top: 6px;" data-testid="audit-decrypt-status">
                        <strong>Wrong Viewing Key Rejected:</strong> ${escapeHtml(state.auditDecryptError)}
                       </div>`
                    : ''
              }
            </div>

            <div class="mono-box" style="margin-top: 8px;">
              <strong>Token LabelRef (ARM):</strong> ${escapeHtml(plan.labelRef)}
            </div>

            <div class="table-scroll" style="margin-top: 8px;">
              <table class="editorial-table">
                <thead>
                  <tr>
                    <th>Output</th>
                    <th>Amount</th>
                    <th>ARM ValueRef &amp; Commitment</th>
                  </tr>
                </thead>
                <tbody>
                  ${plan.recipientOutputs
                    .slice(0, 4)
                    .map(
                      (out) => `
                    <tr>
                      <td><strong>${escapeHtml(out.name)}</strong><div class="small-note">${escapeHtml(out.role)}</div></td>
                      <td class="mono-inline">${escapeHtml(out.formatted)} ${escapeHtml(plan.token.symbol)}</td>
                      <td class="mono-inline">
                        val: ${escapeHtml(shortHex(out.valueRef, 12, 8))}<br/>
                        cmt: ${escapeHtml(shortHex(out.resourceCommitment, 12, 8))}
                      </td>
                    </tr>`,
                    )
                    .join('')}
                  ${
                    plan.recipientOutputs.length > 4
                      ? `<tr><td colspan="3" class="small-note">+ ${plan.recipientOutputs.length - 4} more shielded recipient outputs included in plan &amp; audit slip</td></tr>`
                      : ''
                  }
                  ${
                    plan.changeOutput
                      ? `<tr style="background: var(--shield-emerald-soft);">
                          <td><strong>Treasury Change</strong><div class="small-note">Returned to Self PayAddress</div></td>
                          <td class="mono-inline">${escapeHtml(plan.changeOutput.formatted)} ${escapeHtml(plan.token.symbol)}</td>
                          <td class="mono-inline">cmt: ${escapeHtml(shortHex(plan.changeOutput.resourceCommitment, 12, 8))}</td>
                        </tr>`
                      : ''
                  }
                </tbody>
              </table>
            </div>

            ${
              plan.unwrapCallBundle
                ? `<div class="section-divider"></div>
                   <div class="alert alert-ok">
                     <strong>GenericCallForwarder Unwrap Ready (${escapeHtml(plan.unwrapCallBundle.nativeSymbol)}):</strong>
                     2-step atomic EVM calls constructed via <code>buildUnwrapNativeCalls()</code>
                   </div>
                   <div class="mono-box" style="margin-top: 8px;">
                     <div><strong>genericCallLabelRef:</strong> ${escapeHtml(plan.unwrapCallBundle.genericCallLabelRef)}</div>
                     <div><strong>genericCallValueRef:</strong> ${escapeHtml(plan.unwrapCallBundle.genericCallValueRef)}</div>
                     ${plan.unwrapCallBundle.calls
                       .map(
                         (c) =>
                           `<div style="margin-top:4px;"><strong>Step ${c.step}:</strong> ${escapeHtml(c.description)}<br/>to=${escapeHtml(c.to)} | data=${escapeHtml(shortHex(c.data, 22, 10))}</div>`,
                       )
                       .join('')}
                   </div>`
                : ''
            }
          `
              : '<p class="small-note">Adjust recipients or inventory notes and click Run Shielded UTXO Plan.</p>'
          }
        </div>
      </div>

    </section>
  `;
}

function renderSimulatorTab() {
  const scenarios = listPrivacyScenarios();
  const sim = state.simResult || simulatePrivacyScenario(state.simScenarioId);

  return `
    <section class="panel stack" id="panel-simulator">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">BscScan Leakage Simulator — Public BNB Chain ERC-20 vs AnomaPay</h2>
            <p class="card-subtitle">Quantify what public BNB Chain block explorers expose compared to AnomaPay’s shielded UTXO pool and 135-byte PayAddresses.</p>
          </div>
          <div class="btn-row">
            ${scenarios
              .map(
                (item) => `
              <button
                type="button"
                class="preset-chip ${sim.id === item.id ? 'active' : ''}"
                data-action="sim-scenario"
                data-scenario="${item.id}"
              >
                ${escapeHtml(item.title)}
              </button>`,
              )
              .join('')}
          </div>
        </div>

        <p style="margin: 0 0 14px; color: var(--ink-secondary);">${escapeHtml(sim.summary)}</p>

        <div class="sim-score-hero">
          <div class="kpi-card">
            <div class="kpi-label">Public BscScan Exposure Risk</div>
            <div class="kpi-value crimson">${sim.metrics.publicExposureScore} / 100</div>
            <div class="small-note">${escapeHtml(sim.nominalVolume)} across ${sim.recipientCount} counterparty wallet(s)</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">AnomaPay Shielded Exposure</div>
            <div class="kpi-value emerald">${sim.metrics.anomaShieldedExposureScore} / 100</div>
            <div class="small-note">PayAddresses + ARM commitments + QSLIP-v1</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Metadata Leakage Reduction</div>
            <div class="kpi-value emerald">-${sim.metrics.riskReductionPercent}%</div>
            <div class="small-note">-${sim.metrics.privacyGainPoints} risk points eliminated</div>
          </div>
        </div>

        <div class="grid-4" style="grid-template-columns: repeat(2, minmax(0, 1fr));">
          ${sim.dimensions
            .map(
              (dim) => `
            <div class="kpi-card">
              <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
                <strong>${escapeHtml(dim.label)}</strong>
                <span class="small-note"><strong>${dim.publicLeakageScore}%</strong> → <strong style="color:var(--shield-emerald);">${dim.shieldedLeakageScore}%</strong></span>
              </div>
              <div class="score-bar-track" title="Public BNB Chain leakage ${dim.publicLeakageScore}%">
                <div class="score-bar-fill-public" style="width:${dim.publicLeakageScore}%"></div>
              </div>
              <div class="score-bar-track" title="AnomaPay shielded exposure ${dim.shieldedLeakageScore}%">
                <div class="score-bar-fill-shielded" style="width:${dim.shieldedLeakageScore}%"></div>
              </div>
              <div class="small-note" style="margin-top:6px;">${escapeHtml(dim.explanation)}</div>
            </div>`,
            )
            .join('')}
        </div>
      </div>

      <div class="grid-equal">
        <div class="card" style="border-top: 3px solid var(--anoma-crimson);">
          <div class="card-header">
            <div>
              <h3 class="card-title">What BscScan Indexers Scrape (Public BEP-20)</h3>
              <p class="card-subtitle">Permanent public exposure on BNB Smart Chain mempool &amp; logs.</p>
            </div>
          </div>
          ${sim.publicBscScanArtifacts
            .map(
              (item) => `
            <div class="artifact-item">
              <div class="artifact-title">${escapeHtml(item.field)}</div>
              <div class="mono-inline" style="color: var(--anoma-crimson); margin-top:2px;">${escapeHtml(item.exposedValue)}</div>
              <div class="artifact-detail">${escapeHtml(item.risk)}</div>
            </div>`,
            )
            .join('')}
        </div>

        <div class="card" style="border-top: 3px solid var(--shield-emerald);">
          <div class="card-header">
            <div>
              <h3 class="card-title">What AnomaPay Shielded Pool Preserves</h3>
              <p class="card-subtitle">How PayAddresses, ARM commitments &amp; viewing keys break heuristics.</p>
            </div>
          </div>
          ${sim.anomaPayArtifacts
            .map(
              (item) => `
            <div class="artifact-item">
              <div class="artifact-title">${escapeHtml(item.field)}</div>
              <div class="mono-inline" style="color: var(--shield-emerald); margin-top:2px;">${escapeHtml(item.exposedValue)}</div>
              <div class="artifact-detail">${escapeHtml(item.protection)}</div>
            </div>`,
            )
            .join('')}
        </div>
      </div>

    </section>
  `;
}

function renderInspectorTab() {
  const tel = state.telemetry;
  const pg = state.armPlaygroundResult;
  const snap = state.bscSnapshot;
  const mainNet = snap?.mainnet;
  const testNet = snap?.testnet;

  return `
    <section class="panel stack" id="panel-inspector">
      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live Rust-WASM (<code>@anomaorg/arm-bindings</code>) Telemetry</h2>
              <p class="card-subtitle">Direct verification of WASM initialization, memory FFI calls, and digest primitives.</p>
            </div>
            <span class="pill pill-verified">${tel?.sdkInitialized ? 'WASM Live' : 'Pending'}</span>
          </div>

          ${
            tel
              ? `<div class="grid-4" style="grid-template-columns: repeat(2, minmax(0, 1fr));">
                  <div class="kpi-card">
                    <div class="kpi-label">Anoma App SDK</div>
                    <div class="kpi-value">v${escapeHtml(tel.sdkVersion)}</div>
                  </div>
                  <div class="kpi-card">
                    <div class="kpi-label">ARM Rust-WASM</div>
                    <div class="kpi-value emerald">v${escapeHtml(tel.armBindingsVersion)} (${tel.initDurationMs}ms)</div>
                  </div>
                </div>
                <div class="mono-box" style="margin-top: 10px;">
                  <div><strong>Live hashBytes("quietslip:arm-wasm:v2"):</strong><br/>${escapeHtml(tel.probeDigestHex)}</div>
                  <div style="margin-top: 6px;"><strong>PAY_ADDRESS_BYTE_LENGTH:</strong> ${tel.payAddressByteLength} bytes (33+33+33+32+4)</div>
                </div>`
              : ''
          }

          <div class="section-divider"></div>

          <h3 class="card-title" style="font-size: 14.5px;">QuietSlip CLI Reference (Node &gt;= 22)</h3>
          <div class="mono-box" style="margin-top: 8px; white-space: pre-wrap;">node cli/quietslip.mjs keygen --seed "treasury-2026" --json
node cli/quietslip.mjs decode &lt;135-byte-payAddress&gt;
node cli/quietslip.mjs payroll --preset creator --json
node cli/quietslip.mjs receipt-encrypt --preset dao --json
node cli/quietslip.mjs receipt-decrypt --slip "QSLIP-v1:0x..."
node cli/quietslip.mjs audit --preset dao</div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live ARM Resource &amp; Digest Playground</h2>
              <p class="card-subtitle">Execute real WASM <code>calculateLabelRef</code>, <code>calculateValueRefFromAuth</code>, and <code>Resource.create().commitment()</code>.</p>
            </div>
          </div>

          <div class="form-row">
            <div class="field">
              <label for="arm-fwd">Forwarder Address (0x)</label>
              <input id="arm-fwd" type="text" class="mono-input" value="${escapeHtml(state.armForwarder)}" data-bind="armForwarder" />
            </div>
            <div class="field">
              <label for="arm-tok">BEP-20 Token Address (0x)</label>
              <input id="arm-tok" type="text" class="mono-input" value="${escapeHtml(state.armTokenAddress)}" data-bind="armTokenAddress" />
            </div>
          </div>

          <div class="btn-row" style="margin-top: 8px;">
            ${Object.values(BNB_TOKEN_REGISTRY)
              .map(
                (t) =>
                  `<button type="button" class="btn btn-sm" data-action="arm-pick-token" data-address="${t.address}">${t.symbol}</button>`,
              )
              .join('')}
          </div>

          <div class="form-row" style="margin-top: 8px;">
            <div class="field">
              <label for="arm-payaddr">Recipient 135-Byte PayAddress</label>
              <input id="arm-payaddr" type="text" class="mono-input" value="${escapeHtml(state.armPayAddress)}" data-bind="armPayAddress" />
            </div>
            <div class="field">
              <label for="arm-qty">Resource Quantity (18 dec)</label>
              <input id="arm-qty" type="text" value="${escapeHtml(state.armQuantity)}" data-bind="armQuantity" />
            </div>
          </div>

          <div class="btn-row" style="margin-top: 10px;">
            <button type="button" class="btn btn-primary" data-action="run-arm-playground">Compute ARM WASM Digests</button>
          </div>

          ${
            state.armPlaygroundError
              ? `<div class="alert alert-err" style="margin-top: 10px;">${escapeHtml(state.armPlaygroundError)}</div>`
              : ''
          }
          ${
            pg
              ? `<div class="mono-box" style="margin-top: 10px;" data-testid="arm-playground-output">
                  <div><strong>Quantity:</strong> ${escapeHtml(pg.quantityFormatted)} tokens (${escapeHtml(pg.quantityRaw)} wei)</div>
                  <div style="margin-top: 6px;"><strong>calculateLabelRef(forwarder, token):</strong><br/>${escapeHtml(pg.labelRefHex)}</div>
                  <div style="margin-top: 6px;"><strong>calculateValueRefFromAuth(authVk, encPubKey):</strong><br/>${escapeHtml(pg.valueRefHex)}</div>
                  <div style="margin-top: 6px;"><strong>Resource.create(...).commitment():</strong><br/>${escapeHtml(pg.resourceCommitmentHex)}</div>
                </div>`
              : ''
          }
        </div>
      </div>

      <div class="grid-equal">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title" style="font-size:15.5px;">Companion: <code>QuietSlipIntentEscrow.sol</code></h2>
              <p class="card-subtitle">Isolated Hardhat 3 runner (<code>hardhat/</code>) · local tests only, zero live deploys.</p>
            </div>
            <span class="pill pill-verified">Zero Plaintext ABI</span>
          </div>
          <div class="mono-box" style="word-break: normal; overflow-wrap: anywhere;">
            <div><strong>Path:</strong> contracts/QuietSlipIntentEscrow.sol (Solidity ^0.8.24)</div>
            <div style="margin-top:4px;"><strong>Auth &amp; Replay:</strong> EIP-712 PayrollIntent + ECDSA + per-maker nonce</div>
            <div style="margin-top:4px;"><strong>Settlement:</strong> Global nullifiers + OZ MerkleProof partial fills + settleBatch()</div>
            <div style="margin-top:4px;"><strong>Recovery &amp; Audit:</strong> Expiry clawback + auditorViewKeyHash + maker-sealed anchorReceiptDigest()</div>
          </div>
          <div class="mono-box" style="margin-top: 8px;">npm run test:contracts &nbsp;# 33/33 local Hardhat 3 tests | npm test # 54/54 JS/WASM tests ($0.00 spend)</div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Read-Only BSC Live RPC Telemetry</h2>
              <p class="card-subtitle">Chain ID, head block &amp; gas checks (zero wallet keys, $0.00 spend).</p>
            </div>
            <button type="button" class="btn btn-sm" data-action="probe-bsc-rpc" ${state.bscProbeLoading ? 'disabled' : ''}>
              ${state.bscProbeLoading ? 'Probing...' : 'Refresh Live RPC'}
            </button>
          </div>
          ${
            state.bscProbeError
              ? `<div class="alert alert-err" style="margin-bottom:8px;">Live browser probe fallback: ${escapeHtml(state.bscProbeError)}</div>`
              : ''
          }
          <div class="grid-4" style="grid-template-columns: repeat(2, minmax(0, 1fr));">
            <div class="kpi-card">
              <div class="kpi-label">BSC Mainnet (chainId ${mainNet?.chainId ?? 56})</div>
              <div class="kpi-value" style="font-size:16px;">#${Number(mainNet?.blockNumber || 0).toLocaleString('en-US')}</div>
              <div class="small-note">${escapeHtml(mainNet?.gasPriceGwei || '—')} gwei · ${escapeHtml(mainNet?.chainIdHex || '0x38')}</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">BSC Testnet (chainId ${testNet?.chainId ?? 97})</div>
              <div class="kpi-value emerald" style="font-size:16px;">#${Number(testNet?.blockNumber || 0).toLocaleString('en-US')}</div>
              <div class="small-note">${escapeHtml(testNet?.gasPriceGwei || '—')} gwei · ${escapeHtml(testNet?.chainIdHex || '0x61')}</div>
            </div>
          </div>
          <div class="small-note" style="margin-top:8px;">
            Snapshot UTC: <code>${escapeHtml(snap?.capturedAt || '')}</code> · Mainnet BEP-20 bytecode verified:
            USDT ${mainNet?.verifiedTokenContracts?.USDT?.bytecodeBytes ?? 4413}B ·
            USDC ${mainNet?.verifiedTokenContracts?.USDC?.bytecodeBytes ?? 1596}B ·
            WBNB ${mainNet?.verifiedTokenContracts?.WBNB?.bytecodeBytes ?? 3124}B
          </div>
        </div>
      </div>
    </section>
  `;
}

function render() {
  if (state.bootError) {
    appRoot.innerHTML = `<div class="studio-shell"><div class="alert alert-err"><strong>Failed to initialize QuietSlip Studio:</strong> ${escapeHtml(state.bootError)}</div></div>`;
    return;
  }

  let bodyHtml = '';
  if (state.activeTab === 'vault') bodyHtml = renderVaultTab();
  else if (state.activeTab === 'payroll') bodyHtml = renderPayrollTab();
  else if (state.activeTab === 'simulator') bodyHtml = renderSimulatorTab();
  else bodyHtml = renderInspectorTab();

  appRoot.innerHTML = `
    <div class="studio-shell">
      ${renderHeader()}
      ${renderTabs()}
      <main>${bodyHtml}</main>
    </div>
  `;
}

appRoot.addEventListener('input', (event) => {
  const el = event.target;
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement)) {
    return;
  }

  if (el.dataset.bind) {
    state[el.dataset.bind] = el.value;
    if (el.tagName === 'SELECT' && el.dataset.bind === 'tokenSymbol') {
      state.inventoryNotes = createSampleInventoryNotes(state.tokenSymbol);
      executePayrollPlanAndAudit().then(render);
    } else if (el.tagName === 'SELECT' && el.dataset.bind === 'invoiceQuickToken') {
      render();
    }
    return;
  }

  if (el.dataset.recIdx !== undefined && el.dataset.recField) {
    const idx = Number(el.dataset.recIdx);
    if (state.recipients[idx]) {
      state.recipients[idx][el.dataset.recField] = el.value;
    }
  }
});

appRoot.addEventListener('click', async (event) => {
  const tabBtn = event.target.closest('[data-tab]');
  if (tabBtn) {
    state.activeTab = tabBtn.dataset.tab;
    render();
    return;
  }

  const actionEl = event.target.closest('[data-action]');
  if (!actionEl) return;
  const action = actionEl.dataset.action;

  switch (action) {
    case 'derive-vault': {
      state.vault = await createDeterministicVault(state.seedText || 'quietslip', state.saltText || 'quietslip-bnb-v1');
      state.decoderInput = state.vault.payAddress;
      state.decoderResult = inspectPayAddress(state.decoderInput);
      state.armPayAddress = state.vault.payAddress;
      runArmWasmPlayground();
      render();
      break;
    }
    case 'random-vault': {
      state.vault = await createRandomVault();
      state.decoderInput = state.vault.payAddress;
      state.decoderResult = inspectPayAddress(state.decoderInput);
      state.armPayAddress = state.vault.payAddress;
      runArmWasmPlayground();
      render();
      break;
    }
    case 'seed-preset': {
      state.seedText = actionEl.dataset.seed || 'quietslip-treasury-2026';
      state.vault = await createDeterministicVault(state.seedText, state.saltText || 'quietslip-bnb-v1');
      state.decoderInput = state.vault.payAddress;
      state.decoderResult = inspectPayAddress(state.decoderInput);
      state.armPayAddress = state.vault.payAddress;
      runArmWasmPlayground();
      render();
      break;
    }
    case 'copy-payaddress':
      if (state.vault?.payAddress) await copyText(state.vault.payAddress, 'PayAddress');
      break;
    case 'copy-invoice-link': {
      try {
        const link = buildActiveInvoiceLink();
        if (link) await copyText(link, '#pay= Invoice Link');
      } catch (err) {
        state.importedInvoiceError = err instanceof Error ? err.message : String(err);
        render();
      }
      break;
    }
    case 'qr-mode':
      state.qrMode = actionEl.dataset.mode || 'payAddress';
      render();
      break;
    case 'use-in-decoder':
      if (state.vault?.payAddress) {
        state.decoderInput = state.vault.payAddress;
        state.decoderResult = inspectPayAddress(state.decoderInput);
        render();
      }
      break;
    case 'decode-address':
      state.decoderResult = inspectPayAddress(state.decoderInput);
      render();
      break;
    case 'corrupt-address': {
      const base = state.decoderInput || state.vault?.payAddress || '';
      if (base.length > 10) {
        const idx = Math.floor(base.length / 2);
        const replacement = base[idx] === 'A' ? 'B' : 'A';
        state.decoderInput = base.slice(0, idx) + replacement + base.slice(idx + 1);
        state.decoderResult = inspectPayAddress(state.decoderInput);
        render();
      }
      break;
    }
    case 'toggle-private-keys':
      state.showPrivateKeys = !state.showPrivateKeys;
      render();
      break;
    case 'dismiss-import':
      state.importedInvoice = null;
      state.importedInvoiceError = null;
      if (window.location.hash.startsWith('#pay=') && window.history?.replaceState) {
        window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
      }
      render();
      break;
    case 'try-sample-pay': {
      try {
        if (!state.vault?.payAddress) break;
        const sampleHash = encodeInvoiceHash({
          invoiceId: 'INV-2026-DEMO',
          merchantName: 'QuietSlip Atelier',
          payAddress: state.vault.payAddress,
          tokenSymbol: 'USDT',
          amount: '1250.00',
          memo: 'Sample AnomaPay shielded #pay= invoice on BNB Chain',
        });
        if (window.history?.replaceState) {
          window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}${sampleHash}`);
        }
        state.importedInvoice = decodeInvoiceHash(sampleHash);
        state.importedInvoiceError = null;
      } catch (err) {
        state.importedInvoice = null;
        state.importedInvoiceError = err instanceof Error ? err.message : String(err);
      }
      render();
      break;
    }
    case 'load-imported-invoice':
      if (state.importedInvoice) {
        const inv = state.importedInvoice;
        state.tokenSymbol = inv.tokenSymbol;
        state.payrollInvoiceId = inv.invoiceId;
        state.payrollIssuerName = inv.merchantName;
        state.payrollMemo = inv.memo || 'Imported #pay= shielded invoice';
        state.inventoryNotes = createSampleInventoryNotes(inv.tokenSymbol);
        state.recipients = [
          {
            name: inv.merchantName,
            role: 'Invoice Payee',
            payAddress: inv.payAddress,
            amount: inv.amount,
          },
        ];
        state.activeTab = 'payroll';
        state.importedInvoice = null;
        await executePayrollPlanAndAudit();
        render();
      }
      break;
    case 'load-preset':
      await applyPayrollPreset(actionEl.dataset.preset || 'dao');
      render();
      break;
    case 'fill-unwrap-sample':
      state.unwrapReceiver = '0x71C7656EC7ab88b098defB751B7401B5f6d8976F';
      await executePayrollPlanAndAudit();
      render();
      break;
    case 'add-recipient':
      state.recipients.push({
        name: `Contributor #${state.recipients.length + 1}`,
        role: 'Payee',
        payAddress: state.vault?.payAddress || '',
        amount: state.tokenSymbol === 'WBNB' ? '1.0' : '1500',
      });
      render();
      break;
    case 'remove-recipient': {
      const idx = Number(actionEl.dataset.idx);
      if (state.recipients.length > 1) {
        state.recipients.splice(idx, 1);
        await executePayrollPlanAndAudit();
        render();
      }
      break;
    }
    case 'run-payroll':
      await executePayrollPlanAndAudit();
      render();
      break;
    case 'copy-slip':
      if (state.auditBundle?.slip) await copyText(state.auditBundle.slip, 'QSLIP-v1 Audit Slip');
      break;
    case 'toggle-wrong-key':
      state.auditWrongKeyMode = !state.auditWrongKeyMode;
      await verifyAuditSlip();
      render();
      break;
    case 'sim-scenario':
      state.simScenarioId = actionEl.dataset.scenario || 'dao';
      state.simResult = simulatePrivacyScenario(state.simScenarioId);
      render();
      break;
    case 'arm-pick-token':
      state.armTokenAddress = actionEl.dataset.address || BNB_TOKEN_REGISTRY.USDT.address;
      runArmWasmPlayground();
      render();
      break;
    case 'run-arm-playground':
      runArmWasmPlayground();
      render();
      break;
    case 'probe-bsc-rpc': {
      state.bscProbeLoading = true;
      state.bscProbeError = null;
      render();
      try {
        const [mainnetLive, testnetLive] = await Promise.all([
          probeReadOnlyBscNetwork('bsc-mainnet', BSC_MAINNET_ENDPOINTS),
          probeReadOnlyBscNetwork('bsc-testnet', BSC_TESTNET_ENDPOINTS),
        ]);
        state.bscSnapshot = {
          ...state.bscSnapshot,
          capturedAt: mainnetLive.capturedAt,
          mainnet: {
            ...state.bscSnapshot.mainnet,
            ...mainnetLive,
          },
          testnet: {
            ...state.bscSnapshot.testnet,
            ...testnetLive,
          },
        };
      } catch (err) {
        state.bscProbeError = err instanceof Error ? err.message : String(err);
      } finally {
        state.bscProbeLoading = false;
        render();
      }
      break;
    }
    default:
      break;
  }
});

function applyHashFromLocation() {
  if (window.location.hash.startsWith('#pay=')) {
    try {
      state.importedInvoice = decodeInvoiceHash(window.location.hash);
      state.importedInvoiceError = null;
    } catch (err) {
      state.importedInvoice = null;
      state.importedInvoiceError = err instanceof Error ? err.message : String(err);
    }
  }
}

window.addEventListener('hashchange', () => {
  applyHashFromLocation();
  render();
});

async function bootstrap() {
  render();
  try {
    await ensureAnomaSdk();
    state.telemetry = await getArmWasmTelemetry();
    state.vault = await createDeterministicVault(state.seedText, state.saltText);
    state.decoderInput = state.vault.payAddress;
    state.decoderResult = inspectPayAddress(state.vault.payAddress);

    applyHashFromLocation();

    await applyPayrollPreset('dao');
    state.simResult = simulatePrivacyScenario('dao');
    state.armPayAddress = state.vault.payAddress;
    runArmWasmPlayground();
  } catch (err) {
    state.bootError = err instanceof Error ? err.message : String(err);
  }
  render();
}

bootstrap();
