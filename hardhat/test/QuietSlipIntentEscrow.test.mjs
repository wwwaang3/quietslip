import { expect } from 'chai';
import { network } from 'hardhat';
import { ethers } from 'ethers';
import {
  PAYROLL_INTENT_EIP712_TYPES,
  buildSortedMerkleTree,
  computeAuditorViewKeyHash as jsComputeAuditorViewKeyHash,
  computeFillLeaf as jsComputeFillLeaf,
} from '../../src/core/escrowIntent.mjs';

function randomBytes32(tag) {
  return ethers.keccak256(ethers.toUtf8Bytes(tag));
}

describe('QuietSlipIntentEscrow', function () {
  let conn;
  let hhEthers;
  let networkHelpers;
  let escrow;
  let token;
  let maker;
  let relayer;
  let recipientA;
  let recipientB;
  let recipientC;
  let recipientD;
  let attacker;
  let chainId;

  async function buildDomain() {
    return {
      name: 'QuietSlipIntentEscrow',
      version: '1',
      chainId,
      verifyingContract: await escrow.getAddress(),
    };
  }

  async function signIntent(signer, intent) {
    const domain = await buildDomain();
    return signer.signTypedData(domain, PAYROLL_INTENT_EIP712_TYPES, intent);
  }

  function makePlan(invoiceTag, labelTag, viewKeyTag, items) {
    const invoiceCommitment = randomBytes32(invoiceTag);
    const labelRef = randomBytes32(labelTag);
    const viewKeyDigest = randomBytes32(viewKeyTag);
    const auditorViewKeyHash = jsComputeAuditorViewKeyHash(invoiceCommitment, viewKeyDigest);

    const leaves = items.map((it) =>
      jsComputeFillLeaf({
        invoiceCommitment,
        labelRef,
        receiver: it.receiver,
        fillAmount: it.fillAmount,
        nullifier: it.nullifier,
        resourceCommitment: it.resourceCommitment,
      }),
    );
    const tree = buildSortedMerkleTree(leaves);
    const fillItems = items.map((it, idx) => ({
      receiver: it.receiver,
      fillAmount: it.fillAmount,
      nullifier: it.nullifier,
      resourceCommitment: it.resourceCommitment,
      receiptDigest: it.receiptDigest,
      merkleProof: tree.getProof(idx),
    }));
    const totalAmount = items.reduce((acc, it) => acc + it.fillAmount, 0n);

    return {
      invoiceCommitment,
      labelRef,
      viewKeyDigest,
      auditorViewKeyHash,
      payrollRoot: tree.root,
      totalAmount,
      fillItems,
      leaves,
    };
  }

  async function openSampleEscrow({
    invoiceTag = 'INV-OTC-9042',
    labelTag = 'LABEL-USDT-BSC56',
    viewKeyTag = 'AUDIT-KEY-1',
    nonce = 1n,
    maxFills = 1n,
    ttlSeconds = 3600,
    items,
  }) {
    const plan = makePlan(invoiceTag, labelTag, viewKeyTag, items);
    const latestTs = await networkHelpers.time.latest();
    const expiry = BigInt(latestTs + ttlSeconds);
    const intent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: plan.totalAmount,
      maxFills,
      expiry,
      nonce,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const sig = await signIntent(maker, intent);
    await token.connect(maker).approve(await escrow.getAddress(), plan.totalAmount);
    const tx = await escrow.connect(relayer).openEscrowIntent(intent, sig);
    await tx.wait();
    const intentId = await escrow.hashIntent(intent);
    return { intentId, intent, sig, plan, expiry };
  }

  beforeEach(async function () {
    conn = await network.create();
    hhEthers = conn.ethers;
    networkHelpers = conn.networkHelpers;
    [maker, relayer, recipientA, recipientB, recipientC, recipientD, attacker] =
      await hhEthers.getSigners();
    const net = await hhEthers.provider.getNetwork();
    chainId = net.chainId;

    const Token = await hhEthers.getContractFactory('MockBEP20');
    token = await Token.deploy('Tether USD Mock', 'mUSDT');
    await token.waitForDeployment();
    await token.mint(maker.address, ethers.parseUnits('1000000', 18));

    const Escrow = await hhEthers.getContractFactory('QuietSlipIntentEscrow');
    escrow = await Escrow.deploy();
    await escrow.waitForDeployment();
  });

  afterEach(async function () {
    await conn?.close();
  });

  it('01. settles a full single-fill OTC invoice via relayer EIP-712 intent with exact balances', async function () {
    const amount = ethers.parseUnits('125000', 18);
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: amount,
        nullifier: randomBytes32('null-otc-1'),
        resourceCommitment: randomBytes32('cmt-otc-1'),
        receiptDigest: randomBytes32('qslip-sha256-otc-1'),
      },
    ];

    const { intentId, plan } = await openSampleEscrow({
      nonce: 10n,
      maxFills: 1n,
      items,
    });

    expect(await token.balanceOf(await escrow.getAddress())).to.equal(amount);
    expect(await escrow.remainingAmount(intentId)).to.equal(amount);

    await expect(escrow.connect(relayer).settleFill(intentId, plan.fillItems[0]))
      .to.emit(escrow, 'FillSettled')
      .withArgs(
        intentId,
        items[0].nullifier,
        recipientA.address,
        amount,
        amount,
        0n,
        items[0].resourceCommitment,
        items[0].receiptDigest,
        true,
      );

    expect(await token.balanceOf(recipientA.address)).to.equal(amount);
    expect(await token.balanceOf(await escrow.getAddress())).to.equal(0n);
    expect(await escrow.remainingAmount(intentId)).to.equal(0n);
    expect(await escrow.nullifierSpent(items[0].nullifier)).to.equal(true);
    const state = await escrow.getEscrow(intentId);
    expect(state.settled).to.equal(true);
    expect(state.filledCount).to.equal(1n);
  });

  it('02. matches JS escrowIntent leaf & auditor view-key hash bit-for-bit with Solidity', async function () {
    const invoiceCommitment = randomBytes32('parity-inv');
    const labelRef = randomBytes32('parity-label');
    const viewKeyDigest = randomBytes32('parity-view');
    const nullifier = randomBytes32('parity-null');
    const resourceCommitment = randomBytes32('parity-cmt');
    const fillAmount = ethers.parseUnits('4250.75', 18);

    const solLeaf = await escrow.computeFillLeaf(
      invoiceCommitment,
      labelRef,
      recipientA.address,
      fillAmount,
      nullifier,
      resourceCommitment,
    );
    const jsLeaf = jsComputeFillLeaf({
      invoiceCommitment,
      labelRef,
      receiver: recipientA.address,
      fillAmount,
      nullifier,
      resourceCommitment,
    });
    expect(solLeaf).to.equal(jsLeaf);

    const solViewHash = await escrow.computeAuditorViewKeyHash(invoiceCommitment, viewKeyDigest);
    const jsViewHash = jsComputeAuditorViewKeyHash(invoiceCommitment, viewKeyDigest);
    expect(solViewHash).to.equal(jsViewHash);
  });

  it('03. executes progressive partial fills across 3 payroll tranches until settled', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('8500', 18),
        nullifier: randomBytes32('dao-null-1'),
        resourceCommitment: randomBytes32('dao-cmt-1'),
        receiptDigest: randomBytes32('dao-rcpt-1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('7200', 18),
        nullifier: randomBytes32('dao-null-2'),
        resourceCommitment: randomBytes32('dao-cmt-2'),
        receiptDigest: randomBytes32('dao-rcpt-2'),
      },
      {
        receiver: recipientC.address,
        fillAmount: ethers.parseUnits('6800', 18),
        nullifier: randomBytes32('dao-null-3'),
        resourceCommitment: randomBytes32('dao-cmt-3'),
        receiptDigest: randomBytes32('dao-rcpt-3'),
      },
    ];
    const total = ethers.parseUnits('22500', 18);
    const { intentId, plan } = await openSampleEscrow({
      invoiceTag: 'INV-DAO-PARTIAL',
      nonce: 21n,
      maxFills: 3n,
      items,
    });

    await escrow.settleFill(intentId, plan.fillItems[0]);
    expect(await escrow.remainingAmount(intentId)).to.equal(total - items[0].fillAmount);
    expect((await escrow.getEscrow(intentId)).settled).to.equal(false);

    await escrow.settleFill(intentId, plan.fillItems[1]);
    expect(await escrow.remainingAmount(intentId)).to.equal(items[2].fillAmount);
    expect((await escrow.getEscrow(intentId)).filledCount).to.equal(2n);

    await escrow.settleFill(intentId, plan.fillItems[2]);
    expect(await escrow.remainingAmount(intentId)).to.equal(0n);
    expect((await escrow.getEscrow(intentId)).settled).to.equal(true);
    expect(await token.balanceOf(recipientA.address)).to.equal(items[0].fillAmount);
    expect(await token.balanceOf(recipientB.address)).to.equal(items[1].fillAmount);
    expect(await token.balanceOf(recipientC.address)).to.equal(items[2].fillAmount);
  });

  it('04. settles a 4-recipient Creator split atomically via settleBatch()', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('7.4', 18),
        nullifier: randomBytes32('cr-n1'),
        resourceCommitment: randomBytes32('cr-c1'),
        receiptDigest: randomBytes32('cr-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('4.625', 18),
        nullifier: randomBytes32('cr-n2'),
        resourceCommitment: randomBytes32('cr-c2'),
        receiptDigest: randomBytes32('cr-r2'),
      },
      {
        receiver: recipientC.address,
        fillAmount: ethers.parseUnits('3.7', 18),
        nullifier: randomBytes32('cr-n3'),
        resourceCommitment: randomBytes32('cr-c3'),
        receiptDigest: randomBytes32('cr-r3'),
      },
      {
        receiver: recipientD.address,
        fillAmount: ethers.parseUnits('2.775', 18),
        nullifier: randomBytes32('cr-n4'),
        resourceCommitment: randomBytes32('cr-c4'),
        receiptDigest: randomBytes32('cr-r4'),
      },
    ];
    const { intentId, plan } = await openSampleEscrow({
      invoiceTag: 'INV-GRANT-408',
      nonce: 33n,
      maxFills: 4n,
      items,
    });

    await escrow.settleBatch(intentId, plan.fillItems);
    expect((await escrow.getEscrow(intentId)).settled).to.equal(true);
    expect(await token.balanceOf(await escrow.getAddress())).to.equal(0n);
    expect(await token.balanceOf(recipientD.address)).to.equal(ethers.parseUnits('2.775', 18));
  });

  it('05. reverts on double-nullifier reuse within same escrow and across distinct escrows', async function () {
    const sharedNullifier = randomBytes32('dup-nullifier');
    const itemsA = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('1000', 18),
        nullifier: sharedNullifier,
        resourceCommitment: randomBytes32('dup-c1'),
        receiptDigest: randomBytes32('dup-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('1000', 18),
        nullifier: randomBytes32('dup-nullifier-2'),
        resourceCommitment: randomBytes32('dup-c2'),
        receiptDigest: randomBytes32('dup-r2'),
      },
    ];
    const escrow1 = await openSampleEscrow({ nonce: 40n, maxFills: 2n, items: itemsA });
    await escrow.settleFill(escrow1.intentId, escrow1.plan.fillItems[0]);

    // Same escrow replay
    await expect(escrow.settleFill(escrow1.intentId, escrow1.plan.fillItems[0]))
      .to.be.revertedWithCustomError(escrow, 'NullifierAlreadySpent')
      .withArgs(sharedNullifier);

    // Cross-escrow replay
    const itemsB = [
      {
        receiver: recipientC.address,
        fillAmount: ethers.parseUnits('500', 18),
        nullifier: sharedNullifier,
        resourceCommitment: randomBytes32('dup-c3'),
        receiptDigest: randomBytes32('dup-r3'),
      },
    ];
    const escrow2 = await openSampleEscrow({
      invoiceTag: 'INV-OTHER',
      nonce: 41n,
      maxFills: 1n,
      items: itemsB,
    });
    await expect(escrow.settleFill(escrow2.intentId, escrow2.plan.fillItems[0]))
      .to.be.revertedWithCustomError(escrow, 'NullifierAlreadySpent')
      .withArgs(sharedNullifier);
  });

  it('06. reverts on replayed EIP-712 nonce and tampered / wrong-signer signatures', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('500', 18),
        nullifier: randomBytes32('sig-n1'),
        resourceCommitment: randomBytes32('sig-c1'),
        receiptDigest: randomBytes32('sig-r1'),
      },
    ];
    const opened = await openSampleEscrow({ nonce: 50n, maxFills: 1n, items });

    // Nonce replay with identical intent
    await token.connect(maker).approve(await escrow.getAddress(), opened.plan.totalAmount);
    await expect(escrow.openEscrowIntent(opened.intent, opened.sig))
      .to.be.revertedWithCustomError(escrow, 'NonceAlreadyUsed')
      .withArgs(maker.address, 50n);

    // Wrong signer
    const badIntent = { ...opened.intent, nonce: 51n };
    const attackerSig = await signIntent(attacker, badIntent);
    await expect(escrow.openEscrowIntent(badIntent, attackerSig)).to.be.revertedWithCustomError(
      escrow,
      'InvalidIntentSignature',
    );

    // Tampered payload after maker signs
    const tamperedIntent = { ...badIntent, totalAmount: ethers.parseUnits('999', 18) };
    const makerSig = await signIntent(maker, badIntent);
    await expect(escrow.openEscrowIntent(tamperedIntent, makerSig)).to.be.revertedWithCustomError(
      escrow,
      'InvalidIntentSignature',
    );
  });

  it('07. reverts on invalid partial-fill Merkle proofs (substituted receiver or inflated amount)', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('1000', 18),
        nullifier: randomBytes32('mp-n1'),
        resourceCommitment: randomBytes32('mp-c1'),
        receiptDigest: randomBytes32('mp-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('1000', 18),
        nullifier: randomBytes32('mp-n2'),
        resourceCommitment: randomBytes32('mp-c2'),
        receiptDigest: randomBytes32('mp-r2'),
      },
    ];
    const { intentId, plan } = await openSampleEscrow({ nonce: 60n, maxFills: 2n, items });

    // Receiver substitution
    await expect(
      escrow.settleFill(intentId, { ...plan.fillItems[0], receiver: attacker.address }),
    ).to.be.revertedWithCustomError(escrow, 'InvalidFillProof');

    // Amount inflation
    await expect(
      escrow.settleFill(intentId, {
        ...plan.fillItems[0],
        fillAmount: ethers.parseUnits('1500', 18),
      }),
    ).to.be.revertedWithCustomError(escrow, 'InvalidFillProof');
  });

  it('08. enforces expiry on fills and executes maker-only clawback of unfilled remainder', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('3000', 18),
        nullifier: randomBytes32('exp-n1'),
        resourceCommitment: randomBytes32('exp-c1'),
        receiptDigest: randomBytes32('exp-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('7000', 18),
        nullifier: randomBytes32('exp-n2'),
        resourceCommitment: randomBytes32('exp-c2'),
        receiptDigest: randomBytes32('exp-r2'),
      },
    ];
    const { intentId, plan, expiry } = await openSampleEscrow({
      nonce: 70n,
      maxFills: 2n,
      ttlSeconds: 600,
      items,
    });

    // Partial fill of 3,000 before expiry
    await escrow.settleFill(intentId, plan.fillItems[0]);

    // Cannot claw back before expiry
    await expect(escrow.connect(maker).clawbackExpired(intentId)).to.be.revertedWithCustomError(
      escrow,
      'EscrowNotExpired',
    );

    // Advance past expiry
    await networkHelpers.time.increaseTo(expiry + 5n);

    // Late fill reverts
    await expect(escrow.settleFill(intentId, plan.fillItems[1])).to.be.revertedWithCustomError(
      escrow,
      'EscrowExpired',
    );

    // Non-maker cannot claw back
    await expect(escrow.connect(attacker).clawbackExpired(intentId)).to.be.revertedWithCustomError(
      escrow,
      'UnauthorizedMaker',
    );

    const makerBalBefore = await token.balanceOf(maker.address);
    await expect(escrow.connect(maker).clawbackExpired(intentId))
      .to.emit(escrow, 'EscrowClawedBack');
    const makerBalAfter = await token.balanceOf(maker.address);
    expect(makerBalAfter - makerBalBefore).to.equal(ethers.parseUnits('7000', 18));
    expect(await escrow.remainingAmount(intentId)).to.equal(0n);

    // Repeat clawback reverts
    await expect(escrow.connect(maker).clawbackExpired(intentId)).to.be.revertedWithCustomError(
      escrow,
      'EscrowAlreadyCancelled',
    );
  });

  it('09. verifies selective auditor view-key hash and QSLIP-v1 receipt binding without leaking plaintext', async function () {
    const receiptDigest = randomBytes32('qslip-v1-sha256-proof');
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('4200', 18),
        nullifier: randomBytes32('aud-n1'),
        resourceCommitment: randomBytes32('aud-c1'),
        receiptDigest,
      },
    ];
    const { intentId, plan } = await openSampleEscrow({
      invoiceTag: 'INV-AUDIT-01',
      viewKeyTag: 'AUDITOR-VIEW-SECRET',
      nonce: 80n,
      maxFills: 1n,
      items,
    });
    await escrow.settleFill(intentId, plan.fillItems[0]);

    expect(await escrow.verifyAuditorViewKey(intentId, plan.viewKeyDigest)).to.equal(true);
    expect(await escrow.verifyAuditorViewKey(intentId, randomBytes32('WRONG-KEY'))).to.equal(false);
    expect(await escrow.verifyAuditorViewKey(intentId, ethers.ZeroHash)).to.equal(false);

    expect(
      await escrow.verifyAuditorReceiptBinding(
        intentId,
        items[0].nullifier,
        plan.viewKeyDigest,
        receiptDigest,
      ),
    ).to.equal(true);
    expect(
      await escrow.verifyAuditorReceiptBinding(
        intentId,
        items[0].nullifier,
        randomBytes32('WRONG-KEY'),
        receiptDigest,
      ),
    ).to.equal(false);
    expect(
      await escrow.verifyAuditorReceiptBinding(
        intentId,
        items[0].nullifier,
        plan.viewKeyDigest,
        randomBytes32('TAMPERED-DIGEST'),
      ),
    ).to.equal(false);
  });

  it('10. enforces maxFills cap, empty batch guard, and zero-plaintext ABI surface', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('500', 18),
        nullifier: randomBytes32('cap-n1'),
        resourceCommitment: randomBytes32('cap-c1'),
        receiptDigest: randomBytes32('cap-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('500', 18),
        nullifier: randomBytes32('cap-n2'),
        resourceCommitment: randomBytes32('cap-c2'),
        receiptDigest: randomBytes32('cap-r2'),
      },
    ];
    const { intentId, plan } = await openSampleEscrow({
      nonce: 90n,
      maxFills: 1n,
      items,
    });

    await expect(escrow.settleBatch(intentId, [])).to.be.revertedWithCustomError(
      escrow,
      'EmptyBatch',
    );

    await escrow.settleFill(intentId, plan.fillItems[0]);
    await expect(escrow.settleFill(intentId, plan.fillItems[1]))
      .to.be.revertedWithCustomError(escrow, 'MaxFillsExceeded')
      .withArgs(intentId, 1n);

    // Verify zero plaintext string fields on all QuietSlip functions & events
    // (only OpenZeppelin's standard EIP-5267 eip712Domain() returns static domain name/version strings)
    const fragments = escrow.interface.fragments.filter(
      (f) => (f.type === 'function' || f.type === 'event') && f.name !== 'eip712Domain',
    );
    for (const frag of fragments) {
      for (const inp of frag.inputs || []) {
        expect(inp.type).to.not.equal('string', `unexpected string input on ${frag.name}`);
      }
      for (const out of frag.outputs || []) {
        expect(out.type).to.not.equal('string', `unexpected string output on ${frag.name}`);
      }
    }
  });

  it('11. rejects invalid escrow open parameters (zero address, amount, maxFills, expiry, commitments)', async function () {
    const latestTs = await networkHelpers.time.latest();
    const base = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: ethers.parseUnits('100', 18),
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 100n,
      invoiceCommitment: randomBytes32('val-inv'),
      payrollRoot: randomBytes32('val-root'),
      auditorViewKeyHash: randomBytes32('val-aud'),
      labelRef: randomBytes32('val-lbl'),
    };
    const dummySig = '0x' + '00'.repeat(65);

    await expect(
      escrow.openEscrowIntent({ ...base, token: ethers.ZeroAddress }, dummySig),
    ).to.be.revertedWithCustomError(escrow, 'ZeroAddress');
    await expect(
      escrow.openEscrowIntent({ ...base, totalAmount: 0n }, dummySig),
    ).to.be.revertedWithCustomError(escrow, 'ZeroAmount');
    await expect(
      escrow.openEscrowIntent({ ...base, maxFills: 0n }, dummySig),
    ).to.be.revertedWithCustomError(escrow, 'InvalidMaxFills');
    await expect(
      escrow.openEscrowIntent({ ...base, expiry: BigInt(latestTs - 1) }, dummySig),
    ).to.be.revertedWithCustomError(escrow, 'InvalidExpiry');
    await expect(
      escrow.openEscrowIntent({ ...base, invoiceCommitment: ethers.ZeroHash }, dummySig),
    ).to.be.revertedWithCustomError(escrow, 'ZeroCommitment');
  });

  it('12. rejects FillExceedsRemaining and clawback after full settlement', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('1000', 18),
        nullifier: randomBytes32('rem-n1'),
        resourceCommitment: randomBytes32('rem-c1'),
        receiptDigest: randomBytes32('rem-r1'),
      },
    ];
    const { intentId, plan, expiry } = await openSampleEscrow({
      nonce: 110n,
      maxFills: 1n,
      items,
    });
    await escrow.settleFill(intentId, plan.fillItems[0]);

    await networkHelpers.time.increaseTo(expiry + 5n);
    await expect(escrow.connect(maker).clawbackExpired(intentId)).to.be.revertedWithCustomError(
      escrow,
      'EscrowAlreadySettled',
    );

    // Separate test for FillExceedsRemaining using mismatched totalAmount > fill sum? No: totalAmount < fill
    const invC = randomBytes32('over-inv');
    const lbl = randomBytes32('over-lbl');
    const viewHash = jsComputeAuditorViewKeyHash(invC, randomBytes32('over-vk'));
    const overItem = {
      receiver: recipientB.address,
      fillAmount: ethers.parseUnits('500', 18),
      nullifier: randomBytes32('over-n1'),
      resourceCommitment: randomBytes32('over-c1'),
      receiptDigest: randomBytes32('over-r1'),
    };
    const overLeaf = jsComputeFillLeaf({
      invoiceCommitment: invC,
      labelRef: lbl,
      receiver: overItem.receiver,
      fillAmount: overItem.fillAmount,
      nullifier: overItem.nullifier,
      resourceCommitment: overItem.resourceCommitment,
    });
    const tree = buildSortedMerkleTree([overLeaf]);
    const latestTs = await networkHelpers.time.latest();
    const underfundedIntent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: ethers.parseUnits('400', 18),
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 111n,
      invoiceCommitment: invC,
      payrollRoot: tree.root,
      auditorViewKeyHash: viewHash,
      labelRef: lbl,
    };
    const sig = await signIntent(maker, underfundedIntent);
    await token.connect(maker).approve(await escrow.getAddress(), underfundedIntent.totalAmount);
    await escrow.openEscrowIntent(underfundedIntent, sig);
    const overId = await escrow.hashIntent(underfundedIntent);

    await expect(
      escrow.settleFill(overId, { ...overItem, merkleProof: tree.getProof(0) }),
    ).to.be.revertedWithCustomError(escrow, 'FillExceedsRemaining');
  });

  it('13. reverts cleanly on unknown escrow IDs and exposes valid EIP-712 domainSeparator()', async function () {
    const missingId = randomBytes32('does-not-exist');
    await expect(escrow.getEscrow(missingId)).to.be.revertedWithCustomError(
      escrow,
      'EscrowNotFound',
    );
    await expect(escrow.remainingAmount(missingId)).to.be.revertedWithCustomError(
      escrow,
      'EscrowNotFound',
    );
    expect(await escrow.verifyAuditorViewKey(missingId, randomBytes32('any'))).to.equal(false);

    const ds = await escrow.domainSeparator();
    expect(ds).to.match(/^0x[0-9a-f]{64}$/);
  });

  it('14. blocks cross-invoice auditor view-key hash replay', async function () {
    const sharedViewKey = randomBytes32('SHARED-SECRET-VIEW-KEY');
    const invA = randomBytes32('INV-ALPHA');
    const invB = randomBytes32('INV-BETA');
    const hashA = await escrow.computeAuditorViewKeyHash(invA, sharedViewKey);
    const hashB = await escrow.computeAuditorViewKeyHash(invB, sharedViewKey);
    expect(hashA).to.not.equal(hashB);
  });
});
