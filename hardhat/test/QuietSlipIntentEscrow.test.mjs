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

  it('15. rejects high-s malleable EIP-712 signatures via OZ ECDSA', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('250', 18),
        nullifier: randomBytes32('mal-n1'),
        resourceCommitment: randomBytes32('mal-c1'),
        receiptDigest: randomBytes32('mal-r1'),
      },
    ];
    const plan = makePlan('INV-MAL', 'LBL-MAL', 'VK-MAL', items);
    const latestTs = await networkHelpers.time.latest();
    const intent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: plan.totalAmount,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 201n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const sig = ethers.Signature.from(await signIntent(maker, intent));
    const secp256k1N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
    const highS = ethers.toBeHex(secp256k1N - BigInt(sig.s), 32);
    const flippedV = sig.v === 27 ? 28 : 27;
    const malleableSig = ethers.concat([sig.r, highS, ethers.toBeHex(flippedV, 1)]);

    await token.connect(maker).approve(await escrow.getAddress(), plan.totalAmount);
    await expect(escrow.connect(relayer).openEscrowIntent(intent, malleableSig))
      .to.be.revertedWithCustomError(escrow, 'ECDSAInvalidSignatureS');
  });

  it('16. rejects malformed 64-byte compact and invalid-v signatures', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('100', 18),
        nullifier: randomBytes32('len-n1'),
        resourceCommitment: randomBytes32('len-c1'),
        receiptDigest: randomBytes32('len-r1'),
      },
    ];
    const plan = makePlan('INV-LEN', 'LBL-LEN', 'VK-LEN', items);
    const latestTs = await networkHelpers.time.latest();
    const intent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: plan.totalAmount,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 202n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const sig = ethers.Signature.from(await signIntent(maker, intent));
    const compact64 = ethers.concat([sig.r, sig.yParityAndS]);
    const badVSig = ethers.concat([sig.r, sig.s, '0x1f']);

    await expect(escrow.openEscrowIntent(intent, compact64))
      .to.be.revertedWithCustomError(escrow, 'ECDSAInvalidSignatureLength')
      .withArgs(64n);
    await expect(escrow.openEscrowIntent(intent, badVSig))
      .to.be.revertedWithCustomError(escrow, 'ECDSAInvalidSignature');
  });

  it('17. rejects cross-chainId and cross-verifyingContract EIP-712 domain replays', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('150', 18),
        nullifier: randomBytes32('dom-n1'),
        resourceCommitment: randomBytes32('dom-c1'),
        receiptDigest: randomBytes32('dom-r1'),
      },
    ];
    const plan = makePlan('INV-DOM', 'LBL-DOM', 'VK-DOM', items);
    const latestTs = await networkHelpers.time.latest();
    const intent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: plan.totalAmount,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 203n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const escrowAddr = await escrow.getAddress();
    const wrongChainSig = await maker.signTypedData(
      { name: 'QuietSlipIntentEscrow', version: '1', chainId: 56n, verifyingContract: escrowAddr },
      PAYROLL_INTENT_EIP712_TYPES,
      intent,
    );
    const wrongContractSig = await maker.signTypedData(
      { name: 'QuietSlipIntentEscrow', version: '1', chainId, verifyingContract: recipientD.address },
      PAYROLL_INTENT_EIP712_TYPES,
      intent,
    );

    await token.connect(maker).approve(escrowAddr, plan.totalAmount);
    await expect(escrow.openEscrowIntent(intent, wrongChainSig)).to.be.revertedWithCustomError(
      escrow,
      'InvalidIntentSignature',
    );
    await expect(escrow.openEscrowIntent(intent, wrongContractSig)).to.be.revertedWithCustomError(
      escrow,
      'InvalidIntentSignature',
    );
  });

  it('18. rejects EOA token addresses and self-referential maker/token/receiver addresses', async function () {
    const escrowAddr = await escrow.getAddress();
    const latestTs = await networkHelpers.time.latest();
    const base = {
      maker: maker.address,
      token: recipientD.address, // EOA with no code
      totalAmount: ethers.parseUnits('100', 18),
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 204n,
      invoiceCommitment: randomBytes32('eoa-inv'),
      payrollRoot: randomBytes32('eoa-root'),
      auditorViewKeyHash: randomBytes32('eoa-aud'),
      labelRef: randomBytes32('eoa-lbl'),
    };
    const dummySig = '0x' + '00'.repeat(65);

    await expect(escrow.openEscrowIntent(base, dummySig))
      .to.be.revertedWithCustomError(escrow, 'TokenNotContract')
      .withArgs(recipientD.address);
    await expect(escrow.openEscrowIntent({ ...base, token: escrowAddr }, dummySig))
      .to.be.revertedWithCustomError(escrow, 'SelfAddressNotAllowed');
    await expect(
      escrow.openEscrowIntent({ ...base, maker: escrowAddr, token: await token.getAddress() }, dummySig),
    ).to.be.revertedWithCustomError(escrow, 'SelfAddressNotAllowed');

    const selfFillItems = [
      {
        receiver: escrowAddr,
        fillAmount: ethers.parseUnits('100', 18),
        nullifier: randomBytes32('self-n1'),
        resourceCommitment: randomBytes32('self-c1'),
        receiptDigest: randomBytes32('self-r1'),
      },
    ];
    const opened = await openSampleEscrow({ nonce: 205n, maxFills: 1n, items: selfFillItems });
    await expect(escrow.settleFill(opened.intentId, opened.plan.fillItems[0]))
      .to.be.revertedWithCustomError(escrow, 'SelfAddressNotAllowed');
  });

  it('19. rejects fee-on-transfer tokens via balance-delta check', async function () {
    const FeeToken = await hhEthers.getContractFactory('MockFeeOnTransferBEP20');
    const feeToken = await FeeToken.deploy(attacker.address);
    await feeToken.waitForDeployment();
    const amount = ethers.parseUnits('1000', 18);
    await feeToken.mint(maker.address, amount);

    const plan = makePlan('INV-FEE', 'LBL-FEE', 'VK-FEE', [
      {
        receiver: recipientA.address,
        fillAmount: amount,
        nullifier: randomBytes32('fee-n1'),
        resourceCommitment: randomBytes32('fee-c1'),
        receiptDigest: randomBytes32('fee-r1'),
      },
    ]);
    const latestTs = await networkHelpers.time.latest();
    const intent = {
      maker: maker.address,
      token: await feeToken.getAddress(),
      totalAmount: amount,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 206n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const sig = await signIntent(maker, intent);
    await feeToken.connect(maker).approve(await escrow.getAddress(), amount);
    await expect(escrow.openEscrowIntent(intent, sig))
      .to.be.revertedWithCustomError(escrow, 'UnexpectedTransferAmount')
      .withArgs(amount, ethers.parseUnits('990', 18));
  });

  it('20. supports void-returning legacy BEP-20 tokens (USDT-style SafeERC20)', async function () {
    const NoRet = await hhEthers.getContractFactory('MockNoReturnBEP20');
    const noRet = await NoRet.deploy();
    await noRet.waitForDeployment();
    const amount = ethers.parseUnits('500', 18);
    await noRet.mint(maker.address, amount);

    const plan = makePlan('INV-NORET', 'LBL-NORET', 'VK-NORET', [
      {
        receiver: recipientA.address,
        fillAmount: amount,
        nullifier: randomBytes32('noret-n1'),
        resourceCommitment: randomBytes32('noret-c1'),
        receiptDigest: randomBytes32('noret-r1'),
      },
    ]);
    const latestTs = await networkHelpers.time.latest();
    const intent = {
      maker: maker.address,
      token: await noRet.getAddress(),
      totalAmount: amount,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 207n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const sig = await signIntent(maker, intent);
    await noRet.connect(maker).approve(await escrow.getAddress(), amount);
    await escrow.connect(relayer).openEscrowIntent(intent, sig);
    const intentId = await escrow.hashIntent(intent);
    await escrow.connect(relayer).settleFill(intentId, plan.fillItems[0]);
    expect(await noRet.balanceOf(recipientA.address)).to.equal(amount);
  });

  it('21. rejects false-return and short-pull hostile ERC-20 mocks', async function () {
    const FalseTok = await hhEthers.getContractFactory('MockFalseReturnBEP20');
    const falseTok = await FalseTok.deploy();
    await falseTok.waitForDeployment();

    const ShortTok = await hhEthers.getContractFactory('MockShortPullBEP20');
    const shortTok = await ShortTok.deploy();
    await shortTok.waitForDeployment();

    const amount = ethers.parseUnits('200', 18);
    const plan = makePlan('INV-HOST', 'LBL-HOST', 'VK-HOST', [
      {
        receiver: recipientA.address,
        fillAmount: amount,
        nullifier: randomBytes32('host-n1'),
        resourceCommitment: randomBytes32('host-c1'),
        receiptDigest: randomBytes32('host-r1'),
      },
    ]);
    const latestTs = await networkHelpers.time.latest();

    const falseIntent = {
      maker: maker.address,
      token: await falseTok.getAddress(),
      totalAmount: amount,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 208n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    await expect(escrow.openEscrowIntent(falseIntent, await signIntent(maker, falseIntent)))
      .to.be.revertedWithCustomError(escrow, 'SafeERC20FailedOperation');

    const shortIntent = { ...falseIntent, token: await shortTok.getAddress(), nonce: 209n };
    await expect(escrow.openEscrowIntent(shortIntent, await signIntent(maker, shortIntent)))
      .to.be.revertedWithCustomError(escrow, 'UnexpectedTransferAmount')
      .withArgs(amount, 0n);
  });

  it('22. converts downward-rebase balance drop in _pullExact into UnexpectedTransferAmount instead of underflow panic', async function () {
    const DropTok = await hhEthers.getContractFactory('MockDownwardRebaseBEP20');
    const dropTok = await DropTok.deploy();
    await dropTok.waitForDeployment();
    const amount = ethers.parseUnits('100', 18);
    await dropTok.mint(maker.address, amount * 2n);
    await dropTok.mint(await escrow.getAddress(), 50n); // pre-existing balance

    const plan = makePlan('INV-DROP', 'LBL-DROP', 'VK-DROP', [
      {
        receiver: recipientA.address,
        fillAmount: amount,
        nullifier: randomBytes32('drop-n1'),
        resourceCommitment: randomBytes32('drop-c1'),
        receiptDigest: randomBytes32('drop-r1'),
      },
    ]);
    const latestTs = await networkHelpers.time.latest();
    const intent = {
      maker: maker.address,
      token: await dropTok.getAddress(),
      totalAmount: amount,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 210n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const sig = await signIntent(maker, intent);
    await dropTok.connect(maker).approve(await escrow.getAddress(), amount);
    await expect(escrow.openEscrowIntent(intent, sig))
      .to.be.revertedWithCustomError(escrow, 'UnexpectedTransferAmount')
      .withArgs(amount, 0n);
  });

  it('23. blocks reentrancy during settleFill and clawbackExpired via nonReentrant guard', async function () {
    const ReentTok = await hhEthers.getContractFactory('MockReentrantBEP20');
    const reentTok = await ReentTok.deploy();
    await reentTok.waitForDeployment();
    const escrowAddr = await escrow.getAddress();
    const amount = ethers.parseUnits('1000', 18);
    await reentTok.mint(maker.address, amount);

    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('400', 18),
        nullifier: randomBytes32('re-n1'),
        resourceCommitment: randomBytes32('re-c1'),
        receiptDigest: randomBytes32('re-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('600', 18),
        nullifier: randomBytes32('re-n2'),
        resourceCommitment: randomBytes32('re-c2'),
        receiptDigest: randomBytes32('re-r2'),
      },
    ];
    const plan = makePlan('INV-REENT', 'LBL-REENT', 'VK-REENT', items);
    const latestTs = await networkHelpers.time.latest();
    const expiry = BigInt(latestTs + 600);
    const intent = {
      maker: maker.address,
      token: await reentTok.getAddress(),
      totalAmount: amount,
      maxFills: 2n,
      expiry,
      nonce: 211n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };
    const sig = await signIntent(maker, intent);
    await reentTok.connect(maker).approve(escrowAddr, amount);
    await escrow.openEscrowIntent(intent, sig);
    const intentId = await escrow.hashIntent(intent);

    // Attempt reentrant settleFill of item 1 during item 0 transfer
    const attackFillData = escrow.interface.encodeFunctionData('settleFill', [
      intentId,
      plan.fillItems[1],
    ]);
    await reentTok.arm(escrowAddr, attackFillData);
    await escrow.settleFill(intentId, plan.fillItems[0]);
    expect(await reentTok.reentrancyAttempted()).to.equal(true);
    expect(await reentTok.reentrancySucceeded()).to.equal(false);
    expect(await escrow.remainingAmount(intentId)).to.equal(ethers.parseUnits('600', 18));

    // Attempt reentrant clawbackExpired during maker clawback
    await networkHelpers.time.increaseTo(expiry + 1n);
    const attackClawbackData = escrow.interface.encodeFunctionData('clawbackExpired', [intentId]);
    await reentTok.arm(escrowAddr, attackClawbackData);
    await escrow.connect(maker).clawbackExpired(intentId);
    expect(await reentTok.reentrancyAttempted()).to.equal(true);
    expect(await reentTok.reentrancySucceeded()).to.equal(false);
  });

  it('24. prevents relayer/frontrunner receiptDigest poisoning and lets maker seal digest once via anchorReceiptDigest', async function () {
    const authenticDigest = randomBytes32('authentic-qslip-v1-sha256');
    const spoofedDigest = randomBytes32('frontrunner-spoofed-digest');
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('1200', 18),
        nullifier: randomBytes32('fr-n1'),
        resourceCommitment: randomBytes32('fr-c1'),
        receiptDigest: authenticDigest,
      },
    ];
    const { intentId, plan } = await openSampleEscrow({
      invoiceTag: 'INV-FR-PROTECT',
      viewKeyTag: 'VK-FR-PROTECT',
      nonce: 212n,
      maxFills: 1n,
      items,
    });

    // Attacker frontruns relayer with spoofed receiptDigest
    await escrow.connect(attacker).settleFill(intentId, {
      ...plan.fillItems[0],
      receiptDigest: spoofedDigest,
    });

    // Funds still went strictly to legitimate recipientA, AND attacker could NOT poison storage
    expect(await token.balanceOf(recipientA.address)).to.equal(items[0].fillAmount);
    expect(await escrow.fillReceiptDigests(intentId, items[0].nullifier)).to.equal(ethers.ZeroHash);
    expect((await escrow.getEscrow(intentId)).lastReceiptDigest).to.equal(ethers.ZeroHash);
    expect(
      await escrow.verifyAuditorReceiptBinding(
        intentId,
        items[0].nullifier,
        plan.viewKeyDigest,
        spoofedDigest,
      ),
    ).to.equal(false);

    // Non-maker cannot anchor digest
    await expect(
      escrow.connect(attacker).anchorReceiptDigest(intentId, items[0].nullifier, spoofedDigest),
    ).to.be.revertedWithCustomError(escrow, 'UnauthorizedMaker');

    // Maker anchors authentic digest post-settlement
    await expect(
      escrow.connect(maker).anchorReceiptDigest(intentId, items[0].nullifier, authenticDigest),
    )
      .to.emit(escrow, 'ReceiptDigestAnchored')
      .withArgs(intentId, items[0].nullifier, authenticDigest);

    expect(
      await escrow.verifyAuditorReceiptBinding(
        intentId,
        items[0].nullifier,
        plan.viewKeyDigest,
        authenticDigest,
      ),
    ).to.equal(true);

    // Second anchor attempt reverts (no post-hoc audit equivocation)
    await expect(
      escrow.connect(maker).anchorReceiptDigest(intentId, items[0].nullifier, spoofedDigest),
    ).to.be.revertedWithCustomError(escrow, 'ReceiptDigestAlreadyAnchored');
  });

  it('25. blocks anchoring receipt digests for unspent or foreign-escrow nullifiers', async function () {
    const itemsA = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('100', 18),
        nullifier: randomBytes32('for-n1'),
        resourceCommitment: randomBytes32('for-c1'),
        receiptDigest: randomBytes32('for-r1'),
      },
    ];
    const itemsB = [
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('100', 18),
        nullifier: randomBytes32('for-n2'),
        resourceCommitment: randomBytes32('for-c2'),
        receiptDigest: randomBytes32('for-r2'),
      },
    ];
    const escrowA = await openSampleEscrow({ invoiceTag: 'INV-FA', nonce: 213n, items: itemsA });
    const escrowB = await openSampleEscrow({ invoiceTag: 'INV-FB', nonce: 214n, items: itemsB });

    // Unspent nullifier in A
    await expect(
      escrow.connect(maker).anchorReceiptDigest(escrowA.intentId, itemsA[0].nullifier, randomBytes32('d')),
    ).to.be.revertedWithCustomError(escrow, 'NullifierNotInEscrow');

    // Settle B via relayer, then try to anchor B's nullifier under A
    await escrow.connect(relayer).settleFill(escrowB.intentId, escrowB.plan.fillItems[0]);
    await expect(
      escrow.connect(maker).anchorReceiptDigest(escrowA.intentId, itemsB[0].nullifier, randomBytes32('d')),
    ).to.be.revertedWithCustomError(escrow, 'NullifierNotInEscrow');

    // Unknown escrow and zero commitments
    await expect(
      escrow.connect(maker).anchorReceiptDigest(randomBytes32('missing'), itemsB[0].nullifier, randomBytes32('d')),
    ).to.be.revertedWithCustomError(escrow, 'EscrowNotFound');
    await expect(
      escrow.connect(maker).anchorReceiptDigest(escrowB.intentId, ethers.ZeroHash, randomBytes32('d')),
    ).to.be.revertedWithCustomError(escrow, 'ZeroCommitment');
  });

  it('26. enforces exact expiry boundary: fill succeeds at t == expiry, clawback succeeds at t == expiry + 1', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('300', 18),
        nullifier: randomBytes32('bnd-n1'),
        resourceCommitment: randomBytes32('bnd-c1'),
        receiptDigest: randomBytes32('bnd-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('700', 18),
        nullifier: randomBytes32('bnd-n2'),
        resourceCommitment: randomBytes32('bnd-c2'),
        receiptDigest: randomBytes32('bnd-r2'),
      },
    ];
    const { intentId, plan, expiry } = await openSampleEscrow({
      nonce: 215n,
      maxFills: 2n,
      ttlSeconds: 300,
      items,
    });

    // At t == expiry, fill is still allowed and clawback is forbidden
    await networkHelpers.time.setNextBlockTimestamp(expiry);
    await escrow.settleFill(intentId, plan.fillItems[0]);
    expect(await token.balanceOf(recipientA.address)).to.equal(items[0].fillAmount);

    // At t == expiry + 1, fill is forbidden and clawback succeeds
    await networkHelpers.time.setNextBlockTimestamp(expiry + 1n);
    await expect(escrow.connect(maker).clawbackExpired(intentId))
      .to.emit(escrow, 'EscrowClawedBack');
    expect(await escrow.remainingAmount(intentId)).to.equal(0n);

    // Opening an intent with expiry == block.timestamp reverts
    const nextTs = BigInt(await networkHelpers.time.latest()) + 10n;
    const expiredIntent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: 100n,
      maxFills: 1n,
      expiry: nextTs,
      nonce: 216n,
      invoiceCommitment: randomBytes32('exb-inv'),
      payrollRoot: randomBytes32('exb-root'),
      auditorViewKeyHash: ethers.ZeroHash,
      labelRef: randomBytes32('exb-lbl'),
    };
    const sig = await signIntent(maker, expiredIntent);
    await networkHelpers.time.setNextBlockTimestamp(nextTs);
    await expect(escrow.openEscrowIntent(expiredIntent, sig))
      .to.be.revertedWithCustomError(escrow, 'InvalidExpiry');
  });

  it('27. rejects settleBatch exceeding maxFills upfront and rolls back atomically on duplicate nullifier', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: ethers.parseUnits('100', 18),
        nullifier: randomBytes32('bat-n1'),
        resourceCommitment: randomBytes32('bat-c1'),
        receiptDigest: randomBytes32('bat-r1'),
      },
      {
        receiver: recipientB.address,
        fillAmount: ethers.parseUnits('100', 18),
        nullifier: randomBytes32('bat-n2'),
        resourceCommitment: randomBytes32('bat-c2'),
        receiptDigest: randomBytes32('bat-r2'),
      },
    ];
    const openedCap = await openSampleEscrow({ nonce: 217n, maxFills: 1n, items });
    await expect(escrow.settleBatch(openedCap.intentId, openedCap.plan.fillItems))
      .to.be.revertedWithCustomError(escrow, 'MaxFillsExceeded')
      .withArgs(openedCap.intentId, 1n);

    const openedDup = await openSampleEscrow({ invoiceTag: 'INV-DUPB', nonce: 218n, maxFills: 2n, items });
    await expect(
      escrow.settleBatch(openedDup.intentId, [openedDup.plan.fillItems[0], openedDup.plan.fillItems[0]]),
    ).to.be.revertedWithCustomError(escrow, 'NullifierAlreadySpent');
    // Verify atomic rollback: recipientA received nothing and nullifier not burned
    expect(await token.balanceOf(recipientA.address)).to.equal(0n);
    expect(await escrow.nullifierSpent(items[0].nullifier)).to.equal(false);
    expect(await escrow.remainingAmount(openedDup.intentId)).to.equal(ethers.parseUnits('200', 18));
  });

  it('28. recovers unspent partial-fill remainder after maxFills exhausted once expired', async function () {
    const invC = randomBytes32('dust-inv');
    const lbl = randomBytes32('dust-lbl');
    const item = {
      receiver: recipientA.address,
      fillAmount: 333n,
      nullifier: randomBytes32('dust-n1'),
      resourceCommitment: randomBytes32('dust-c1'),
      receiptDigest: randomBytes32('dust-r1'),
    };
    const leaf = jsComputeFillLeaf({ invoiceCommitment: invC, labelRef: lbl, ...item });
    const tree = buildSortedMerkleTree([leaf]);
    const latestTs = await networkHelpers.time.latest();
    const expiry = BigInt(latestTs + 120);
    const intent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: 1000n,
      maxFills: 1n,
      expiry,
      nonce: 219n,
      invoiceCommitment: invC,
      payrollRoot: tree.root,
      auditorViewKeyHash: ethers.ZeroHash,
      labelRef: lbl,
    };
    await token.connect(maker).approve(await escrow.getAddress(), 1000n);
    await escrow.openEscrowIntent(intent, await signIntent(maker, intent));
    const intentId = await escrow.hashIntent(intent);

    await escrow.settleFill(intentId, { ...item, merkleProof: tree.getProof(0) });
    expect(await escrow.remainingAmount(intentId)).to.equal(667n);
    expect((await escrow.getEscrow(intentId)).settled).to.equal(false);

    // Optional auditor view key disabled (zero hash) always returns false
    expect(await escrow.verifyAuditorViewKey(intentId, randomBytes32('any'))).to.equal(false);
    expect(
      await escrow.verifyAuditorReceiptBinding(intentId, ethers.ZeroHash, randomBytes32('any'), item.receiptDigest),
    ).to.equal(false);

    await networkHelpers.time.increaseTo(expiry + 1n);
    const before = await token.balanceOf(maker.address);
    await escrow.connect(maker).clawbackExpired(intentId);
    expect((await token.balanceOf(maker.address)) - before).to.equal(667n);
  });

  it('29. supports 1-wei dust fill and nonce == 0 across independent makers', async function () {
    await token.mint(recipientD.address, 1n);
    const itemsA = [
      {
        receiver: recipientA.address,
        fillAmount: 1n,
        nullifier: randomBytes32('wei-n1'),
        resourceCommitment: randomBytes32('wei-c1'),
        receiptDigest: ethers.ZeroHash,
      },
    ];
    const itemsB = [
      {
        receiver: recipientB.address,
        fillAmount: 1n,
        nullifier: randomBytes32('wei-n2'),
        resourceCommitment: randomBytes32('wei-c2'),
        receiptDigest: ethers.ZeroHash,
      },
    ];
    const planA = makePlan('INV-WEI-A', 'LBL-WEI', 'VK-WEI-A', itemsA);
    const planB = makePlan('INV-WEI-B', 'LBL-WEI', 'VK-WEI-B', itemsB);
    const latestTs = await networkHelpers.time.latest();

    const intentA = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: 1n,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 0n,
      invoiceCommitment: planA.invoiceCommitment,
      payrollRoot: planA.payrollRoot,
      auditorViewKeyHash: planA.auditorViewKeyHash,
      labelRef: planA.labelRef,
    };
    const intentB = {
      maker: recipientD.address,
      token: await token.getAddress(),
      totalAmount: 1n,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 0n,
      invoiceCommitment: planB.invoiceCommitment,
      payrollRoot: planB.payrollRoot,
      auditorViewKeyHash: planB.auditorViewKeyHash,
      labelRef: planB.labelRef,
    };

    const escrowAddr = await escrow.getAddress();
    await token.connect(maker).approve(escrowAddr, 1n);
    await token.connect(recipientD).approve(escrowAddr, 1n);
    await escrow.openEscrowIntent(intentA, await signIntent(maker, intentA));
    await escrow.openEscrowIntent(intentB, await signIntent(recipientD, intentB));

    const idA = await escrow.hashIntent(intentA);
    const idB = await escrow.hashIntent(intentB);
    await escrow.settleFill(idA, planA.fillItems[0]);
    await escrow.settleFill(idB, planB.fillItems[0]);
    expect(await token.balanceOf(recipientA.address)).to.equal(1n);
    expect(await token.balanceOf(recipientB.address)).to.equal(1n);
    expect((await escrow.getEscrow(idA)).lastReceiptDigest).to.equal(ethers.ZeroHash);
  });

  it('30. rejects zero receiver, zero fillAmount, zero nullifier, and zero resourceCommitment in settleFill', async function () {
    const validItem = {
      receiver: recipientA.address,
      fillAmount: 100n,
      nullifier: randomBytes32('zf-n1'),
      resourceCommitment: randomBytes32('zf-c1'),
      receiptDigest: randomBytes32('zf-r1'),
    };
    const { intentId, plan } = await openSampleEscrow({ nonce: 220n, items: [validItem] });
    const fi = plan.fillItems[0];

    await expect(escrow.settleFill(intentId, { ...fi, receiver: ethers.ZeroAddress }))
      .to.be.revertedWithCustomError(escrow, 'ZeroAddress');
    await expect(escrow.settleFill(intentId, { ...fi, fillAmount: 0n }))
      .to.be.revertedWithCustomError(escrow, 'ZeroAmount');
    await expect(escrow.settleFill(intentId, { ...fi, nullifier: ethers.ZeroHash }))
      .to.be.revertedWithCustomError(escrow, 'ZeroCommitment');
    await expect(escrow.settleFill(intentId, { ...fi, resourceCommitment: ethers.ZeroHash }))
      .to.be.revertedWithCustomError(escrow, 'ZeroCommitment');
  });

  it('31. blocks settling against cancelled or unknown escrows and rejects late fills', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: 500n,
        nullifier: randomBytes32('can-n1'),
        resourceCommitment: randomBytes32('can-c1'),
        receiptDigest: randomBytes32('can-r1'),
      },
    ];
    const { intentId, plan, expiry } = await openSampleEscrow({
      nonce: 221n,
      ttlSeconds: 60,
      items,
    });
    await expect(escrow.settleFill(randomBytes32('unknown'), plan.fillItems[0]))
      .to.be.revertedWithCustomError(escrow, 'EscrowNotFound');

    await networkHelpers.time.increaseTo(expiry + 10n);
    await escrow.connect(maker).clawbackExpired(intentId);
    await expect(escrow.settleFill(intentId, plan.fillItems[0]))
      .to.be.revertedWithCustomError(escrow, 'EscrowAlreadyCancelled');
  });

  it('32. guarantees maker cannot unilaterally claw back before expiry and relayer cannot burn maker nonce with bad sig', async function () {
    const items = [
      {
        receiver: recipientA.address,
        fillAmount: 500n,
        nullifier: randomBytes32('ng-n1'),
        resourceCommitment: randomBytes32('ng-c1'),
        receiptDigest: randomBytes32('ng-r1'),
      },
    ];
    const plan = makePlan('INV-NG', 'LBL-NG', 'VK-NG', items);
    const latestTs = await networkHelpers.time.latest();
    const intent = {
      maker: maker.address,
      token: await token.getAddress(),
      totalAmount: 500n,
      maxFills: 1n,
      expiry: BigInt(latestTs + 3600),
      nonce: 777n,
      invoiceCommitment: plan.invoiceCommitment,
      payrollRoot: plan.payrollRoot,
      auditorViewKeyHash: plan.auditorViewKeyHash,
      labelRef: plan.labelRef,
    };

    // Attacker tries to burn maker nonce 777
    await expect(escrow.connect(attacker).openEscrowIntent(intent, await signIntent(attacker, intent)))
      .to.be.revertedWithCustomError(escrow, 'InvalidIntentSignature');
    expect(await escrow.usedNonces(maker.address, 777n)).to.equal(false);

    // Legitimate maker still succeeds with nonce 777
    await token.connect(maker).approve(await escrow.getAddress(), 500n);
    await escrow.connect(relayer).openEscrowIntent(intent, await signIntent(maker, intent));
    const intentId = await escrow.hashIntent(intent);
    expect(await escrow.usedNonces(maker.address, 777n)).to.equal(true);
    await expect(escrow.connect(maker).clawbackExpired(intentId))
      .to.be.revertedWithCustomError(escrow, 'EscrowNotExpired');
  });

  it('33. settles an 8-recipient DAO batch with valid Merkle proofs and matches JS root', async function () {
    const items = Array.from({ length: 8 }, (_, i) => ({
      receiver: [recipientA, recipientB, recipientC, recipientD][i % 4].address,
      fillAmount: ethers.parseUnits(String((i + 1) * 1000), 18),
      nullifier: randomBytes32(`dao8-n-${i}`),
      resourceCommitment: randomBytes32(`dao8-c-${i}`),
      receiptDigest: randomBytes32(`dao8-r-${i}`),
    }));
    const { intentId, plan } = await openSampleEscrow({
      invoiceTag: 'INV-DAO-8',
      nonce: 222n,
      maxFills: 8n,
      items,
    });

    await escrow.connect(maker).settleBatch(intentId, plan.fillItems);
    const state = await escrow.getEscrow(intentId);
    expect(state.settled).to.equal(true);
    expect(state.filledCount).to.equal(8n);
    expect(state.lastReceiptDigest).to.equal(items[7].receiptDigest);
    expect(
      await escrow.verifyAuditorReceiptBinding(
        intentId,
        items[3].nullifier,
        plan.viewKeyDigest,
        items[3].receiptDigest,
      ),
    ).to.equal(true);
  });
});
