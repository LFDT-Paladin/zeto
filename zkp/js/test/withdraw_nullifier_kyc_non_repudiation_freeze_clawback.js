// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

const { expect } = require("chai");
const {
  signalNames,
  witnessIndex,
} = require("./lib/freeze-clawback-signal-layout.js");
const { newRejectionTracker } = require("./util/witness-errors.js");
const { join } = require("path");
const { wasm: wasm_tester } = require("circom_tester");
const {
  genKeypair,
  genEcdhSharedKey,
  formatPrivKeyForBabyJub,
  stringifyBigInts,
} = require("maci-crypto");
const {
  Merkletree,
  InMemoryDB,
  str2Bytes,
  ZERO_HASH,
} = require("@iden3/js-merkletree");
const {
  Poseidon,
  newSalt,
  newClawbackUTXO,
  newEncryptionNonce,
  poseidonDecrypt,
  clawbackNullifier,
} = require("../index.js");

const CIRCUIT = "withdraw_nullifier_kyc_non_repudiation_freeze_clawback";
const SMT_HEIGHT_UTXO = 32;
const SMT_HEIGHT_IDENTITY = 20;
const SMT_HEIGHT_COMPLIANCE = 20;
const poseidonHash2 = Poseidon.poseidon2;
const poseidonHash3 = Poseidon.poseidon3;

const STATUS_ACTIVE = 1n;
const STATUS_FROZEN = 2n;

// The order of the prime-order subgroup. BabyPbk maps it, like zero, to the
// curve identity.
const SUB_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;

// The contract injects the withdrawal recipient as `uint256(uint160(msg.sender))`
// and the proof binds it, so an observer cannot copy a pending withdrawal and
// redirect the payout. The circuit places no other statement on the value.
const RECIPIENT = BigInt("0x1234567890123456789012345678901234567890");

// The 1-based witness index of a public signal of this circuit.
const pi = (signal) => witnessIndex(CIRCUIT, signal);

describe("withdraw_nullifier_kyc_non_repudiation_freeze_clawback circuit tests", () => {
  let circuit;
  // circom_tester accumulates every failed assert into one error string for the
  // life of the process, so only the freshly appended stack describes the failure
  // under test. See test/util/witness-errors.js.
  const rejects = newRejectionTracker();
  let smtUtxo, smtKYC;
  let smtComplianceAllActive, smtComplianceSenderFrozen;

  const Alice = {};
  // A KYC-registered, ACTIVE third party, used to show that the change output
  // cannot be redirected away from the sender.
  const Bob = {};
  const Arbiter = {};
  // The clawback authority before and after one rotation. Notes minted before
  // the rotation stay bound to the previous key.
  const PreviousClawback = {};
  const Clawback = {};
  let senderPrivateKey;

  before(async function () {
    this.timeout(60000);

    circuit = await wasm_tester(
      join(__dirname, `../../circuits/${CIRCUIT}.circom`),
    );

    for (const party of [Alice, Bob, Arbiter, PreviousClawback, Clawback]) {
      const keypair = genKeypair();
      party.privKey = keypair.privKey;
      party.pubKey = keypair.pubKey;
    }
    senderPrivateKey = formatPrivKeyForBabyJub(Alice.privKey);

    smtUtxo = new Merkletree(
      new InMemoryDB(str2Bytes("utxo")),
      true,
      SMT_HEIGHT_UTXO,
    );

    smtKYC = new Merkletree(
      new InMemoryDB(str2Bytes("kyc")),
      true,
      SMT_HEIGHT_IDENTITY,
    );
    for (const party of [Alice, Bob]) {
      const identity = poseidonHash2(party.pubKey);
      await smtKYC.add(identity, identity);
    }

    const complianceTree = async (name, aliceStatus) => {
      const smt = new Merkletree(
        new InMemoryDB(str2Bytes(name)),
        true,
        SMT_HEIGHT_COMPLIANCE,
      );
      await smt.add(
        poseidonHash2(Alice.pubKey),
        poseidonHash3([...Alice.pubKey, aliceStatus]),
      );
      await smt.add(
        poseidonHash2(Bob.pubKey),
        poseidonHash3([...Bob.pubKey, STATUS_ACTIVE]),
      );
      return smt;
    };
    smtComplianceAllActive = await complianceTree(
      "comp-all-active",
      STATUS_ACTIVE,
    );
    smtComplianceSenderFrozen = await complianceTree(
      "comp-sender-frozen",
      STATUS_FROZEN,
    );
  });

  // Build circuit inputs for a 2-in / 1-out withdrawal. Both inputs belong to
  // Alice and the change output goes back to her, bound to `Clawback`, the
  // current authority. `inputClawbackKeys` names the clawback authority each
  // input note was minted under.
  //
  // fullWithdrawal: when true, change commitment is 0 (no change UTXO).
  // The withdrawn amount follows from the values: it is what the inputs carry
  // less what the change output keeps.
  async function buildWithdrawInputs(
    complianceSmt,
    {
      fullWithdrawal = false,
      inputValues = [32, 40],
      outputValues = null,
      inputClawbackKeys = [Clawback, Clawback],
    } = {},
  ) {
    outputValues = outputValues || (fullWithdrawal ? [0] : [2]);
    const amount = inputValues[0] + inputValues[1] - outputValues[0];

    const inputs = inputValues.map((v, i) =>
      newClawbackUTXO(v, Alice.pubKey, inputClawbackKeys[i].pubKey),
    );
    const inputCommitments = inputs.map((u) => u.hash);
    const inputSalts = inputs.map((u) => u.salt);

    const ownerNullifiers = inputs.map((u) =>
      poseidonHash3([BigInt(u.value), u.salt, senderPrivateKey]),
    );
    const clawbackNullifiers = inputCommitments.map((c, i) =>
      clawbackNullifier(Alice.privKey, inputClawbackKeys[i].pubKey, c),
    );

    for (const c of inputCommitments) {
      await smtUtxo.add(c, c);
    }
    const utxoProofs = [];
    for (const c of inputCommitments) {
      utxoProofs.push(await smtUtxo.generateCircomVerifierProof(c, ZERO_HASH));
    }

    const outputSalts = [fullWithdrawal ? 0n : newSalt()];
    const outputCommitments = [
      fullWithdrawal
        ? 0n
        : newClawbackUTXO(
            outputValues[0],
            Alice.pubKey,
            Clawback.pubKey,
            outputSalts[0],
          ).hash,
    ];

    const encryptionNonce = newEncryptionNonce();
    const ephemeralKeypair = genKeypair();

    // nOutputs + 1 = 2 proofs: [sender, change output owner]. A full
    // withdrawal's change slot is disabled and gets the zero-filled proof.
    const proofsFor = async (smt, height) => {
      const proof = await smt.generateCircomVerifierProof(
        poseidonHash2(Alice.pubKey),
        ZERO_HASH,
      );
      const siblings = proof.siblings.map((s) => s.bigInt());
      return {
        root: proof.root.bigInt(),
        siblings: [
          siblings,
          fullWithdrawal ? Array(height).fill(0n) : siblings,
        ],
      };
    };
    const kyc = await proofsFor(smtKYC, SMT_HEIGHT_IDENTITY);
    const compliance = await proofsFor(complianceSmt, SMT_HEIGHT_COMPLIANCE);

    const circuitInputs = {
      amount,
      ownerNullifiers,
      clawbackNullifiers,
      outputCommitments,
      utxosRoot: utxoProofs[0].root.bigInt(),
      identitiesRoot: kyc.root,
      complianceRoot: compliance.root,
      enabledInputs: [1, 1],
      arbiterPublicKey: Arbiter.pubKey,
      clawbackAuthorityPublicKey: Clawback.pubKey,
      recipient: RECIPIENT,
      inputCommitments,
      inputValues,
      inputSalts,
      inputClawbackPublicKeys: inputClawbackKeys.map((k) => k.pubKey),
      inputOwnerPrivateKey: senderPrivateKey,
      utxosMerkleProof: utxoProofs.map((p) =>
        p.siblings.map((s) => s.bigInt()),
      ),
      identitiesMerkleProof: kyc.siblings,
      complianceMerkleProof: compliance.siblings,
      outputValues,
      outputSalts,
      outputOwnerPublicKeys: [Alice.pubKey],
      ...stringifyBigInts({
        encryptionNonce,
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephemeralKeypair.privKey),
      }),
    };

    return {
      circuitInputs,
      inputValues,
      outputValues,
      amount,
      inputSalts,
      outputSalts,
      ownerNullifiers,
      clawbackNullifiers,
      encryptionNonce,
      ephemeralKeypair,
    };
  }

  async function accept(circuitInputs) {
    const witness = await circuit.calculateWitness(circuitInputs, true);
    // calculateWitness evaluates the asserts; checkConstraints evaluates the
    // R1CS system, which is where an under-constrained signal shows up.
    await circuit.checkConstraints(witness);
    return witness;
  }

  // Decrypts the 14-element authority plaintext sealed to `authority`.
  function authorityPlainText(
    witness,
    signal,
    authority,
    { encryptionNonce, ephemeralKeypair },
  ) {
    const start = pi(`${signal}[0]`);
    return poseidonDecrypt(
      witness.slice(start, start + 16),
      genEcdhSharedKey(authority.privKey, ephemeralKeypair.pubKey),
      encryptionNonce,
      14,
    );
  }

  // Disables input slot 1, keeping its value in the witness so a test can
  // decide whether the slot still carries one.
  function disableInputSlot(circuitInputs) {
    circuitInputs.inputCommitments[1] = 0n;
    circuitInputs.ownerNullifiers[1] = 0n;
    circuitInputs.clawbackNullifiers[1] = 0n;
    circuitInputs.inputClawbackPublicKeys[1] = [0n, 0n];
    circuitInputs.enabledInputs = [1, 0];
    circuitInputs.utxosMerkleProof[1] = Array(SMT_HEIGHT_UTXO).fill(0n);
  }

  // Rebuilds the change output so it binds `ownerPublicKey` and `clawbackKey`,
  // keeping its value and salt.
  function rebindChange(circuitInputs, ownerPublicKey, clawbackKey) {
    circuitInputs.outputOwnerPublicKeys[0] = ownerPublicKey;
    circuitInputs.outputCommitments[0] = newClawbackUTXO(
      circuitInputs.outputValues[0],
      ownerPublicKey,
      clawbackKey.pubKey,
      circuitInputs.outputSalts[0],
    ).hash;
  }

  it("declares the public-signal layout the compiled circuit has", async function () {
    this.timeout(60000);
    await circuit.loadSymbols();
    const names = signalNames(CIRCUIT);
    expect(names).to.have.length(51);
    // The recipient is the last public signal, as the contract builds it.
    expect(names[names.length - 1]).to.equal("recipient");
    for (const name of names) {
      expect(circuit.symbols[`main.${name}`].varIdx).to.equal(pi(name), name);
    }
  });

  it("should succeed for partial withdrawal, verify arbiter and clawback authority decryption", async function () {
    this.timeout(60000);

    const withdrawal = await buildWithdrawInputs(smtComplianceAllActive);
    const {
      circuitInputs,
      inputValues,
      outputValues,
      amount,
      inputSalts,
      outputSalts,
      ownerNullifiers,
      clawbackNullifiers,
      encryptionNonce,
    } = withdrawal;

    const witness = await accept(circuitInputs);

    expect(witness[pi("amount")]).to.equal(BigInt(amount));
    for (let i = 0; i < 2; i++) {
      expect(witness[pi(`ownerNullifiers[${i}]`)]).to.equal(ownerNullifiers[i]);
      expect(witness[pi(`clawbackNullifiers[${i}]`)]).to.equal(
        clawbackNullifiers[i],
      );
      expect(witness[pi(`enabledInputs[${i}]`)]).to.equal(1n);
      expect(witness[pi(`arbiterPublicKey[${i}]`)]).to.equal(Arbiter.pubKey[i]);
      expect(witness[pi(`clawbackAuthorityPublicKey[${i}]`)]).to.equal(
        Clawback.pubKey[i],
      );
    }
    // The change note binds the sender and the current clawback key.
    expect(witness[pi("outputCommitments[0]")]).to.equal(
      newClawbackUTXO(
        outputValues[0],
        Alice.pubKey,
        Clawback.pubKey,
        outputSalts[0],
      ).hash,
    );
    expect(witness[pi("utxosRoot")]).to.equal(circuitInputs.utxosRoot);
    expect(witness[pi("identitiesRoot")]).to.equal(
      circuitInputs.identitiesRoot,
    );
    expect(witness[pi("complianceRoot")]).to.equal(
      circuitInputs.complianceRoot,
    );
    expect(witness[pi("encryptionNonce")]).to.equal(BigInt(encryptionNonce));
    expect(witness[pi("recipient")]).to.equal(RECIPIENT);

    const arbiterPlainText = authorityPlainText(
      witness,
      "encryptedValuesForArbiter",
      Arbiter,
      withdrawal,
    );
    expect(arbiterPlainText).to.deep.equal([
      Alice.pubKey[0], // sender public key
      Alice.pubKey[1],
      BigInt(inputValues[0]), // input values and salts
      inputSalts[0],
      BigInt(inputValues[1]),
      inputSalts[1],
      Alice.pubKey[0], // change owner
      Alice.pubKey[1],
      0n, // virtual output owner
      0n,
      BigInt(outputValues[0]), // change value and salt
      outputSalts[0],
      0n, // virtual output value and salt
      0n,
    ]);
    expect(
      authorityPlainText(
        witness,
        "encryptedValuesForClawbackAuthority",
        Clawback,
        withdrawal,
      ),
    ).to.deep.equal(arbiterPlainText);

    // The sender is not an authority and can open neither authority stream.
    expect(() =>
      authorityPlainText(
        witness,
        "encryptedValuesForArbiter",
        Alice,
        withdrawal,
      ),
    ).to.throw();
    expect(() =>
      authorityPlainText(
        witness,
        "encryptedValuesForClawbackAuthority",
        Alice,
        withdrawal,
      ),
    ).to.throw();
  });

  it("should succeed for full withdrawal with zero change commitment", async function () {
    this.timeout(60000);

    const withdrawal = await buildWithdrawInputs(smtComplianceAllActive, {
      fullWithdrawal: true,
    });

    const witness = await accept(withdrawal.circuitInputs);
    expect(witness[pi("amount")]).to.equal(BigInt(withdrawal.amount));
    expect(witness[pi("outputCommitments[0]")]).to.equal(0n);

    const plainText = authorityPlainText(
      witness,
      "encryptedValuesForClawbackAuthority",
      Clawback,
      withdrawal,
    );
    expect(plainText.slice(6)).to.deep.equal(Array(8).fill(0n));
  });

  it("a zero-amount withdrawal is still legible to both authorities", async function () {
    this.timeout(60000);

    // With amount == 0 the whole balance moves into the change output, so the
    // withdrawal moves no value on-chain. The authority ciphertexts still carry
    // the change output, which is what stops a zero-amount withdrawal from
    // being an unlogged transfer.
    const withdrawal = await buildWithdrawInputs(smtComplianceAllActive, {
      inputValues: [10, 20],
      outputValues: [30],
    });

    const witness = await accept(withdrawal.circuitInputs);
    expect(witness[pi("amount")]).to.equal(0n);

    for (const [signal, authority] of [
      ["encryptedValuesForArbiter", Arbiter],
      ["encryptedValuesForClawbackAuthority", Clawback],
    ]) {
      const plainText = authorityPlainText(
        witness,
        signal,
        authority,
        withdrawal,
      );
      expect(plainText[10]).to.equal(30n);
      expect(plainText[11]).to.equal(withdrawal.outputSalts[0]);
    }
  });

  it("should succeed when the inputs were minted under different clawback keys", async function () {
    this.timeout(60000);

    // One withdrawal consumes a note from before a rotation and one from after
    // it. Each clawback nullifier is derived against its own note's key, and
    // the change binds the current key.
    const { circuitInputs, clawbackNullifiers } = await buildWithdrawInputs(
      smtComplianceAllActive,
      { inputClawbackKeys: [PreviousClawback, Clawback] },
    );

    const witness = await accept(circuitInputs);
    expect(witness[pi("clawbackNullifiers[0]")]).to.equal(
      clawbackNullifier(
        Alice.privKey,
        PreviousClawback.pubKey,
        circuitInputs.inputCommitments[0],
      ),
    );
    expect(witness[pi("clawbackNullifiers[1]")]).to.equal(
      clawbackNullifiers[1],
    );
  });

  it("should fail when a rotated input's clawback nullifier is derived against the current key", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildWithdrawInputs(
      smtComplianceAllActive,
      { inputClawbackKeys: [PreviousClawback, Clawback] },
    );
    circuitInputs.clawbackNullifiers[0] = clawbackNullifier(
      Alice.privKey,
      Clawback.pubKey,
      circuitInputs.inputCommitments[0],
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an input claims a clawback key its note does not commit to", async function () {
    this.timeout(60000);

    // The note binds the current key. The witness names the previous key and
    // derives a matching nullifier under it, so only the commitment opening
    // can refuse it.
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.inputClawbackPublicKeys[0] = PreviousClawback.pubKey;
    circuitInputs.clawbackNullifiers[0] = clawbackNullifier(
      Alice.privKey,
      PreviousClawback.pubKey,
      circuitInputs.inputCommitments[0],
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an enabled input's clawback key has x == 0", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildWithdrawInputs(
      smtComplianceAllActive,
      { inputClawbackKeys: [{ pubKey: [0n, 1n] }, Clawback] },
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the change binds a clawback key other than the current one", async function () {
    this.timeout(60000);

    // The sender cannot keep its change out of the current authority's reach
    // by minting it under an old key.
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    rebindChange(circuitInputs, Alice.pubKey, PreviousClawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail if not using the current clawback authority public key", async function () {
    this.timeout(60000);

    // The change binds Clawback, so a different public authority key no longer
    // opens it.
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.clawbackAuthorityPublicKey = PreviousClawback.pubKey;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when a disabled input slot carries value", async function () {
    this.timeout(60000);

    // Slot 1 is off at every zero-keyed gate while inputValues[1] still feeds
    // the conservation sum, so the ERC-20 payout would be 1_000_000 larger than
    // the notes actually being spent.
    const { circuitInputs, inputValues, outputValues } =
      await buildWithdrawInputs(smtComplianceAllActive);
    const phantom = 1000000;
    disableInputSlot(circuitInputs);
    circuitInputs.inputValues = [inputValues[0], phantom];
    circuitInputs.amount = inputValues[0] + phantom - outputValues[0];

    await rejects(circuit, circuitInputs);
  });

  it("should succeed with a disabled, zero-value input slot whose clawback key is (0, 0)", async function () {
    this.timeout(60000);

    const { circuitInputs, inputValues, outputValues } =
      await buildWithdrawInputs(smtComplianceAllActive);
    disableInputSlot(circuitInputs);
    circuitInputs.inputValues = [inputValues[0], 0];
    circuitInputs.amount = inputValues[0] - outputValues[0];

    const witness = await accept(circuitInputs);
    expect(witness[pi("clawbackNullifiers[1]")]).to.equal(0n);
  });

  it("should fail when the clawback nullifiers are suppressed to zero", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.clawbackNullifiers = [0, 0];

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an enabled input slot suppresses its owner nullifier to zero", async function () {
    this.timeout(60000);

    // CheckNullifiers accepts a zero nullifier for any slot, so the slot tag
    // check is what stops a live input from publishing no owner nullifier.
    // The partial withdrawal above is the positive control.
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.ownerNullifiers[0] = 0n;

    await rejects(circuit, circuitInputs);
  });

  it("should fail because clawback nullifier is tampered", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.clawbackNullifiers[0] += 1n;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the disabled change output carries value", async function () {
    this.timeout(60000);

    // Zeroing the change commitment skips CheckClawbackHashes, so the change
    // note would never be minted while its value still reduces `amount`.
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.outputCommitments = [0n];

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the change output owner key has x == 0", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    rebindChange(circuitInputs, [0n, 1n], Clawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the change output is redirected to a third party", async function () {
    this.timeout(60000);

    // The circuit omits per-receiver encryption on the premise that the change
    // belongs to the sender, who already knows the preimage. Bob is registered
    // and ACTIVE, so only the sender binding can refuse him. The partial
    // withdrawal above is the positive control.
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    const siblings = async (smt) =>
      (
        await smt.generateCircomVerifierProof(
          poseidonHash2(Bob.pubKey),
          ZERO_HASH,
        )
      ).siblings.map((s) => s.bigInt());
    rebindChange(circuitInputs, Bob.pubKey, Clawback);
    circuitInputs.identitiesMerkleProof[1] = await siblings(smtKYC);
    circuitInputs.complianceMerkleProof[1] = await siblings(
      smtComplianceAllActive,
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the ephemeral key is zero", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.ecdhPrivateKey = 0;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the sender key is the curve identity", async function () {
    this.timeout(60000);

    // Zero and the subgroup order derive the curve identity, whose x is zero,
    // so Kyc and ComplianceStatus would skip the sender's own checks. With
    // both inputs and the change disabled, no note or nullifier binds the
    // scalar, and only the x != 0 checks on the sender key and on the
    // clawback ECDH secret refuse it. Alice's own key is the positive control.
    const { circuitInputs } = await buildWithdrawInputs(
      smtComplianceAllActive,
      { fullWithdrawal: true },
    );
    Object.assign(circuitInputs, {
      amount: 0,
      inputCommitments: [0n, 0n],
      inputValues: [0, 0],
      ownerNullifiers: [0n, 0n],
      clawbackNullifiers: [0n, 0n],
      inputClawbackPublicKeys: [
        [0n, 0n],
        [0n, 0n],
      ],
      enabledInputs: [0, 0],
      utxosMerkleProof: [0, 1].map(() => Array(SMT_HEIGHT_UTXO).fill(0n)),
    });
    await accept(circuitInputs);

    for (const scalar of [0n, SUB_ORDER]) {
      await rejects(circuit, {
        ...circuitInputs,
        inputOwnerPrivateKey: scalar,
      });
    }
  });

  it("should fail because sender has FROZEN compliance status", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildWithdrawInputs(
      smtComplianceSenderFrozen,
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail because value conservation is violated", async function () {
    this.timeout(60000);

    // 72 in, 2 change: the only consistent amount is 70.
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.amount = 60;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the change exceeds the inputs and the amount wraps", async function () {
    this.timeout(60000);

    // 72 in, 100 change, amount 72 - 100 mod p: the conservation equality
    // holds in the field, so only the GreaterEqThan range check refuses a
    // withdrawal that would mint 28 into the change note.
    const FIELD_P =
      21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const { circuitInputs } = await buildWithdrawInputs(smtComplianceAllActive);
    circuitInputs.outputValues = [100];
    rebindChange(circuitInputs, Alice.pubKey, Clawback);
    circuitInputs.amount = FIELD_P - 28n;

    await rejects(circuit, circuitInputs);
  });
});
