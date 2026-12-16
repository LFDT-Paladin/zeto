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
const { addPoint, mulPointEscalar } = require("@zk-kit/baby-jubjub");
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
  CLAWBACK_NULLIFIER_DOMAIN_TAG,
} = require("../index.js");

const CIRCUIT = "forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback";
const SMT_HEIGHT_UTXO = 32;
const SMT_HEIGHT_IDENTITY = 20;
const SMT_HEIGHT_COMPLIANCE = 20;
const poseidonHash2 = Poseidon.poseidon2;
const poseidonHash3 = Poseidon.poseidon3;

const STATUS_ACTIVE = 1n;
const STATUS_FROZEN = 2n;

// The order of the BabyJubJub prime-order subgroup.
const SUB_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;

// A generator of the full BabyJubJub group, whose order is 8 times SUB_ORDER.
const GENERATOR = [
  995203441582195749578291179787384436505546430278305826713579947235728471134n,
  5472060717959818805561601436314318772137091100104008585924551046643952123905n,
];

// The 1-based witness index of a public signal of this circuit.
const pi = (signal) => witnessIndex(CIRCUIT, signal);

describe("forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback circuit tests", () => {
  let circuit;
  // circom_tester accumulates every failed assert into one error string for the
  // life of the process, so only the freshly appended stack describes the failure
  // under test. See test/util/witness-errors.js.
  const rejects = newRejectionTracker();
  let smtUtxo, smtKYC;
  let smtCompMain, smtCompAliceActive, smtCompWithCharlie, smtCompWithDave;

  // Alice = seized FROZEN owner, Bob = ACTIVE recipient,
  // Charlie = ACTIVE third party, Dave = FROZEN third party (not Alice)
  const Alice = {};
  const Bob = {};
  const Charlie = {};
  const Dave = {};
  const Arbiter = {};
  // The clawback authority before and after one rotation. Notes minted before
  // the rotation stay bound to the previous key.
  const PreviousClawback = {};
  const Clawback = {};

  async function buildComplianceSmt(tag, entries) {
    const smt = new Merkletree(
      new InMemoryDB(str2Bytes(tag)),
      true,
      SMT_HEIGHT_COMPLIANCE,
    );
    for (const [actor, status] of entries) {
      await smt.add(
        poseidonHash2(actor.pubKey),
        poseidonHash3([...actor.pubKey, status]),
      );
    }
    return smt;
  }

  before(async function () {
    this.timeout(60000);

    circuit = await wasm_tester(
      join(__dirname, `../../circuits/${CIRCUIT}.circom`),
    );

    for (const actor of [
      Alice,
      Bob,
      Charlie,
      Dave,
      Arbiter,
      PreviousClawback,
      Clawback,
    ]) {
      const kp = genKeypair();
      actor.privKey = kp.privKey;
      actor.pubKey = kp.pubKey;
    }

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
    for (const actor of [Alice, Bob, Charlie, Dave]) {
      const id = poseidonHash2(actor.pubKey);
      await smtKYC.add(id, id);
    }

    smtCompMain = await buildComplianceSmt("comp-main", [
      [Alice, STATUS_FROZEN],
      [Bob, STATUS_ACTIVE],
    ]);
    smtCompAliceActive = await buildComplianceSmt("comp-alice-active", [
      [Alice, STATUS_ACTIVE],
      [Bob, STATUS_ACTIVE],
    ]);
    smtCompWithCharlie = await buildComplianceSmt("comp-charlie", [
      [Alice, STATUS_FROZEN],
      [Charlie, STATUS_ACTIVE],
    ]);
    smtCompWithDave = await buildComplianceSmt("comp-dave", [
      [Alice, STATUS_FROZEN],
      [Dave, STATUS_FROZEN],
    ]);
  });

  // Build circuit inputs for a 2-in / 2-out forced transfer. By default both
  // inputs are Alice's notes, minted under `Clawback`, which also seizes them;
  // both outputs go to Bob and bind `Clawback`, the current authority.
  //
  // `inputClawbackKeys` names the authority each input note was minted under,
  // and `seizureAuthority` the authority that seizes them.
  async function buildInputs(
    complianceSmt,
    {
      seizedOwner = Alice,
      inputOwners = null,
      inputClawbackKeys = null,
      seizureAuthority = Clawback,
      outputRecipients = [Bob, Bob],
      inputValues = [32, 40],
      outputValues = [20, 52],
    } = {},
  ) {
    inputOwners = inputOwners || [seizedOwner, seizedOwner];
    inputClawbackKeys = inputClawbackKeys || [
      seizureAuthority,
      seizureAuthority,
    ];
    const inputs = inputValues.map((v, i) =>
      newClawbackUTXO(v, inputOwners[i].pubKey, inputClawbackKeys[i].pubKey),
    );
    const inputCommitments = inputs.map((u) => u.hash);

    for (const c of inputCommitments) await smtUtxo.add(c, c);
    const utxoProofs = [];
    for (const c of inputCommitments) {
      utxoProofs.push(await smtUtxo.generateCircomVerifierProof(c, ZERO_HASH));
    }

    const clawbackNullifiers = inputCommitments.map((c) =>
      clawbackNullifier(seizureAuthority.privKey, seizedOwner.pubKey, c),
    );

    const outputSalts = [newSalt(), newSalt()];
    const outputCommitments = outputValues.map(
      (v, i) =>
        newClawbackUTXO(
          v,
          outputRecipients[i].pubKey,
          Clawback.pubKey,
          outputSalts[i],
        ).hash,
    );

    const encryptionNonce = newEncryptionNonce();
    const ephemeralKeypair = genKeypair();

    // proofs: [seizedOwner, output1Owner, output2Owner]
    const proofsFor = async (smt) => {
      const proofs = [];
      for (const a of [seizedOwner, ...outputRecipients]) {
        proofs.push(
          await smt.generateCircomVerifierProof(
            poseidonHash2(a.pubKey),
            ZERO_HASH,
          ),
        );
      }
      return proofs;
    };
    const kycProofs = await proofsFor(smtKYC);
    const compProofs = await proofsFor(complianceSmt);

    const circuitInputs = {
      clawbackNullifiers,
      outputCommitments,
      utxosRoot: utxoProofs[0].root.bigInt(),
      identitiesRoot: kycProofs[0].root.bigInt(),
      complianceRoot: compProofs[0].root.bigInt(),
      enabledInputs: [1, 1],
      seizureAuthorityPublicKey: seizureAuthority.pubKey,
      arbiterPublicKey: Arbiter.pubKey,
      clawbackAuthorityPublicKey: Clawback.pubKey,
      inputCommitments,
      inputValues,
      inputSalts: inputs.map((u) => u.salt),
      seizedOwnerPublicKey: seizedOwner.pubKey,
      seizureAuthorityPrivateKey: formatPrivKeyForBabyJub(
        seizureAuthority.privKey,
      ),
      utxosMerkleProof: utxoProofs.map((p) =>
        p.siblings.map((s) => s.bigInt()),
      ),
      identitiesMerkleProof: kycProofs.map((p) =>
        p.siblings.map((s) => s.bigInt()),
      ),
      complianceMerkleProof: compProofs.map((p) =>
        p.siblings.map((s) => s.bigInt()),
      ),
      outputValues,
      outputSalts,
      outputOwnerPublicKeys: outputRecipients.map((r) => r.pubKey),
      ...stringifyBigInts({
        encryptionNonce,
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephemeralKeypair.privKey),
      }),
    };

    return {
      circuitInputs,
      outputSalts,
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

  // Rebuilds the output commitments for `values`, keeping each slot's owner,
  // salt and the current clawback key, so CheckSum is the only check moved.
  function retargetOutputs(circuitInputs, values) {
    circuitInputs.outputValues = values;
    circuitInputs.outputCommitments = values.map(
      (v, i) =>
        newClawbackUTXO(
          v,
          circuitInputs.outputOwnerPublicKeys[i],
          Clawback.pubKey,
          circuitInputs.outputSalts[i],
        ).hash,
    );
  }

  // Disables seized slot 1, keeping its value in the witness so a test can
  // decide whether the slot still carries one.
  function disableInputSlot(circuitInputs) {
    circuitInputs.inputCommitments[1] = 0n;
    circuitInputs.clawbackNullifiers[1] = 0n;
    circuitInputs.enabledInputs = [1, 0];
    circuitInputs.utxosMerkleProof[1] = Array(SMT_HEIGHT_UTXO).fill(0n);
  }

  it("declares the public-signal layout the compiled circuit has", async function () {
    this.timeout(60000);
    await circuit.loadSymbols();
    const names = signalNames(CIRCUIT);
    expect(names).to.have.length(58);
    for (const name of names) {
      expect(circuit.symbols[`main.${name}`].varIdx).to.equal(pi(name), name);
    }
  });

  it("should succeed for happy-path seizure with two enabled inputs, verify signals and decryption", async function () {
    this.timeout(60000);

    const seizure = await buildInputs(smtCompMain);
    const { circuitInputs, outputSalts, clawbackNullifiers, encryptionNonce } =
      seizure;

    const witness = await accept(circuitInputs);

    for (let i = 0; i < 2; i++) {
      expect(witness[pi(`clawbackNullifiers[${i}]`)]).to.equal(
        clawbackNullifiers[i],
      );
      // DH symmetry: the nullifier the owner would publish for the same note.
      expect(witness[pi(`clawbackNullifiers[${i}]`)]).to.equal(
        clawbackNullifier(
          Alice.privKey,
          Clawback.pubKey,
          circuitInputs.inputCommitments[i],
        ),
      );
      expect(witness[pi(`outputCommitments[${i}]`)]).to.equal(
        circuitInputs.outputCommitments[i],
      );
      expect(witness[pi(`enabledInputs[${i}]`)]).to.equal(1n);
      expect(witness[pi(`seizureAuthorityPublicKey[${i}]`)]).to.equal(
        Clawback.pubKey[i],
      );
      expect(witness[pi(`arbiterPublicKey[${i}]`)]).to.equal(Arbiter.pubKey[i]);
      expect(witness[pi(`clawbackAuthorityPublicKey[${i}]`)]).to.equal(
        Clawback.pubKey[i],
      );
    }
    expect(witness[pi("utxosRoot")]).to.equal(circuitInputs.utxosRoot);
    expect(witness[pi("identitiesRoot")]).to.equal(
      circuitInputs.identitiesRoot,
    );
    expect(witness[pi("complianceRoot")]).to.equal(
      circuitInputs.complianceRoot,
    );
    expect(witness[pi("encryptionNonce")]).to.equal(BigInt(encryptionNonce));

    // inputCommitments must not appear in public signals, which is what keeps
    // the seized notes private
    const publicSignals = witness.slice(1, 59);
    expect(publicSignals).to.not.include(circuitInputs.inputCommitments[0]);
    expect(publicSignals).to.not.include(circuitInputs.inputCommitments[1]);

    // Bob decrypts both outputs.
    const bobKey = genEcdhSharedKey(
      Bob.privKey,
      seizure.ephemeralKeypair.pubKey,
    );
    for (let i = 0; i < 2; i++) {
      const start = pi(`encryptedValuesForReceiver[${i}][0]`);
      expect(
        poseidonDecrypt(
          witness.slice(start, start + 4),
          bobKey,
          encryptionNonce,
          2,
        ),
      ).to.deep.equal([BigInt(circuitInputs.outputValues[i]), outputSalts[i]]);
    }

    // The sender slot of the authority plaintext is the seized owner.
    const arbiterPT = authorityPlainText(
      witness,
      "encryptedValuesForArbiter",
      Arbiter,
      seizure,
    );
    expect(arbiterPT).to.deep.equal([
      Alice.pubKey[0],
      Alice.pubKey[1],
      BigInt(circuitInputs.inputValues[0]),
      circuitInputs.inputSalts[0],
      BigInt(circuitInputs.inputValues[1]),
      circuitInputs.inputSalts[1],
      Bob.pubKey[0], // output 1 owner
      Bob.pubKey[1],
      Bob.pubKey[0], // output 2 owner
      Bob.pubKey[1],
      BigInt(circuitInputs.outputValues[0]),
      outputSalts[0],
      BigInt(circuitInputs.outputValues[1]),
      outputSalts[1],
    ]);
    expect(
      authorityPlainText(
        witness,
        "encryptedValuesForClawbackAuthority",
        Clawback,
        seizure,
      ),
    ).to.deep.equal(arbiterPT);

    // A recipient can open neither authority stream.
    expect(() =>
      authorityPlainText(witness, "encryptedValuesForArbiter", Bob, seizure),
    ).to.throw();
    expect(() =>
      authorityPlainText(
        witness,
        "encryptedValuesForClawbackAuthority",
        Bob,
        seizure,
      ),
    ).to.throw();
  });

  it("should succeed when seizing notes minted under a previous clawback key", async function () {
    this.timeout(60000);

    // After a rotation the previous authority seizes its own notes. The new
    // notes, including the change back to the seized owner, bind the current
    // key, and the authority ciphertext is sealed to the current authority.
    const seizure = await buildInputs(smtCompMain, {
      seizureAuthority: PreviousClawback,
      outputRecipients: [Bob, Alice],
    });

    const witness = await accept(seizure.circuitInputs);
    for (let i = 0; i < 2; i++) {
      expect(witness[pi(`seizureAuthorityPublicKey[${i}]`)]).to.equal(
        PreviousClawback.pubKey[i],
      );
      expect(witness[pi(`clawbackAuthorityPublicKey[${i}]`)]).to.equal(
        Clawback.pubKey[i],
      );
      expect(witness[pi(`clawbackNullifiers[${i}]`)]).to.equal(
        clawbackNullifier(
          Alice.privKey,
          PreviousClawback.pubKey,
          seizure.circuitInputs.inputCommitments[i],
        ),
      );
    }
    const plainText = authorityPlainText(
      witness,
      "encryptedValuesForClawbackAuthority",
      Clawback,
      seizure,
    );
    expect(plainText.slice(0, 2)).to.deep.equal(Alice.pubKey);
    expect(() =>
      authorityPlainText(
        witness,
        "encryptedValuesForClawbackAuthority",
        PreviousClawback,
        seizure,
      ),
    ).to.throw();
  });

  it("should fail when the seized notes were minted under different clawback keys", async function () {
    this.timeout(60000);

    // One proof seizes under one key. The note bound to the current key cannot
    // be seized with the previous key, even though its nullifier is derived
    // with the key that seizes.
    const { circuitInputs } = await buildInputs(smtCompMain, {
      seizureAuthority: PreviousClawback,
      inputClawbackKeys: [PreviousClawback, Clawback],
    });

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an output binds the seizure key instead of the current key", async function () {
    this.timeout(60000);

    // The previous authority may seize its notes, but not mint new ones under
    // its own key. Both outputs bind it, so a circuit that bound outputs to
    // the seizure key would accept the witness.
    const { circuitInputs } = await buildInputs(smtCompMain, {
      seizureAuthority: PreviousClawback,
      outputRecipients: [Bob, Alice],
    });
    circuitInputs.outputCommitments = [Bob, Alice].map(
      (recipient, i) =>
        newClawbackUTXO(
          circuitInputs.outputValues[i],
          recipient.pubKey,
          PreviousClawback.pubKey,
          circuitInputs.outputSalts[i],
        ).hash,
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the seizure key is not BabyPbk of the private key", async function () {
    this.timeout(60000);

    // The notes bind the previous key and the nullifiers are derived with the
    // current private key, so only the key-ownership check can refuse it.
    const { circuitInputs } = await buildInputs(smtCompMain, {
      seizureAuthority: PreviousClawback,
    });
    circuitInputs.seizureAuthorityPrivateKey = formatPrivKeyForBabyJub(
      Clawback.privKey,
    );
    circuitInputs.clawbackNullifiers = circuitInputs.inputCommitments.map((c) =>
      clawbackNullifier(Clawback.privKey, Alice.pubKey, c),
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the seizure key is the curve identity", async function () {
    this.timeout(60000);

    // The subgroup order is a non-zero scalar whose public key is (0, 1), and
    // the notes bind (0, 1). Its ECDH secret with a subgroup owner is also the
    // identity, which the x != 0 check on the shared secret refuses on its own.
    // So the owner key here is Alice's plus T, a point of order 8. The subgroup
    // order is 1 mod 8, so the secret is T, whose x is not zero, and only the
    // x != 0 check on the seizure key can refuse the witness.
    const T = mulPointEscalar(GENERATOR, SUB_ORDER);
    const owner = { pubKey: addPoint(Alice.pubKey, T) };
    const ownerId = poseidonHash2(owner.pubKey);
    await smtKYC.add(ownerId, ownerId);
    const complianceSmt = await buildComplianceSmt("comp-torsion-owner", [
      [owner, STATUS_FROZEN],
      [Bob, STATUS_ACTIVE],
    ]);
    const identity = { pubKey: [0n, 1n] };
    const { circuitInputs } = await buildInputs(complianceSmt, {
      seizedOwner: owner,
      inputClawbackKeys: [identity, identity],
    });
    const k0 = poseidonHash2(T);
    circuitInputs.seizureAuthorityPublicKey = identity.pubKey;
    circuitInputs.seizureAuthorityPrivateKey = SUB_ORDER;
    circuitInputs.clawbackNullifiers = circuitInputs.inputCommitments.map((c) =>
      poseidonHash3([c, k0, CLAWBACK_NULLIFIER_DOMAIN_TAG]),
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when inputs belong to different owners (single-frozen-owner violated)", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildInputs(smtCompMain, {
      inputOwners: [Alice, Bob],
    });

    await rejects(circuit, circuitInputs);
  });

  it("should fail when seized owner has ACTIVE status (FROZEN required)", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildInputs(smtCompAliceActive);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when clawback nullifier is tampered", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildInputs(smtCompMain);
    circuitInputs.clawbackNullifiers[0] += 1n;

    await rejects(circuit, circuitInputs);
  });

  it("should succeed with change output back to same FROZEN owner", async function () {
    this.timeout(60000);

    // output1 → Bob (ACTIVE), output2 → Alice (FROZEN change-back). Alice's
    // only compliance leaf is FROZEN, so the change-back output passes only
    // because it is checked against FROZEN; the Dave case below pins the
    // other polarity.
    const seizure = await buildInputs(smtCompMain, {
      outputRecipients: [Bob, Alice],
    });

    const witness = await accept(seizure.circuitInputs);
    const arbiterPT = authorityPlainText(
      witness,
      "encryptedValuesForArbiter",
      Arbiter,
      seizure,
    );
    expect(arbiterPT.slice(6, 10)).to.deep.equal([
      ...Bob.pubKey,
      ...Alice.pubKey,
    ]);
  });

  it("should succeed with output to ACTIVE third party", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildInputs(smtCompWithCharlie, {
      outputRecipients: [Charlie, Charlie],
    });

    await accept(circuitInputs);
  });

  it("should fail when output goes to FROZEN party that is NOT the seized owner", async function () {
    this.timeout(60000);

    // Dave is FROZEN but not Alice, so his output expects ACTIVE.
    const { circuitInputs } = await buildInputs(smtCompWithDave, {
      outputRecipients: [Dave, Dave],
    });

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the clawback nullifiers are suppressed to zero", async function () {
    this.timeout(60000);

    // The seizure consumes both of the frozen owner's real notes but
    // publishes no clawback nullifier, so the same notes stay spendable.
    const { circuitInputs } = await buildInputs(smtCompMain);
    circuitInputs.clawbackNullifiers = [0, 0];

    await rejects(circuit, circuitInputs);
  });

  it("should fail when a disabled seized slot carries value", async function () {
    this.timeout(60000);

    // A phantom seized note: slot 1 is off at every zero-keyed gate but its
    // value would still count in CheckSum.
    const { circuitInputs } = await buildInputs(smtCompMain);
    const phantom = 1000000000000;
    disableInputSlot(circuitInputs);
    circuitInputs.inputValues = [32, phantom];
    retargetOutputs(circuitInputs, [20, 32 + phantom - 20]);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the seized owner key has x == 0", async function () {
    this.timeout(60000);

    // With x == 0 ComplianceStatus would skip the FROZEN check. The nullifiers
    // are derived the way the circuit derives them: EscalarMulAny maps an
    // x == 0 point to the curve identity, so the shared secret is (0, 1). The
    // curve check on the seized owner key and the x != 0 check on that shared
    // secret each refuse the witness.
    const seizedOwner = { pubKey: [0n, 1n] };
    const { circuitInputs } = await buildInputs(smtCompMain, { seizedOwner });
    const publicK0 = poseidonHash2([0n, 1n]);
    circuitInputs.clawbackNullifiers = circuitInputs.inputCommitments.map((c) =>
      poseidonHash3([c, publicK0, CLAWBACK_NULLIFIER_DOMAIN_TAG]),
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the ephemeral key is zero", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildInputs(smtCompMain);
    circuitInputs.ecdhPrivateKey = 0;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the same note is seized in both input slots", async function () {
    this.timeout(60000);

    // Two copies of one note publish the same clawback nullifier twice. The
    // contract refuses the repeat, but CheckSum would count the note's value
    // twice, so the circuit refuses the pair itself.
    const { circuitInputs } = await buildInputs(smtCompMain);
    circuitInputs.inputCommitments[1] = circuitInputs.inputCommitments[0];
    circuitInputs.inputValues = [32, 32];
    circuitInputs.inputSalts[1] = circuitInputs.inputSalts[0];
    circuitInputs.clawbackNullifiers[1] = circuitInputs.clawbackNullifiers[0];
    circuitInputs.utxosMerkleProof[1] = circuitInputs.utxosMerkleProof[0];
    retargetOutputs(circuitInputs, [20, 44]);

    await rejects(circuit, circuitInputs);
  });

  it("should succeed when one slot is disabled and the other is live", async function () {
    this.timeout(60000);

    // A single-note seizure, with slot 1 disabled, is accepted.
    const { circuitInputs } = await buildInputs(smtCompMain);
    disableInputSlot(circuitInputs);
    circuitInputs.inputValues = [32, 0];
    retargetOutputs(circuitInputs, [20, 12]);

    const witness = await accept(circuitInputs);
    expect(witness[pi("clawbackNullifiers[1]")]).to.equal(0n);
  });

  it("should fail when the seizure output recipient is not KYC-registered", async function () {
    this.timeout(60000);

    // Carol is ACTIVE in the compliance tree but absent from the KYC tree, so
    // only Kyc can refuse her. The positive control is the same witness
    // against a KYC tree that registers her.
    const Carol = genKeypair();
    const complianceWithCarol = await buildComplianceSmt("comp-carol", [
      [Alice, STATUS_FROZEN],
      [Bob, STATUS_ACTIVE],
      [Carol, STATUS_ACTIVE],
    ]);
    const { circuitInputs } = await buildInputs(complianceWithCarol, {
      outputRecipients: [Carol, Bob],
    });

    const kycWithCarol = new Merkletree(
      new InMemoryDB(str2Bytes("kyc-carol")),
      true,
      SMT_HEIGHT_IDENTITY,
    );
    for (const party of [Alice, Bob, Carol]) {
      const id = poseidonHash2(party.pubKey);
      await kycWithCarol.add(id, id);
    }
    const identitiesMerkleProof = [];
    for (const party of [Alice, Carol, Bob]) {
      const proof = await kycWithCarol.generateCircomVerifierProof(
        poseidonHash2(party.pubKey),
        ZERO_HASH,
      );
      identitiesMerkleProof.push(proof.siblings.map((s) => s.bigInt()));
    }
    await accept({
      ...circuitInputs,
      identitiesRoot: (await kycWithCarol.root()).bigInt(),
      identitiesMerkleProof,
    });

    await rejects(circuit, circuitInputs);
  });

  it("should fail when value conservation is violated", async function () {
    this.timeout(60000);

    // 72 seized, 80 minted.
    const { circuitInputs } = await buildInputs(smtCompMain);
    retargetOutputs(circuitInputs, [50, 30]);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when every output slot is disabled but value is still seized", async function () {
    this.timeout(60000);

    // No note is minted, yet the seized 72 units would still balance CheckSum.
    const { circuitInputs } = await buildInputs(smtCompMain);
    circuitInputs.outputCommitments = [0n, 0n];

    await rejects(circuit, circuitInputs);
  });

  it("should succeed with a disabled output slot (commitment == 0)", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildInputs(smtCompMain, {
      outputValues: [72, 0],
    });
    // The disabled slot's owner key is inert: the curve check is fed the Base8
    // padding, and the KYC and compliance key is zeroed.
    circuitInputs.outputCommitments[1] = 0n;
    circuitInputs.outputSalts[1] = 0n;
    circuitInputs.identitiesMerkleProof[2] =
      Array(SMT_HEIGHT_IDENTITY).fill(0n);
    circuitInputs.complianceMerkleProof[2] = Array(SMT_HEIGHT_COMPLIANCE).fill(
      0n,
    );

    const witness = await accept(circuitInputs);
    expect(witness[pi("outputCommitments[1]")]).to.equal(0n);
  });
});
