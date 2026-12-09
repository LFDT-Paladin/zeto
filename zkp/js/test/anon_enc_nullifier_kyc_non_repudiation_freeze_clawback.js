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
const { ethers } = require("ethers");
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

const CIRCUIT = "anon_enc_nullifier_kyc_non_repudiation_freeze_clawback";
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

// The 1-based witness index of a public signal of this circuit.
const pi = (signal) => witnessIndex(CIRCUIT, signal);

describe("main circuit tests for Zeto fungible tokens with encryption, KYC, non-repudiation, freeze and clawback", () => {
  let circuit;
  // circom_tester accumulates every failed assert into one error string for the
  // life of the process, so only the freshly appended stack describes the failure
  // under test. See test/util/witness-errors.js.
  const rejects = newRejectionTracker();
  let smtUtxo, smtKYC;
  let smtComplianceAllActive,
    smtComplianceSenderFrozen,
    smtComplianceRecipientFrozen;

  const Alice = {};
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

    const complianceTree = async (name, aliceStatus, bobStatus) => {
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
        poseidonHash3([...Bob.pubKey, bobStatus]),
      );
      return smt;
    };
    smtComplianceAllActive = await complianceTree(
      "comp-all-active",
      STATUS_ACTIVE,
      STATUS_ACTIVE,
    );
    smtComplianceSenderFrozen = await complianceTree(
      "comp-sender-frozen",
      STATUS_FROZEN,
      STATUS_ACTIVE,
    );
    smtComplianceRecipientFrozen = await complianceTree(
      "comp-recip-frozen",
      STATUS_ACTIVE,
      STATUS_FROZEN,
    );
  });

  // Build full circuit inputs for a 2-in / 2-out transfer.
  //
  // `inputClawbackKeys` names the clawback authority each input note was
  // minted under. Every output binds `Clawback`, the current authority.
  //
  // An output slot is disabled by passing `null` in its position in
  // `outputRecipients`: its commitment and salt become zero and its identity
  // and compliance proofs become the zero-filled slot the circuit expects.
  async function buildHappyPathInputs(
    complianceSmt,
    {
      outputValues = [20, 52],
      outputRecipients = [Bob, Alice],
      inputClawbackKeys = [Clawback, Clawback],
    } = {},
  ) {
    const inputValues = [32, 40];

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
    const utxosRoot = utxoProofs[0].root.bigInt();

    // A disabled output slot carries a zero commitment and a zero salt; its
    // owner key is inert, because the curve check is fed the Base8 padding
    // instead, the KYC and compliance keys are zeroed and CheckClawbackHashes
    // is gated off by the zero commitment. The first recipient's key stands in
    // so the fixture stays readable.
    const outputSalts = outputRecipients.map((r) => (r ? newSalt() : 0n));
    const outputCommitments = outputRecipients.map((r, i) =>
      r
        ? newClawbackUTXO(
            outputValues[i],
            r.pubKey,
            Clawback.pubKey,
            outputSalts[i],
          ).hash
        : 0n,
    );
    const outputOwnerPublicKeys = outputRecipients.map(
      (r) => (r || outputRecipients.find(Boolean)).pubKey,
    );

    const encryptionNonce = newEncryptionNonce();
    const ephemeralKeypair = genKeypair();
    const encryptInputs = stringifyBigInts({
      encryptionNonce,
      ecdhPrivateKey: formatPrivKeyForBabyJub(ephemeralKeypair.privKey),
    });

    // The proof array is [sender, output 0 owner, output 1 owner]; a disabled
    // slot's gated key is (0, 0), which switches its inclusion check off, so it
    // gets the zero-filled proof the circuit expects there.
    const siblings = (proof, height) =>
      proof
        ? proof.siblings.map((sibling) => sibling.bigInt())
        : Array(height).fill(0n);
    const proofsFor = async (smt, height) => {
      const proofs = [];
      for (const party of [Alice, ...outputRecipients]) {
        proofs.push(
          party
            ? await smt.generateCircomVerifierProof(
                poseidonHash2(party.pubKey),
                ZERO_HASH,
              )
            : null,
        );
      }
      return {
        root: proofs[0].root.bigInt(),
        siblings: proofs.map((p) => siblings(p, height)),
      };
    };
    const kyc = await proofsFor(smtKYC, SMT_HEIGHT_IDENTITY);
    const compliance = await proofsFor(complianceSmt, SMT_HEIGHT_COMPLIANCE);

    const circuitInputs = {
      ownerNullifiers,
      clawbackNullifiers,
      inputCommitments,
      inputValues,
      inputSalts,
      inputClawbackPublicKeys: inputClawbackKeys.map((k) => k.pubKey),
      inputOwnerPrivateKey: senderPrivateKey,
      utxosRoot,
      utxosMerkleProof: utxoProofs.map((p) =>
        p.siblings.map((s) => s.bigInt()),
      ),
      enabledInputs: [1, 1],
      identitiesRoot: kyc.root,
      identitiesMerkleProof: kyc.siblings,
      complianceRoot: compliance.root,
      complianceMerkleProof: compliance.siblings,
      outputCommitments,
      outputValues,
      outputSalts,
      outputOwnerPublicKeys,
      arbiterPublicKey: Arbiter.pubKey,
      clawbackAuthorityPublicKey: Clawback.pubKey,
      ...encryptInputs,
    };

    return {
      circuitInputs,
      inputValues,
      outputValues,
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

  // Rebuilds output slot `i` so it binds `ownerPublicKey` and `clawbackKey`,
  // keeping its value and salt.
  function rebindOutput(circuitInputs, i, ownerPublicKey, clawbackKey) {
    circuitInputs.outputOwnerPublicKeys[i] = ownerPublicKey;
    circuitInputs.outputCommitments[i] = newClawbackUTXO(
      circuitInputs.outputValues[i],
      ownerPublicKey,
      clawbackKey.pubKey,
      circuitInputs.outputSalts[i],
    ).hash;
  }

  // Rebuild the two output commitments so CheckSum is satisfied by `values`.
  // Lets a test move value around without tripping mass conservation first.
  function retargetOutputs(circuitInputs, values) {
    circuitInputs.outputValues = values;
    for (let i = 0; i < values.length; i++) {
      rebindOutput(
        circuitInputs,
        i,
        circuitInputs.outputOwnerPublicKeys[i],
        Clawback,
      );
    }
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

  it("should succeed for valid witness with all parties ACTIVE, arbiter and clawback authority can decrypt", async function () {
    this.timeout(60000);

    const {
      circuitInputs,
      inputValues,
      outputValues,
      inputSalts,
      outputSalts,
      ownerNullifiers,
      clawbackNullifiers,
      encryptionNonce,
      ephemeralKeypair,
    } = await buildHappyPathInputs(smtComplianceAllActive);

    const witness = await accept(circuitInputs);

    for (let i = 0; i < 2; i++) {
      expect(witness[pi(`ownerNullifiers[${i}]`)]).to.equal(ownerNullifiers[i]);
      expect(witness[pi(`clawbackNullifiers[${i}]`)]).to.equal(
        clawbackNullifiers[i],
      );
      expect(witness[pi(`enabledInputs[${i}]`)]).to.equal(1n);
      expect(witness[pi(`outputCommitments[${i}]`)]).to.equal(
        circuitInputs.outputCommitments[i],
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

    const slice = (first, length) =>
      witness.slice(pi(first), pi(first) + length);
    const bobKey = genEcdhSharedKey(Bob.privKey, ephemeralKeypair.pubKey);
    const aliceKey = genEcdhSharedKey(Alice.privKey, ephemeralKeypair.pubKey);
    const arbiterKey = genEcdhSharedKey(
      Arbiter.privKey,
      ephemeralKeypair.pubKey,
    );
    const clawbackKey = genEcdhSharedKey(
      Clawback.privKey,
      ephemeralKeypair.pubKey,
    );

    // Bob is the recipient of output 1 and can open its stream. The receiver
    // plaintext carries no clawback key: the recipient reads it from the event.
    const receiverCipherText1 = slice("encryptedValuesForReceiver[0][0]", 4);
    expect(
      poseidonDecrypt(receiverCipherText1, bobKey, encryptionNonce, 2),
    ).to.deep.equal([BigInt(outputValues[0]), outputSalts[0]]);

    // Output 2 goes back to the sender, so Bob's key must not open it.
    const receiverCipherText2 = slice("encryptedValuesForReceiver[1][0]", 4);
    expect(function () {
      poseidonDecrypt(receiverCipherText2, bobKey, encryptionNonce, 2);
    }).to.throw(
      "The last ciphertext element must match the second item of the permuted state",
    );
    expect(
      poseidonDecrypt(receiverCipherText2, aliceKey, encryptionNonce, 2),
    ).to.deep.equal([BigInt(outputValues[1]), outputSalts[1]]);

    const arbiterCipherText = slice("encryptedValuesForArbiter[0]", 16);
    const authorityPlainText = poseidonDecrypt(
      arbiterCipherText,
      arbiterKey,
      encryptionNonce,
      14,
    );
    expect(authorityPlainText).to.deep.equal([
      Alice.pubKey[0], // input owner public key
      Alice.pubKey[1],
      BigInt(inputValues[0]), // input values
      inputSalts[0], // input salts
      BigInt(inputValues[1]),
      inputSalts[1],
      Bob.pubKey[0], // output owner public keys
      Bob.pubKey[1],
      Alice.pubKey[0],
      Alice.pubKey[1],
      BigInt(outputValues[0]), // output values
      outputSalts[0], // output salts
      BigInt(outputValues[1]),
      outputSalts[1],
    ]);

    // The clawback authority's stream carries the same plaintext under its
    // own key.
    const clawbackCipherText = slice(
      "encryptedValuesForClawbackAuthority[0]",
      16,
    );
    expect(
      poseidonDecrypt(clawbackCipherText, clawbackKey, encryptionNonce, 14),
    ).to.deep.equal(authorityPlainText);

    // The sender is not an authority and can open neither authority stream.
    expect(function () {
      poseidonDecrypt(arbiterCipherText, aliceKey, encryptionNonce, 14);
    }).to.throw();
    expect(function () {
      poseidonDecrypt(clawbackCipherText, aliceKey, encryptionNonce, 14);
    }).to.throw();
  });

  it("should succeed when the inputs were minted under different clawback keys", async function () {
    this.timeout(60000);

    // One spend consumes a note from before a rotation and one from after it.
    // Each clawback nullifier is derived against its own note's key, and both
    // outputs bind the current key.
    const { circuitInputs, clawbackNullifiers } = await buildHappyPathInputs(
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

    // The note binds the previous key, so the nullifier the previous authority
    // would derive on seizure is the one the owner must publish.
    const { circuitInputs } = await buildHappyPathInputs(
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
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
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

    // (0, 1) is on the curve, and EscalarMulAny reads an x == 0 point as the
    // identity, so the ECDH secret behind this nullifier is public.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
      { inputClawbackKeys: [{ pubKey: [0n, 1n] }, Clawback] },
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an output binds a clawback key other than the current one", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    rebindOutput(circuitInputs, 0, Bob.pubKey, PreviousClawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the sender's change binds a clawback key other than the current one", async function () {
    this.timeout(60000);

    // Output 1 is the sender's change. The sender cannot keep its own value out
    // of the current authority's reach by minting the change under an old key.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    rebindOutput(circuitInputs, 1, Alice.pubKey, PreviousClawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the clawback nullifiers carry the enforcement domain tag", async function () {
    this.timeout(60000);

    // The same ECDH and the same commitment under the superseded domain tag.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    const FIELD_P =
      21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const enforcementTag =
      BigInt(
        ethers.keccak256(ethers.toUtf8Bytes("zeto.enforcement.nullifier.v1")),
      ) % FIELD_P;
    const k0 = poseidonHash2(genEcdhSharedKey(Alice.privKey, Clawback.pubKey));
    circuitInputs.clawbackNullifiers = circuitInputs.inputCommitments.map((c) =>
      poseidonHash3([c, k0, enforcementTag]),
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail to generate a witness because sender has FROZEN compliance status", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceSenderFrozen,
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail to generate a witness because output recipient has FROZEN compliance status", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceRecipientFrozen,
    );

    await rejects(circuit, circuitInputs);
  });

  it("should fail to generate a witness because clawback nullifier is tampered", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.clawbackNullifiers[0] += 1n;

    await rejects(circuit, circuitInputs);
  });

  it("should fail if not using the current clawback authority public key", async function () {
    this.timeout(60000);

    // The outputs bind Clawback, so a different public authority key no longer
    // opens them.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.clawbackAuthorityPublicKey = PreviousClawback.pubKey;

    await rejects(circuit, circuitInputs);
  });

  it("should succeed for valid witness with a disabled output slot", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
      { outputValues: [72, 0], outputRecipients: [Bob, null] },
    );

    await accept(circuitInputs);
  });

  it("should fail when the clawback nullifiers are suppressed to zero", async function () {
    this.timeout(60000);

    // A live slot that publishes no clawback nullifier leaves the note open to
    // seizure after the owner has spent it.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.clawbackNullifiers = [0, 0];

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an enabled input slot suppresses its owner nullifier to zero", async function () {
    this.timeout(60000);

    // CheckNullifiers accepts a zero nullifier for any slot, so the slot tag
    // check is what stops a live input from publishing no owner nullifier.
    // The happy path above is the positive control.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.ownerNullifiers[0] = 0n;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when a disabled input slot carries value", async function () {
    this.timeout(60000);

    // Slot 1 is turned off at every gate that keys off a zero, while
    // inputValues[1] stays in CheckSum. The spend would mint 1_000_000 out of a
    // single 32-unit note.
    const { circuitInputs, inputValues } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    const phantom = 1000000;
    disableInputSlot(circuitInputs);
    circuitInputs.inputValues = [inputValues[0], phantom];
    retargetOutputs(circuitInputs, [20, inputValues[0] + phantom - 20]);

    await rejects(circuit, circuitInputs);
  });

  it("should succeed with a disabled, zero-value input slot whose clawback key is (0, 0)", async function () {
    this.timeout(60000);

    // The legitimate 1-in spend: slot 1 is off at every gate, carries no value,
    // and passes (0, 0) as its clawback key, which the circuit pads to Base8.
    const { circuitInputs, inputValues } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    disableInputSlot(circuitInputs);
    circuitInputs.inputValues = [inputValues[0], 0];
    retargetOutputs(circuitInputs, [20, inputValues[0] - 20]);

    const witness = await accept(circuitInputs);
    expect(witness[pi("clawbackNullifiers[1]")]).to.equal(0n);
  });

  it("should fail when an enabled input slot has a zero clawback nullifier", async function () {
    this.timeout(60000);

    // The half-on case: the slot is enabled everywhere else, only the clawback
    // nullifier is suppressed.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.clawbackNullifiers[1] = 0n;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when enabledInputs is not boolean", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.enabledInputs = [2, 2];

    await rejects(circuit, circuitInputs);
  });

  it("should fail when a disabled output slot carries value", async function () {
    this.timeout(60000);

    // A zero commitment skips CheckClawbackHashes, so the slot mints no note,
    // but its value would still balance CheckSum.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.outputCommitments[1] = 0n;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an output owner key has x == 0", async function () {
    this.timeout(60000);

    // (0, 1) is on the curve, but Kyc and ComplianceStatus read x == 0 as
    // "slot disabled" and skip both checks.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    rebindOutput(circuitInputs, 0, [0n, 1n], Clawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an output owner key is the 2-torsion point", async function () {
    this.timeout(60000);

    // (0, p-1) is the other x == 0 point. EscalarMulAny maps it to the curve
    // identity, so the receiver's shared secret is public.
    const FIELD_P =
      21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    rebindOutput(circuitInputs, 0, [0n, FIELD_P - 1n], Clawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the ephemeral key is zero", async function () {
    this.timeout(60000);

    // With a zero scalar every ECDH output is the curve identity, so every
    // ciphertext in the transaction is world-readable.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    circuitInputs.ecdhPrivateKey = 0;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the sender key is the curve identity", async function () {
    this.timeout(60000);

    // Zero and the subgroup order derive the curve identity, whose x is zero,
    // so Kyc and ComplianceStatus would skip the sender's own checks. With
    // both inputs disabled and zero-value outputs, no note or nullifier binds
    // the scalar, and only the x != 0 checks on the sender key and on the
    // clawback ECDH secret refuse it. Alice's own key is the positive control.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
      { outputValues: [0, 0] },
    );
    Object.assign(circuitInputs, {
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

  it("pins that a non-canonical owner scalar is caught by the clawback nullifier, not the owner nullifier", async function () {
    this.timeout(60000);

    // BabyPbk reduces nothing: k and k + subOrder derive the same public key,
    // so they open the same note but hash to different owner nullifiers. The
    // clawback nullifier comes from ECDH(scalar, clawbackPublicKey), and the
    // clawback key is in the prime-order subgroup, so (k + subOrder) · P ==
    // k · P and the nullifier is unchanged. Every live input slot must publish
    // it, so the replay reuses a clawback nullifier the contract has already
    // marked spent.
    const { circuitInputs, inputValues, inputSalts, clawbackNullifiers } =
      await buildHappyPathInputs(smtComplianceAllActive);

    const shiftedKey = BigInt(senderPrivateKey) + SUB_ORDER;
    const shiftedOwnerNullifiers = inputValues.map((v, i) =>
      poseidonHash3([BigInt(v), inputSalts[i], shiftedKey]),
    );
    expect(shiftedOwnerNullifiers[0]).to.not.equal(
      circuitInputs.ownerNullifiers[0],
    );
    expect(shiftedOwnerNullifiers[1]).to.not.equal(
      circuitInputs.ownerNullifiers[1],
    );

    circuitInputs.inputOwnerPrivateKey = shiftedKey;
    circuitInputs.ownerNullifiers = shiftedOwnerNullifiers;

    const witness = await accept(circuitInputs);
    expect(witness[pi("clawbackNullifiers[0]")]).to.equal(
      clawbackNullifiers[0],
    );
    expect(witness[pi("clawbackNullifiers[1]")]).to.equal(
      clawbackNullifiers[1],
    );
  });

  it("should fail when the output recipient is not KYC-registered", async function () {
    this.timeout(60000);

    // Carol is ACTIVE in the compliance tree but absent from the KYC tree, so
    // only Kyc can refuse her. The positive control is the same witness
    // against a KYC tree that registers her.
    const Carol = genKeypair();
    const newTree = async (name, height, leafFor) => {
      const smt = new Merkletree(new InMemoryDB(str2Bytes(name)), true, height);
      for (const party of [Alice, Bob, Carol]) {
        await smt.add(poseidonHash2(party.pubKey), leafFor(party.pubKey));
      }
      return smt;
    };
    const siblings = async (smt, pubKey) =>
      (
        await smt.generateCircomVerifierProof(poseidonHash2(pubKey), ZERO_HASH)
      ).siblings.map((s) => s.bigInt());

    const complianceWithCarol = await newTree(
      "comp-with-carol",
      SMT_HEIGHT_COMPLIANCE,
      (pk) => poseidonHash3([...pk, STATUS_ACTIVE]),
    );
    const { circuitInputs } = await buildHappyPathInputs(complianceWithCarol);
    rebindOutput(circuitInputs, 0, Carol.pubKey, Clawback);
    circuitInputs.complianceMerkleProof[1] = await siblings(
      complianceWithCarol,
      Carol.pubKey,
    );

    const kycWithCarol = await newTree(
      "kyc-with-carol",
      SMT_HEIGHT_IDENTITY,
      poseidonHash2,
    );
    const identitiesMerkleProof = [];
    for (const party of [Alice, Carol, Alice]) {
      identitiesMerkleProof.push(await siblings(kycWithCarol, party.pubKey));
    }
    await accept({
      ...circuitInputs,
      identitiesRoot: (await kycWithCarol.root()).bigInt(),
      identitiesMerkleProof,
    });

    await rejects(circuit, circuitInputs);
  });

  it("should fail to generate a witness because mass conservation is not obeyed", async function () {
    this.timeout(60000);

    // The outputs are rebuilt to match the tampered values, so CheckSum is the
    // constraint that refuses them: 72 in, 80 out.
    const { circuitInputs } = await buildHappyPathInputs(
      smtComplianceAllActive,
    );
    retargetOutputs(circuitInputs, [50, 30]);

    await rejects(circuit, circuitInputs);
  });
});
