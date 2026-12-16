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
} = require("../index.js");

const CIRCUIT = "deposit_kyc_non_repudiation_freeze_clawback";
const SMT_HEIGHT_IDENTITY = 20;
const SMT_HEIGHT_COMPLIANCE = 20;
const poseidonHash2 = Poseidon.poseidon2;
const poseidonHash3 = Poseidon.poseidon3;

const STATUS_ACTIVE = 1n;
const STATUS_FROZEN = 2n;

// The 1-based witness index of a public signal of this circuit.
const pi = (signal) => witnessIndex(CIRCUIT, signal);

describe("deposit_kyc_non_repudiation_freeze_clawback circuit tests", () => {
  let circuit;
  // circom_tester accumulates every failed assert into one error string for the
  // life of the process, so only the freshly appended stack describes the failure
  // under test. See test/util/witness-errors.js.
  const rejects = newRejectionTracker();
  let smtKYC;
  let smtComplianceAllActive, smtComplianceRecipientFrozen;

  const Alice = {};
  const Bob = {};
  const Arbiter = {};
  // The clawback authority before and after one rotation.
  const PreviousClawback = {};
  const Clawback = {};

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

    smtKYC = new Merkletree(
      new InMemoryDB(str2Bytes("kyc")),
      true,
      SMT_HEIGHT_IDENTITY,
    );
    for (const party of [Alice, Bob]) {
      const identity = poseidonHash2(party.pubKey);
      await smtKYC.add(identity, identity);
    }

    const complianceTree = async (name, bobStatus) => {
      const smt = new Merkletree(
        new InMemoryDB(str2Bytes(name)),
        true,
        SMT_HEIGHT_COMPLIANCE,
      );
      await smt.add(
        poseidonHash2(Alice.pubKey),
        poseidonHash3([...Alice.pubKey, STATUS_ACTIVE]),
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
    );
    smtComplianceRecipientFrozen = await complianceTree(
      "comp-recip-frozen",
      STATUS_FROZEN,
    );
  });

  // Build circuit inputs for a 2-output deposit whose outputs bind `Clawback`,
  // the current authority.
  //
  // An output slot is disabled by passing `null` in its position in
  // `outputRecipients`: its commitment and salt become zero and its identity
  // and compliance proofs become the zero-filled slot the circuit expects.
  async function buildDepositInputs(
    complianceSmt,
    { outputValues = [100, 200], outputRecipients = [Alice, Bob] } = {},
  ) {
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
    // A disabled slot's owner key is inert: the curve check is fed the Base8
    // padding, the KYC and compliance keys are zeroed and CheckClawbackHashes
    // is gated off by the zero commitment. The first recipient's key stands in
    // so the fixture stays readable.
    const outputOwnerPublicKeys = outputRecipients.map(
      (r) => (r || outputRecipients.find(Boolean)).pubKey,
    );

    const encryptionNonce = newEncryptionNonce();
    const ephemeralKeypair = genKeypair();

    const proofsFor = async (smt, height) => {
      const proofs = [];
      for (const party of outputRecipients) {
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
        root: proofs.find(Boolean).root.bigInt(),
        siblings: proofs.map((p) =>
          p ? p.siblings.map((s) => s.bigInt()) : Array(height).fill(0n),
        ),
      };
    };
    const kyc = await proofsFor(smtKYC, SMT_HEIGHT_IDENTITY);
    const compliance = await proofsFor(complianceSmt, SMT_HEIGHT_COMPLIANCE);

    const circuitInputs = {
      outputCommitments,
      outputValues,
      outputSalts,
      outputOwnerPublicKeys,
      identitiesRoot: kyc.root,
      identitiesMerkleProof: kyc.siblings,
      complianceRoot: compliance.root,
      complianceMerkleProof: compliance.siblings,
      arbiterPublicKey: Arbiter.pubKey,
      clawbackAuthorityPublicKey: Clawback.pubKey,
      ...stringifyBigInts({
        encryptionNonce,
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephemeralKeypair.privKey),
      }),
    };

    return {
      circuitInputs,
      outputValues,
      outputSalts,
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

  it("declares the public-signal layout the compiled circuit has", async function () {
    this.timeout(60000);
    await circuit.loadSymbols();
    const names = signalNames(CIRCUIT);
    expect(names).to.have.length(52);
    for (const name of names) {
      expect(circuit.symbols[`main.${name}`].varIdx).to.equal(pi(name), name);
    }
  });

  it("should succeed for valid deposit, verify amount binding and authority decryption", async function () {
    this.timeout(60000);

    const deposit = await buildDepositInputs(smtComplianceAllActive);
    const { circuitInputs, outputValues, outputSalts, encryptionNonce } =
      deposit;

    const witness = await accept(circuitInputs);

    // amount binding: out == sum(outputValues)
    expect(witness[pi("out")]).to.equal(
      BigInt(outputValues[0] + outputValues[1]),
    );
    for (let i = 0; i < 2; i++) {
      expect(witness[pi(`outputCommitments[${i}]`)]).to.equal(
        circuitInputs.outputCommitments[i],
      );
      expect(witness[pi(`arbiterPublicKey[${i}]`)]).to.equal(Arbiter.pubKey[i]);
      expect(witness[pi(`clawbackAuthorityPublicKey[${i}]`)]).to.equal(
        Clawback.pubKey[i],
      );
    }
    expect(witness[pi("identitiesRoot")]).to.equal(
      circuitInputs.identitiesRoot,
    );
    expect(witness[pi("complianceRoot")]).to.equal(
      circuitInputs.complianceRoot,
    );
    expect(witness[pi("encryptionNonce")]).to.equal(BigInt(encryptionNonce));

    // Each recipient opens its own receiver stream.
    const receiver = (i, party) => {
      const start = pi(`encryptedValuesForReceiver[${i}][0]`);
      return poseidonDecrypt(
        witness.slice(start, start + 4),
        genEcdhSharedKey(party.privKey, deposit.ephemeralKeypair.pubKey),
        encryptionNonce,
        2,
      );
    };
    expect(receiver(0, Alice)).to.deep.equal([
      BigInt(outputValues[0]),
      outputSalts[0],
    ]);
    expect(receiver(1, Bob)).to.deep.equal([
      BigInt(outputValues[1]),
      outputSalts[1],
    ]);

    const arbiterPlainText = authorityPlainText(
      witness,
      "encryptedValuesForArbiter",
      Arbiter,
      deposit,
    );
    // The sender slot carries the ephemeral public key, not the depositor.
    expect(arbiterPlainText).to.deep.equal([
      witness[pi("ecdhPublicKey[0]")],
      witness[pi("ecdhPublicKey[1]")],
      0n, // input fields zeroed for deposit
      0n,
      0n,
      0n,
      Alice.pubKey[0], // output 1 owner
      Alice.pubKey[1],
      Bob.pubKey[0], // output 2 owner
      Bob.pubKey[1],
      BigInt(outputValues[0]), // output values and salts
      outputSalts[0],
      BigInt(outputValues[1]),
      outputSalts[1],
    ]);
    expect(
      authorityPlainText(
        witness,
        "encryptedValuesForClawbackAuthority",
        Clawback,
        deposit,
      ),
    ).to.deep.equal(arbiterPlainText);

    // A recipient is not an authority and can open neither authority stream.
    expect(() =>
      authorityPlainText(witness, "encryptedValuesForArbiter", Bob, deposit),
    ).to.throw();
    expect(() =>
      authorityPlainText(
        witness,
        "encryptedValuesForClawbackAuthority",
        Bob,
        deposit,
      ),
    ).to.throw();
  });

  it("should fail when an output binds a clawback key other than the current one", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive);
    rebindOutput(circuitInputs, 1, Bob.pubKey, PreviousClawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when an output is a Poseidon(4) note that binds no clawback key", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive);
    circuitInputs.outputCommitments[0] = Poseidon.poseidon4([
      BigInt(circuitInputs.outputValues[0]),
      circuitInputs.outputSalts[0],
      ...Alice.pubKey,
    ]);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the clawback authority key has x == 0", async function () {
    this.timeout(60000);

    // Both outputs open against (0, 1), so only the authority key check can
    // refuse the deposit. EscalarMulAny reads an x == 0 point as the identity,
    // so the clawback authority's ciphertext would be world-readable.
    const identity = { pubKey: [0n, 1n] };
    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive);
    rebindOutput(circuitInputs, 0, Alice.pubKey, identity);
    rebindOutput(circuitInputs, 1, Bob.pubKey, identity);
    circuitInputs.clawbackAuthorityPublicKey = identity.pubKey;

    await rejects(circuit, circuitInputs);
  });

  it("should fail because output recipient has FROZEN compliance status", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildDepositInputs(
      smtComplianceRecipientFrozen,
    );

    await rejects(circuit, circuitInputs);
  });

  it("should succeed with a disabled output slot (commitment == 0)", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive, {
      outputValues: [300, 0],
      outputRecipients: [Alice, null],
    });

    const witness = await accept(circuitInputs);
    expect(witness[pi("out")]).to.equal(300n);
    expect(witness[pi("outputCommitments[1]")]).to.equal(0n);
  });

  it("should fail when a disabled output slot carries value", async function () {
    this.timeout(60000);

    // The commitment is zero, so CheckClawbackHashes skips the slot and no
    // note is minted for it, but its value would still land in `out`, which
    // the contract uses as the ERC-20 amount to pull.
    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive, {
      outputValues: [100, 500],
      outputRecipients: [Alice, null],
    });
    circuitInputs.outputSalts[1] = newSalt();

    await rejects(circuit, circuitInputs);
  });

  it("should keep a disabled output slot out of both authority records", async function () {
    this.timeout(60000);

    // The disabled slot carries a prover-chosen owner key and salt that match
    // no commitment. Neither may reach the authority plaintext.
    const deposit = await buildDepositInputs(smtComplianceAllActive, {
      outputValues: [100, 0],
      outputRecipients: [Alice, null],
    });
    deposit.circuitInputs.outputOwnerPublicKeys[1] = Bob.pubKey;
    deposit.circuitInputs.outputSalts[1] = newSalt();

    const witness = await accept(deposit.circuitInputs);

    for (const [signal, authority] of [
      ["encryptedValuesForArbiter", Arbiter],
      ["encryptedValuesForClawbackAuthority", Clawback],
    ]) {
      const plainText = authorityPlainText(witness, signal, authority, deposit);
      // slot 2 of the 14-element schema: owner key at 8-9, value/salt at 12-13
      expect(plainText[8]).to.equal(0n);
      expect(plainText[9]).to.equal(0n);
      expect(plainText[12]).to.equal(0n);
      expect(plainText[13]).to.equal(0n);
    }
  });

  it("should fail when minting to an output owner key with x == 0", async function () {
    this.timeout(60000);

    // Kyc and ComplianceStatus both skip on x == 0, so the deposit would shield
    // value to a key present in neither tree.
    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive);
    rebindOutput(circuitInputs, 0, [0n, 1n], Clawback);

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the ephemeral key is zero", async function () {
    this.timeout(60000);

    // The ephemeral public key fills the authority record's sender slot, so a
    // zero scalar both makes every ciphertext world-readable and records the
    // curve identity there.
    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive);
    circuitInputs.ecdhPrivateKey = 0;

    await rejects(circuit, circuitInputs);
  });

  it("should fail when the deposit recipient is not KYC-registered", async function () {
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
    const { circuitInputs } = await buildDepositInputs(complianceWithCarol);
    rebindOutput(circuitInputs, 1, Carol.pubKey, Clawback);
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
    for (const party of [Alice, Carol]) {
      identitiesMerkleProof.push(await siblings(kycWithCarol, party.pubKey));
    }
    await accept({
      ...circuitInputs,
      identitiesRoot: (await kycWithCarol.root()).bigInt(),
      identitiesMerkleProof,
    });

    await rejects(circuit, circuitInputs);
  });

  it("should fail because output commitment does not match preimage", async function () {
    this.timeout(60000);

    const { circuitInputs } = await buildDepositInputs(smtComplianceAllActive);
    circuitInputs.outputValues = [999, 200];

    await rejects(circuit, circuitInputs);
  });
});
