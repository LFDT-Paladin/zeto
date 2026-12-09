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
const { groth16 } = require("snarkjs");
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
  newClawbackUTXO,
  loadCircuit,
  newEncryptionNonce,
  poseidonDecrypt,
  kycHash,
  clawbackNullifier,
} = require("../index.js");
const { loadProvingKeys, expectEveryPublicSignalBound } = require("./utils.js");
const {
  signalNames,
  publicSignalIndex,
} = require("../test/lib/freeze-clawback-signal-layout.js");

const CIRCUIT_NAME =
  "forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback";

// publicSignals[i] is SIGNAL_NAMES[i]. The order is declared once in
// test/lib/freeze-clawback-signal-layout.js and checked there against the
// compiled .sym and the generated verifier's _pubSignals arity.
const SIGNAL_NAMES = signalNames(CIRCUIT_NAME);
const at = (signal) => publicSignalIndex(CIRCUIT_NAME, signal);

const SMT_HEIGHT_UTXO = 32;
const SMT_HEIGHT_IDENTITY = 20;
const SMT_HEIGHT_COMPLIANCE = 20;
const poseidonHash2 = Poseidon.poseidon2;
const poseidonHash3 = Poseidon.poseidon3;

const STATUS_ACTIVE = 1n;
const STATUS_FROZEN = 2n;

describe("forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback circuit tests", () => {
  let circuit, provingKeyFile, verificationKey;
  let smtUtxo, smtKYC, smtCompliance;

  // Alice is the frozen owner whose notes are seized; Bob is the active recipient
  const Alice = {};
  const Bob = {};
  const Arbiter = {};
  // The clawback authority before and after one rotation. Alice's notes were
  // minted under the previous key, which seizes them.
  const PreviousClawback = {};
  const Clawback = {};

  before(async () => {
    circuit = await loadCircuit(CIRCUIT_NAME);
    ({ provingKeyFile, verificationKey } = loadProvingKeys(CIRCUIT_NAME));

    for (const party of [Alice, Bob, Arbiter, PreviousClawback, Clawback]) {
      const keypair = genKeypair();
      party.privKey = keypair.privKey;
      party.pubKey = keypair.pubKey;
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
    smtCompliance = new Merkletree(
      new InMemoryDB(str2Bytes("compliance")),
      true,
      SMT_HEIGHT_COMPLIANCE,
    );

    for (const [party, status] of [
      [Alice, STATUS_FROZEN],
      [Bob, STATUS_ACTIVE],
    ]) {
      const identity = kycHash(party.pubKey);
      await smtKYC.add(identity, identity);
      await smtCompliance.add(
        poseidonHash2(party.pubKey),
        poseidonHash3([...party.pubKey, status]),
      );
    }
  });

  it("should generate a valid proof that can be verified successfully and fail when public signals are tampered", async () => {
    const inputValues = [32, 40];
    const outputValues = [20, 52];

    const inputs = inputValues.map((v) =>
      newClawbackUTXO(v, Alice.pubKey, PreviousClawback.pubKey),
    );
    const inputCommitments = inputs.map((u) => u.hash);

    // The authority marks the seized notes from ECDH(authorityPriv, ownerPub),
    // never holding Alice's key. Diffie-Hellman symmetry lands the mark in the
    // same nullifier domain Alice's own spends use.
    const clawbackNullifiers = inputCommitments.map((c) =>
      clawbackNullifier(PreviousClawback.privKey, Alice.pubKey, c),
    );

    for (const c of inputCommitments) await smtUtxo.add(c, c);
    const utxoProofs = [];
    for (const c of inputCommitments) {
      utxoProofs.push(await smtUtxo.generateCircomVerifierProof(c, ZERO_HASH));
    }
    const utxosRoot = utxoProofs[0].root.bigInt();

    // Output 0 goes to Bob, output 1 is the change back to the frozen owner,
    // and both bind the current key.
    const outputRecipients = [Bob, Alice];
    const outputs = outputRecipients.map((r, i) =>
      newClawbackUTXO(outputValues[i], r.pubKey, Clawback.pubKey),
    );
    const outputCommitments = outputs.map((u) => u.hash);

    // proofs: [seized owner, output 0 owner, output 1 owner]
    const proofsFor = async (smt, hash) => {
      const proofs = [];
      for (const party of [Alice, ...outputRecipients]) {
        proofs.push(
          await smt.generateCircomVerifierProof(hash(party.pubKey), ZERO_HASH),
        );
      }
      return proofs;
    };
    const kycProofs = await proofsFor(smtKYC, kycHash);
    const compProofs = await proofsFor(smtCompliance, poseidonHash2);
    const identitiesRoot = kycProofs[0].root.bigInt();
    // the root of a compliance tree holding Alice as FROZEN and Bob as ACTIVE
    const complianceRoot = compProofs[0].root.bigInt();

    const encryptionNonce = newEncryptionNonce();
    const ephemeralKeypair = genKeypair();
    const encryptInputs = stringifyBigInts({
      encryptionNonce,
      ecdhPrivateKey: formatPrivKeyForBabyJub(ephemeralKeypair.privKey),
    });

    const startTime = Date.now();
    const witness = await circuit.calculateWTNSBin(
      {
        clawbackNullifiers,
        outputCommitments,
        utxosRoot,
        identitiesRoot,
        complianceRoot,
        enabledInputs: [1, 1],
        seizureAuthorityPublicKey: PreviousClawback.pubKey,
        arbiterPublicKey: Arbiter.pubKey,
        clawbackAuthorityPublicKey: Clawback.pubKey,
        inputCommitments,
        inputValues,
        inputSalts: inputs.map((u) => u.salt),
        seizedOwnerPublicKey: Alice.pubKey,
        seizureAuthorityPrivateKey: formatPrivKeyForBabyJub(
          PreviousClawback.privKey,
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
        outputSalts: outputs.map((u) => u.salt),
        outputOwnerPublicKeys: outputRecipients.map((r) => r.pubKey),
        ...encryptInputs,
      },
      true,
    );

    const { proof, publicSignals } = await groth16.prove(
      provingKeyFile,
      witness,
    );
    console.log("Proving time: ", (Date.now() - startTime) / 1000, "s");

    let verifyResult = await groth16.verify(
      verificationKey,
      publicSignals,
      proof,
    );
    expect(verifyResult).to.be.true;

    expect(publicSignals.length).to.equal(58);
    const signals = publicSignals.map(BigInt);
    const slice = (signal, length) =>
      signals.slice(at(`${signal}[0]`), at(`${signal}[0]`) + length);

    expect(slice("ecdhPublicKey", 2)).to.deep.equal(ephemeralKeypair.pubKey);
    // seizure publishes the clawback nullifiers alone: the authority cannot
    // compute the owner nullifiers, and this circuit declares none
    expect(slice("clawbackNullifiers", 2)).to.deep.equal(clawbackNullifiers);
    expect(slice("outputCommitments", 2)).to.deep.equal(outputCommitments);
    expect(signals[at("utxosRoot")]).to.equal(utxosRoot);
    expect(signals[at("identitiesRoot")]).to.equal(identitiesRoot);
    expect(signals[at("complianceRoot")]).to.equal(complianceRoot);
    expect(slice("enabledInputs", 2)).to.deep.equal([1n, 1n]);
    expect(slice("seizureAuthorityPublicKey", 2)).to.deep.equal(
      PreviousClawback.pubKey,
    );
    expect(signals[at("encryptionNonce")]).to.equal(encryptionNonce);
    expect(slice("arbiterPublicKey", 2)).to.deep.equal(Arbiter.pubKey);
    expect(slice("clawbackAuthorityPublicKey", 2)).to.deep.equal(
      Clawback.pubKey,
    );

    // The seized notes stay confidential: neither commitment reaches the chain.
    expect(signals).to.not.include(inputCommitments[0]);
    expect(signals).to.not.include(inputCommitments[1]);

    const sharedKey = (party) =>
      genEcdhSharedKey(party.privKey, ephemeralKeypair.pubKey);
    outputRecipients.forEach((party, i) => {
      expect(
        poseidonDecrypt(
          slice(`encryptedValuesForReceiver[${i}]`, 4),
          sharedKey(party),
          encryptionNonce,
          2,
        ),
      ).to.deep.equal([BigInt(outputValues[i]), outputs[i].salt]);
    });

    const arbiterPlaintext = poseidonDecrypt(
      slice("encryptedValuesForArbiter", 16),
      sharedKey(Arbiter),
      encryptionNonce,
      14,
    );
    // the audit record names Alice, the frozen owner, as the sender, not the
    // authority that assembled and proved the transaction
    expect(arbiterPlaintext).to.deep.equal([
      Alice.pubKey[0], // seized owner public key
      Alice.pubKey[1],
      BigInt(inputValues[0]), // input values interleaved with input salts
      inputs[0].salt,
      BigInt(inputValues[1]),
      inputs[1].salt,
      Bob.pubKey[0], // output owner public keys
      Bob.pubKey[1],
      Alice.pubKey[0],
      Alice.pubKey[1],
      BigInt(outputValues[0]), // output values interleaved with output salts
      outputs[0].salt,
      BigInt(outputValues[1]),
      outputs[1].salt,
    ]);
    // The authority copy is sealed to the current clawback key, not to the
    // key that seized.
    const clawbackCiphertext = slice("encryptedValuesForClawbackAuthority", 16);
    expect(
      poseidonDecrypt(
        clawbackCiphertext,
        sharedKey(Clawback),
        encryptionNonce,
        14,
      ),
    ).to.deep.equal(arbiterPlaintext);
    expect(function () {
      poseidonDecrypt(
        clawbackCiphertext,
        sharedKey(PreviousClawback),
        encryptionNonce,
        14,
      );
    }).to.throw("The last element of the message must be 0");

    // the tampered value must differ from outputValues[0], or the recomputed
    // commitment equals the original and nothing is actually tampered
    const tamperedPublicSignals = publicSignals.slice();
    tamperedPublicSignals[at("outputCommitments[0]")] = newClawbackUTXO(
      100,
      Bob.pubKey,
      Clawback.pubKey,
      outputs[0].salt,
    ).hash.toString();
    verifyResult = await groth16.verify(
      verificationKey,
      tamperedPublicSignals,
      proof,
    );
    expect(verifyResult).to.be.false;

    // every public signal must be bound by the key, not merely published
    await expectEveryPublicSignalBound(
      verificationKey,
      publicSignals,
      proof,
      SIGNAL_NAMES,
    );
  }).timeout(600000);
});
