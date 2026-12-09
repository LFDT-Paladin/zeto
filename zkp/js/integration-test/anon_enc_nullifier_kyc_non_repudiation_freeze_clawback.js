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

const CIRCUIT_NAME = "anon_enc_nullifier_kyc_non_repudiation_freeze_clawback";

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

describe("main circuit tests for Zeto fungible tokens with encryption, KYC, non-repudiation, freeze and clawback", () => {
  let circuit, provingKeyFile, verificationKey;
  let smtUtxo, smtKYC, smtCompliance;

  const Alice = {};
  const Bob = {};
  const Arbiter = {};
  // The clawback authority before and after one rotation.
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

    for (const party of [Alice, Bob]) {
      const identity = kycHash(party.pubKey);
      await smtKYC.add(identity, identity);
      await smtCompliance.add(
        poseidonHash2(party.pubKey),
        poseidonHash3([...party.pubKey, STATUS_ACTIVE]),
      );
    }
  });

  it("should generate a valid proof that can be verified successfully and fail when public signals are tampered", async () => {
    const senderPrivateKey = formatPrivKeyForBabyJub(Alice.privKey);
    const inputValues = [32, 40];
    const outputValues = [20, 52];

    // The first input was minted before the rotation, so the two inputs
    // commit to different clawback keys; both outputs bind the current one.
    const inputClawbackKeys = [PreviousClawback, Clawback];
    const inputs = inputValues.map((v, i) =>
      newClawbackUTXO(v, Alice.pubKey, inputClawbackKeys[i].pubKey),
    );
    const inputCommitments = inputs.map((u) => u.hash);
    const ownerNullifiers = inputs.map((u) =>
      poseidonHash3([BigInt(u.value), u.salt, senderPrivateKey]),
    );
    const clawbackNullifiers = inputCommitments.map((c, i) =>
      clawbackNullifier(Alice.privKey, inputClawbackKeys[i].pubKey, c),
    );

    for (const c of inputCommitments) await smtUtxo.add(c, c);
    const utxoProofs = [];
    for (const c of inputCommitments) {
      utxoProofs.push(await smtUtxo.generateCircomVerifierProof(c, ZERO_HASH));
    }
    const utxosRoot = utxoProofs[0].root.bigInt();

    const outputs = [
      newClawbackUTXO(outputValues[0], Bob.pubKey, Clawback.pubKey),
      newClawbackUTXO(outputValues[1], Alice.pubKey, Clawback.pubKey),
    ];
    const outputCommitments = outputs.map((u) => u.hash);

    // proofs: [sender, output 0 owner, output 1 owner]
    const proofsFor = async (smt, hash) => {
      const proofs = [];
      for (const party of [Alice, Bob, Alice]) {
        proofs.push(
          await smt.generateCircomVerifierProof(hash(party.pubKey), ZERO_HASH),
        );
      }
      return proofs;
    };
    const kycProofs = await proofsFor(smtKYC, kycHash);
    const compProofs = await proofsFor(smtCompliance, poseidonHash2);
    const identitiesRoot = kycProofs[0].root.bigInt();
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
        ownerNullifiers,
        clawbackNullifiers,
        inputCommitments,
        inputValues,
        inputSalts: inputs.map((u) => u.salt),
        inputClawbackPublicKeys: inputClawbackKeys.map((k) => k.pubKey),
        inputOwnerPrivateKey: senderPrivateKey,
        utxosRoot,
        utxosMerkleProof: utxoProofs.map((p) =>
          p.siblings.map((s) => s.bigInt()),
        ),
        enabledInputs: [1, 1],
        identitiesRoot,
        identitiesMerkleProof: kycProofs.map((p) =>
          p.siblings.map((s) => s.bigInt()),
        ),
        complianceRoot,
        complianceMerkleProof: compProofs.map((p) =>
          p.siblings.map((s) => s.bigInt()),
        ),
        outputCommitments,
        outputValues,
        outputSalts: outputs.map((u) => u.salt),
        outputOwnerPublicKeys: [Bob.pubKey, Alice.pubKey],
        arbiterPublicKey: Arbiter.pubKey,
        clawbackAuthorityPublicKey: Clawback.pubKey,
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
    expect(slice("ownerNullifiers", 2)).to.deep.equal(ownerNullifiers);
    expect(slice("clawbackNullifiers", 2)).to.deep.equal(clawbackNullifiers);
    expect(signals[at("utxosRoot")]).to.equal(utxosRoot);
    expect(slice("enabledInputs", 2)).to.deep.equal([1n, 1n]);
    expect(signals[at("identitiesRoot")]).to.equal(identitiesRoot);
    expect(signals[at("complianceRoot")]).to.equal(complianceRoot);
    expect(slice("outputCommitments", 2)).to.deep.equal(outputCommitments);
    expect(signals[at("encryptionNonce")]).to.equal(encryptionNonce);
    expect(slice("arbiterPublicKey", 2)).to.deep.equal(Arbiter.pubKey);
    expect(slice("clawbackAuthorityPublicKey", 2)).to.deep.equal(
      Clawback.pubKey,
    );

    const sharedKey = (party) =>
      genEcdhSharedKey(party.privKey, ephemeralKeypair.pubKey);
    expect(
      poseidonDecrypt(
        slice("encryptedValuesForReceiver[0]", 4),
        sharedKey(Bob),
        encryptionNonce,
        2,
      ),
    ).to.deep.equal([BigInt(outputValues[0]), outputs[0].salt]);
    expect(
      poseidonDecrypt(
        slice("encryptedValuesForReceiver[1]", 4),
        sharedKey(Alice),
        encryptionNonce,
        2,
      ),
    ).to.deep.equal([BigInt(outputValues[1]), outputs[1].salt]);

    const arbiterCiphertext = slice("encryptedValuesForArbiter", 16);
    const clawbackCiphertext = slice("encryptedValuesForClawbackAuthority", 16);
    const arbiterPlaintext = poseidonDecrypt(
      arbiterCiphertext,
      sharedKey(Arbiter),
      encryptionNonce,
      14,
    );
    expect(arbiterPlaintext).to.deep.equal([
      Alice.pubKey[0], // input owner public key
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
    // The authority copy is sealed to the current clawback key only.
    expect(
      poseidonDecrypt(
        clawbackCiphertext,
        sharedKey(Clawback),
        encryptionNonce,
        14,
      ),
    ).to.deep.equal(arbiterPlaintext);
    for (const party of [Bob, PreviousClawback]) {
      expect(function () {
        poseidonDecrypt(
          clawbackCiphertext,
          sharedKey(party),
          encryptionNonce,
          14,
        );
      }).to.throw("The last element of the message must be 0");
    }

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
