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
} = require("../index.js");
const { loadProvingKeys, expectEveryPublicSignalBound } = require("./utils.js");
const {
  signalNames,
  publicSignalIndex,
} = require("../test/lib/freeze-clawback-signal-layout.js");

const CIRCUIT_NAME = "deposit_kyc_non_repudiation_freeze_clawback";

// publicSignals[i] is SIGNAL_NAMES[i]. The order is declared once in
// test/lib/freeze-clawback-signal-layout.js and checked there against the
// compiled .sym and the generated verifier's _pubSignals arity.
const SIGNAL_NAMES = signalNames(CIRCUIT_NAME);
const at = (signal) => publicSignalIndex(CIRCUIT_NAME, signal);

const SMT_HEIGHT_IDENTITY = 20;
const SMT_HEIGHT_COMPLIANCE = 20;
const poseidonHash2 = Poseidon.poseidon2;
const poseidonHash3 = Poseidon.poseidon3;

const STATUS_ACTIVE = 1n;

describe("deposit_kyc_non_repudiation_freeze_clawback circuit tests", () => {
  let circuit, provingKeyFile, verificationKey;
  let smtKYC, smtCompliance;

  const Alice = {};
  const Bob = {};
  const Arbiter = {};
  const Clawback = {};

  before(async () => {
    circuit = await loadCircuit(CIRCUIT_NAME);
    ({ provingKeyFile, verificationKey } = loadProvingKeys(CIRCUIT_NAME));

    for (const party of [Alice, Bob, Arbiter, Clawback]) {
      const keypair = genKeypair();
      party.privKey = keypair.privKey;
      party.pubKey = keypair.pubKey;
    }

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

  it("should return true for valid witness and false when public signals are tampered", async () => {
    const outputValues = [100, 200];
    const outputs = [
      newClawbackUTXO(outputValues[0], Alice.pubKey, Clawback.pubKey),
      newClawbackUTXO(outputValues[1], Bob.pubKey, Clawback.pubKey),
    ];
    const outputCommitments = outputs.map((u) => u.hash);

    // proofs: [output 0 owner, output 1 owner]
    const proofsFor = async (smt, hash) => {
      const proofs = [];
      for (const party of [Alice, Bob]) {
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
        outputCommitments,
        outputValues,
        outputSalts: outputs.map((u) => u.salt),
        outputOwnerPublicKeys: [Alice.pubKey, Bob.pubKey],
        identitiesRoot,
        identitiesMerkleProof: kycProofs.map((p) =>
          p.siblings.map((s) => s.bigInt()),
        ),
        complianceRoot,
        complianceMerkleProof: compProofs.map((p) =>
          p.siblings.map((s) => s.bigInt()),
        ),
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

    expect(publicSignals.length).to.equal(52);
    const signals = publicSignals.map(BigInt);
    const slice = (signal, length) =>
      signals.slice(at(`${signal}[0]`), at(`${signal}[0]`) + length);

    // `out` is the amount the contract transfers over ERC-20 on deposit
    expect(publicSignals[at("out")]).to.equal("300");

    expect(slice("ecdhPublicKey", 2)).to.deep.equal(ephemeralKeypair.pubKey);
    expect(slice("outputCommitments", 2)).to.deep.equal(outputCommitments);
    expect(signals[at("identitiesRoot")]).to.equal(identitiesRoot);
    expect(signals[at("complianceRoot")]).to.equal(complianceRoot);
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
        sharedKey(Alice),
        encryptionNonce,
        2,
      ),
    ).to.deep.equal([BigInt(outputValues[0]), outputs[0].salt]);
    expect(
      poseidonDecrypt(
        slice("encryptedValuesForReceiver[1]", 4),
        sharedKey(Bob),
        encryptionNonce,
        2,
      ),
    ).to.deep.equal([BigInt(outputValues[1]), outputs[1].salt]);

    const arbiterPlaintext = poseidonDecrypt(
      slice("encryptedValuesForArbiter", 16),
      sharedKey(Arbiter),
      encryptionNonce,
      14,
    );
    expect(arbiterPlaintext).to.deep.equal([
      // the sender slot carries the ephemeral ecdhPublicKey, which no KYC check
      // binds to an identity; the depositor is attributable only via msg.sender
      ephemeralKeypair.pubKey[0],
      ephemeralKeypair.pubKey[1],
      0n, // a deposit consumes no input, so it forges no input audit record
      0n,
      0n,
      0n,
      Alice.pubKey[0], // output owner public keys
      Alice.pubKey[1],
      Bob.pubKey[0],
      Bob.pubKey[1],
      BigInt(outputValues[0]), // output values interleaved with output salts
      outputs[0].salt,
      BigInt(outputValues[1]),
      outputs[1].salt,
    ]);
    expect(
      poseidonDecrypt(
        slice("encryptedValuesForClawbackAuthority", 16),
        sharedKey(Clawback),
        encryptionNonce,
        14,
      ),
    ).to.deep.equal(arbiterPlaintext);

    // the tampered value must differ from outputValues[0], or the recomputed
    // commitment equals the original and nothing is actually tampered
    const tamperedPublicSignals = publicSignals.slice();
    tamperedPublicSignals[at("outputCommitments[0]")] = newClawbackUTXO(
      500,
      Alice.pubKey,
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
