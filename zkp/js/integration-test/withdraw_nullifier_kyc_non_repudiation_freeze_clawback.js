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

const CIRCUIT_NAME = "withdraw_nullifier_kyc_non_repudiation_freeze_clawback";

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

// The contract injects the withdrawal recipient as `uint256(uint160(msg.sender))`,
// so an observer cannot copy a pending withdrawal and redirect the payout.
const RECIPIENT = BigInt("0x1234567890123456789012345678901234567890");

describe("withdraw_nullifier_kyc_non_repudiation_freeze_clawback circuit tests", () => {
  let circuit, provingKeyFile, verificationKey;
  let smtUtxo, smtKYC, smtCompliance;

  const Alice = {};
  const Arbiter = {};
  const Clawback = {};

  before(async () => {
    circuit = await loadCircuit(CIRCUIT_NAME);
    ({ provingKeyFile, verificationKey } = loadProvingKeys(CIRCUIT_NAME));

    for (const party of [Alice, Arbiter, Clawback]) {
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

    const identity = kycHash(Alice.pubKey);
    await smtKYC.add(identity, identity);
    await smtCompliance.add(
      poseidonHash2(Alice.pubKey),
      poseidonHash3([...Alice.pubKey, STATUS_ACTIVE]),
    );
  });

  it("should generate a valid proof that can be verified successfully and fail when public signals are tampered", async () => {
    const senderPrivateKey = formatPrivKeyForBabyJub(Alice.privKey);
    const inputValues = [32, 40];
    const outputValues = [2];
    const amount = inputValues[0] + inputValues[1] - outputValues[0];

    const inputs = inputValues.map((v) =>
      newClawbackUTXO(v, Alice.pubKey, Clawback.pubKey),
    );
    const inputCommitments = inputs.map((u) => u.hash);
    const ownerNullifiers = inputs.map((u) =>
      poseidonHash3([BigInt(u.value), u.salt, senderPrivateKey]),
    );
    const clawbackNullifiers = inputCommitments.map((c) =>
      clawbackNullifier(Alice.privKey, Clawback.pubKey, c),
    );

    for (const c of inputCommitments) await smtUtxo.add(c, c);
    const utxoProofs = [];
    for (const c of inputCommitments) {
      utxoProofs.push(await smtUtxo.generateCircomVerifierProof(c, ZERO_HASH));
    }
    const utxosRoot = utxoProofs[0].root.bigInt();

    // the change output goes back to the sender, under the current key
    const change = newClawbackUTXO(
      outputValues[0],
      Alice.pubKey,
      Clawback.pubKey,
    );
    const outputCommitments = [change.hash];

    const kycProofAlice = await smtKYC.generateCircomVerifierProof(
      kycHash(Alice.pubKey),
      ZERO_HASH,
    );
    const identitiesRoot = kycProofAlice.root.bigInt();
    const compProofAlice = await smtCompliance.generateCircomVerifierProof(
      poseidonHash2(Alice.pubKey),
      ZERO_HASH,
    );
    const complianceRoot = compProofAlice.root.bigInt();

    const encryptionNonce = newEncryptionNonce();
    const ephemeralKeypair = genKeypair();
    const encryptInputs = stringifyBigInts({
      encryptionNonce,
      ecdhPrivateKey: formatPrivKeyForBabyJub(ephemeralKeypair.privKey),
    });

    const startTime = Date.now();
    const witness = await circuit.calculateWTNSBin(
      {
        amount,
        ownerNullifiers,
        clawbackNullifiers,
        inputCommitments,
        inputValues,
        inputSalts: inputs.map((u) => u.salt),
        inputClawbackPublicKeys: [Clawback.pubKey, Clawback.pubKey],
        inputOwnerPrivateKey: senderPrivateKey,
        utxosRoot,
        utxosMerkleProof: utxoProofs.map((p) =>
          p.siblings.map((s) => s.bigInt()),
        ),
        enabledInputs: [1, 1],
        identitiesRoot,
        // nOutputs + 1 proofs: [sender, change output owner], both Alice
        identitiesMerkleProof: [
          kycProofAlice.siblings.map((s) => s.bigInt()),
          kycProofAlice.siblings.map((s) => s.bigInt()),
        ],
        complianceRoot,
        complianceMerkleProof: [
          compProofAlice.siblings.map((s) => s.bigInt()),
          compProofAlice.siblings.map((s) => s.bigInt()),
        ],
        outputCommitments,
        outputValues,
        outputSalts: [change.salt],
        outputOwnerPublicKeys: [Alice.pubKey],
        arbiterPublicKey: Arbiter.pubKey,
        clawbackAuthorityPublicKey: Clawback.pubKey,
        recipient: RECIPIENT,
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

    expect(publicSignals.length).to.equal(51);
    const signals = publicSignals.map(BigInt);
    const slice = (signal, length) =>
      signals.slice(at(`${signal}[0]`), at(`${signal}[0]`) + length);

    expect(slice("ecdhPublicKey", 2)).to.deep.equal(ephemeralKeypair.pubKey);
    // `amount` is the value the contract pays out over ERC-20 on withdrawal
    expect(publicSignals[at("amount")]).to.equal("70");
    expect(slice("ownerNullifiers", 2)).to.deep.equal(ownerNullifiers);
    expect(slice("clawbackNullifiers", 2)).to.deep.equal(clawbackNullifiers);
    expect(signals[at("outputCommitments[0]")]).to.equal(change.hash);
    expect(signals[at("utxosRoot")]).to.equal(utxosRoot);
    expect(signals[at("identitiesRoot")]).to.equal(identitiesRoot);
    expect(signals[at("complianceRoot")]).to.equal(complianceRoot);
    expect(slice("enabledInputs", 2)).to.deep.equal([1n, 1n]);
    expect(signals[at("encryptionNonce")]).to.equal(encryptionNonce);
    expect(slice("arbiterPublicKey", 2)).to.deep.equal(Arbiter.pubKey);
    expect(slice("clawbackAuthorityPublicKey", 2)).to.deep.equal(
      Clawback.pubKey,
    );
    // the recipient stays the last public signal
    expect(signals[signals.length - 1]).to.equal(RECIPIENT);

    const sharedKey = (party) =>
      genEcdhSharedKey(party.privKey, ephemeralKeypair.pubKey);
    const arbiterPlaintext = poseidonDecrypt(
      slice("encryptedValuesForArbiter", 16),
      sharedKey(Arbiter),
      encryptionNonce,
      14,
    );
    // withdraw publishes no per-receiver stream, so the change output is
    // accountable only through this authority plaintext: it names Alice, the
    // sender, as the change owner, and pads the virtual second output with zeros
    // rather than a forged record
    expect(arbiterPlaintext).to.deep.equal([
      Alice.pubKey[0], // input owner public key
      Alice.pubKey[1],
      BigInt(inputValues[0]), // input values interleaved with input salts
      inputs[0].salt,
      BigInt(inputValues[1]),
      inputs[1].salt,
      Alice.pubKey[0], // change output owner public key
      Alice.pubKey[1],
      0n,
      0n,
      BigInt(outputValues[0]), // change value and salt
      change.salt,
      0n,
      0n,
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
      100,
      Alice.pubKey,
      Clawback.pubKey,
      change.salt,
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
