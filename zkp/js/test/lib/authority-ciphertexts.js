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
const { join } = require("path");
const { wasm: wasm_tester } = require("circom_tester");
const {
  genKeypair,
  genEcdhSharedKey,
  formatPrivKeyForBabyJub,
} = require("maci-crypto");
const {
  newSalt,
  newEncryptionNonce,
  poseidonDecrypt,
} = require("../../index.js");
const { newRejectionTracker } = require("../util/witness-errors.js");

// 2 + 2 * nIn + 4 * nOut for the 2-in, 2-out wrapper.
const PLAINTEXT_LENGTH = 14;
// The plaintext padded to a multiple of three, plus one tag element.
const CIPHERTEXT_LENGTH = 16;

describe("AuthorityCiphertexts circuit tests", () => {
  let circuit;
  let rejects;
  let sender;
  let receiver;
  let arbiter;
  let clawback;

  before(async function () {
    this.timeout(60000);

    circuit = await wasm_tester(
      join(__dirname, "../circuits/authority-ciphertexts.circom"),
    );
    await circuit.loadSymbols();
    rejects = newRejectionTracker();
    [sender, receiver, arbiter, clawback] = [0, 1, 2, 3].map(() =>
      genKeypair(),
    );
  });

  function newInputs() {
    const ephemeral = genKeypair();
    return {
      ephemeral,
      inputs: {
        senderPublicKey: sender.pubKey,
        inputValues: [30n, 40n],
        inputSalts: [newSalt(), newSalt()],
        outputOwnerPublicKeys: [receiver.pubKey, sender.pubKey],
        outputValues: [50n, 20n],
        outputSalts: [newSalt(), newSalt()],
        enabledOutputs: [1, 1],
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephemeral.privKey),
        ecdhPublicKeyX: ephemeral.pubKey[0],
        encryptionNonce: newEncryptionNonce(),
        arbiterPublicKey: arbiter.pubKey,
        clawbackAuthorityPublicKey: clawback.pubKey,
      },
    };
  }

  async function decrypt(inputs, ephemeral, signal, authority) {
    const witness = await circuit.calculateWitness(inputs, true);
    await circuit.checkConstraints(witness);
    const cipherText = [...Array(CIPHERTEXT_LENGTH).keys()].map(
      (i) => witness[circuit.symbols[`main.${signal}[${i}]`].varIdx],
    );
    return poseidonDecrypt(
      cipherText,
      genEcdhSharedKey(authority.privKey, ephemeral.pubKey),
      inputs.encryptionNonce,
      PLAINTEXT_LENGTH,
    );
  }

  it("the arbiter and the clawback authority should each decrypt the full plaintext", async () => {
    const { inputs, ephemeral } = newInputs();
    const expected = [
      sender.pubKey[0],
      sender.pubKey[1],
      inputs.inputValues[0],
      inputs.inputSalts[0],
      inputs.inputValues[1],
      inputs.inputSalts[1],
      receiver.pubKey[0],
      receiver.pubKey[1],
      sender.pubKey[0],
      sender.pubKey[1],
      inputs.outputValues[0],
      inputs.outputSalts[0],
      inputs.outputValues[1],
      inputs.outputSalts[1],
    ];
    expect(
      await decrypt(inputs, ephemeral, "encryptedValuesForArbiter", arbiter),
    ).to.deep.equal(expected);
    expect(
      await decrypt(
        inputs,
        ephemeral,
        "encryptedValuesForClawbackAuthority",
        clawback,
      ),
    ).to.deep.equal(expected);
  });

  it("a disabled output slot should enter the plaintext as zeros", async () => {
    const { inputs, ephemeral } = newInputs();
    const plainText = await decrypt(
      {
        ...inputs,
        outputValues: [70n, 0n],
        enabledOutputs: [1, 0],
      },
      ephemeral,
      "encryptedValuesForClawbackAuthority",
      clawback,
    );
    // Slot 2 still carries the sender's key and a salt in the witness.
    expect(plainText.slice(6, 10)).to.deep.equal([
      receiver.pubKey[0],
      receiver.pubKey[1],
      0n,
      0n,
    ]);
    expect(plainText.slice(10, 14)).to.deep.equal([
      70n,
      inputs.outputSalts[0],
      0n,
      0n,
    ]);
  });

  it("a zero ephemeral key should be rejected", async () => {
    // A zero scalar derives the curve identity, whose x is zero.
    const { inputs } = newInputs();
    await circuit.checkConstraints(
      await circuit.calculateWitness(inputs, true),
    );
    await rejects(circuit, {
      ...inputs,
      ecdhPrivateKey: 0n,
      ecdhPublicKeyX: 0n,
    });
  });

  for (const authority of ["arbiterPublicKey", "clawbackAuthorityPublicKey"]) {
    it(`an x == 0 ${authority} should be rejected`, async () => {
      const { inputs } = newInputs();
      await circuit.checkConstraints(
        await circuit.calculateWitness(inputs, true),
      );
      await rejects(circuit, { ...inputs, [authority]: [0n, 1n] });
    });
  }

  it("a clawback authority key outside the prime-order subgroup should be rejected", async () => {
    // (-x, -y) is the key plus the order-2 point (0, -1). It is on the curve
    // with x != 0, so only the subgroup check refuses it.
    const FIELD_P =
      21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    const { inputs } = newInputs();
    await circuit.checkConstraints(
      await circuit.calculateWitness(inputs, true),
    );
    await rejects(circuit, {
      ...inputs,
      clawbackAuthorityPublicKey: clawback.pubKey.map((c) => FIELD_P - c),
    });
  });
});
