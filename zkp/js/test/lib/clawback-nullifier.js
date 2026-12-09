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
const { genKeypair, formatPrivKeyForBabyJub } = require("maci-crypto");
const { ethers } = require("ethers");
const {
  newClawbackUTXO,
  clawbackNullifier,
  CLAWBACK_NULLIFIER_DOMAIN_TAG,
} = require("../../index.js");

// BN254 scalar field modulus.
const FIELD_P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

describe("ClawbackNullifier circuit tests", () => {
  let circuit;
  let owner;
  let clawback;

  before(async function () {
    this.timeout(60000);

    circuit = await wasm_tester(
      join(__dirname, "../circuits/clawback-nullifier.circom"),
    );
    await circuit.loadSymbols();
    owner = genKeypair();
    clawback = genKeypair();
  });

  async function nullifierOf(commitment, counterparty, privKey) {
    const witness = await circuit.calculateWitness(
      {
        inputCommitment: commitment,
        counterpartyPublicKey: counterparty.pubKey,
        ecdhKey: formatPrivKeyForBabyJub(privKey),
      },
      true,
    );
    await circuit.checkConstraints(witness);
    return witness[circuit.symbols["main.out"].varIdx];
  }

  it("owner path should match the JS clawback nullifier", async () => {
    const { hash } = newClawbackUTXO(100, owner.pubKey, clawback.pubKey);
    expect(await nullifierOf(hash, clawback, owner.privKey)).to.equal(
      clawbackNullifier(owner.privKey, clawback.pubKey, hash),
    );
  });

  it("DH symmetry: the clawback authority should derive the owner's nullifier", async () => {
    const { hash } = newClawbackUTXO(50, owner.pubKey, clawback.pubKey);
    expect(await nullifierOf(hash, owner, clawback.privKey)).to.equal(
      await nullifierOf(hash, clawback, owner.privKey),
    );
  });

  it("the domain tag is keccak256 of its documented preimage, reduced mod p", () => {
    const derived =
      BigInt(
        ethers.keccak256(ethers.toUtf8Bytes("zeto.clawback.nullifier.v1")),
      ) % FIELD_P;
    expect(derived).to.equal(CLAWBACK_NULLIFIER_DOMAIN_TAG);
  });
});
