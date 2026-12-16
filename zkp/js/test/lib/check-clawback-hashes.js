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

const { join } = require("path");
const { wasm: wasm_tester } = require("circom_tester");
const { genKeypair } = require("maci-crypto");
const { newClawbackUTXO } = require("../../index.js");
const { newRejectionTracker } = require("../util/witness-errors.js");

describe("CheckClawbackHashes circuit tests", () => {
  let circuit;
  let rejects;
  let owner;
  let clawback;
  let otherClawback;

  before(async function () {
    this.timeout(60000);

    circuit = await wasm_tester(
      join(__dirname, "../circuits/check-clawback-hashes.circom"),
    );
    rejects = newRejectionTracker();
    [owner, clawback, otherClawback] = [0, 1, 2].map(() => genKeypair().pubKey);
  });

  function inputsFor(notes, ownerKeys, clawbackKeys) {
    return {
      commitmentHashes: notes.map((n) => n.hash),
      values: notes.map((n) => n.value),
      salts: notes.map((n) => n.salt),
      ownerPublicKeys: ownerKeys,
      clawbackPublicKeys: clawbackKeys,
    };
  }

  async function accept(inputs) {
    const witness = await circuit.calculateWitness(inputs, true);
    await circuit.checkConstraints(witness);
  }

  it("should accept two notes bound to their owner and clawback keys", async () => {
    const notes = [
      newClawbackUTXO(32, owner, clawback),
      newClawbackUTXO(40, owner, otherClawback),
    ];
    await accept(inputsFor(notes, [owner, owner], [clawback, otherClawback]));
  });

  it("should accept a disabled slot whose keys are [0, 0]", async () => {
    const notes = [
      newClawbackUTXO(72, owner, clawback),
      { hash: 0n, value: 0n, salt: 0n },
    ];
    await accept(inputsFor(notes, [owner, [0n, 0n]], [clawback, [0n, 0n]]));
  });

  it("should reject a note opened with a clawback key it does not bind", async () => {
    const notes = [
      newClawbackUTXO(32, owner, clawback),
      newClawbackUTXO(40, owner, clawback),
    ];
    await accept(inputsFor(notes, [owner, owner], [clawback, clawback]));
    await rejects(
      circuit,
      inputsFor(notes, [owner, owner], [clawback, otherClawback]),
    );
  });

  it("should reject a note opened with the curve identity as its clawback key", async () => {
    // The identity (0, 1) is on the curve, and a clawback-nullifier check that
    // read its zero x as a disabled slot would skip the note. The commitment
    // binds the real key, so the identity cannot stand in for it.
    const notes = [
      newClawbackUTXO(32, owner, clawback),
      newClawbackUTXO(40, owner, clawback),
    ];
    await accept(inputsFor(notes, [owner, owner], [clawback, clawback]));
    await rejects(
      circuit,
      inputsFor(notes, [owner, owner], [clawback, [0n, 1n]]),
    );
  });
});
