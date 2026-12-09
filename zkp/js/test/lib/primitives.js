// Copyright © 2025 Kaleido, Inc.
//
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
const { poseidon } = require("../../lib/poseidon.js");
const jubjub = require("../../lib/jubjub.js");
const vectors = require("../data/primitives.json");

// The vectors are shared with the Solidity and Go implementations, so that
// all of them are held to the same values.
describe("Poseidon and Jubjub test vectors", () => {
  it("Poseidon matches the vectors", () => {
    for (const v of vectors.poseidon) {
      expect(poseidon(v.inputs.map(BigInt)).toString()).to.equal(v.output);
    }
  });

  it("Jubjub public keys match the vectors", () => {
    for (const v of vectors.jubjub) {
      expect(jubjub.publicKey(BigInt(v.privateKey)).map(String)).to.deep.equal(
        v.publicKey,
      );
    }
  });

  it("private keys that are not below the subgroup order are rejected", () => {
    for (const k of vectors.jubjubInvalidPrivateKeys) {
      expect(() => jubjub.publicKey(BigInt(k))).to.throw();
    }
  });
});
