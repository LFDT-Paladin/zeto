// Copyright © 2024 Kaleido, Inc.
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

const path = require("path");
const { readFileSync } = require("fs");
// Poseidon, Jubjub and the sparse Merkle tree over the BLS12-381 scalar field
// come from the kaleido-io fork of circomlibjs
const {
  poseidonBls12381: Poseidon,
  jubjub,
  smtBls12381,
} = require("circomlibjs");
const {
  genPrivKey,
  genPubKey,
  genKeypair,
  formatPrivKey,
  genEcdhSharedKey,
  stringifyBigInts,
} = require("./lib/keys.js");
const {
  Merkletree,
  InMemoryDB,
  Hash,
  ZERO_HASH,
  str2Bytes,
} = smtBls12381;
const {
  newSalt,
  newEncryptionNonce,
  poseidonDecrypt,
  encodeProof,
  getProofHash,
  tokenUriHash,
  kycHash,
  bitsToBytes,
  bytesToBits,
  publicKeyFromSeed,
  recoverMlKemCiphertextBytes,
} = require("./lib/util.js");

function loadCircuit(type) {
  if (!type) {
    throw new Error("The circuit name must be provided");
  }
  const circuitsRoot = process.env.CIRCUITS_ROOT;
  if (!circuitsRoot) {
    throw new Error("CIRCUITS_ROOT is not set");
  }
  const WitnessCalculator = require(
    path.join(circuitsRoot, `${type}_js/witness_calculator.js`),
  );
  const buffer = readFileSync(
    path.join(circuitsRoot, `${type}_js/${type}.wasm`),
  );
  return WitnessCalculator(buffer);
}

module.exports = {
  loadCircuit,
  Poseidon,
  jubjub,
  genPrivKey,
  genPubKey,
  genKeypair,
  formatPrivKey,
  genEcdhSharedKey,
  stringifyBigInts,
  Merkletree,
  InMemoryDB,
  Hash,
  ZERO_HASH,
  str2Bytes,
  newSalt,
  newEncryptionNonce,
  tokenUriHash,
  kycHash,
  poseidonDecrypt,
  encodeProof,
  getProofHash,
  bitsToBytes,
  bytesToBits,
  publicKeyFromSeed,
  recoverMlKemCiphertextBytes,
};
