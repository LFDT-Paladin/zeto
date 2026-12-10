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

const { poseidonBls12381 } = require("circomlibjs");
const { poseidon2, R } = poseidonBls12381;
const { solidityPackedKeccak256 } = require("ethers");
const { createHash, randomBytes } = require("crypto");

// a random element of the scalar field
function newSalt() {
  // 48 random bytes make the bias of the reduction negligible
  return BigInt("0x" + randomBytes(48).toString("hex")) % R;
}

// The two 32-byte words of a base field element of BLS12-381 in the encoding
// of the EIP-2537 precompiles: 64 bytes big-endian, of which the top 16 are zero.
function fpWords(v) {
  const n = BigInt(v);
  return [(n >> 256n).toString(), (n & ((1n << 256n) - 1n)).toString()];
}

// convert the proof json to the format that the Solidity verifier expects:
// pA and pC are G1 points (x, y), pB is a G2 point (x.c0, x.c1, y.c0, y.c1),
// with every coordinate taking two words.
function encodeProof(proofJson) {
  const proof = {
    pA: [...fpWords(proofJson.pi_a[0]), ...fpWords(proofJson.pi_a[1])],
    pB: [
      ...fpWords(proofJson.pi_b[0][0]),
      ...fpWords(proofJson.pi_b[0][1]),
      ...fpWords(proofJson.pi_b[1][0]),
      ...fpWords(proofJson.pi_b[1][1]),
    ],
    pC: [...fpWords(proofJson.pi_c[0]), ...fpWords(proofJson.pi_c[1])],
  };
  return proof;
}

function getProofHash(encodedProof) {
  const flat = [...encodedProof.pA, ...encodedProof.pB, ...encodedProof.pC].map(
    BigInt,
  );
  const hash = solidityPackedKeccak256(["uint256[16]"], [flat]);
  return hash;
}

function tokenUriHash(tokenUri) {
  const hash = createHash("sha256").update(tokenUri).digest("hex");
  // to fit the result within the range of the Finite Field used in the poseidon hash,
  // use 253 bit long numbers. we need to remove the most significant three bits.
  return BigInt.asUintN(253, "0x" + hash);
}

function kycHash(publicKey) {
  const hash = poseidon2(publicKey);
  return hash;
}

module.exports = {
  newSalt,
  encodeProof,
  getProofHash,
  tokenUriHash,
  kycHash,
};
