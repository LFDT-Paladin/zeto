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

const { poseidonBls12381, jubjub } = require("circomlibjs");
const { poseidon4: poseidon, poseidon2, R } = poseidonBls12381;
const { solidityPackedKeccak256 } = require("ethers");
const { createHash, randomBytes } = require("crypto");

// a random element of the scalar field
function newSalt() {
  // 48 random bytes make the bias of the reduction negligible
  return BigInt("0x" + randomBytes(48).toString("hex")) % R;
}

// per the encryption scheme in ../circuits/lib/encrypt.circom,
// the nonce must not be larger than 2^128
function newEncryptionNonce() {
  const hex = randomBytes(16).toString("hex");
  const nonce = BigInt(`0x${hex}`);
  return nonce;
}

const two128 = BigInt("340282366920938463463374607431768211456");
// Modulus of the scalar field of BLS12-381, the field the circuits work in
const F = R;

// Implements the encryption and decryption functions using Poseidon hash
// as described: https://drive.google.com/file/d/1EVrP3DzoGbmzkRmYnyEDcIQcXVU7GlOd/view
// The encryption and decryption functions are compatible with the circom implementations,
// meaning the cipher texts encrypted by the circuit in circuits/lib/encrypt.circom can
// be decrypted by the poseidonDecrypt function. And vice versa.
function poseidonEncrypt(msg, key, nonce) {
  validateInputs(msg, key, nonce);

  // the size of the message array must be a multiple of 3
  const message = [...msg];
  while (message.length % 3 > 0) {
    // pad with zeros if necessary
    message.push(0n);
  }

  // Create the initial state
  // S = (0, kS[0], kS[1], N + l * 2^128)
  let state = [0n, key[0], key[1], nonce + BigInt(msg.length) * two128];

  const ciphertext = [];

  const n = Math.floor(message.length / 3);
  for (let i = 0; i < n; i += 1) {
    // Iterate Poseidon on the state
    state = poseidon(state, 4);

    // Modify the state for the next round
    state[1] = addMod(message[i * 3], state[1]);
    state[2] = addMod(message[i * 3 + 1], state[2]);
    state[3] = addMod(message[i * 3 + 2], state[3]);

    // Record the three elements of the encrypted message
    ciphertext.push(state[1]);
    ciphertext.push(state[2]);
    ciphertext.push(state[3]);
  }

  // Iterate Poseidon on the state one last time
  state = poseidon(state, 4);

  // Record the last ciphertext element
  ciphertext.push(state[1]);

  return ciphertext;
}

function poseidonDecrypt(ciphertext, key, nonce, length) {
  validateInputs(ciphertext, key, nonce, length);

  // Create the initial state
  // S = (0, kS[0], kS[1], N + l ∗ 2^128).
  let state = [0n, key[0], key[1], nonce + BigInt(length) * two128];

  const message = [];

  const n = Math.floor(ciphertext.length / 3);
  for (let i = 0; i < n; i += 1) {
    // Iterate Poseidon on the state
    state = poseidon(state, 4);

    // Release three elements of the decrypted message
    message.push(addMod(ciphertext[i * 3], -state[1]));
    message.push(addMod(ciphertext[i * 3 + 1], -state[2]));
    message.push(addMod(ciphertext[i * 3 + 2], -state[3]));

    // Modify the state for the next round
    state[1] = ciphertext[i * 3];
    state[2] = ciphertext[i * 3 + 1];
    state[3] = ciphertext[i * 3 + 2];
  }

  // If length > 3, check if the last (3 - (l mod 3)) elements of the message are 0
  if (length > 3) {
    if (length % 3 === 2) {
      checkEqual(
        message[message.length - 1],
        0n,
        "The last element of the message must be 0",
      );
    } else if (length % 3 === 1) {
      checkEqual(
        message[message.length - 1],
        0n,
        "The last element of the message must be 0",
      );
      checkEqual(
        message[message.length - 2],
        0n,
        "The second to last element of the message must be 0",
      );
    }
  }

  // Iterate Poseidon on the state one last time
  state = poseidon(state, 4);

  // Check the last ciphertext element
  checkEqual(
    ciphertext[ciphertext.length - 1],
    state[1],
    "The last ciphertext element must match the second item of the permuted state",
  );

  return message.slice(0, length);
}

function checkEqual(a, b, error) {
  if (a !== b) {
    throw new Error(error);
  }
}

function addMod(a, b) {
  const addMe = [a, b];
  let result = addMe.reduce((e, acc) => (((e + F) % F) + acc) % F, BigInt(0));
  // this function can be called for subtraction as well, so make sure the result is positive
  // by adding the field modulus if necessary
  while (result < 0n) {
    result += F;
  }
  return result;
}

function validateInputs(msg, key, nonce, length) {
  if (!Array.isArray(msg)) {
    throw new Error("The message must be an array");
  }
  for (let i = 0; i < msg.length; i += 1) {
    if (typeof msg[i] !== "bigint") {
      throw new Error("Each message element must be a BigInt");
    }
  }
  if (key.length !== 2) {
    throw new Error("The key must be an array of two elements");
  }
  if (typeof key[0] !== "bigint" || typeof key[1] !== "bigint") {
    throw new Error("The key must be an array of two BigInts");
  }
  if (typeof nonce !== "bigint") {
    throw new Error("The nonce must be a BigInt");
  }
  if (length && length < 1) {
    throw new Error("The length must be at least 1");
  }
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

// the bit array is assumed to be in the Little Endian format
function bitsToBytes(bitArray) {
  const bytes = [];
  for (let i = 0; i < bitArray.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8 && i + j < bitArray.length; j++) {
      byte += bitArray[i + j] * (1 << j); // Ensure bit is treated as a number
    }
    bytes.push(byte);
  }

  return bytes;
}

// Unpacks a byte array into a bit array, in the Little Endian format.
function bytesToBits(byteArray) {
  let bitArray = [];

  for (let byte of byteArray) {
    for (let i = 0; i < 8; i++) {
      const bit = (byte >> i) & 1;
      bitArray.push(bit);
    }
  }

  return bitArray;
}

// Derives the public key from a 32-byte seed, as the PublicKeyFromSeed circuit
// template does: the private key is the number made of bits 3 to 253 of the
// seed, which is always below the order of the prime subgroup of Jubjub.
function publicKeyFromSeed(seed) {
  const bits = bytesToBits(seed).slice(3, 254);
  const privateKey = bits.reduce(
    (acc, bit, i) => acc + (BigInt(bit) << BigInt(i)),
    0n,
  );
  return jubjub.publicKey(privateKey);
}

// recovers the ciphertext, 768 bytes, from the circuit witness output
// of 25 field elements, each at most 248 bits long
function recoverMlKemCiphertextBytes(ciphertextAsNumbers) {
  const cBytes = [];
  for (let i = 0; i < 24; i++) {
    const bytes = bitsToBytes(
      ciphertextAsNumbers[i]
        .toString(2)
        .padStart(248, "0")
        .split("")
        .map(Number)
        .reverse(),
    );
    cBytes.push(...bytes);
  }
  // The last number is 192 bits, so we need to handle it separately
  const lastBytes = bitsToBytes(
    ciphertextAsNumbers[24]
      .toString(2)
      .padStart(192, "0")
      .split("")
      .map(Number)
      .reverse(),
  );
  cBytes.push(...lastBytes);
  return Buffer.from(cBytes);
}

module.exports = {
  newSalt,
  newEncryptionNonce,
  poseidonEncrypt,
  poseidonDecrypt,
  encodeProof,
  getProofHash,
  tokenUriHash,
  kycHash,
  bitsToBytes,
  bytesToBits,
  publicKeyFromSeed,
  recoverMlKemCiphertextBytes,
};
