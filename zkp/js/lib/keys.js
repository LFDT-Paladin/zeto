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

// Key pairs on Jubjub, the twisted Edwards curve whose base field is the
// scalar field of BLS12-381.

const { randomBytes } = require("crypto");
const { jubjub } = require("circomlibjs");

// A random private key: 32 random bytes. It is not used directly as the
// scalar: see formatPrivKey().
function genPrivKey() {
  return BigInt("0x" + randomBytes(32).toString("hex"));
}

// The scalar for a private key: a number below the order of the prime
// subgroup of the curve, as the circuits require, and never 0.
function formatPrivKey(privKey) {
  return (BigInt(privKey) % (jubjub.ORDER - 1n)) + 1n;
}

function genPubKey(privKey) {
  return jubjub.publicKey(formatPrivKey(privKey));
}

function genKeypair() {
  const privKey = genPrivKey();
  return { privKey, pubKey: genPubKey(privKey) };
}

// The Diffie-Hellman shared secret between a private key and another party's public key
function genEcdhSharedKey(privKey, pubKey) {
  return jubjub.mul(pubKey, formatPrivKey(privKey));
}

// Deep copy with every bigint turned into its decimal string, for circuit inputs and JSON
function stringifyBigInts(o) {
  if (typeof o === "bigint") {
    return o.toString(10);
  }
  if (Array.isArray(o)) {
    return o.map(stringifyBigInts);
  }
  if (o instanceof Uint8Array) {
    return o;
  }
  if (o !== null && typeof o === "object") {
    return Object.fromEntries(
      Object.entries(o).map(([k, v]) => [k, stringifyBigInts(v)]),
    );
  }
  return o;
}

module.exports = {
  genPrivKey,
  genPubKey,
  genKeypair,
  formatPrivKey,
  genEcdhSharedKey,
  stringifyBigInts,
};
