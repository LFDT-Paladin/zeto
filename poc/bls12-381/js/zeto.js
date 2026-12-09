// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Client-side helpers for Zeto over BLS12-381: the counterparts of what zeto-js
// builds on poseidon-lite and maci-crypto for BN254.

const { randomBytes } = require('crypto');
const { poseidon, R } = require('./poseidon');
const { publicKey, ORDER } = require('./jubjub');

// Uniform value in [0, bound): 64 extra random bits make the modulo bias negligible.
function randomBelow(bound) {
  const bytes = Math.ceil(bound.toString(2).length / 8) + 8;
  return BigInt('0x' + randomBytes(bytes).toString('hex')) % bound;
}

// A private key is a scalar below the Jubjub subgroup order, which is what the
// circuits require; the public key is that scalar times the generator.
function newKeypair() {
  const privateKey = randomBelow(ORDER - 1n) + 1n;
  return { privateKey, publicKey: publicKey(privateKey) };
}

const newSalt = () => randomBelow(R);

// A UTXO commitment, as the CheckHashes circuit template computes it.
function newUTXO(value, owner, salt = newSalt()) {
  const v = BigInt(value);
  return { value: v, salt, owner, hash: poseidon([v, salt, owner.publicKey[0], owner.publicKey[1]]) };
}

// An unused input or output slot.
const ZERO_UTXO = { value: 0n, salt: 0n, hash: 0n, owner: { publicKey: [0n, 0n] } };

module.exports = { newKeypair, newSalt, newUTXO, ZERO_UTXO };
