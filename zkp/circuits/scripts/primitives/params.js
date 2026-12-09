// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Poseidon instances used by Zeto, re-parameterized for the BLS12-381 scalar field.
// The S-box stays x^5, which is a permutation here because gcd(5, r - 1) = 1.

const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

const ROUNDS_F = 8;

// Partial rounds, indexed by t - 2, t being the state width (number of inputs + 1).
//
// circomlib's BN254 table, needed only to validate the generator against it.
const ROUNDS_P_CIRCOMLIB = [56, 57, 56, 60, 60, 63, 64, 63];
// For BLS12-381: the output of the current reference script,
//   sage generate_params_poseidon.sage 1 0 255 <t> 5 128 <r>
// These differ from circomlib's older table. With them, grain.js reproduces the
// constants published in the poseidon-bls12381 npm package, which were produced
// by that script including its MDS security checks.
const ROUNDS_P = [56, 56, 56, 56, 57, 57, 57, 57];

// Widths to generate: 1 to 5 inputs covers every Poseidon call in the Zeto
// fungible circuits (2, 3, 4 inputs) and the sparse Merkle tree (2 and 3).
const WIDTHS = [2, 3, 4, 5, 6];

module.exports = { BN254_R, BLS12_381_R, ROUNDS_F, ROUNDS_P, ROUNDS_P_CIRCOMLIB, WIDTHS };
