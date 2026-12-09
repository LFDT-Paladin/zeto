// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// EIP-2537 encodings of the BLS12-381 points found in snarkjs JSON files.

// Base field modulus of BLS12-381
const Q = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaabn;

// A base field element is 64 bytes big-endian, of which the top 16 are zero.
const fp = (v) => {
  const n = BigInt(v);
  if (n < 0n || n >= Q) throw new Error(`not a BLS12-381 base field element: ${v}`);
  return n.toString(16).padStart(128, '0');
};
const neg = (v) => ((Q - BigInt(v)) % Q).toString();

// snarkjs points are projective [x, y, z] with z = 1; G2 coordinates are [c0, c1].
const encodeG1 = (p) => fp(p[0]) + fp(p[1]);
const encodeG2 = (p) => fp(p[0][0]) + fp(p[0][1]) + fp(p[1][0]) + fp(p[1][1]);
const negG1 = (p) => [p[0], neg(p[1])];
const negG2 = (p) => [p[0], [neg(p[1][0]), neg(p[1][1])]];

// A (G1) || B (G2) || C (G1): the 512-byte proof the generated verifier takes.
const encodeProof = (proof) => '0x' + encodeG1(proof.pi_a) + encodeG2(proof.pi_b) + encodeG1(proof.pi_c);

// The same eight base field elements at 48 bytes each: the 384-byte proof that
// the Zeto flavour of the verifier takes (see gen_verifier.js --zeto).
const fp48 = (v) => fp(v).slice(32);
const encodePackedProof = (proof) =>
  '0x' + [proof.pi_a[0], proof.pi_a[1], ...proof.pi_b[0], ...proof.pi_b[1], proof.pi_c[0], proof.pi_c[1]].map(fp48).join('');

module.exports = { Q, encodeG1, encodeG2, negG1, negG2, encodeProof, encodePackedProof };
