// Copyright © 2026 Kaleido, Inc.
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

// Poseidon parameter generation following the reference procedure of the
// Poseidon paper (generate_parameters_grain.sage): round constants and a Cauchy
// MDS matrix are drawn from a Grain LFSR seeded with the instance parameters.
// circomlib's BN254 constants come from the same procedure, which is how this
// implementation is validated (see check_bn254.js).
//
// NOT implemented: the reference script's MDS security checks (its algorithms
// 1-3), which reject a matrix with invariant subspace trails and draw another.

const modInv = (a, p) => {
  let [r0, r1, s0, s1] = [((a % p) + p) % p, p, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1];
  }
  return ((s0 % p) + p) % p;
};

const bitsOf = (value, width) => Array.from({ length: width }, (_, i) => (value >> (width - 1 - i)) & 1);

function grain(n, t, RF, RP) {
  // field = 1 (prime field), sbox = 0 (x^alpha)
  const state = [...bitsOf(1, 2), ...bitsOf(0, 4), ...bitsOf(n, 12), ...bitsOf(t, 12), ...bitsOf(RF, 10), ...bitsOf(RP, 10), ...Array(30).fill(1)];
  const step = () => {
    const bit = state[62] ^ state[51] ^ state[38] ^ state[23] ^ state[13] ^ state[0];
    state.shift();
    state.push(bit);
    return bit;
  };
  for (let i = 0; i < 160; i++) step();
  // Bits are taken in pairs: the second is kept only if the first is 1.
  const next = () => {
    let bit = step();
    while (bit === 0) {
      step();
      bit = step();
    }
    return step();
  };
  return () => {
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 1n) | BigInt(next());
    return v;
  };
}

// Returns { C, M } for a width-t permutation over the prime field p:
// C has (RF + RP) * t round constants, M is the t x t MDS matrix.
function generate(p, t, RF, RP) {
  const n = p.toString(2).length;
  const random = grain(n, t, RF, RP);

  const C = [];
  while (C.length < (RF + RP) * t) {
    const v = random();
    if (v < p) C.push(v);
  }

  for (;;) {
    let xy;
    do {
      xy = Array.from({ length: 2 * t }, () => random() % p);
    } while (new Set(xy).size !== xy.length);
    const xs = xy.slice(0, t);
    const ys = xy.slice(t);
    if (xs.some((x) => ys.some((y) => (x + y) % p === 0n))) continue;
    const M = xs.map((x) => ys.map((y) => modInv(x + y, p)));
    return { C, M };
  }
}

module.exports = { generate, modInv };
