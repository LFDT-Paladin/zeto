// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Checks grain.js and the permutation against the test vector published with the
// Poseidon reference implementation for BLS12-381 (poseidonperm_x5_255_3: width 3,
// 8 full and 57 partial rounds): the state [0, 1, 2] must permute to EXPECTED.

const { generate } = require('./grain');
const { BLS12_381_R: R } = require('./params');

const EXPECTED = [
  0x28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78an,
  0x51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4n,
  0x3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79an,
];

const [t, RF, RP] = [3, 8, 57];
const { C, M } = generate(R, t, RF, RP);
let state = [0n, 1n, 2n];
for (let r = 0; r < RF + RP; r++) {
  state = state.map((s, i) => (s + C[r * t + i]) % R);
  const full = r < RF / 2 || r >= RF / 2 + RP;
  state = state.map((s, i) => (full || i === 0 ? s ** 5n % R : s));
  const prev = state;
  state = M.map((row) => row.reduce((acc, m, j) => (acc + m * prev[j]) % R, 0n));
}
const ok = state.every((v, i) => v === EXPECTED[i]);
console.log(ok ? 'reference test vector reproduced' : 'MISMATCH with the reference test vector');
process.exit(ok ? 0 : 1);
