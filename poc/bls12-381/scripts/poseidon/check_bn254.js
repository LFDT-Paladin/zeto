// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Validates grain.js by regenerating circomlib's BN254 Poseidon constants.
// usage: node check_bn254.js <path to circomlibjs poseidon_constants.json>

const fs = require('fs');
const { generate } = require('./grain');
const { BN254_R, ROUNDS_F, ROUNDS_P_CIRCOMLIB: ROUNDS_P } = require('./params');

const expected = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
let ok = true;
for (let t = 2; t <= 9; t++) {
  const { C, M } = generate(BN254_R, t, ROUNDS_F, ROUNDS_P[t - 2]);
  const sameC = expected.C[t - 2].length === C.length && expected.C[t - 2].every((v, i) => BigInt(v) === C[i]);
  const sameM = expected.M[t - 2].every((row, i) => row.every((v, j) => BigInt(v) === M[i][j]));
  console.log(`t=${t}: round constants ${sameC ? 'match' : 'DIFFER'}, MDS ${sameM ? 'match' : 'DIFFER'}`);
  ok = ok && sameC && sameM;
}
process.exit(ok ? 0 : 1);
