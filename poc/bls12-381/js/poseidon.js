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

// Poseidon over the BLS12-381 scalar field: the plain (unoptimized) permutation,
// with state [0, ...inputs] and the first state element as the hash. Same
// construction as circomlib's Poseidon, with different constants and round numbers.

const constants = require('./poseidon_constants.json');

const R = BigInt(constants.prime);
const ROUNDS_F = constants.roundsF;
const INSTANCES = Object.fromEntries(
  Object.entries(constants.instances).map(([t, { roundsP, C, M }]) => [
    t,
    { roundsP, C: C.map(BigInt), M: M.map((row) => row.map(BigInt)) },
  ])
);

const pow5 = (x) => {
  const x2 = (x * x) % R;
  return (((x2 * x2) % R) * x) % R;
};

function poseidon(inputs) {
  const t = inputs.length + 1;
  const instance = INSTANCES[t];
  if (!instance) throw new Error(`no Poseidon instance for ${inputs.length} inputs`);
  const { roundsP, C, M } = instance;
  let state = [0n, ...inputs.map((v) => ((BigInt(v) % R) + R) % R)];
  for (let r = 0; r < ROUNDS_F + roundsP; r++) {
    state = state.map((s, i) => (s + C[r * t + i]) % R);
    const full = r < ROUNDS_F / 2 || r >= ROUNDS_F / 2 + roundsP;
    state = state.map((s, i) => (full || i === 0 ? pow5(s) : s));
    const prev = state;
    state = M.map((row) => row.reduce((acc, m, j) => (acc + m * prev[j]) % R, 0n));
  }
  return state[0];
}

module.exports = { poseidon, R };
