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

const constants = require("./poseidon_constants.json");

const R = BigInt(constants.prime);
const ROUNDS_F = constants.roundsF;
const INSTANCES = Object.fromEntries(
  Object.entries(constants.instances).map(([t, { roundsP, C, M }]) => [
    t,
    { roundsP, C: C.map(BigInt), M: M.map((row) => row.map(BigInt)) },
  ]),
);

const pow5 = (x) => {
  const x2 = (x * x) % R;
  return (((x2 * x2) % R) * x) % R;
};

// The permutation of the state [initialState, ...inputs]
function permute(inputs, initialState = 0n) {
  const t = inputs.length + 1;
  const instance = INSTANCES[t];
  if (!instance)
    throw new Error(`no Poseidon instance for ${inputs.length} inputs`);
  const { roundsP, C, M } = instance;
  const reduce = (v) => ((BigInt(v) % R) + R) % R;
  let state = [reduce(initialState), ...inputs.map(reduce)];
  for (let r = 0; r < ROUNDS_F + roundsP; r++) {
    state = state.map((s, i) => (s + C[r * t + i]) % R);
    const full = r < ROUNDS_F / 2 || r >= ROUNDS_F / 2 + roundsP;
    state = state.map((s, i) => (full || i === 0 ? pow5(s) : s));
    const prev = state;
    state = M.map((row) =>
      row.reduce((acc, m, j) => (acc + m * prev[j]) % R, 0n),
    );
  }
  return state;
}

// The hash of the inputs: the first element of the permuted state
function poseidon(inputs) {
  return permute(inputs)[0];
}

// The first nOuts elements of the permuted state, as the PoseidonEx circuit template returns
function poseidonEx(inputs, nOuts, initialState = 0n) {
  return permute(inputs, initialState).slice(0, nOuts);
}

// poseidon1 ... poseidon8, one function per number of inputs. Each returns the
// hash, or the first nOuts elements of the permuted state when nOuts is given.
const byArity = {};
for (let n = 1; n <= 8; n++) {
  byArity[`poseidon${n}`] = (inputs, nOuts) => {
    if (inputs.length !== n)
      throw new Error(`poseidon${n} takes ${n} inputs, got ${inputs.length}`);
    return nOuts === undefined || nOuts === 1
      ? poseidon(inputs)
      : poseidonEx(inputs, nOuts);
  };
}

module.exports = { poseidon, poseidonEx, R, ...byArity };
