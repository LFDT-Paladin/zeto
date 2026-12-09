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
pragma circom 2.2.2;

include "./poseidon_constants.circom";

template PoseidonSbox() {
  signal input in;
  signal output out;
  signal in2 <== in * in;
  signal in4 <== in2 * in2;
  out <== in4 * in;
}

// The Poseidon permutation over the BLS12-381 scalar field, with the interface
// of circomlib's PoseidonEx template: the state starts as
// [initialState, ...inputs] and the first nOuts state elements are returned.
// circomlib's own template cannot be used because its constants are for BN254.
//
// Only the S-boxes cost constraints (3 each); the round constant additions and
// the MDS mixing are carried as linear combinations.
template PoseidonEx(nInputs, nOuts) {
  signal input inputs[nInputs];
  signal input initialState;
  signal output out[nOuts];

  var t = nInputs + 1;
  var roundsF = 8;
  var roundsP = POSEIDON_BLS12381_ROUNDS_P(t);
  var C[(roundsF + roundsP) * t] = POSEIDON_BLS12381_C(t);
  var M[t][t] = POSEIDON_BLS12381_M(t);

  component fullSbox[roundsF][t];
  component partialSbox[roundsP];

  var state[t];
  var mixed[t];
  state[0] = initialState;
  for (var i = 0; i < nInputs; i++) {
    state[i + 1] = inputs[i];
  }

  var full = 0;
  var partial = 0;
  for (var r = 0; r < roundsF + roundsP; r++) {
    for (var i = 0; i < t; i++) {
      state[i] += C[r * t + i];
    }
    if (r < roundsF \ 2 || r >= roundsF \ 2 + roundsP) {
      for (var i = 0; i < t; i++) {
        fullSbox[full][i] = PoseidonSbox();
        fullSbox[full][i].in <== state[i];
        state[i] = fullSbox[full][i].out;
      }
      full++;
    } else {
      partialSbox[partial] = PoseidonSbox();
      partialSbox[partial].in <== state[0];
      state[0] = partialSbox[partial].out;
      partial++;
    }
    for (var i = 0; i < t; i++) {
      mixed[i] = 0;
      for (var j = 0; j < t; j++) {
        mixed[i] += M[i][j] * state[j];
      }
    }
    for (var i = 0; i < t; i++) {
      state[i] = mixed[i];
    }
  }

  for (var i = 0; i < nOuts; i++) {
    out[i] <== state[i];
  }
}

// The Poseidon hash: the first element of the permuted state [0, ...inputs].
template Poseidon(nInputs) {
  signal input inputs[nInputs];
  signal output out;

  component ex = PoseidonEx(nInputs, 1);
  ex.initialState <== 0;
  ex.inputs <== inputs;
  out <== ex.out[0];
}
