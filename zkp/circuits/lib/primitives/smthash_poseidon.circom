// Copyright © 2024 Kaleido, Inc.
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

include "./poseidon.circom";

// The node hashes of the sparse Merkle tree, with Poseidon over the BLS12-381
// scalar field. SMTVerifierGeneric of circomlib takes them from the circuit
// that includes it, as smthash_poseidon.circom of circomlib provides them for
// the BN254 scalar field.

// Hash1 = H(key | value | 1)
template SMTHash1() {
  signal input key;
  signal input value;
  signal output out;

  out <== Poseidon(3)([key, value, 1]);
}

// Hash2 = H(Hl | Hr)
template SMTHash2() {
  signal input L;
  signal input R;
  signal output out;

  out <== Poseidon(2)([L, R]);
}
