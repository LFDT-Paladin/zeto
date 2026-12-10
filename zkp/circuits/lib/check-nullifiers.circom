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

include "../node_modules/circomlib/circuits/poseidon_bls12381.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/jubjub.circom";

// CheckNullifiers is a circuit that checks the nullifiers are correctly computed
// from the input values, salts and the owner private key.
//   - check that the nullifiers are correctly computed from the input values and salts
//
// commitment = hash(value, salt, ownerPublicKey1, ownerPublicKey2)
// nullifier = hash(value, salt, ownerPrivatekey)
//
template CheckNullifiers(nInputs) {
  signal input nullifiers[nInputs];
  signal input values[nInputs];
  signal input salts[nInputs];
  // a scalar below the order of the prime subgroup of the Jubjub curve
  signal input ownerPrivateKey;

  // calculate the nullifier values from the input values

  for (var i = 0; i < nInputs; i++) {
    var calculatedHash;
    calculatedHash = Poseidon(3)(inputs <== [values[i], salts[i], ownerPrivateKey]);

    // check that the nullifiers match the calculated hashes
    var isNullifierZero;
    isNullifierZero = IsZero()(in <== nullifiers[i]);

    var isHashEqual;
    isHashEqual = IsEqual()(in <== [nullifiers[i], (1 - isNullifierZero) * calculatedHash /* ensure when nullifier is 0, compare with 0 */]);

    isHashEqual === 1;
  }
}
