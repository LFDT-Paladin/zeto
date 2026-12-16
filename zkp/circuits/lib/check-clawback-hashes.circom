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

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

// CheckClawbackHashes checks that each commitment opens to a note bound to both
// its owner and the clawback authority that can seize it:
//   - check that every non-zero commitment equals
//     Poseidon(value, salt, ownerPublicKey[0], ownerPublicKey[1],
//              clawbackPublicKey[0], clawbackPublicKey[1])
//
// A zero commitment marks a disabled slot and constrains nothing, as in
// CheckHashes. The gadget does not validate either key: the caller checks the
// keys it relies on.
//
// The inputs are signal arrays rather than a bus, so circomspect analyzes the
// template.
template CheckClawbackHashes(n) {
  signal input commitmentHashes[n];
  signal input values[n];
  signal input salts[n];
  signal input ownerPublicKeys[n][2];
  signal input clawbackPublicKeys[n][2];

  for (var i = 0; i < n; i++) {
    var calculatedHash = Poseidon(6)([values[i], salts[i], ownerPublicKeys[i][0], ownerPublicKeys[i][1], clawbackPublicKeys[i][0], clawbackPublicKeys[i][1]]);
    var isCommitmentZero = IsZero()(in <== commitmentHashes[i]);
    commitmentHashes[i] === (1 - isCommitmentZero) * calculatedHash;
  }
}
