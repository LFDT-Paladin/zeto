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
pragma solidity ^0.8.27;

/// @title BabyJubKey — validation of BabyJubJub public keys used as authority keys
library BabyJubKey {
    /// @dev A key that is off-curve, out of field, or has x == 0, and would
    ///   therefore make every proof that takes it as a public input unprovable.
    error InvalidBabyJubKey(uint256 x, uint256 y);

    /// @dev BabyJubJub is defined over the BN254 scalar field, which is also the
    ///   field the generated Groth16 verifiers accept public signals in.
    uint256 private constant FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 private constant A = 168700;
    uint256 private constant D = 168696;

    /// @dev Reverts unless `key` is usable as an authority key in a proof.
    ///   Mirrors circomlib's `BabyCheck` plus the `xIsZero === 0` constraint the
    ///   circuits apply to authority keys, and additionally bounds each
    ///   coordinate by the field, because a coordinate at or above it is
    ///   rejected by the verifiers' own `checkField`. Storing a key that fails
    ///   any of these makes every proof path that injects it unprovable.
    function requireValid(uint256[2] memory key) internal pure {
        uint256 x = key[0];
        uint256 y = key[1];
        if (x == 0 || x >= FIELD || y >= FIELD) {
            revert InvalidBabyJubKey(x, y);
        }
        uint256 x2 = mulmod(x, x, FIELD);
        uint256 y2 = mulmod(y, y, FIELD);
        // a * x2 + y2 == 1 + d * x2 * y2
        uint256 lhs = addmod(mulmod(A, x2, FIELD), y2, FIELD);
        uint256 rhs = addmod(1, mulmod(D, mulmod(x2, y2, FIELD), FIELD), FIELD);
        if (lhs != rhs) {
            revert InvalidBabyJubKey(x, y);
        }
    }
}
