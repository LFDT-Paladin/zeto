// Copyright © 2025 Kaleido, Inc.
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
pragma solidity ^0.8.27;

import {IHasher} from "@iden3/contracts/contracts/interfaces/IHasher.sol";
import {PoseidonT3} from "./poseidon_t3.sol";
import {PoseidonT4} from "./poseidon_t4.sol";

/// @title The hasher of the sparse Merkle trees
/// @dev Poseidon over the scalar field of the BLS12-381 curve, which is the
///      field the circuits work in.
contract PoseidonHasher is IHasher {
    function hash2(
        uint256[2] memory params
    ) external pure override returns (uint256) {
        return PoseidonT3.poseidon(params);
    }

    function hash3(
        uint256[3] memory params
    ) external pure override returns (uint256) {
        return PoseidonT4.poseidon(params);
    }
}
