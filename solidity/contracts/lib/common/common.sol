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
pragma solidity ^0.8.27;

/// @title A core library for Zeto based token contracts
/// @author Kaleido, Inc.
/// @dev Implements common utility functions, such as proofs hashing and sorting
library Commonlib {
    /// @dev A Groth16 proof over the BLS12-381 pairing curve, in the encoding
    ///      of the EIP-2537 precompiles: every base field element takes two
    ///      words (64 bytes, big-endian, of which the top 16 are zero).
    ///      pA and pC are G1 points (x, y). pB is a G2 point
    ///      (x.c0, x.c1, y.c0, y.c1).
    struct Proof {
        uint256[4] pA;
        uint256[8] pB;
        uint256[4] pC;
    }

    function padUintArray(
        uint256[] memory arr,
        uint256 targetLength,
        uint256 padValue
    ) internal pure returns (uint256[] memory) {
        if (arr.length == targetLength) {
            return arr;
        }
        uint256[] memory paddedArray = new uint256[](targetLength);
        for (uint256 i = 0; i < arr.length; i++) {
            paddedArray[i] = arr[i];
        }
        for (uint256 i = arr.length; i < targetLength; i++) {
            paddedArray[i] = padValue;
        }
        return paddedArray;
    }

    function getProofHash(
        Proof calldata proof
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(proof.pA, proof.pB, proof.pC));
    }
}
