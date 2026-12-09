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

import {IGroth16Verifier} from "../lib/interfaces/IZetoVerifier.sol";

/// @title MockVerifier
/// @notice Accepts or rejects every proof, as set by {setResult}, so unit tests
///   can drive a token's proof paths without generating a proof.
contract MockVerifier is IGroth16Verifier {
    bool public result = true;

    function setResult(bool result_) external {
        result = result_;
    }

    function verify(
        uint[2] calldata,
        uint[2][2] calldata,
        uint[2] calldata,
        uint[] calldata
    ) external view returns (bool) {
        return result;
    }
}
