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

import {AuthorityKeys} from "../lib/authority_keys.sol";

/// @title AuthorityKeysHarness
/// @notice Exposes {AuthorityKeys} over one storage set for unit tests.
contract AuthorityKeysHarness {
    using AuthorityKeys for AuthorityKeys.Set;

    AuthorityKeys.Set private _keys;

    function add(uint256[2] memory key) external returns (uint256) {
        return _keys.add(key);
    }

    function current() external view returns (uint256, uint256[2] memory) {
        return _keys.current();
    }

    function get(uint256 keyId) external view returns (uint256[2] memory) {
        return _keys.get(keyId);
    }

    function idOf(uint256[2] memory key) external view returns (uint256) {
        return _keys.idOf(key);
    }

    function isRetired(uint256 keyId) external view returns (bool) {
        return _keys.retired[keyId];
    }

    function retire(uint256 keyId) external {
        _keys.retire(keyId);
    }

    function rotateAndRetire(
        uint256[2] memory newKey
    ) external returns (uint256) {
        return _keys.rotateAndRetire(newKey);
    }
}
