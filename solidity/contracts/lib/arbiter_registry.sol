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

import {Ownable2StepUpgradeable} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import {AuthorityKeys} from "./authority_keys.sol";
import {IZetoArbiter} from "./interfaces/IZetoArbiter.sol";

/// @title On-chain arbiter key registry for non-repudiation Zeto tokens
/// @dev Keeps every arbiter key in an append-only {AuthorityKeys} set, so a
///   rotation leaves earlier keys resolvable by the IDs that past events
///   carry. Ciphertexts already on chain stay readable only by the key that
///   sealed them; rotating does not re-key them.
///
///   Inherits {Ownable2StepUpgradeable} for the same reason {Registry} does:
///   the token this mixes into reaches ownership through {ZetoCommon}, so
///   both branches of the inheritance graph resolve to one implementation.
abstract contract ArbiterRegistry is Ownable2StepUpgradeable, IZetoArbiter {
    using AuthorityKeys for AuthorityKeys.Set;

    function setArbiter(uint256[2] memory newKey) public onlyOwner {
        uint256 keyId = ArbiterRegistryStorage.layout().keys.add(newKey);
        emit ArbiterUpdated(newKey, keyId);
    }

    function getArbiter() public view returns (uint256[2] memory key) {
        (, key) = ArbiterRegistryStorage.layout().keys.current();
    }

    function getArbiterKeyId() public view returns (uint256 keyId) {
        (keyId, ) = ArbiterRegistryStorage.layout().keys.current();
    }

    function getArbiterKey(
        uint256 keyId
    ) public view returns (uint256[2] memory) {
        return ArbiterRegistryStorage.layout().keys.get(keyId);
    }

    /// @dev Returns the current arbiter key and its ID for a proof path to
    ///   inject. Reverts with {ArbiterNotSet} when no key is set.
    function _requireArbiterSet()
        internal
        view
        returns (uint256 keyId, uint256[2] memory key)
    {
        (keyId, key) = ArbiterRegistryStorage.layout().keys.current();
        if (keyId == 0) {
            revert ArbiterNotSet();
        }
    }
}

/// @dev ERC-7201 (`erc7201:zeto.storage.ArbiterRegistry`).
library ArbiterRegistryStorage {
    struct Layout {
        AuthorityKeys.Set keys;
    }

    // keccak256(abi.encode(uint256(keccak256("zeto.storage.ArbiterRegistry")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_LOCATION =
        0xf9120a54abc50215dd70f2025ea87fb5a75349c9c1449254e253255f1dfcc700;

    function layout() internal pure returns (Layout storage $) {
        assembly {
            $.slot := STORAGE_LOCATION
        }
    }
}
