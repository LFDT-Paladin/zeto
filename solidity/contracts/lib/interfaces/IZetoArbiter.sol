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

/// @title The arbiter key registry a non-repudiation Zeto token publishes
/// @dev Every proof seals a copy of the transaction to the current arbiter
///   key. Keys rotate, and each one keeps the ID it was registered under, so
///   an indexer can resolve the key ID an event carries to the key that
///   sealed its ciphertext.
interface IZetoArbiter {
    /// @dev Thrown by a proof path that needs an arbiter key before one is set.
    error ArbiterNotSet();

    /// @dev Emitted when `newKey` becomes the current arbiter key.
    /// @param newKey The arbiter public key now in force.
    /// @param keyId The ID `newKey` is registered under.
    event ArbiterUpdated(uint256[2] newKey, uint256 keyId);

    /// @dev Registers `newKey` as the current arbiter key. Reverts with
    ///   `InvalidBabyJubKey` for a key no proof could use, and with
    ///   `AuthorityKeyAlreadyRegistered` for a key registered before, current
    ///   or not.
    ///
    ///   Emits an {ArbiterUpdated} event.
    /// @param newKey The arbiter BabyJubJub public key.
    function setArbiter(uint256[2] memory newKey) external;

    /// @dev Returns the current arbiter key, or the zero key when none is set.
    function getArbiter() external view returns (uint256[2] memory);

    /// @dev Returns the ID of the current arbiter key, or 0 when none is set.
    function getArbiterKeyId() external view returns (uint256);

    /// @dev Returns the arbiter key registered under `keyId`. Reverts with
    ///   `UnknownAuthorityKey` for ID 0 or an ID never assigned.
    /// @param keyId The ID an event or an earlier `ArbiterUpdated` carried.
    function getArbiterKey(
        uint256 keyId
    ) external view returns (uint256[2] memory);
}
