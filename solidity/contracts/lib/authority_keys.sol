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

import {BabyJubKey} from "./babyjubjub_key.sol";

/// @title AuthorityKeys — append-only registry of BabyJubJub authority keys
/// @dev Key IDs start at 1, so 0 always means "no key". The most recently
///   added key is the current one, and it cannot be retired, so the current
///   key is always active once any key exists. Keys are never removed or
///   reused: a retired key keeps its ID and cannot be registered again,
///   which keeps every key ID that past events carry resolvable.
library AuthorityKeys {
    /// @dev Thrown by {get} and {retire} for ID 0 or an ID never assigned.
    error UnknownAuthorityKey(uint256 keyId);

    /// @dev Thrown by {add} and {rotateAndRetire} for a key that is already
    ///   registered under `keyId`, retired or not.
    error AuthorityKeyAlreadyRegistered(uint256 keyId);

    /// @dev Thrown by {retire} for a key that is already retired.
    error AuthorityKeyAlreadyRetired(uint256 keyId);

    /// @dev Thrown by {retire} for the current key.
    error CannotRetireCurrentAuthorityKey(uint256 keyId);

    /// @dev Thrown by {rotateAndRetire} when no key is registered.
    error NoCurrentAuthorityKey();

    struct Set {
        uint256[2][] keys;
        mapping(uint256 x => mapping(uint256 y => uint256 keyId)) ids;
        mapping(uint256 keyId => bool) retired;
    }

    /// @dev Registers `key` as the current key and returns its ID. Reverts
    ///   with {BabyJubKey.InvalidBabyJubKey} for an unusable key, and with
    ///   {AuthorityKeyAlreadyRegistered} for a key that is registered,
    ///   including a retired one.
    function add(
        Set storage s,
        uint256[2] memory key
    ) internal returns (uint256 keyId) {
        BabyJubKey.requireValid(key);
        uint256 existing = s.ids[key[0]][key[1]];
        if (existing != 0) {
            revert AuthorityKeyAlreadyRegistered(existing);
        }
        s.keys.push(key);
        keyId = s.keys.length;
        s.ids[key[0]][key[1]] = keyId;
    }

    /// @dev Returns the current key and its ID, or ID 0 and the zero key when
    ///   none is registered. The ID equals the number of registered keys.
    function current(
        Set storage s
    ) internal view returns (uint256 keyId, uint256[2] memory key) {
        keyId = s.keys.length;
        if (keyId != 0) {
            key = s.keys[keyId - 1];
        }
    }

    /// @dev Returns the key registered under `keyId`, retired or not. Reverts
    ///   with {UnknownAuthorityKey} for ID 0 or an ID never assigned.
    function get(
        Set storage s,
        uint256 keyId
    ) internal view returns (uint256[2] memory) {
        if (keyId == 0 || keyId > s.keys.length) {
            revert UnknownAuthorityKey(keyId);
        }
        return s.keys[keyId - 1];
    }

    /// @dev Returns the ID of `key`, or 0 when it was never registered.
    function idOf(
        Set storage s,
        uint256[2] memory key
    ) internal view returns (uint256) {
        return s.ids[key[0]][key[1]];
    }

    /// @dev Retires the non-current key `keyId`. Reverts with
    ///   {UnknownAuthorityKey}, {CannotRetireCurrentAuthorityKey}, or
    ///   {AuthorityKeyAlreadyRetired}.
    function retire(Set storage s, uint256 keyId) internal {
        get(s, keyId);
        if (keyId == s.keys.length) {
            revert CannotRetireCurrentAuthorityKey(keyId);
        }
        if (s.retired[keyId]) {
            revert AuthorityKeyAlreadyRetired(keyId);
        }
        s.retired[keyId] = true;
    }

    /// @dev Registers `newKey` as the current key and retires the previous
    ///   current key in the same call, so no state exists where the previous
    ///   key is neither current nor retired. Returns the new key's ID; the
    ///   retired key's ID is one less. Reverts with {NoCurrentAuthorityKey}
    ///   when no key is registered, and as {add} does for `newKey`.
    function rotateAndRetire(
        Set storage s,
        uint256[2] memory newKey
    ) internal returns (uint256 keyId) {
        uint256 previous = s.keys.length;
        if (previous == 0) {
            revert NoCurrentAuthorityKey();
        }
        keyId = add(s, newKey);
        s.retired[previous] = true;
    }
}
