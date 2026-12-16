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

import {IGroth16Verifier} from "./IZetoVerifier.sol";

/// @title The clawback surface of a Zeto token whose notes a clawback authority can seize
/// @dev Every spend of a note publishes two nullifiers: the owner nullifier,
///   which only the owner can derive, and the clawback nullifier, which both
///   the owner and the clawback authority can derive. A note is spent once
///   either is recorded.
interface IZetoClawback {
    /// @dev Thrown by {setForcedTransferVerifier} for the zero address.
    error ZeroVerifierAddress();

    /// @dev Thrown by {setForcedTransferVerifier} once a verifier is set.
    error ForcedTransferVerifierAlreadySet();

    /// @dev Thrown by {forcedTransfer} until a verifier is set.
    error ForcedTransferVerifierNotSet();

    /// @dev Thrown by proof paths that need the clawback authority key, such
    ///   as {forcedTransfer}, until one is set.
    error ClawbackAuthorityNotSet();

    /// @dev Thrown by {forcedTransfer} for a `clawbackKeyId` that names a
    ///   retired key.
    error ClawbackAuthorityRetired(uint256 keyId);

    /// @dev Thrown when a call carries a clawback nullifier that is already
    ///   recorded, including one repeated within the same call.
    error ClawbackNullifierAlreadySpent(uint256 nullifier);

    /// @dev Thrown by `createLock`. The token has no locked-transfer circuit,
    ///   so no lock could ever be settled. With no lock in existence, the
    ///   other lock entry points revert with `LockNotActive`.
    error LockingNotSupported();

    /// @dev Emitted when `newKey` becomes the current clawback authority key.
    /// @param newKey The clawback authority public key now in force.
    /// @param keyId The ID `newKey` is registered under.
    event ClawbackAuthorityUpdated(uint256[2] newKey, uint256 keyId);

    /// @dev Emitted when the clawback authority key registered under `keyId`
    ///   is retired, after which {forcedTransfer} can no longer name it.
    /// @param keyId The ID of the retired key.
    event ClawbackAuthorityKeyRetired(uint256 indexed keyId);

    /// @dev Emitted when the verifier for {forcedTransfer} proofs is set.
    /// @param verifier The forced-transfer Groth16 verifier.
    event ForcedTransferVerifierSet(address indexed verifier);

    /// @dev Registers `newKey` as the current clawback authority key. Every
    ///   note created after this call binds `newKey`, and a note bound to an
    ///   earlier key stays spendable by its owner and seizable under that
    ///   key's ID until the key is retired. Reverts with `InvalidBabyJubKey`
    ///   for a key no proof could use, and with `AuthorityKeyAlreadyRegistered`
    ///   for a key registered before, current or not.
    ///
    ///   Emits a {ClawbackAuthorityUpdated} event.
    /// @param newKey The clawback authority BabyJubJub public key.
    function addClawbackAuthority(uint256[2] memory newKey) external;

    /// @dev Returns the current clawback authority key, or the zero key when
    ///   none is registered.
    function getCurrentClawbackAuthority()
        external
        view
        returns (uint256[2] memory);

    /// @dev Returns the ID of the current clawback authority key, or 0 when
    ///   none is registered.
    function getCurrentClawbackKeyId() external view returns (uint256);

    /// @dev Returns the clawback authority key registered under `keyId`.
    ///   Reverts with `UnknownAuthorityKey` for ID 0 or an ID never assigned.
    /// @param keyId The ID an event or an earlier {ClawbackAuthorityUpdated}
    ///   carried.
    function getClawbackAuthority(
        uint256 keyId
    ) external view returns (uint256[2] memory);

    /// @dev Returns the ID `key` is registered under, or 0 when it was never
    ///   registered.
    /// @param key The clawback authority BabyJubJub public key.
    function getClawbackAuthorityKeyId(
        uint256[2] memory key
    ) external view returns (uint256);

    /// @dev Returns the number of clawback authority keys ever registered.
    function clawbackAuthorityCount() external view returns (uint256);

    /// @dev Retires the clawback authority key registered under `keyId`, so
    ///   that {forcedTransfer} can no longer name it. A note bound to the key
    ///   stays spendable by its owner, and the spend binds its new notes to
    ///   the current key. Reverts with `UnknownAuthorityKey` for ID 0 or an
    ///   ID never assigned, with `CannotRetireCurrentAuthorityKey` for the
    ///   current key, and with `AuthorityKeyAlreadyRetired` for a retired
    ///   key.
    ///
    ///   Retirement is permanent: no key can seize a note bound to the
    ///   retired key afterwards. A holder that the compliance status tree
    ///   marks as frozen can spend such a note only after being unfrozen.
    ///
    ///   Emits a {ClawbackAuthorityKeyRetired} event.
    /// @param keyId The ID of the clawback authority key to retire.
    function retireClawbackAuthority(uint256 keyId) external;

    /// @dev Registers `newKey` as the current clawback authority key and
    ///   retires the previous current key in the same call, so that no state
    ///   exists where the previous key is no longer current but can still
    ///   seize. Reverts with `NoCurrentAuthorityKey` when no key is
    ///   registered, and as {addClawbackAuthority} does for `newKey`.
    ///
    ///   Emits a {ClawbackAuthorityUpdated} event for `newKey` and a
    ///   {ClawbackAuthorityKeyRetired} event for the previous key.
    /// @param newKey The clawback authority BabyJubJub public key.
    function rotateAndRetireClawbackAuthority(
        uint256[2] calldata newKey
    ) external;

    /// @dev Checks whether the clawback authority key registered under
    ///   `keyId` is retired.
    /// @param keyId The clawback authority key ID.
    /// @return True if the key is retired; false otherwise, including for an
    ///   ID never assigned.
    function isClawbackAuthorityRetired(
        uint256 keyId
    ) external view returns (bool);

    /// @dev Checks whether {forcedTransfer} accepts `keyId`.
    /// @param keyId The clawback authority key ID.
    /// @return True if a key is registered under `keyId` and is not retired;
    ///   false otherwise.
    function isClawbackAuthorityActive(
        uint256 keyId
    ) external view returns (bool);

    /// @dev Registers the verifier for {forcedTransfer} proofs. Can be called
    ///   once. Reverts with {ZeroVerifierAddress} for the zero address, and
    ///   with {ForcedTransferVerifierAlreadySet} on any later call.
    ///
    ///   Emits a {ForcedTransferVerifierSet} event.
    /// @param verifier The forced-transfer Groth16 verifier.
    function setForcedTransferVerifier(IGroth16Verifier verifier) external;

    /// @dev Gets the verifier for {forcedTransfer} proofs.
    /// @return The verifier, or the zero address when none is set.
    function getForcedTransferVerifier()
        external
        view
        returns (IGroth16Verifier);

    /// @dev Seizes notes by spending them under their clawback nullifiers and
    ///   creating `outputs` in their place. Owner nullifiers are left
    ///   unrecorded: the clawback nullifiers alone make the seized notes
    ///   unspendable.
    ///
    ///   Executing a seizure requires two things and nothing else: the
    ///   contract owner's account, because this function is owner-only, and
    ///   a clawback authority's BabyJubJub private key, because the
    ///   forced-transfer proof's only authorization is knowledge of the key
    ///   behind the clawback authority public key that `clawbackKeyId`
    ///   names. There is no third party: the proof carries no authorization
    ///   hash and no signature, and its public inputs hold no per-seizure
    ///   nonce and no deadline. Replay is bounded only by the clawback
    ///   nullifiers that the call records. So whoever holds both the owner
    ///   account and a clawback authority private key can seize any note
    ///   bound to that key that the forced-transfer circuit accepts, at any
    ///   time. Adding a key with {addClawbackAuthority} does not withdraw that
    ///   capability from an earlier key: `clawbackKeyId` can name any
    ///   registered key until {retireClawbackAuthority} or
    ///   {rotateAndRetireClawbackAuthority} retires it. Retiring a key does not
    ///   undo a leak of its private key, which still decrypts the ciphertexts
    ///   sealed to it.
    ///
    ///   Every new note binds the current key, which can differ from the key
    ///   that `clawbackKeyId` names.
    ///
    ///   Reverts with {ForcedTransferVerifierNotSet} until a verifier is set,
    ///   with {ClawbackAuthorityNotSet} until a clawback authority is set,
    ///   with `UnknownAuthorityKey` for a `clawbackKeyId` that is not
    ///   registered, with {ClawbackAuthorityRetired} for one that is retired,
    ///   and with {ClawbackNullifierAlreadySpent} for a note that is already
    ///   spent or seized.
    /// @param clawbackKeyId The ID of the clawback authority key that
    ///   authorizes the seizure and that the seized notes bind.
    /// @param outputs The new notes. Missing slots are padded with zero.
    /// @param proof The token-specific encoding of the forced-transfer proof
    ///   and the public inputs it publishes.
    /// @param data Opaque data passed through to the emitted event.
    function forcedTransfer(
        uint256 clawbackKeyId,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) external;

    /// @dev Checks whether the clawback nullifier `n` is recorded.
    /// @param n The clawback nullifier.
    /// @return True if `n` is recorded; false otherwise.
    function clawbackNullifierSpent(uint256 n) external view returns (bool);

    /// @dev Checks whether the owner nullifier `n` is recorded.
    /// @param n The owner nullifier.
    /// @return True if `n` is recorded; false otherwise.
    function ownerNullifierSpent(uint256 n) external view returns (bool);

    /// @dev Checks whether a note is spent, given both of its nullifiers.
    /// @param ownerN The note's owner nullifier.
    /// @param clawbackN The note's clawback nullifier.
    /// @return True if either nullifier is recorded; false otherwise.
    function isSpent(
        uint256 ownerN,
        uint256 clawbackN
    ) external view returns (bool);
}
