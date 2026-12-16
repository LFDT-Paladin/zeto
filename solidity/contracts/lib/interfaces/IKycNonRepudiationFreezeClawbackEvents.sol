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

/// @title The events and codec errors of a KYC, non-repudiation, freeze and clawback Zeto token
/// @dev {KycNonRepudiationFreezeClawbackCodec} emits these events and reverts
///   with these errors from inside the token's call frame. A token inherits
///   this interface so that they appear in its ABI.
///
///   Each operation event carries the ciphertexts its proof publishes and the
///   IDs of the authority keys they are sealed to, so a holder or an
///   authority can recover every note from events alone. An ID resolves to
///   its key through the token's arbiter and clawback authority registries.
interface IKycNonRepudiationFreezeClawbackEvents {
    /// @dev Thrown when a proof field or a call argument does not hold the
    ///   exact number of elements the circuit declares for it.
    /// @param expected The number of elements the circuit declares.
    /// @param actual The number of elements supplied.
    error InvalidProofFieldArity(uint256 expected, uint256 actual);

    /// @dev Emitted by a completed `transfer`.
    /// @param inputs The owner nullifiers of the spent notes.
    /// @param outputs The new note commitments.
    /// @param clawbackNullifiers The clawback nullifiers of the spent notes,
    ///   zero for a disabled input slot.
    /// @param encryptionNonce The nonce of every ciphertext in the event.
    /// @param ecdhPublicKey The ephemeral public key the ciphertexts are
    ///   sealed with.
    /// @param encryptedValuesForReceiver The value and salt of each output,
    ///   sealed to its owner.
    /// @param encryptedValuesForArbiter The transaction secrets, sealed to
    ///   the arbiter.
    /// @param encryptedValuesForClawbackAuthority The transaction secrets,
    ///   sealed to the clawback authority.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param clawbackKeyId The ID of the clawback authority key the proof
    ///   sealed to.
    /// @param submitter The account that submitted the transaction.
    /// @param data Opaque data the submitter passed through.
    event UTXOTransferFreezeClawback(
        uint256[] inputs,
        uint256[] outputs,
        uint256[] clawbackNullifiers,
        uint256 encryptionNonce,
        uint256[2] ecdhPublicKey,
        uint256[] encryptedValuesForReceiver,
        uint256[] encryptedValuesForArbiter,
        uint256[] encryptedValuesForClawbackAuthority,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        address indexed submitter,
        bytes data
    );

    /// @dev Emitted by a completed `deposit`, after its `UTXOMint`.
    /// @param outputs The new note commitments.
    /// @param encryptionNonce The nonce of every ciphertext in the event.
    /// @param ecdhPublicKey The ephemeral public key the ciphertexts are
    ///   sealed with.
    /// @param encryptedValuesForReceiver The value and salt of each output,
    ///   sealed to its owner.
    /// @param encryptedValuesForArbiter The transaction secrets, sealed to
    ///   the arbiter.
    /// @param encryptedValuesForClawbackAuthority The transaction secrets,
    ///   sealed to the clawback authority.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param clawbackKeyId The ID of the clawback authority key the proof
    ///   sealed to.
    /// @param submitter The account that submitted the transaction.
    /// @param data Opaque data the submitter passed through.
    event UTXODepositFreezeClawback(
        uint256[] outputs,
        uint256 encryptionNonce,
        uint256[2] ecdhPublicKey,
        uint256[] encryptedValuesForReceiver,
        uint256[] encryptedValuesForArbiter,
        uint256[] encryptedValuesForClawbackAuthority,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        address indexed submitter,
        bytes data
    );

    /// @dev Emitted by a completed `withdraw`, after its `UTXOWithdraw`. A
    ///   withdrawal's change note goes back to its sender, so the proof
    ///   publishes no receiver ciphertext.
    /// @param inputs The owner nullifiers of the spent notes.
    /// @param output The change note commitment.
    /// @param clawbackNullifiers The clawback nullifiers of the spent notes,
    ///   zero for a disabled input slot.
    /// @param encryptionNonce The nonce of every ciphertext in the event.
    /// @param ecdhPublicKey The ephemeral public key the ciphertexts are
    ///   sealed with.
    /// @param encryptedValuesForArbiter The transaction secrets, sealed to
    ///   the arbiter.
    /// @param encryptedValuesForClawbackAuthority The transaction secrets,
    ///   sealed to the clawback authority.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param clawbackKeyId The ID of the clawback authority key the proof
    ///   sealed to.
    /// @param submitter The account that submitted the transaction.
    /// @param data Opaque data the submitter passed through.
    event UTXOWithdrawFreezeClawback(
        uint256[] inputs,
        uint256 output,
        uint256[] clawbackNullifiers,
        uint256 encryptionNonce,
        uint256[2] ecdhPublicKey,
        uint256[] encryptedValuesForArbiter,
        uint256[] encryptedValuesForClawbackAuthority,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        address indexed submitter,
        bytes data
    );

    /// @dev Emitted by a completed `forcedTransfer`.
    /// @param clawbackNullifiers The clawback nullifiers of the seized notes,
    ///   zero for a disabled input slot.
    /// @param outputs The new note commitments.
    /// @param encryptionNonce The nonce of every ciphertext in the event.
    /// @param ecdhPublicKey The ephemeral public key the ciphertexts are
    ///   sealed with.
    /// @param encryptedValuesForReceiver The value and salt of each output,
    ///   sealed to its owner.
    /// @param encryptedValuesForArbiter The transaction secrets, sealed to
    ///   the arbiter.
    /// @param encryptedValuesForClawbackAuthority The transaction secrets,
    ///   sealed to the clawback authority.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param seizureClawbackKeyId The ID of the clawback authority key that
    ///   authorized the seizure.
    /// @param outputClawbackKeyId The ID of the clawback authority key the
    ///   proof sealed to.
    /// @param submitter The account that submitted the transaction.
    /// @param data Opaque data the submitter passed through.
    event UTXOForcedTransferFreezeClawback(
        uint256[] clawbackNullifiers,
        uint256[] outputs,
        uint256 encryptionNonce,
        uint256[2] ecdhPublicKey,
        uint256[] encryptedValuesForReceiver,
        uint256[] encryptedValuesForArbiter,
        uint256[] encryptedValuesForClawbackAuthority,
        uint256 arbiterKeyId,
        uint256 seizureClawbackKeyId,
        uint256 outputClawbackKeyId,
        address indexed submitter,
        bytes data
    );
}
