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

import {Commonlib} from "./common/common.sol";
import {IKycNonRepudiationFreezeClawbackEvents as Events} from "./interfaces/IKycNonRepudiationFreezeClawbackEvents.sol";

/// @title KycNonRepudiationFreezeClawbackCodec
/// @dev External library that decodes the `proof` bytes of the KYC,
///   non-repudiation, freeze and clawback token, assembles the public inputs
///   of each of its four circuits, and emits each operation's event. Deploy
///   once per chain and link into the token implementation; the emitters run
///   in the token's context through `DELEGATECALL`.
///
///   Every public input that the token injects arrives in a {PublicContext},
///   and every other one is read from `proof` or from the call's arguments.
///
///   The circuits fix the length of every field, but `proof` carries several
///   of them as dynamic arrays. Because each builder fills the public inputs
///   in sequence, lengthening one field and shortening its neighbor by the
///   same amount would produce a vector identical to a genuine proof's, while
///   the token recorded different values, such as owner nullifiers in place
///   of clawback nullifiers. Every builder therefore requires each field's
///   exact length before it writes a public input.
library KycNonRepudiationFreezeClawbackCodec {
    /// @dev Two outputs of four fields each.
    uint256 private constant RECEIVER_CIPHERTEXT_LEN = 8;
    /// @dev A 14-field plaintext, padded to a multiple of three, plus the
    ///   authentication field.
    uint256 private constant AUTHORITY_CIPHERTEXT_LEN = 16;
    /// @dev Input slots, output slots, clawback nullifiers and enabled flags.
    uint256 private constant SLOTS = 2;

    uint256 private constant PI_LEN_TRANSFER = 58;
    uint256 private constant PI_LEN_DEPOSIT = 52;
    uint256 private constant PI_LEN_WITHDRAW = 51;
    uint256 private constant PI_LEN_FORCED_TRANSFER = 58;

    /// @dev The public inputs that the token injects rather than reads from
    ///   the call.
    struct PublicContext {
        uint256 identitiesRoot;
        uint256 complianceRoot;
        uint256[2] arbiterPublicKey;
        uint256[2] clawbackAuthorityPublicKey;
        /// @dev The clawback authority key that authorizes a seizure. Read
        ///   only by {forcedTransferPublicInputs}.
        uint256[2] seizureAuthorityPublicKey;
        /// @dev The address `withdraw` pays out to. Read only by
        ///   {withdrawPublicInputs}.
        uint256 recipient;
    }

    /// @dev The fields of a decoded `proof`. A circuit that does not publish
    ///   a field leaves it empty.
    struct ProofFields {
        uint256 root;
        uint256[] clawbackNullifiers;
        uint256[] enabled;
        uint256 encryptionNonce;
        uint256[2] ecdhPublicKey;
        uint256[] receiverCiphertext;
        uint256[] arbiterCiphertext;
        uint256[] clawbackCiphertext;
        Commonlib.Proof proof;
    }

    /// @dev Gets the clawback nullifiers that a `transfer` or `withdraw`
    ///   proof publishes, one per input slot. Both encodings open with the
    ///   tree root and the clawback nullifiers, and this reads the same head
    ///   word that {transferPublicInputs} and {withdrawPublicInputs} read.
    /// @param proof The `transfer` or `withdraw` proof bytes.
    /// @return nullifiers The clawback nullifiers, zero for a disabled slot.
    function spendClawbackNullifiers(
        bytes memory proof
    ) public pure returns (uint256[] memory nullifiers) {
        (, nullifiers) = abi.decode(proof, (uint256, uint256[]));
        _requireArity(nullifiers.length, SLOTS);
    }

    /// @dev Assembles the public inputs of a `transfer` proof.
    /// @param nullifiers The owner nullifiers, padded to the input slots.
    /// @param outputs The output commitments, padded to the output slots.
    /// @param proof The `transfer` proof bytes.
    /// @param ctx The public inputs the token injects.
    /// @return pi The public inputs, in the circuit's order.
    /// @return proofStruct The Groth16 proof points.
    /// @return root The commitment tree root the proof spends against.
    function transferPublicInputs(
        uint256[] memory nullifiers,
        uint256[] memory outputs,
        bytes memory proof,
        PublicContext memory ctx
    )
        public
        pure
        returns (
            uint256[] memory pi,
            Commonlib.Proof memory proofStruct,
            uint256 root
        )
    {
        ProofFields memory f = _decodeTransfer(proof);
        _requireArity(nullifiers.length, SLOTS);
        _requireArity(outputs.length, SLOTS);

        pi = new uint256[](PI_LEN_TRANSFER);
        uint256 idx = _fillCiphertexts(pi, 0, f);
        idx = _fill(pi, idx, nullifiers);
        idx = _fill(pi, idx, f.clawbackNullifiers);
        pi[idx++] = f.root;
        idx = _fillEnabledFlags(pi, idx, nullifiers);
        pi[idx++] = ctx.identitiesRoot;
        pi[idx++] = ctx.complianceRoot;
        idx = _fill(pi, idx, outputs);
        pi[idx++] = f.encryptionNonce;
        pi[idx++] = ctx.arbiterPublicKey[0];
        pi[idx++] = ctx.arbiterPublicKey[1];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[0];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[1];
        return (pi, f.proof, f.root);
    }

    /// @dev Assembles the public inputs of a `deposit` proof.
    /// @param amount The deposited amount.
    /// @param outputs The output commitments.
    /// @param proof The `deposit` proof bytes.
    /// @param ctx The public inputs the token injects.
    /// @return pi The public inputs, in the circuit's order.
    /// @return proofStruct The Groth16 proof points.
    function depositPublicInputs(
        uint256 amount,
        uint256[] memory outputs,
        bytes memory proof,
        PublicContext memory ctx
    )
        public
        pure
        returns (uint256[] memory pi, Commonlib.Proof memory proofStruct)
    {
        ProofFields memory f = _decodeDeposit(proof);
        _requireArity(outputs.length, SLOTS);

        pi = new uint256[](PI_LEN_DEPOSIT);
        pi[0] = amount;
        uint256 idx = _fillCiphertexts(pi, 1, f);
        idx = _fill(pi, idx, outputs);
        pi[idx++] = ctx.identitiesRoot;
        pi[idx++] = ctx.complianceRoot;
        pi[idx++] = f.encryptionNonce;
        pi[idx++] = ctx.arbiterPublicKey[0];
        pi[idx++] = ctx.arbiterPublicKey[1];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[0];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[1];
        return (pi, f.proof);
    }

    /// @dev Assembles the public inputs of a `withdraw` proof. The recipient
    ///   in `ctx` is the last public input, so a proof pays out only to the
    ///   address it was built for.
    /// @param amount The withdrawn amount.
    /// @param nullifiers The owner nullifiers, padded to the input slots.
    /// @param output The change note commitment.
    /// @param proof The `withdraw` proof bytes.
    /// @param ctx The public inputs the token injects.
    /// @return pi The public inputs, in the circuit's order.
    /// @return proofStruct The Groth16 proof points.
    /// @return root The commitment tree root the proof spends against.
    function withdrawPublicInputs(
        uint256 amount,
        uint256[] memory nullifiers,
        uint256 output,
        bytes memory proof,
        PublicContext memory ctx
    )
        public
        pure
        returns (
            uint256[] memory pi,
            Commonlib.Proof memory proofStruct,
            uint256 root
        )
    {
        ProofFields memory f = _decodeWithdraw(proof);
        _requireArity(nullifiers.length, SLOTS);

        pi = new uint256[](PI_LEN_WITHDRAW);
        uint256 idx = _fillCiphertexts(pi, 0, f);
        pi[idx++] = amount;
        idx = _fill(pi, idx, nullifiers);
        idx = _fill(pi, idx, f.clawbackNullifiers);
        pi[idx++] = output;
        pi[idx++] = f.root;
        pi[idx++] = ctx.identitiesRoot;
        pi[idx++] = ctx.complianceRoot;
        idx = _fillEnabledFlags(pi, idx, nullifiers);
        pi[idx++] = f.encryptionNonce;
        pi[idx++] = ctx.arbiterPublicKey[0];
        pi[idx++] = ctx.arbiterPublicKey[1];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[0];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[1];
        pi[idx++] = ctx.recipient;
        return (pi, f.proof, f.root);
    }

    /// @dev Assembles the public inputs of a `forcedTransfer` proof. A
    ///   seizure names no owner nullifiers, so its enabled flags come from
    ///   `proof` rather than from the call.
    /// @param outputs The output commitments, padded to the output slots.
    /// @param proof The `forcedTransfer` proof bytes.
    /// @param ctx The public inputs the token injects.
    /// @return pi The public inputs, in the circuit's order.
    /// @return proofStruct The Groth16 proof points.
    /// @return clawbackNullifiers The clawback nullifiers of the seized
    ///   notes, zero for a disabled slot.
    /// @return root The commitment tree root the proof seizes against.
    function forcedTransferPublicInputs(
        uint256[] memory outputs,
        bytes memory proof,
        PublicContext memory ctx
    )
        public
        pure
        returns (
            uint256[] memory pi,
            Commonlib.Proof memory proofStruct,
            uint256[] memory clawbackNullifiers,
            uint256 root
        )
    {
        ProofFields memory f = _decodeForcedTransfer(proof);
        _requireArity(outputs.length, SLOTS);

        pi = new uint256[](PI_LEN_FORCED_TRANSFER);
        uint256 idx = _fillCiphertexts(pi, 0, f);
        idx = _fill(pi, idx, f.clawbackNullifiers);
        idx = _fill(pi, idx, outputs);
        pi[idx++] = f.root;
        pi[idx++] = ctx.identitiesRoot;
        pi[idx++] = ctx.complianceRoot;
        idx = _fill(pi, idx, f.enabled);
        pi[idx++] = ctx.seizureAuthorityPublicKey[0];
        pi[idx++] = ctx.seizureAuthorityPublicKey[1];
        pi[idx++] = f.encryptionNonce;
        pi[idx++] = ctx.arbiterPublicKey[0];
        pi[idx++] = ctx.arbiterPublicKey[1];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[0];
        pi[idx++] = ctx.clawbackAuthorityPublicKey[1];
        return (pi, f.proof, f.clawbackNullifiers, f.root);
    }

    /// @dev Emits {Events.UTXOTransferFreezeClawback} with the ciphertexts
    ///   that `proof` publishes.
    /// @param inputs The owner nullifiers of the spent notes.
    /// @param outputs The new note commitments.
    /// @param proof The `transfer` proof bytes.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param clawbackKeyId The ID of the clawback authority key the proof
    ///   sealed to.
    /// @param data Opaque data the submitter passed through.
    function emitTransfer(
        uint256[] memory inputs,
        uint256[] memory outputs,
        bytes memory proof,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        bytes memory data
    ) public {
        ProofFields memory f = _decodeTransfer(proof);
        emit Events.UTXOTransferFreezeClawback(
            inputs,
            outputs,
            f.clawbackNullifiers,
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.receiverCiphertext,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            arbiterKeyId,
            clawbackKeyId,
            msg.sender,
            data
        );
    }

    /// @dev Emits {Events.UTXODepositFreezeClawback} with the ciphertexts
    ///   that `proof` publishes.
    /// @param outputs The new note commitments.
    /// @param proof The `deposit` proof bytes.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param clawbackKeyId The ID of the clawback authority key the proof
    ///   sealed to.
    /// @param data Opaque data the submitter passed through.
    function emitDeposit(
        uint256[] memory outputs,
        bytes memory proof,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        bytes memory data
    ) public {
        ProofFields memory f = _decodeDeposit(proof);
        emit Events.UTXODepositFreezeClawback(
            outputs,
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.receiverCiphertext,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            arbiterKeyId,
            clawbackKeyId,
            msg.sender,
            data
        );
    }

    /// @dev Emits {Events.UTXOWithdrawFreezeClawback} with the ciphertexts
    ///   that `proof` publishes.
    /// @param inputs The owner nullifiers of the spent notes.
    /// @param output The change note commitment.
    /// @param proof The `withdraw` proof bytes.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param clawbackKeyId The ID of the clawback authority key the proof
    ///   sealed to.
    /// @param data Opaque data the submitter passed through.
    function emitWithdraw(
        uint256[] memory inputs,
        uint256 output,
        bytes memory proof,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        bytes memory data
    ) public {
        ProofFields memory f = _decodeWithdraw(proof);
        emit Events.UTXOWithdrawFreezeClawback(
            inputs,
            output,
            f.clawbackNullifiers,
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            arbiterKeyId,
            clawbackKeyId,
            msg.sender,
            data
        );
    }

    /// @dev Emits {Events.UTXOForcedTransferFreezeClawback} with the
    ///   ciphertexts that `proof` publishes.
    /// @param outputs The new note commitments.
    /// @param proof The `forcedTransfer` proof bytes.
    /// @param arbiterKeyId The ID of the arbiter key the proof sealed to.
    /// @param seizureClawbackKeyId The ID of the clawback authority key that
    ///   authorized the seizure.
    /// @param outputClawbackKeyId The ID of the clawback authority key the
    ///   proof sealed to.
    /// @param data Opaque data the submitter passed through.
    function emitForcedTransfer(
        uint256[] memory outputs,
        bytes memory proof,
        uint256 arbiterKeyId,
        uint256 seizureClawbackKeyId,
        uint256 outputClawbackKeyId,
        bytes memory data
    ) public {
        ProofFields memory f = _decodeForcedTransfer(proof);
        emit Events.UTXOForcedTransferFreezeClawback(
            f.clawbackNullifiers,
            outputs,
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.receiverCiphertext,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            arbiterKeyId,
            seizureClawbackKeyId,
            outputClawbackKeyId,
            msg.sender,
            data
        );
    }

    function _decodeTransfer(
        bytes memory proof
    ) private pure returns (ProofFields memory f) {
        (
            f.root,
            f.clawbackNullifiers,
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.receiverCiphertext,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            f.proof
        ) = abi.decode(
            proof,
            (
                uint256,
                uint256[],
                uint256,
                uint256[2],
                uint256[],
                uint256[],
                uint256[],
                Commonlib.Proof
            )
        );
        _requireArity(f.clawbackNullifiers.length, SLOTS);
        _requireCiphertextArity(f, RECEIVER_CIPHERTEXT_LEN);
    }

    function _decodeDeposit(
        bytes memory proof
    ) private pure returns (ProofFields memory f) {
        (
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.receiverCiphertext,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            f.proof
        ) = abi.decode(
            proof,
            (
                uint256,
                uint256[2],
                uint256[],
                uint256[],
                uint256[],
                Commonlib.Proof
            )
        );
        _requireCiphertextArity(f, RECEIVER_CIPHERTEXT_LEN);
    }

    function _decodeWithdraw(
        bytes memory proof
    ) private pure returns (ProofFields memory f) {
        (
            f.root,
            f.clawbackNullifiers,
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            f.proof
        ) = abi.decode(
            proof,
            (
                uint256,
                uint256[],
                uint256,
                uint256[2],
                uint256[],
                uint256[],
                Commonlib.Proof
            )
        );
        _requireArity(f.clawbackNullifiers.length, SLOTS);
        _requireCiphertextArity(f, 0);
    }

    function _decodeForcedTransfer(
        bytes memory proof
    ) private pure returns (ProofFields memory f) {
        (
            f.clawbackNullifiers,
            f.root,
            f.enabled,
            f.encryptionNonce,
            f.ecdhPublicKey,
            f.receiverCiphertext,
            f.arbiterCiphertext,
            f.clawbackCiphertext,
            f.proof
        ) = abi.decode(
            proof,
            (
                uint256[],
                uint256,
                uint256[],
                uint256,
                uint256[2],
                uint256[],
                uint256[],
                uint256[],
                Commonlib.Proof
            )
        );
        _requireArity(f.clawbackNullifiers.length, SLOTS);
        _requireArity(f.enabled.length, SLOTS);
        _requireCiphertextArity(f, RECEIVER_CIPHERTEXT_LEN);
    }

    function _requireCiphertextArity(
        ProofFields memory f,
        uint256 receiverLen
    ) private pure {
        _requireArity(f.receiverCiphertext.length, receiverLen);
        _requireArity(f.arbiterCiphertext.length, AUTHORITY_CIPHERTEXT_LEN);
        _requireArity(f.clawbackCiphertext.length, AUTHORITY_CIPHERTEXT_LEN);
    }

    function _requireArity(uint256 actual, uint256 expected) private pure {
        if (actual != expected) {
            revert Events.InvalidProofFieldArity(expected, actual);
        }
    }

    /// @dev Writes the ephemeral public key and the receiver, arbiter and
    ///   clawback authority ciphertexts into `pi` from `start`, and returns
    ///   the next index.
    function _fillCiphertexts(
        uint256[] memory pi,
        uint256 start,
        ProofFields memory f
    ) private pure returns (uint256 idx) {
        pi[start] = f.ecdhPublicKey[0];
        pi[start + 1] = f.ecdhPublicKey[1];
        idx = _fill(pi, start + 2, f.receiverCiphertext);
        idx = _fill(pi, idx, f.arbiterCiphertext);
        idx = _fill(pi, idx, f.clawbackCiphertext);
    }

    function _fill(
        uint256[] memory pi,
        uint256 idx,
        uint256[] memory values
    ) private pure returns (uint256) {
        for (uint256 i = 0; i < values.length; ++i) {
            pi[idx++] = values[i];
        }
        return idx;
    }

    /// @dev Writes one flag per input slot: 0 for a zero nullifier, which
    ///   marks a disabled slot, and 1 otherwise.
    function _fillEnabledFlags(
        uint256[] memory pi,
        uint256 idx,
        uint256[] memory nullifiers
    ) private pure returns (uint256) {
        for (uint256 i = 0; i < nullifiers.length; ++i) {
            pi[idx++] = nullifiers[i] == 0 ? 0 : 1;
        }
        return idx;
    }
}
