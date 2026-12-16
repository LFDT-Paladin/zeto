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

import {Commonlib} from "../lib/common/common.sol";
import {IZetoInitializable} from "../lib/interfaces/IZetoInitializable.sol";
import {IZetoLockableCapability} from "../lib/interfaces/IZetoLockableCapability.sol";
import {ZetoCommon} from "../lib/zeto_common.sol";
import {ZetoFungible} from "../lib/zeto_fungible.sol";
import {ZetoFungibleClawbackNullifier} from "../lib/zeto_fungible_clawback_nullifier.sol";
import {Zeto_AnonNullifier} from "../zeto_anon_nullifier.sol";

/// @title ZetoFungibleClawbackNullifierHarness
/// @notice Composes {ZetoFungibleClawbackNullifier} onto {Zeto_AnonNullifier}
///   for unit tests. Its transfer proofs are the {Zeto_AnonNullifier}
///   encoding `(root, proof)` followed by the clawback nullifiers as a
///   `uint256[]`, and so are its forced-transfer proofs, whose circuit it
///   models as taking exactly two outputs.
contract ZetoFungibleClawbackNullifierHarness is
    Zeto_AnonNullifier,
    ZetoFungibleClawbackNullifier
{
    /// @dev Thrown by {forcedTransfer} when the outputs do not reach the
    ///   circuit padded to its two slots.
    error UnpaddedOutputs(uint256 length);

    function initialize(
        string calldata name,
        string calldata symbol,
        address initialOwner,
        IZetoInitializable.VerifiersInfo calldata verifiers
    ) public override initializer {
        __ZetoAnonNullifier_init(name, symbol, initialOwner, verifiers);
    }

    function transfer(
        uint256[] calldata inputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) public override(ZetoFungible, ZetoFungibleClawbackNullifier) {
        super.transfer(inputs, outputs, proof, data);
    }

    function withdraw(
        uint256 amount,
        uint256[] calldata inputs,
        uint256 output,
        bytes calldata proof,
        bytes calldata data
    ) public override(ZetoFungible, ZetoFungibleClawbackNullifier) {
        super.withdraw(amount, inputs, output, proof, data);
    }

    function requireClawbackAuthoritySet()
        external
        view
        returns (uint256, uint256[2] memory)
    {
        return _requireClawbackAuthoritySet();
    }

    /// @notice Calls the locked-transfer hook, which `spendLock` reaches only
    ///   for an active lock.
    function transferLocked(
        uint256[] calldata commitments,
        bytes calldata proof
    ) external {
        _transferLocked(0, commitments, commitments, commitments, proof, proof);
    }

    function constructPublicInputs(
        uint256[] memory inputs,
        uint256[] memory outputs,
        bytes memory proof,
        bool inputsLocked
    )
        internal
        override(Zeto_AnonNullifier, ZetoCommon)
        returns (uint256[] memory, Commonlib.Proof memory)
    {
        return
            super.constructPublicInputs(inputs, outputs, proof, inputsLocked);
    }

    function _doLockTransition(
        IZetoLockableCapability.ZetoCreateLockArgs calldata args
    ) internal override(ZetoFungible, ZetoFungibleClawbackNullifier) {
        super._doLockTransition(args);
    }

    function _transferLocked(
        bytes32 lockId,
        uint256[] calldata lockedInputs,
        uint256[] calldata lockedOutputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) internal override(ZetoFungible, ZetoFungibleClawbackNullifier) {
        super._transferLocked(
            lockId,
            lockedInputs,
            lockedOutputs,
            outputs,
            proof,
            data
        );
    }

    function _clawbackNullifiersOfTransfer(
        bytes calldata proof
    ) internal pure override returns (uint256[] memory nullifiers) {
        (, , nullifiers) = abi.decode(
            proof,
            (uint256, Commonlib.Proof, uint256[])
        );
    }

    /// @dev A withdraw proof appends a second `uint256[]` to the transfer
    ///   encoding, and only that array holds its clawback nullifiers, so a
    ///   test can tell which hook {withdraw} calls.
    function _clawbackNullifiersOfWithdraw(
        bytes calldata proof
    ) internal pure override returns (uint256[] memory nullifiers) {
        (, , , nullifiers) = abi.decode(
            proof,
            (uint256, Commonlib.Proof, uint256[], uint256[])
        );
    }

    function _constructForcedTransferPublicInputs(
        uint256[2] memory,
        uint256[] memory outputs,
        bytes calldata proof
    )
        internal
        pure
        override
        returns (
            uint256[] memory publicInputs,
            Commonlib.Proof memory proofStruct,
            uint256[] memory clawbackNullifiers,
            uint256 root
        )
    {
        if (outputs.length != 2) {
            revert UnpaddedOutputs(outputs.length);
        }
        (root, proofStruct, clawbackNullifiers) = abi.decode(
            proof,
            (uint256, Commonlib.Proof, uint256[])
        );
        publicInputs = outputs;
    }

    function _emitForcedTransferEvent(
        uint256,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) internal override {
        emit UTXOTransfer(
            _clawbackNullifiersOfTransfer(proof),
            outputs,
            msg.sender,
            data
        );
    }
}
