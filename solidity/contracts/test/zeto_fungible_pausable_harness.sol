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
import {ZetoFungibleNullifier} from "../lib/zeto_fungible_nullifier.sol";
import {ZetoFungiblePausable} from "../lib/zeto_fungible_pausable.sol";
import {Zeto_AnonNullifier} from "../zeto_anon_nullifier.sol";

/// @title ZetoFungiblePausableHarness
/// @notice Composes {ZetoFungiblePausable} onto {Zeto_AnonNullifier} for unit
///   tests, so they can drive the pause with the anon-nullifier circuits.
contract ZetoFungiblePausableHarness is
    Zeto_AnonNullifier,
    ZetoFungiblePausable
{
    function initialize(
        string calldata name,
        string calldata symbol,
        address initialOwner,
        IZetoInitializable.VerifiersInfo calldata verifiers
    ) public override initializer {
        __ZetoAnonNullifier_init(name, symbol, initialOwner, verifiers);
        __ZetoFungiblePausable_init();
    }

    function transfer(
        uint256[] calldata inputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) public override(ZetoFungible, ZetoFungiblePausable) {
        super.transfer(inputs, outputs, proof, data);
    }

    function deposit(
        uint256 amount,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) public override(ZetoFungible, ZetoFungiblePausable) {
        super.deposit(amount, outputs, proof, data);
    }

    function withdraw(
        uint256 amount,
        uint256[] calldata inputs,
        uint256 output,
        bytes calldata proof,
        bytes calldata data
    ) public override(ZetoFungible, ZetoFungiblePausable) {
        super.withdraw(amount, inputs, output, proof, data);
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

    function constructPublicInputsForWithdraw(
        uint256 amount,
        uint256[] memory nullifiers,
        uint256 output,
        bytes memory proof
    )
        internal
        override(ZetoFungible, ZetoFungibleNullifier)
        returns (uint256[] memory, Commonlib.Proof memory)
    {
        return
            super.constructPublicInputsForWithdraw(
                amount,
                nullifiers,
                output,
                proof
            );
    }

    function _doLockTransition(
        IZetoLockableCapability.ZetoCreateLockArgs calldata args
    ) internal override(ZetoFungible, ZetoFungiblePausable) {
        super._doLockTransition(args);
    }

    function _transferLocked(
        bytes32 lockId,
        uint256[] calldata lockedInputs,
        uint256[] calldata lockedOutputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) internal override(ZetoFungible, ZetoFungiblePausable) {
        super._transferLocked(
            lockId,
            lockedInputs,
            lockedOutputs,
            outputs,
            proof,
            data
        );
    }
}
