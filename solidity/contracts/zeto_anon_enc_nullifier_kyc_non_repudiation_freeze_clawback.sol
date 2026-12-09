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

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ArbiterRegistry} from "./lib/arbiter_registry.sol";
import {Commonlib} from "./lib/common/common.sol";
import {ComplianceRootRegistry} from "./lib/compliance_root_registry.sol";
import {IKycNonRepudiationFreezeClawbackEvents} from "./lib/interfaces/IKycNonRepudiationFreezeClawbackEvents.sol";
import {IZetoInitializable} from "./lib/interfaces/IZetoInitializable.sol";
import {IZetoLockableCapability} from "./lib/interfaces/IZetoLockableCapability.sol";
import {KycNonRepudiationFreezeClawbackCodec as Codec} from "./lib/kyc_non_repudiation_freeze_clawback_codec.sol";
import {Registry} from "./lib/registry.sol";
import {ZetoCommon} from "./lib/zeto_common.sol";
import {ZetoFungible, ZetoFungibleStorage} from "./lib/zeto_fungible.sol";
import {ZetoFungibleClawbackNullifier} from "./lib/zeto_fungible_clawback_nullifier.sol";
import {ZetoFungibleNullifier} from "./lib/zeto_fungible_nullifier.sol";
import {ZetoFungiblePausable} from "./lib/zeto_fungible_pausable.sol";
import {Zeto_AnonNullifier} from "./zeto_anon_nullifier.sol";

/// @title A Zeto fungible token with KYC, non-repudiation, freeze and clawback
/// @notice Decimals: this token uses **4** decimals, inherited from
///         {ZetoCommon.decimals}.
/// @dev Every proof checks that its parties are in the {Registry} identities
///   tree and hold the expected status in the {ComplianceRootRegistry}
///   compliance tree, and seals a copy of the transaction secrets to both the
///   {ArbiterRegistry} arbiter and the clawback authority. Every spend records
///   a clawback nullifier through {ZetoFungibleClawbackNullifier}, which also
///   lets the owner seize notes with {forcedTransfer}. While the owner has
///   the token paused through {ZetoFungiblePausable}, `transfer`, `deposit`,
///   and `withdraw` revert, but {forcedTransfer} and the owner's
///   configuration calls stay open.
///
///   The linked {KycNonRepudiationFreezeClawbackCodec} library decodes every
///   `proof`, assembles the public inputs from it and from the keys and roots
///   this contract injects, and emits each operation's event. The token has no
///   locked-transfer circuit, so both lock hooks revert.
contract Zeto_AnonEncNullifierKycNonRepudiationFreezeClawback is
    Zeto_AnonNullifier,
    Registry,
    ComplianceRootRegistry,
    ArbiterRegistry,
    ZetoFungibleClawbackNullifier,
    ZetoFungiblePausable,
    IKycNonRepudiationFreezeClawbackEvents
{
    /// @dev Thrown by `deposit` when the backing ERC-20 credits this contract
    ///   with less than the amount the proof and the new notes are built on.
    /// @param expected The amount the proof binds.
    /// @param credited The amount the ERC-20 balance grew by.
    error InsufficientDepositCredited(uint256 expected, uint256 credited);

    /// @dev `verifiers` has no forced-transfer verifier. The owner registers
    ///   it with {setForcedTransferVerifier}.
    function initialize(
        string calldata name,
        string calldata symbol,
        address initialOwner,
        IZetoInitializable.VerifiersInfo calldata verifiers
    ) public override initializer {
        __ZetoAnonNullifier_init(name, symbol, initialOwner, verifiers);
        __Registry_init();
        __ComplianceRootRegistry_init();
        __ZetoFungiblePausable_init();
    }

    function transfer(
        uint256[] calldata inputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    )
        public
        override(
            ZetoFungible,
            ZetoFungibleClawbackNullifier,
            ZetoFungiblePausable
        )
    {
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
    )
        public
        override(
            ZetoFungible,
            ZetoFungibleClawbackNullifier,
            ZetoFungiblePausable
        )
    {
        super.withdraw(amount, inputs, output, proof, data);
    }

    function constructPublicInputs(
        uint256[] memory nullifiers,
        uint256[] memory outputs,
        bytes memory proof,
        bool
    )
        internal
        view
        override(Zeto_AnonNullifier, ZetoCommon)
        returns (uint256[] memory pi, Commonlib.Proof memory proofStruct)
    {
        uint256 root;
        (pi, proofStruct, root) = Codec.transferPublicInputs(
            nullifiers,
            outputs,
            proof,
            _publicContext(0)
        );
        validateRoot(root);
    }

    function constructPublicInputsForDeposit(
        uint256 amount,
        uint256[] memory outputs,
        bytes memory proof
    ) public view override returns (uint256[] memory, Commonlib.Proof memory) {
        return
            Codec.depositPublicInputs(amount, outputs, proof, _publicContext(0));
    }

    /// @dev Binds `msg.sender`, the account {withdraw} pays, as the proof's
    ///   recipient, so a copied withdrawal cannot pay anyone else.
    function constructPublicInputsForWithdraw(
        uint256 amount,
        uint256[] memory nullifiers,
        uint256 output,
        bytes memory proof
    )
        internal
        view
        override(ZetoFungible, ZetoFungibleNullifier)
        returns (uint256[] memory pi, Commonlib.Proof memory proofStruct)
    {
        uint256 root;
        (pi, proofStruct, root) = Codec.withdrawPublicInputs(
            amount,
            nullifiers,
            output,
            proof,
            _publicContext(uint160(msg.sender))
        );
        validateRoot(root);
    }

    /// @dev A note is backed one-for-one by the ERC-20 this contract holds,
    ///   but SafeERC20 reports only that a transfer succeeded, not how much
    ///   arrived. Measures the credited amount so that a fee-on-transfer asset
    ///   cannot mint notes the pool cannot redeem.
    function _collectDeposit(uint256 amount) internal override {
        IERC20 erc20 = ZetoFungibleStorage.layout().erc20Token;
        uint256 balanceBefore = erc20.balanceOf(address(this));
        super._collectDeposit(amount);
        uint256 credited = erc20.balanceOf(address(this)) - balanceBefore;
        if (credited < amount) {
            revert InsufficientDepositCredited(amount, credited);
        }
    }

    function emitTransferEvent(
        uint256[] memory inputs,
        uint256[] memory outputs,
        bytes memory proof,
        bytes memory data
    ) internal override {
        (uint256 arbiterKeyId, uint256 clawbackKeyId) = _keyIds();
        Codec.emitTransfer(
            inputs,
            outputs,
            proof,
            arbiterKeyId,
            clawbackKeyId,
            data
        );
    }

    function emitDepositEvent(
        uint256,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) internal override {
        (uint256 arbiterKeyId, uint256 clawbackKeyId) = _keyIds();
        Codec.emitDeposit(outputs, proof, arbiterKeyId, clawbackKeyId, data);
    }

    function emitWithdrawEvent(
        uint256 amount,
        uint256[] calldata inputs,
        uint256 output,
        bytes calldata proof,
        bytes calldata data
    ) internal override {
        super.emitWithdrawEvent(amount, inputs, output, proof, data);
        (uint256 arbiterKeyId, uint256 clawbackKeyId) = _keyIds();
        Codec.emitWithdraw(
            inputs,
            output,
            proof,
            arbiterKeyId,
            clawbackKeyId,
            data
        );
    }

    function _doLockTransition(
        IZetoLockableCapability.ZetoCreateLockArgs calldata args
    )
        internal
        override(
            ZetoFungible,
            ZetoFungibleClawbackNullifier,
            ZetoFungiblePausable
        )
    {
        super._doLockTransition(args);
    }

    function _transferLocked(
        bytes32 lockId,
        uint256[] calldata lockedInputs,
        uint256[] calldata lockedOutputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    )
        internal
        override(
            ZetoFungible,
            ZetoFungibleClawbackNullifier,
            ZetoFungiblePausable
        )
    {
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
    ) internal pure override returns (uint256[] memory) {
        return Codec.spendClawbackNullifiers(proof);
    }

    function _clawbackNullifiersOfWithdraw(
        bytes calldata proof
    ) internal pure override returns (uint256[] memory) {
        return Codec.spendClawbackNullifiers(proof);
    }

    /// @dev The seized notes bind `seizureKey`, and the new notes bind the
    ///   current key. The two differ when the clawback authority has rotated
    ///   since the seized notes were created.
    function _constructForcedTransferPublicInputs(
        uint256[2] memory seizureKey,
        uint256[] memory outputs,
        bytes calldata proof
    )
        internal
        view
        override
        returns (
            uint256[] memory,
            Commonlib.Proof memory,
            uint256[] memory,
            uint256
        )
    {
        Codec.PublicContext memory ctx = _publicContext(0);
        ctx.seizureAuthorityPublicKey = seizureKey;
        return Codec.forcedTransferPublicInputs(outputs, proof, ctx);
    }

    function _emitForcedTransferEvent(
        uint256 seizureKeyId,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) internal override {
        (uint256 arbiterKeyId, uint256 clawbackKeyId) = _keyIds();
        Codec.emitForcedTransfer(
            outputs,
            proof,
            arbiterKeyId,
            seizureKeyId,
            clawbackKeyId,
            data
        );
    }

    /// @dev Returns the public inputs this contract injects into every proof.
    ///   Reverts with `ArbiterNotSet` or `ClawbackAuthorityNotSet` until both
    ///   authority keys are set.
    function _publicContext(
        uint256 recipient
    ) private view returns (Codec.PublicContext memory ctx) {
        (, ctx.arbiterPublicKey) = _requireArbiterSet();
        (, ctx.clawbackAuthorityPublicKey) = _requireClawbackAuthoritySet();
        ctx.identitiesRoot = getIdentitiesRoot();
        ctx.complianceRoot = getComplianceRoot();
        ctx.recipient = recipient;
    }

    function _keyIds()
        private
        view
        returns (uint256 arbiterKeyId, uint256 clawbackKeyId)
    {
        arbiterKeyId = getArbiterKeyId();
        (clawbackKeyId, ) = _requireClawbackAuthoritySet();
    }
}
