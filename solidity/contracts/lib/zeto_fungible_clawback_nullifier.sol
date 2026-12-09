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

import {AuthorityKeys} from "./authority_keys.sol";
import {Commonlib} from "./common/common.sol";
import {IZetoClawback} from "./interfaces/IZetoClawback.sol";
import {IZetoLockableCapability} from "./interfaces/IZetoLockableCapability.sol";
import {IZetoNullifierStorageView} from "./interfaces/IZetoNullifierStorageView.sol";
import {IGroth16Verifier} from "./interfaces/IZetoVerifier.sol";
import {ZetoCommonStorage} from "./zeto_common.sol";
import {ZetoFungibleNullifier} from "./zeto_fungible_nullifier.sol";

/// @title A feature implementation of clawback nullifier tracking for nullifier-based fungible Zeto tokens
/// @dev Records the clawback nullifier of every note that {transfer} and
///   {withdraw} spend, so that a note the owner has spent can no longer be
///   seized, and one already seized can no longer be spent.
///
///   Both overrides record the clawback nullifiers and then call `super`, so
///   a revert anywhere later in the call, including a failed proof, rolls
///   the records back. Nothing about a transaction outlives it in storage.
///   The derived token decodes the clawback nullifiers from the same proof
///   bytes it builds the public inputs from, through
///   {_clawbackNullifiersOfTransfer} and {_clawbackNullifiersOfWithdraw}.
///
///   {forcedTransfer} spends notes under their clawback nullifiers alone,
///   through the same record. The derived token builds its public inputs
///   with {_constructForcedTransferPublicInputs} and emits its event with
///   {_emitForcedTransferEvent}.
abstract contract ZetoFungibleClawbackNullifier is
    ZetoFungibleNullifier,
    IZetoClawback
{
    using AuthorityKeys for AuthorityKeys.Set;

    function addClawbackAuthority(uint256[2] memory newKey) public onlyOwner {
        uint256 keyId = _clawbackAuthorities().add(newKey);
        emit ClawbackAuthorityUpdated(newKey, keyId);
    }

    function getCurrentClawbackAuthority()
        public
        view
        returns (uint256[2] memory key)
    {
        (, key) = _clawbackAuthorities().current();
    }

    function getCurrentClawbackKeyId() public view returns (uint256 keyId) {
        (keyId, ) = _clawbackAuthorities().current();
    }

    function getClawbackAuthority(
        uint256 keyId
    ) public view returns (uint256[2] memory) {
        return _clawbackAuthorities().get(keyId);
    }

    function getClawbackAuthorityKeyId(
        uint256[2] memory key
    ) public view returns (uint256) {
        return _clawbackAuthorities().idOf(key);
    }

    function clawbackAuthorityCount() public view returns (uint256) {
        return _clawbackAuthorities().keys.length;
    }

    function retireClawbackAuthority(uint256 keyId) external onlyOwner {
        _clawbackAuthorities().retire(keyId);
        emit ClawbackAuthorityKeyRetired(keyId);
    }

    function rotateAndRetireClawbackAuthority(
        uint256[2] calldata newKey
    ) external onlyOwner {
        uint256 keyId = _clawbackAuthorities().rotateAndRetire(newKey);
        emit ClawbackAuthorityUpdated(newKey, keyId);
        emit ClawbackAuthorityKeyRetired(keyId - 1);
    }

    function isClawbackAuthorityRetired(
        uint256 keyId
    ) public view returns (bool) {
        return _clawbackAuthorities().retired[keyId];
    }

    function isClawbackAuthorityActive(
        uint256 keyId
    ) external view returns (bool) {
        return
            keyId != 0 &&
            keyId <= clawbackAuthorityCount() &&
            !isClawbackAuthorityRetired(keyId);
    }

    function setForcedTransferVerifier(
        IGroth16Verifier verifier
    ) external onlyOwner {
        if (address(verifier) == address(0)) {
            revert ZeroVerifierAddress();
        }
        ZetoFungibleClawbackNullifierStorage.Layout
            storage $ = ZetoFungibleClawbackNullifierStorage.layout();
        if (address($.forcedTransferVerifier) != address(0)) {
            revert ForcedTransferVerifierAlreadySet();
        }
        $.forcedTransferVerifier = verifier;
        emit ForcedTransferVerifierSet(address(verifier));
    }

    function getForcedTransferVerifier()
        external
        view
        returns (IGroth16Verifier)
    {
        return
            ZetoFungibleClawbackNullifierStorage.layout().forcedTransferVerifier;
    }

    function forcedTransfer(
        uint256 clawbackKeyId,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) external onlyOwner {
        ZetoFungibleClawbackNullifierStorage.Layout
            storage $ = ZetoFungibleClawbackNullifierStorage.layout();
        IGroth16Verifier verifier = $.forcedTransferVerifier;
        if (address(verifier) == address(0)) {
            revert ForcedTransferVerifierNotSet();
        }
        _requireClawbackAuthoritySet();
        uint256[2] memory seizureKey = $.clawbackAuthorities.get(
            clawbackKeyId
        );
        if (isClawbackAuthorityRetired(clawbackKeyId)) {
            revert ClawbackAuthorityRetired(clawbackKeyId);
        }

        validateOutputs(outputs);
        (, uint256[] memory paddedOutputs) = checkAndPadCommitments(
            new uint256[](0),
            outputs
        );
        (
            uint256[] memory publicInputs,
            Commonlib.Proof memory proofStruct,
            uint256[] memory clawbackNullifiers,
            uint256 root
        ) = _constructForcedTransferPublicInputs(
                seizureKey,
                paddedOutputs,
                proof
            );
        validateRoot(root);
        _spendClawbackNullifiers(clawbackNullifiers);
        if (
            !verifier.verify(
                proofStruct.pA,
                proofStruct.pB,
                proofStruct.pC,
                publicInputs
            )
        ) {
            revert InvalidProof();
        }
        processOutputs(paddedOutputs);

        _emitForcedTransferEvent(clawbackKeyId, outputs, proof, data);
    }

    function clawbackNullifierSpent(uint256 n) public view returns (bool) {
        return ZetoFungibleClawbackNullifierStorage.layout().spent[n];
    }

    function ownerNullifierSpent(uint256 n) public view returns (bool) {
        return
            IZetoNullifierStorageView(
                address(ZetoCommonStorage.layout().utxoStorage)
            ).nullifierSpent(n);
    }

    function isSpent(
        uint256 ownerN,
        uint256 clawbackN
    ) external view returns (bool) {
        return ownerNullifierSpent(ownerN) || clawbackNullifierSpent(clawbackN);
    }

    function transfer(
        uint256[] calldata inputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) public virtual override {
        _spendClawbackNullifiers(_clawbackNullifiersOfTransfer(proof));
        super.transfer(inputs, outputs, proof, data);
    }

    /// @dev Carries no `nonReentrant` of its own: `super.withdraw` holds the
    ///   guard, and a second one here would revert every call. A reentrant
    ///   call replaying the proof reverts on its clawback nullifiers before
    ///   reaching that guard.
    function withdraw(
        uint256 amount,
        uint256[] calldata inputs,
        uint256 output,
        bytes calldata proof,
        bytes calldata data
    ) public virtual override {
        _spendClawbackNullifiers(_clawbackNullifiersOfWithdraw(proof));
        super.withdraw(amount, inputs, output, proof, data);
    }

    function _doLockTransition(
        IZetoLockableCapability.ZetoCreateLockArgs calldata
    ) internal virtual override {
        revert LockingNotSupported();
    }

    function _transferLocked(
        bytes32,
        uint256[] calldata,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata,
        bytes calldata
    ) internal virtual override {
        revert LockingNotSupported();
    }

    /// @dev Records each non-zero clawback nullifier in `nullifiers`. Zero
    ///   marks a disabled input slot and is skipped. Reverts with
    ///   {ClawbackNullifierAlreadySpent} for a nullifier already recorded,
    ///   which includes one that appears earlier in `nullifiers`.
    function _spendClawbackNullifiers(uint256[] memory nullifiers) internal {
        mapping(uint256 => bool)
            storage spent = ZetoFungibleClawbackNullifierStorage
                .layout()
                .spent;
        for (uint256 i = 0; i < nullifiers.length; ++i) {
            uint256 n = nullifiers[i];
            if (n == 0) {
                continue;
            }
            if (spent[n]) {
                revert ClawbackNullifierAlreadySpent(n);
            }
            spent[n] = true;
        }
    }

    /// @dev Returns the current clawback authority key and its ID for a proof
    ///   path to inject. Reverts with {ClawbackAuthorityNotSet} when no key is
    ///   set.
    function _requireClawbackAuthoritySet()
        internal
        view
        returns (uint256 keyId, uint256[2] memory key)
    {
        (keyId, key) = _clawbackAuthorities().current();
        if (keyId == 0) {
            revert ClawbackAuthorityNotSet();
        }
    }

    function _clawbackAuthorities()
        private
        view
        returns (AuthorityKeys.Set storage)
    {
        return
            ZetoFungibleClawbackNullifierStorage.layout().clawbackAuthorities;
    }

    /// @dev Returns the clawback nullifiers a {transfer} proof publishes, one
    ///   per input slot.
    function _clawbackNullifiersOfTransfer(
        bytes calldata proof
    ) internal view virtual returns (uint256[] memory);

    /// @dev Returns the clawback nullifiers a {withdraw} proof publishes, one
    ///   per input slot.
    function _clawbackNullifiersOfWithdraw(
        bytes calldata proof
    ) internal view virtual returns (uint256[] memory);

    /// @dev Returns the public inputs and proof points of a {forcedTransfer}
    ///   proof, the clawback nullifiers it publishes, one per input slot, and
    ///   the commitment tree root it proves the seized notes against.
    ///   `seizureKey` is the registered key that the call's `clawbackKeyId`
    ///   names, which the seized notes must bind. `outputs` is padded to the
    ///   circuit's output count.
    function _constructForcedTransferPublicInputs(
        uint256[2] memory seizureKey,
        uint256[] memory outputs,
        bytes calldata proof
    )
        internal
        view
        virtual
        returns (
            uint256[] memory publicInputs,
            Commonlib.Proof memory proofStruct,
            uint256[] memory clawbackNullifiers,
            uint256 root
        );

    /// @dev Emits the event for a completed {forcedTransfer} that
    ///   the key under `seizureKeyId` authorized.
    function _emitForcedTransferEvent(
        uint256 seizureKeyId,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) internal virtual;
}

/// @dev ERC-7201 (`erc7201:zeto.storage.ZetoFungibleClawbackNullifier`).
library ZetoFungibleClawbackNullifierStorage {
    struct Layout {
        AuthorityKeys.Set clawbackAuthorities;
        mapping(uint256 nullifier => bool) spent;
        IGroth16Verifier forcedTransferVerifier;
    }

    // keccak256(abi.encode(uint256(keccak256("zeto.storage.ZetoFungibleClawbackNullifier")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_LOCATION =
        0xad504001f272cdc46716f7ab746e04450023cb41ca2d7c6620a3635a1bb58e00;

    function layout() internal pure returns (Layout storage $) {
        assembly {
            $.slot := STORAGE_LOCATION
        }
    }
}
