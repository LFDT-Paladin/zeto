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
import {IKycNonRepudiationFreezeClawbackEvents} from "../lib/interfaces/IKycNonRepudiationFreezeClawbackEvents.sol";
import {KycNonRepudiationFreezeClawbackCodec as Codec} from "../lib/kyc_non_repudiation_freeze_clawback_codec.sol";

/// @title KycNonRepudiationFreezeClawbackCodecHarness
/// @notice Exposes the linked {KycNonRepudiationFreezeClawbackCodec}, for unit
///   tests. Its emitters run through `DELEGATECALL`, so their events carry
///   this contract's address, as they carry a token's.
contract KycNonRepudiationFreezeClawbackCodecHarness is
    IKycNonRepudiationFreezeClawbackEvents
{
    function spendClawbackNullifiers(
        bytes calldata proof
    ) external pure returns (uint256[] memory) {
        return Codec.spendClawbackNullifiers(proof);
    }

    function transferPublicInputs(
        uint256[] calldata nullifiers,
        uint256[] calldata outputs,
        bytes calldata proof,
        Codec.PublicContext calldata ctx
    ) external pure returns (uint256[] memory, Commonlib.Proof memory, uint256) {
        return Codec.transferPublicInputs(nullifiers, outputs, proof, ctx);
    }

    function depositPublicInputs(
        uint256 amount,
        uint256[] calldata outputs,
        bytes calldata proof,
        Codec.PublicContext calldata ctx
    ) external pure returns (uint256[] memory, Commonlib.Proof memory) {
        return Codec.depositPublicInputs(amount, outputs, proof, ctx);
    }

    function withdrawPublicInputs(
        uint256 amount,
        uint256[] calldata nullifiers,
        uint256 output,
        bytes calldata proof,
        Codec.PublicContext calldata ctx
    ) external pure returns (uint256[] memory, Commonlib.Proof memory, uint256) {
        return
            Codec.withdrawPublicInputs(amount, nullifiers, output, proof, ctx);
    }

    function forcedTransferPublicInputs(
        uint256[] calldata outputs,
        bytes calldata proof,
        Codec.PublicContext calldata ctx
    )
        external
        pure
        returns (
            uint256[] memory,
            Commonlib.Proof memory,
            uint256[] memory,
            uint256
        )
    {
        return Codec.forcedTransferPublicInputs(outputs, proof, ctx);
    }

    function emitTransfer(
        uint256[] calldata inputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        bytes calldata data
    ) external {
        Codec.emitTransfer(
            inputs,
            outputs,
            proof,
            arbiterKeyId,
            clawbackKeyId,
            data
        );
    }

    function emitDeposit(
        uint256[] calldata outputs,
        bytes calldata proof,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        bytes calldata data
    ) external {
        Codec.emitDeposit(outputs, proof, arbiterKeyId, clawbackKeyId, data);
    }

    function emitWithdraw(
        uint256[] calldata inputs,
        uint256 output,
        bytes calldata proof,
        uint256 arbiterKeyId,
        uint256 clawbackKeyId,
        bytes calldata data
    ) external {
        Codec.emitWithdraw(
            inputs,
            output,
            proof,
            arbiterKeyId,
            clawbackKeyId,
            data
        );
    }

    function emitForcedTransfer(
        uint256[] calldata outputs,
        bytes calldata proof,
        uint256 arbiterKeyId,
        uint256 seizureClawbackKeyId,
        uint256 outputClawbackKeyId,
        bytes calldata data
    ) external {
        Codec.emitForcedTransfer(
            outputs,
            proof,
            arbiterKeyId,
            seizureClawbackKeyId,
            outputClawbackKeyId,
            data
        );
    }
}
