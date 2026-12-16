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

import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {IZetoLockableCapability} from "./interfaces/IZetoLockableCapability.sol";
import {ZetoFungible} from "./zeto_fungible.sol";

/// @title A feature implementation of a global pause for fungible Zeto tokens
/// @dev While the owner has the token paused, {transfer}, {deposit},
///   {withdraw}, and the two lock hooks revert with `EnforcedPause`. The lock
///   hooks cover `createLock`, `spendLock`, and `cancelLock`. Owner calls stay
///   open, so the owner can still act on the token while it is paused.
///   `updateLock` and `delegateLock` reach neither hook and stay open; they
///   move no value, and the `spendLock` or `cancelLock` that would is blocked.
abstract contract ZetoFungiblePausable is ZetoFungible, PausableUpgradeable {
    /// @dev Internal-only so it can only be called from a derived
    ///   contract's own `initializer`-guarded entrypoint.
    function __ZetoFungiblePausable_init() internal onlyInitializing {
        __Pausable_init();
    }

    /// @dev Emits {Paused}. Reverts with `EnforcedPause` when already paused.
    function pause() external onlyOwner {
        _pause();
    }

    /// @dev Emits {Unpaused}. Reverts with `ExpectedPause` when not paused.
    function unpause() external onlyOwner {
        _unpause();
    }

    function transfer(
        uint256[] calldata inputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) public virtual override whenNotPaused {
        super.transfer(inputs, outputs, proof, data);
    }

    /// @dev Carries no `nonReentrant` of its own: `super.deposit` holds the
    ///   guard, and a second one here would revert every call.
    function deposit(
        uint256 amount,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) public virtual override whenNotPaused {
        super.deposit(amount, outputs, proof, data);
    }

    /// @dev Carries no `nonReentrant` of its own: `super.withdraw` holds the
    ///   guard, and a second one here would revert every call.
    function withdraw(
        uint256 amount,
        uint256[] calldata inputs,
        uint256 output,
        bytes calldata proof,
        bytes calldata data
    ) public virtual override whenNotPaused {
        super.withdraw(amount, inputs, output, proof, data);
    }

    function _doLockTransition(
        IZetoLockableCapability.ZetoCreateLockArgs calldata args
    ) internal virtual override whenNotPaused {
        super._doLockTransition(args);
    }

    function _transferLocked(
        bytes32 lockId,
        uint256[] calldata lockedInputs,
        uint256[] calldata lockedOutputs,
        uint256[] calldata outputs,
        bytes calldata proof,
        bytes calldata data
    ) internal virtual override whenNotPaused {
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
