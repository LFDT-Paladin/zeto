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

import {IZetoStorage} from "../interfaces/IZetoStorage.sol";
import {NullifierStorage} from "./nullifier.sol";

/// @title NullifierStorageDeployer
/// @dev External library that holds the {NullifierStorage} creation code, so
///      nullifier tokens do not embed it in their own bytecode. Deploy once
///      per chain and link into every nullifier token implementation.
library NullifierStorageDeployer {
    /// @dev Creates a {NullifierStorage} instance. The token reaches this
    ///      function through `DELEGATECALL`, so the `CREATE` runs in the
    ///      token proxy's context and the storage records the proxy, not the
    ///      implementation or this library, as its owning Zeto contract.
    function deploy() external returns (IZetoStorage) {
        return new NullifierStorage();
    }
}
