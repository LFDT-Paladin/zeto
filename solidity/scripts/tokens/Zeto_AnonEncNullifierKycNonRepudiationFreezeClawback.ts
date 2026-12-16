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

import { ethers, ignition } from "hardhat";
import zetoModule from "../../ignition/modules/zeto_anon_enc_nullifier_kyc_non_repudiation_freeze_clawback";
import {
  withZetoLockableLib,
  withNullifierStorageDeployer,
  smtLibraries,
} from "../lib/zeto_libraries";

export async function deployDependencies() {
  const [deployer] = await ethers.getSigners();

  const {
    verifier,
    depositVerifier,
    withdrawVerifier,
    forcedTransferVerifier,
    codec,
    smtLib,
    poseidon2,
    poseidon3,
    nullifierStorageDeployer,
    zetoLockableLib,
  } = await ignition.deploy(zetoModule);
  return {
    deployer,
    args: [
      "Zeto Anon Enc Nullifier Kyc Non Repudiation Freeze Clawback",
      "ZAENKNRFC",
      await deployer.getAddress(),
      {
        verifier: verifier.target,
        depositVerifier: depositVerifier.target,
        withdrawVerifier: withdrawVerifier.target,
        // Non-batch variant — batch verifiers set to zero address
        batchVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    ],
    // Registered after deployment through setForcedTransferVerifier.
    forcedTransferVerifier: forcedTransferVerifier.target,
    libraries: {
      KycNonRepudiationFreezeClawbackCodec: codec.target,
      ...withZetoLockableLib(
        zetoLockableLib,
        withNullifierStorageDeployer(
          nullifierStorageDeployer,
          smtLibraries({ smtLib, poseidon2, poseidon3 }),
        ),
      ),
    },
  };
}
