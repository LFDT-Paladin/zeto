// Copyright © 2024 Kaleido, Inc.
//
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

import { network } from "hardhat";
import zetoModule from "../../ignition/modules/zeto_nf_anon";
import { withZetoLockableLib } from "../lib/zeto_libraries";

const { ethers, ignition } = await network.getOrCreate();

export async function deployDependencies() {
  const [deployer] = await ethers.getSigners();

  const { verifier, zetoLockableLib } = await ignition.deploy(zetoModule);
  return {
    deployer,
    libraries: withZetoLockableLib(zetoLockableLib),
    args: [
      "Zeto NF Anon",
      "ZNFA",
      await deployer.getAddress(),
      {
        verifier: verifier.target,
        depositVerifier: "0x0000000000000000000000000000000000000000",
        withdrawVerifier: "0x0000000000000000000000000000000000000000",
        batchVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: verifier.target, // for this token, the lock verifier is the same as the regular verifier
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    ],
  };
}
