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

import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";
import {
  SmtLibModule,
  NullifierStorageDeployerModule,
  ZetoLockableLibModule,
} from "./lib/deps";

const VerifierModule = buildModule(
  "Groth16Verifier_AnonEncNullifierKycNonRepudiationFreezeClawback",
  (m) => {
    const verifier = m.contract(
      "Groth16Verifier_AnonEncNullifierKycNonRepudiationFreezeClawback",
      [],
    );
    return { verifier };
  },
);

const DepositVerifierModule = buildModule(
  "Groth16Verifier_DepositKycNonRepudiationFreezeClawback",
  (m) => {
    const verifier = m.contract(
      "Groth16Verifier_DepositKycNonRepudiationFreezeClawback",
      [],
    );
    return { verifier };
  },
);

const WithdrawVerifierModule = buildModule(
  "Groth16Verifier_WithdrawNullifierKycNonRepudiationFreezeClawback",
  (m) => {
    const verifier = m.contract(
      "Groth16Verifier_WithdrawNullifierKycNonRepudiationFreezeClawback",
      [],
    );
    return { verifier };
  },
);

const ForcedTransferVerifierModule = buildModule(
  "Groth16Verifier_ForcedTransferNullifierKycNonRepudiationFreezeClawback",
  (m) => {
    const verifier = m.contract(
      "Groth16Verifier_ForcedTransferNullifierKycNonRepudiationFreezeClawback",
      [],
    );
    return { verifier };
  },
);

const CodecModule = buildModule("KycNonRepudiationFreezeClawbackCodec", (m) => {
  const codec = m.library("KycNonRepudiationFreezeClawbackCodec");
  return { codec };
});

// Non-batch only
export default buildModule(
  "Zeto_AnonEncNullifierKycNonRepudiationFreezeClawback",
  (m) => {
    const { smtLib, poseidon2, poseidon3 } = m.useModule(SmtLibModule);
    const { nullifierStorageDeployer } = m.useModule(
      NullifierStorageDeployerModule,
    );
    const { zetoLockableLib } = m.useModule(ZetoLockableLibModule);
    const { verifier } = m.useModule(VerifierModule);
    const { verifier: depositVerifier } = m.useModule(DepositVerifierModule);
    const { verifier: withdrawVerifier } = m.useModule(WithdrawVerifierModule);
    const { verifier: forcedTransferVerifier } = m.useModule(
      ForcedTransferVerifierModule,
    );
    const { codec } = m.useModule(CodecModule);
    return {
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
    };
  },
);
