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

import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";

export const SmtLibModule = buildModule("SmtLib", (m) => {
  // Poseidon over the BLS12-381 scalar field, for 2 and 3 inputs, from the
  // @iden3/contracts package (kaleido-io fork)
  const poseidon2 = m.library("PoseidonBLS12381T3");
  const poseidon3 = m.library("PoseidonBLS12381T4");
  const smtLib = m.contract("SmtLib", []);
  return { smtLib, poseidon2, poseidon3 };
});

export const ZetoLockableLibModule = buildModule("ZetoLockableLib", (m) => {
  const zetoLockableLib = m.library("ZetoLockableLib", []);
  return { zetoLockableLib };
});

export const DepositVerifierModule = buildModule(
  "Groth16Verifier_Deposit",
  (m) => {
    const verifier = m.contract("Groth16Verifier_Deposit", []);
    return { verifier };
  },
);

export const DepositKycVerifierModule = buildModule(
  "Groth16Verifier_DepositKyc",
  (m) => {
    const verifier = m.contract("Groth16Verifier_DepositKyc", []);
    return { verifier };
  },
);

export const WithdrawNullifierVerifierModule = buildModule(
  "Groth16Verifier_WithdrawNullifier",
  (m) => {
    const verifier = m.contract("Groth16Verifier_WithdrawNullifier", []);
    return { verifier };
  },
);
export const BatchWithdrawNullifierVerifierModule = buildModule(
  "Groth16Verifier_WithdrawNullifierBatch",
  (m) => {
    const verifier = m.contract("Groth16Verifier_WithdrawNullifierBatch", []);
    return { verifier };
  },
);

export const WithdrawVerifierModule = buildModule(
  "Groth16Verifier_Withdraw",
  (m) => {
    const verifier = m.contract("Groth16Verifier_Withdraw", []);
    return { verifier };
  },
);
export const BatchWithdrawVerifierModule = buildModule(
  "Groth16Verifier_WithdrawBatch",
  (m) => {
    const verifier = m.contract("Groth16Verifier_WithdrawBatch", []);
    return { verifier };
  },
);
