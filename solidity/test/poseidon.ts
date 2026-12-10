// Copyright © 2026 Kaleido, Inc.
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

import { ethers } from "hardhat";
import { expect } from "chai";
import { readFileSync } from "fs";
import path from "path";

const vectors = JSON.parse(
  readFileSync(path.join(__dirname, "../../zkp/js/test/data/primitives.json"), "utf8"),
);

// The libraries come from the @iden3/contracts package (kaleido-io fork), which
// has its own tests. This checks them as compiled with the settings of this
// project, against the vectors that the circom, JS and Go implementations use.
describe("Poseidon libraries", function () {
  for (const nInputs of [2, 3]) {
    it(`PoseidonBLS12381T${nInputs + 1} matches the shared test vectors`, async function () {
      const lib: any = await (
        await ethers.getContractFactory(`PoseidonBLS12381T${nInputs + 1}`)
      ).deploy();
      const cases = vectors.poseidon.filter((v: any) => v.inputs.length === nInputs);
      expect(cases.length).to.be.greaterThan(0);
      for (const c of cases) {
        expect(await lib.poseidon(c.inputs)).to.equal(BigInt(c.output));
      }
      const gas = await lib.poseidon.estimateGas(cases[0].inputs);
      const size = (await ethers.provider.getCode(await lib.getAddress())).length / 2 - 1;
      console.log(`      ${nInputs} inputs: ${gas} gas (full call), ${size} bytes deployed`);
    });
  }
});
