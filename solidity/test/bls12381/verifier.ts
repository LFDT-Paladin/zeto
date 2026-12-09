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

// eslint-disable-next-line @typescript-eslint/no-require-imports
const { encodeProof, Q } = require("../../../poc/bls12-381/scripts/encoding");

const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

const fixture = (name: string) =>
  JSON.parse(readFileSync(path.join(__dirname, "fixtures", name), "utf8"));

// Proofs in the fixtures were produced by the Go prover in poc/bls12-381/prover.
describe("PoC: Groth16 verifier over BLS12-381 (EIP-2537)", function () {
  for (const [circuit, contract] of [
    ["multiplier", "Groth16VerifierBLS12381_Multiplier"],
    ["poseidon_chain", "Groth16VerifierBLS12381_PoseidonChain"],
  ]) {
    describe(circuit, function () {
      let verifier: any;
      let proof: string;
      let pub: bigint[];

      before(async function () {
        verifier = await (await ethers.getContractFactory(contract)).deploy();
        proof = encodeProof(fixture(`${circuit}.proof.json`));
        pub = fixture(`${circuit}.public.json`).map(BigInt);
      });

      it("accepts a valid proof", async function () {
        expect(await verifier.verify(proof, pub)).to.equal(true);
        const gas = await verifier.verify.estimateGas(proof, pub);
        console.log(`      ${pub.length} public inputs: ${gas} gas`);
      });

      it("rejects a wrong public input", async function () {
        const bad = [...pub];
        bad[0] = bad[0] + 1n;
        expect(await verifier.verify(proof, bad)).to.equal(false);
      });

      it("rejects a public input aliased above the scalar field order", async function () {
        const bad = [...pub];
        bad[0] = bad[0] + R;
        expect(await verifier.verify(proof, bad)).to.equal(false);
      });

      it("rejects the wrong number of public inputs", async function () {
        expect(await verifier.verify(proof, pub.slice(1))).to.equal(false);
      });

      it("rejects a proof with swapped A and C", async function () {
        const h = proof.slice(2);
        const swapped = "0x" + h.slice(768) + h.slice(256, 768) + h.slice(0, 256);
        expect(await verifier.verify(swapped, pub)).to.equal(false);
      });

      it("rejects a proof point that is not on the curve", async function () {
        const h = proof.slice(2);
        const last = h.slice(-1) === "0" ? "1" : "0";
        expect(await verifier.verify("0x" + h.slice(0, -1) + last, pub)).to.equal(false);
      });

      it("rejects a coordinate that is not a canonical field element", async function () {
        // A.x + q still fits the 64-byte slot but is not reduced
        const h = proof.slice(2);
        const x = (BigInt("0x" + h.slice(0, 128)) + Q).toString(16).padStart(128, "0");
        expect(await verifier.verify("0x" + x + h.slice(128), pub)).to.equal(false);
      });

      it("rejects a truncated proof", async function () {
        expect(await verifier.verify(proof.slice(0, -2), pub)).to.equal(false);
      });
    });
  }

  it("BN254 baseline for the same multiplier circuit", async function () {
    const verifier: any = await (
      await ethers.getContractFactory("Groth16VerifierBN254_Multiplier")
    ).deploy();
    const p = fixture("multiplier_bn254.proof.json");
    const pub = fixture("multiplier_bn254.public.json");
    const args = [
      [p.pi_a[0], p.pi_a[1]],
      [
        [p.pi_b[0][1], p.pi_b[0][0]],
        [p.pi_b[1][1], p.pi_b[1][0]],
      ],
      [p.pi_c[0], p.pi_c[1]],
      pub,
    ];
    expect(await verifier.verifyProof(...args)).to.equal(true);
    const gas = await verifier.verifyProof.estimateGas(...args);
    console.log(`      ${pub.length} public inputs: ${gas} gas`);
  });
});
