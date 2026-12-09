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
import { AbiCoder } from "ethers";
import { expect } from "chai";
import { genKeypair } from "maci-crypto";

const FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// (X_AT_Y_ZERO, 0) is on the curve: a * X_AT_Y_ZERO^2 == 1 modulo FIELD.
const X_AT_Y_ZERO =
  18930368022820495955728484915491405972470733850014661777449844430438130630919n;

function newKey(): [bigint, bigint] {
  const { pubKey } = genKeypair();
  return [pubKey[0], pubKey[1]];
}

describe("ArbiterRegistry", function () {
  let registry: any;
  let other: any;
  let key1: [bigint, bigint];
  let key2: [bigint, bigint];

  beforeEach(async function () {
    [, other] = await ethers.getSigners();
    const Harness = await ethers.getContractFactory("ArbiterRegistryHarness");
    registry = await Harness.deploy();
    await registry.waitForDeployment();
    [key1, key2] = [newKey(), newKey()];
  });

  async function expectCurrent(keyId: bigint, key: [bigint, bigint]) {
    expect(await registry.getArbiterKeyId()).to.equal(keyId);
    const stored = await registry.getArbiter();
    expect(stored[0]).to.equal(key[0]);
    expect(stored[1]).to.equal(key[1]);
  }

  it("reverts ArbiterNotSet until an arbiter is set", async function () {
    await expectCurrent(0n, [0n, 0n]);
    await expect(registry.requireArbiterSet()).to.be.revertedWithCustomError(
      registry,
      "ArbiterNotSet",
    );

    await registry.setArbiter(key1);
    const [keyId, key] = await registry.requireArbiterSet();
    expect(keyId).to.equal(1n);
    expect(key[0]).to.equal(key1[0]);
    expect(key[1]).to.equal(key1[1]);
  });

  it("sets the first arbiter under ID 1", async function () {
    await expect(registry.setArbiter(key1))
      .to.emit(registry, "ArbiterUpdated")
      .withArgs(key1, 1n);
    await expectCurrent(1n, key1);
  });

  it("rotates to a new key and keeps the previous one resolvable", async function () {
    await registry.setArbiter(key1);
    await expect(registry.setArbiter(key2))
      .to.emit(registry, "ArbiterUpdated")
      .withArgs(key2, 2n);
    await expectCurrent(2n, key2);

    const first = await registry.getArbiterKey(1n);
    expect(first[0]).to.equal(key1[0]);
    expect(first[1]).to.equal(key1[1]);
    const second = await registry.getArbiterKey(2n);
    expect(second[0]).to.equal(key2[0]);
    expect(second[1]).to.equal(key2[1]);
  });

  it("rejects rotating back to a key registered before", async function () {
    await registry.setArbiter(key1);
    await registry.setArbiter(key2);
    await expect(registry.setArbiter(key1))
      .to.be.revertedWithCustomError(registry, "AuthorityKeyAlreadyRegistered")
      .withArgs(1n);
    await expect(registry.setArbiter(key2))
      .to.be.revertedWithCustomError(registry, "AuthorityKeyAlreadyRegistered")
      .withArgs(2n);
    await expectCurrent(2n, key2);
  });

  it("rejects a history lookup for ID 0 or an unassigned ID", async function () {
    await registry.setArbiter(key1);
    await expect(registry.getArbiterKey(0n))
      .to.be.revertedWithCustomError(registry, "UnknownAuthorityKey")
      .withArgs(0n);
    await expect(registry.getArbiterKey(2n))
      .to.be.revertedWithCustomError(registry, "UnknownAuthorityKey")
      .withArgs(2n);
  });

  it("rejects setArbiter from a non-owner", async function () {
    await registry.setArbiter(key1);
    await expect(registry.connect(other).setArbiter(key2))
      .to.be.revertedWithCustomError(registry, "OwnableUnauthorizedAccount")
      .withArgs(other.address);
    await expectCurrent(1n, key1);
  });

  it("rejects every unusable key shape without registering it", async function () {
    const badKeys: Array<[string, [bigint, bigint]]> = [
      ["identity (0, 1)", [0n, 1n]],
      ["zero pair", [0n, 0n]],
      ["off-curve (1, 1)", [1n, 1n]],
      ["x at the field bound", [FIELD, 1n]],
      // On the curve modulo the field, so only the field bound rejects them.
      ["y at the field bound", [X_AT_Y_ZERO, FIELD]],
      ["x of a valid key lifted by the field", [key1[0] + FIELD, key1[1]]],
      ["y of a valid key lifted by the field", [key1[0], key1[1] + FIELD]],
    ];
    await registry.setArbiter(key1);
    for (const [label, key] of badKeys) {
      await expect(registry.setArbiter(key), label)
        .to.be.revertedWithCustomError(registry, "InvalidBabyJubKey")
        .withArgs(key[0], key[1]);
    }
    await expectCurrent(1n, key1);
  });

  it("stores the key set at the ERC-7201 slot of zeto.storage.ArbiterRegistry", async function () {
    const slot = ethers.toBeHex(
      BigInt(
        ethers.keccak256(
          AbiCoder.defaultAbiCoder().encode(
            ["uint256"],
            [
              BigInt(
                ethers.keccak256(
                  ethers.toUtf8Bytes("zeto.storage.ArbiterRegistry"),
                ),
              ) - 1n,
            ],
          ),
        ),
      ) & ~0xffn,
      32,
    );
    // The key array is the first field of the layout, so the namespace slot
    // holds its length, which is the current key ID.
    const keyCount = async () =>
      BigInt(await ethers.provider.getStorage(registry.target, slot));

    expect(await keyCount()).to.equal(0n);
    await registry.setArbiter(key1);
    await registry.setArbiter(key2);
    expect(await keyCount()).to.equal(2n);
  });
});
