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

describe("AuthorityKeys", function () {
  let keys: any;
  let key1: [bigint, bigint];
  let key2: [bigint, bigint];
  let key3: [bigint, bigint];

  beforeEach(async function () {
    const Harness = await ethers.getContractFactory("AuthorityKeysHarness");
    keys = await Harness.deploy();
    await keys.waitForDeployment();
    [key1, key2, key3] = [newKey(), newKey(), newKey()];
  });

  async function expectCurrent(keyId: bigint, key: [bigint, bigint]) {
    const [id, stored] = await keys.current();
    expect(id).to.equal(keyId);
    expect(stored[0]).to.equal(key[0]);
    expect(stored[1]).to.equal(key[1]);
  }

  it("assigns 1-based IDs, makes the latest key current and keeps history", async function () {
    await expectCurrent(0n, [0n, 0n]);

    expect(await keys.add.staticCall(key1)).to.equal(1n);
    await keys.add(key1);
    await expectCurrent(1n, key1);

    expect(await keys.add.staticCall(key2)).to.equal(2n);
    await keys.add(key2);
    await expectCurrent(2n, key2);

    const first = await keys.get(1n);
    expect(first[0]).to.equal(key1[0]);
    expect(first[1]).to.equal(key1[1]);
    expect(await keys.idOf(key1)).to.equal(1n);
    expect(await keys.idOf(key2)).to.equal(2n);
    expect(await keys.idOf(key3)).to.equal(0n);
  });

  it("rejects key ID 0", async function () {
    await keys.add(key1);
    await expect(keys.get(0n))
      .to.be.revertedWithCustomError(keys, "UnknownAuthorityKey")
      .withArgs(0n);
    await expect(keys.retire(0n))
      .to.be.revertedWithCustomError(keys, "UnknownAuthorityKey")
      .withArgs(0n);
  });

  it("rejects an unknown key ID", async function () {
    await keys.add(key1);
    await keys.add(key2);
    await expect(keys.get(3n))
      .to.be.revertedWithCustomError(keys, "UnknownAuthorityKey")
      .withArgs(3n);
    await expect(keys.retire(3n))
      .to.be.revertedWithCustomError(keys, "UnknownAuthorityKey")
      .withArgs(3n);
  });

  it("rejects retiring the current key and retires a previous one", async function () {
    await keys.add(key1);
    await expect(keys.retire(1n))
      .to.be.revertedWithCustomError(keys, "CannotRetireCurrentAuthorityKey")
      .withArgs(1n);
    expect(await keys.isRetired(1n)).to.equal(false);

    // Once key 2 is current, the same call on key 1 succeeds.
    await keys.add(key2);
    await keys.retire(1n);
    expect(await keys.isRetired(1n)).to.equal(true);
    expect(await keys.isRetired(2n)).to.equal(false);
    await expectCurrent(2n, key2);

    // A retired key stays resolvable by ID and by value.
    const retired = await keys.get(1n);
    expect(retired[0]).to.equal(key1[0]);
    expect(retired[1]).to.equal(key1[1]);
    expect(await keys.idOf(key1)).to.equal(1n);
  });

  it("rejects re-adding a retired key", async function () {
    await keys.add(key1);
    await keys.add(key2);
    await keys.retire(1n);
    await expect(keys.add(key1))
      .to.be.revertedWithCustomError(keys, "AuthorityKeyAlreadyRegistered")
      .withArgs(1n);
    await expectCurrent(2n, key2);
  });

  it("rejects adding a registered key", async function () {
    await keys.add(key1);
    await keys.add(key2);
    await expect(keys.add(key1))
      .to.be.revertedWithCustomError(keys, "AuthorityKeyAlreadyRegistered")
      .withArgs(1n);
    await expect(keys.add(key2))
      .to.be.revertedWithCustomError(keys, "AuthorityKeyAlreadyRegistered")
      .withArgs(2n);
    await expectCurrent(2n, key2);
  });

  it("rejects retiring a key twice", async function () {
    await keys.add(key1);
    await keys.add(key2);
    await keys.retire(1n);
    await expect(keys.retire(1n))
      .to.be.revertedWithCustomError(keys, "AuthorityKeyAlreadyRetired")
      .withArgs(1n);
    expect(await keys.isRetired(1n)).to.equal(true);
  });

  it("rejects every unusable key shape without registering it", async function () {
    // Identity / x == 0 (the circuits constrain xIsZero === 0), off-curve, or
    // a coordinate at the field bound the verifiers reject.
    const badKeys: Array<[string, [bigint, bigint]]> = [
      ["identity (0, 1)", [0n, 1n]],
      ["x == 0", [0n, FIELD - 1n]],
      ["zero pair", [0n, 0n]],
      ["off-curve (1, 1)", [1n, 1n]],
      ["x at the field bound", [FIELD, 1n]],
      // On the curve modulo the field, so only the field bound rejects them.
      ["y at the field bound", [X_AT_Y_ZERO, FIELD]],
      ["x of a valid key lifted by the field", [key1[0] + FIELD, key1[1]]],
      ["y of a valid key lifted by the field", [key1[0], key1[1] + FIELD]],
    ];
    await keys.add(key1);
    for (const [label, key] of badKeys) {
      await expect(keys.add(key), label)
        .to.be.revertedWithCustomError(keys, "InvalidBabyJubKey")
        .withArgs(key[0], key[1]);
      await expect(keys.rotateAndRetire(key), label)
        .to.be.revertedWithCustomError(keys, "InvalidBabyJubKey")
        .withArgs(key[0], key[1]);
    }
    await expectCurrent(1n, key1);
    expect(await keys.isRetired(1n)).to.equal(false);
  });

  describe("rotateAndRetire", function () {
    it("reverts when no key is registered", async function () {
      await expect(keys.rotateAndRetire(key1)).to.be.revertedWithCustomError(
        keys,
        "NoCurrentAuthorityKey",
      );
      await expectCurrent(0n, [0n, 0n]);
      expect(await keys.idOf(key1)).to.equal(0n);
    });

    it("makes the new key current and retires the previous one at once", async function () {
      await keys.add(key1);
      expect(await keys.rotateAndRetire.staticCall(key2)).to.equal(2n);
      await keys.rotateAndRetire(key2);
      await expectCurrent(2n, key2);
      expect(await keys.isRetired(1n)).to.equal(true);
      expect(await keys.isRetired(2n)).to.equal(false);

      // Only the key that was current is retired.
      await keys.rotateAndRetire(key3);
      await expectCurrent(3n, key3);
      expect(await keys.isRetired(2n)).to.equal(true);
      expect(await keys.isRetired(3n)).to.equal(false);
    });

    it("rejects a registered key and leaves the current key active", async function () {
      await keys.add(key1);
      await keys.add(key2);
      await keys.retire(1n);
      await expect(keys.rotateAndRetire(key1))
        .to.be.revertedWithCustomError(keys, "AuthorityKeyAlreadyRegistered")
        .withArgs(1n);
      await expect(keys.rotateAndRetire(key2))
        .to.be.revertedWithCustomError(keys, "AuthorityKeyAlreadyRegistered")
        .withArgs(2n);
      await expectCurrent(2n, key2);
      expect(await keys.isRetired(2n)).to.equal(false);
    });
  });
});
