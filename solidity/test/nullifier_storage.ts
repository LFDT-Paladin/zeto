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

import { ethers, ignition, network, upgrades } from "hardhat";
import { expect } from "chai";
import {
  NullifierStorageDeployerModule,
  ZetoLockableLibModule,
} from "../ignition/modules/lib/deps";
import { deployZeto } from "./lib/deploy";

// Nullifier tokens create their storage through the linked
// NullifierStorageDeployer library. The library runs in the token proxy's
// context through DELEGATECALL, so the storage must still record the proxy as
// its only authorized caller.
describe("NullifierStorage created through NullifierStorageDeployer", function () {
  // ZetoCommonStorage holds the storage address in its third field.
  const utxoStorageSlot =
    (BigInt(
      ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256"],
          [
            BigInt(
              ethers.keccak256(ethers.toUtf8Bytes("zeto.storage.ZetoCommon")),
            ) - 1n,
          ],
        ),
      ),
    ) &
      ~0xffn) +
    2n;

  async function storageOf(token: string) {
    const word = await ethers.provider.getStorage(token, utxoStorageSlot);
    return ethers.getContractAt(
      "NullifierStorage",
      ethers.getAddress(ethers.dataSlice(word, 12)),
    );
  }

  const tokenNames = ["Zeto_AnonNullifier", "Zeto_NfAnonNullifier"];

  for (const tokenName of tokenNames) {
    describe(tokenName, function () {
      let deployer: any;
      let zeto: any;
      let storage: any;

      before(async function () {
        if (network.name !== "hardhat") {
          this.timeout(120000);
        }
        ({ deployer, zeto } = await deployZeto(tokenName));
        storage = await storageOf(zeto.target);
      });

      it("records the token proxy, not the implementation or the library, as the storage owner", async function () {
        // Throws unless the token is an ERC-1967 proxy, so the equality below
        // also rules out the implementation and the library.
        await upgrades.erc1967.getImplementationAddress(zeto.target);
        expect(await storage.zeto()).to.equal(await zeto.getAddress());
      });

      it("rejects a direct mutation from the token owner's account", async function () {
        await expect(storage.connect(deployer).processOutputs([7n]))
          .to.be.revertedWithCustomError(storage, "StorageUnauthorized")
          .withArgs(await deployer.getAddress());
      });
    });
  }

  // Kept out of the deployZeto hook above: a token that does not link the
  // library fails that hook before this assertion can run.
  for (const tokenName of tokenNames) {
    it(`${tokenName} cannot be linked without NullifierStorageDeployer`, async function () {
      const { zetoLockableLib } = await ignition.deploy(ZetoLockableLibModule);
      const { nullifierStorageDeployer } = await ignition.deploy(
        NullifierStorageDeployerModule,
      );
      const ZetoLockableLib = zetoLockableLib.target as string;

      await expect(
        ethers.getContractFactory(tokenName, {
          libraries: { ZetoLockableLib },
        }),
      ).to.be.rejectedWith(/missing links[\s\S]*NullifierStorageDeployer/);
      await expect(
        ethers.getContractFactory(tokenName, {
          libraries: {
            ZetoLockableLib,
            NullifierStorageDeployer: nullifierStorageDeployer.target as string,
          },
        }),
      ).to.be.fulfilled;
    });
  }

  it("records an EIP-1167 clone from ZetoTokenFactoryUpgradeable as the storage owner", async function () {
    const [deployer] = await ethers.getSigners();
    const { zetoLockableLib } = await ignition.deploy(ZetoLockableLibModule);
    const { nullifierStorageDeployer } = await ignition.deploy(
      NullifierStorageDeployerModule,
    );
    const impl = await (
      await ethers.getContractFactory("Zeto_AnonNullifier", {
        libraries: {
          ZetoLockableLib: await zetoLockableLib.getAddress(),
          NullifierStorageDeployer: await nullifierStorageDeployer.getAddress(),
        },
      })
    ).deploy();
    await impl.waitForDeployment();
    const factory = await upgrades.deployProxy(
      await ethers.getContractFactory("ZetoTokenFactoryUpgradeable"),
      [],
      { kind: "uups", initializer: "initialize" },
    );
    await factory.waitForDeployment();

    // The factory checks only that the verifiers are set, and initialize only
    // stores them. This test verifies no proof, so one placeholder serves.
    const v = "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1";
    await (
      await factory.registerImplementation("Zeto_AnonNullifier", {
        implementation: await impl.getAddress(),
        verifiers: {
          verifier: v,
          depositVerifier: v,
          withdrawVerifier: v,
          lockVerifier: v,
          burnVerifier: v,
          batchVerifier: v,
          batchWithdrawVerifier: v,
          batchLockVerifier: v,
          batchBurnVerifier: v,
        },
      })
    ).wait();
    const clone = await factory.deployZetoFungibleToken.staticCall(
      "name",
      "symbol",
      "Zeto_AnonNullifier",
      deployer,
    );
    await (
      await factory.deployZetoFungibleToken(
        "name",
        "symbol",
        "Zeto_AnonNullifier",
        deployer,
      )
    ).wait();

    // EIP-1167 runtime code that delegates every call to the implementation.
    expect(await ethers.provider.getCode(clone)).to.equal(
      ethers.concat([
        "0x363d3d373d3d3d363d73",
        await impl.getAddress(),
        "0x5af43d82803e903d91602b57fd5bf3",
      ]),
    );
    expect(await (await storageOf(clone)).zeto()).to.equal(clone);
  });
});
