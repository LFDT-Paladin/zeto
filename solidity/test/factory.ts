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

import { ethers, network } from "hardhat";
import { Signer } from "ethers";
import { expect } from "chai";
import { getLinkedContractFactory } from "../scripts/lib/common";
import { withZetoLockableLib } from "../scripts/lib/zeto_libraries";
import { IZetoInitializable } from "../typechain-types";

describe("(factory) Zeto based fungible token with anonymity without encryption or nullifier", function () {
  let deployer: Signer;
  let nonOwner: Signer;

  before(async function () {
    if (network.name !== "hardhat") {
      // accommodate for longer block times on public networks
      this.timeout(120000);
    }
    [deployer, nonOwner] = await ethers.getSigners();
  });

  it("attempting to register an implementation as a non-owner should fail", async function () {
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      verifiers: {
        verifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        depositVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        withdrawVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchWithdrawVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        lockVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchLockVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        burnVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchBurnVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      },
    };
    await expect(
      factory.connect(nonOwner).registerImplementation("test", implInfo as any),
    ).rejectedWith(`reverted with custom error 'OwnableUnauthorizedAccount(`);
  });

  it("attempting to register an implementation without the required implementation value should fail", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0x0000000000000000000000000000000000000000",
      verifiers: {
        verifier: "0x0000000000000000000000000000000000000000",
        batchVerifier: "0x0000000000000000000000000000000000000000",
        depositVerifier: "0x0000000000000000000000000000000000000000",
        withdrawVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    };
    await expect(
      factory.connect(deployer).registerImplementation("test", implInfo as any),
    ).rejectedWith("Factory: implementation address is required");
  });

  it("attempting to register an implementation without the required verifier value should fail", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      verifiers: {
        verifier: "0x0000000000000000000000000000000000000000",
        batchVerifier: "0x0000000000000000000000000000000000000000",
        depositVerifier: "0x0000000000000000000000000000000000000000",
        withdrawVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    };
    await expect(
      factory.connect(deployer).registerImplementation("test", implInfo as any),
    ).rejectedWith("Factory: verifier address is required");
  });

  it("attempting to register an implementation with the required values should succeed", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      verifiers: {
        verifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchVerifier: "0x0000000000000000000000000000000000000000",
        depositVerifier: "0x0000000000000000000000000000000000000000",
        withdrawVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    };
    await expect(
      factory.connect(deployer).registerImplementation("test", implInfo as any),
    ).fulfilled;
  });

  it("attempting to deploy a fungible token but with a registered implementation that misses required batchVerifier should fail", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      verifiers: {
        verifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchVerifier: "0x0000000000000000000000000000000000000000",
        depositVerifier: "0x0000000000000000000000000000000000000000",
        withdrawVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    };
    const tx1 = await factory
      .connect(deployer)
      .registerImplementation("test", implInfo as any);
    await tx1.wait();

    await expect(
      factory
        .connect(deployer)
        .deployZetoFungibleToken(
          "name",
          "symbol",
          "test",
          await deployer.getAddress(),
        ),
    ).rejectedWith("Factory: depositVerifier address is required");
  });
  it("attempting to deploy a fungible token but with a registered implementation that misses required depositVerifier should fail", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      verifiers: {
        verifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        depositVerifier: "0x0000000000000000000000000000000000000000",
        withdrawVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    };
    const tx1 = await factory
      .connect(deployer)
      .registerImplementation("test", implInfo as any);
    await tx1.wait();

    await expect(
      factory
        .connect(deployer)
        .deployZetoFungibleToken(
          "name",
          "symbol",
          "test",
          await deployer.getAddress(),
        ),
    ).rejectedWith("Factory: depositVerifier address is required");
  });

  it("attempting to deploy a fungible token but with a registered implementation that misses required withdrawVerifier should fail", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      verifiers: {
        verifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        depositVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        withdrawVerifier: "0x0000000000000000000000000000000000000000",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    };
    const tx1 = await factory
      .connect(deployer)
      .registerImplementation("test", implInfo as any);
    await tx1.wait();

    await expect(
      factory
        .connect(deployer)
        .deployZetoFungibleToken(
          "name",
          "symbol",
          "test",
          await deployer.getAddress(),
        ),
    ).rejectedWith("Factory: withdrawVerifier address is required");
  });

  it("attempting to deploy a fungible token but with a registered implementation that misses required batchWithdrawVerifier should fail", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const implInfo = {
      implementation: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      verifiers: {
        verifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        depositVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        withdrawVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchWithdrawVerifier: "0x0000000000000000000000000000000000000000",
        lockVerifier: "0x0000000000000000000000000000000000000000",
        batchLockVerifier: "0x0000000000000000000000000000000000000000",
        burnVerifier: "0x0000000000000000000000000000000000000000",
        batchBurnVerifier: "0x0000000000000000000000000000000000000000",
      },
    };
    const tx1 = await factory
      .connect(deployer)
      .registerImplementation("test", implInfo as any);
    await tx1.wait();

    await expect(
      factory
        .connect(deployer)
        .deployZetoFungibleToken(
          "name",
          "symbol",
          "test",
          await deployer.getAddress(),
        ),
    ).rejectedWith("Factory: batchWithdrawVerifier address is required");
  });

  it("attempting to deploy a fungible token with a properly registered implementation should succeed", async function () {
    // we want to test the effectiveness of the factory contract
    // to create clones of the Zeto implementation contract
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    // deploy a real Zeto token so that the "implementation" contract can
    // pass the code length check in the ERC1967Proxy contract
    const ZetoLockableLib = await ethers.getContractFactory("ZetoLockableLib");
    const zetoLockableLib = await ZetoLockableLib.deploy();
    await zetoLockableLib.waitForDeployment();

    const Zeto = await getLinkedContractFactory(
      "Zeto_Anon",
      withZetoLockableLib(zetoLockableLib),
    );
    const zeto = await Zeto.deploy();
    await zeto.waitForDeployment();

    const implInfo = {
      implementation: zeto.target,
      verifiers: {
        verifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        depositVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        withdrawVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchWithdrawVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        lockVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchLockVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        burnVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
        batchBurnVerifier: "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1",
      },
    };
    const tx1 = await factory
      .connect(deployer)
      .registerImplementation("test", implInfo as any);
    await tx1.wait();

    await expect(
      factory
        .connect(deployer)
        .deployZetoFungibleToken(
          "name",
          "symbol",
          "test",
          await deployer.getAddress(),
        ),
    ).fulfilled;
  });
});

describe("(factory) Zeto based non-batch fungible token", function () {
  let deployer: Signer;
  let owner: string;

  const ZERO = "0x0000000000000000000000000000000000000000";
  const SET = "0xae92d5aD7583AD66E49A0c67BAd18F6ba52dDDc1";

  // A non-batch fungible token needs only the transfer, deposit, and withdraw
  // verifiers. Every other entry stays at zero, including the batch verifiers
  // that deployZetoFungibleToken requires.
  const nonBatchVerifiers = (overrides: Record<string, string> = {}) => ({
    verifier: SET,
    batchVerifier: ZERO,
    depositVerifier: SET,
    withdrawVerifier: SET,
    batchWithdrawVerifier: ZERO,
    lockVerifier: ZERO,
    batchLockVerifier: ZERO,
    burnVerifier: ZERO,
    batchBurnVerifier: ZERO,
    ...overrides,
  });

  before(async function () {
    if (network.name !== "hardhat") {
      this.timeout(120000);
    }
    let tokenOwner: Signer;
    [deployer, tokenOwner] = await ethers.getSigners();
    // An owner other than the caller fails the owner check when the
    // factory initializes the token with msg.sender, not initialOwner.
    owner = await tokenOwner.getAddress();
  });

  async function registerFactory(
    verifiers: IZetoInitializable.VerifiersInfoStruct,
    implementation: string = SET,
  ) {
    const Factory = await ethers.getContractFactory("ZetoTokenFactory");
    const factory = await Factory.deploy();
    await factory.waitForDeployment();

    const tx = await factory
      .connect(deployer)
      .registerImplementation("test", { implementation, verifiers });
    await tx.wait();
    return factory.connect(deployer);
  }

  it("attempting to deploy a non-batch fungible token without a registered implementation should fail", async function () {
    const factory = await registerFactory(nonBatchVerifiers());
    await expect(
      factory.deployZetoNonBatchFungibleToken(
        "name",
        "symbol",
        "unregistered",
        owner,
      ),
    ).rejectedWith("Factory: failed to find implementation");
  });

  it("attempting to deploy a non-batch fungible token that misses required depositVerifier should fail", async function () {
    const factory = await registerFactory(
      nonBatchVerifiers({ depositVerifier: ZERO }),
    );
    await expect(
      factory.deployZetoNonBatchFungibleToken("name", "symbol", "test", owner),
    ).rejectedWith("Factory: depositVerifier address is required");
  });

  it("attempting to deploy a non-batch fungible token that misses required withdrawVerifier should fail", async function () {
    const factory = await registerFactory(
      nonBatchVerifiers({ withdrawVerifier: ZERO }),
    );
    await expect(
      factory.deployZetoNonBatchFungibleToken("name", "symbol", "test", owner),
    ).rejectedWith("Factory: withdrawVerifier address is required");
  });

  it("attempting to deploy a non-batch fungible token without batch verifiers should succeed", async function () {
    const ZetoLockableLib = await ethers.getContractFactory("ZetoLockableLib");
    const zetoLockableLib = await ZetoLockableLib.deploy();
    await zetoLockableLib.waitForDeployment();

    const Zeto = await getLinkedContractFactory(
      "Zeto_Anon",
      withZetoLockableLib(zetoLockableLib),
    );
    const zeto = await Zeto.deploy();
    await zeto.waitForDeployment();

    // A withdraw verifier distinct from the deposit verifier shows that each
    // one reaches its own field.
    const WITHDRAW = "0x00000000000000000000000000000000000000d1";
    const factory = await registerFactory(
      nonBatchVerifiers({ withdrawVerifier: WITHDRAW }),
      zeto.target as string,
    );
    const token = await factory.deployZetoNonBatchFungibleToken.staticCall(
      "name",
      "symbol",
      "test",
      owner,
    );
    await expect(
      factory.deployZetoNonBatchFungibleToken("name", "symbol", "test", owner),
    )
      .to.emit(factory, "ZetoTokenDeployed")
      .withArgs(token);
    const deployed = await ethers.getContractAt("Zeto_Anon", token);
    expect(await deployed.owner()).to.equal(owner);
    expect(await deployed.name()).to.equal("name");
    expect(await deployed.symbol()).to.equal("symbol");

    // ZetoFungibleStorage holds the deposit and withdraw verifiers in its
    // first two slots.
    const slot =
      BigInt(
        ethers.keccak256(
          ethers.AbiCoder.defaultAbiCoder().encode(
            ["uint256"],
            [BigInt(ethers.id("zeto.storage.ZetoFungible")) - 1n],
          ),
        ),
      ) & ~0xffn;
    expect(await ethers.provider.getStorage(token, slot)).to.equal(
      ethers.zeroPadValue(SET, 32),
    );
    expect(await ethers.provider.getStorage(token, slot + 1n)).to.equal(
      ethers.zeroPadValue(WITHDRAW, 32),
    );
  });
});
