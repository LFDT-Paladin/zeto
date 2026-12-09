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

import { ethers, upgrades } from "hardhat";
import { AbiCoder, Signer } from "ethers";
import { expect } from "chai";
import { loadCircuit } from "zeto-js";
import { Merkletree, InMemoryDB, str2Bytes } from "@iden3/js-merkletree";
import {
  User,
  UTXO,
  ZERO_UTXO,
  doMint,
  newNullifier,
  newUTXO,
  newUser,
} from "./lib/utils";
import {
  encodeToBytesForDeposit,
  encodeToBytesForWithdraw,
  loadProvingKeys,
  prepareDepositProof,
  prepareNullifierWithdrawProof,
} from "./utils";
import { prepareProof, encodeToBytes } from "./lib/anon_nullifier_helpers";
import {
  prepareProof as prepareLockedProof,
  encodeToBytes as encodeLockedProof,
} from "./lib/anon_zeto_helpers";
import { deployDependencies } from "../scripts/tokens/Zeto_AnonNullifier";
import { getLinkedContractFactory } from "../scripts/lib/common";

const HARNESS = "ZetoFungiblePausableHarness";

// The ERC-7201 slot of OpenZeppelin's openzeppelin.storage.Pausable, whose
// first field is the paused flag.
const PAUSABLE_SLOT =
  BigInt(
    ethers.keccak256(
      AbiCoder.defaultAbiCoder().encode(
        ["uint256"],
        [
          BigInt(
            ethers.keccak256(
              ethers.toUtf8Bytes("openzeppelin.storage.Pausable"),
            ),
          ) - 1n,
        ],
      ),
    ),
  ) & ~0xffn;

// The tests run in order against one token: each spends notes that an earlier
// test created, and the SMT tracks every note on chain.
describe("ZetoFungiblePausable", function () {
  let deployer: Signer;
  let Alice: User;
  let Bob: User;
  let zeto: any;
  let erc20: any;
  let smt: Merkletree;
  let circuit: any, provingKey: any;
  let lockedCircuit: any, lockedProvingKey: any;
  let libraries: any;
  let alice30: UTXO;
  let alice70: UTXO;

  before(async function () {
    const [d, a, b] = await ethers.getSigners();
    Alice = await newUser(a);
    Bob = await newUser(b);

    let args;
    ({ deployer, args, libraries } = await deployDependencies());
    zeto = await upgrades.deployProxy(
      await getLinkedContractFactory(HARNESS, libraries),
      args,
      {
        kind: "uups",
        initializer: "initialize",
        unsafeAllow: ["delegatecall", "external-library-linking"],
      } as any,
    );
    await zeto.waitForDeployment();

    erc20 = await (
      await ethers.getContractFactory("SampleERC20")
    ).deploy(await d.getAddress());
    await (await zeto.setERC20(erc20.target)).wait();
    await (await erc20.mint(Alice.ethAddress, 100)).wait();
    await (await erc20.connect(Alice.signer).approve(zeto.target, 100)).wait();

    smt = new Merkletree(new InMemoryDB(str2Bytes("")), true, 64);
    circuit = await loadCircuit("anon_nullifier_transfer");
    ({ provingKeyFile: provingKey } = loadProvingKeys(
      "anon_nullifier_transfer",
    ));
    lockedCircuit = await loadCircuit("anon");
    ({ provingKeyFile: lockedProvingKey } = loadProvingKeys("anon"));
  });

  // A pause test that fails before it unpauses would otherwise fail every
  // test after it.
  afterEach(async function () {
    if (await zeto.paused()) await (await zeto.unpause()).wait();
  });

  // Pauses, checks that `send` reverts EnforcedPause, unpauses, and returns
  // the same call sent again, which must then succeed.
  async function blockedUntilUnpaused(send: () => Promise<any>) {
    await (await zeto.pause()).wait();
    await expect(send()).to.be.revertedWithCustomError(zeto, "EnforcedPause");
    await (await zeto.unpause()).wait();
    return send();
  }

  async function merkleProofs(utxo: UTXO) {
    const root = await smt.root();
    const proofs = await Promise.all(
      [utxo.hash, 0n].map((h) => smt.generateCircomVerifierProof(h!, root)),
    );
    return {
      root: root.bigInt(),
      merkleProofs: proofs.map((p) => p.siblings.map((s) => s.bigInt())),
    };
  }

  it("pause and unpause are owner-only and revert when repeated", async function () {
    const read = async () =>
      BigInt(await ethers.provider.getStorage(zeto.target, PAUSABLE_SLOT));

    await expect(zeto.connect(Alice.signer).pause())
      .to.be.revertedWithCustomError(zeto, "OwnableUnauthorizedAccount")
      .withArgs(Alice.ethAddress);
    expect(await zeto.paused()).to.be.false;

    await expect(zeto.pause())
      .to.emit(zeto, "Paused")
      .withArgs(await deployer.getAddress());
    expect(await zeto.paused()).to.be.true;
    expect(await read()).to.equal(1n);
    await expect(zeto.pause()).to.be.revertedWithCustomError(
      zeto,
      "EnforcedPause",
    );

    await expect(zeto.connect(Alice.signer).unpause())
      .to.be.revertedWithCustomError(zeto, "OwnableUnauthorizedAccount")
      .withArgs(Alice.ethAddress);
    expect(await zeto.paused()).to.be.true;

    await expect(zeto.unpause())
      .to.emit(zeto, "Unpaused")
      .withArgs(await deployer.getAddress());
    expect(await zeto.paused()).to.be.false;
    expect(await read()).to.equal(0n);
    await expect(zeto.unpause()).to.be.revertedWithCustomError(
      zeto,
      "ExpectedPause",
    );
  });

  it("deposit reverts while paused, and the same deposit succeeds after unpause", async function () {
    alice30 = newUTXO(30, Alice);
    alice70 = newUTXO(70, Alice);
    const { outputCommitments, encodedProof } = await prepareDepositProof(
      Alice,
      [alice30, alice70],
    );

    await expect(
      blockedUntilUnpaused(() =>
        zeto
          .connect(Alice.signer)
          .deposit(
            100,
            outputCommitments,
            encodeToBytesForDeposit(encodedProof),
            "0x",
          ),
      ),
    ).to.changeTokenBalances(erc20, [Alice.signer, zeto], [-100, 100]);
    await smt.add(alice30.hash, alice30.hash);
    await smt.add(alice70.hash, alice70.hash);
  });

  it("transfer reverts while paused, and the same transfer succeeds after unpause", async function () {
    const nullifier = newNullifier(alice30, Alice);
    const toBob = newUTXO(25, Bob);
    const change = newUTXO(5, Alice);
    const { root, merkleProofs: mps } = await merkleProofs(alice30);
    const proof = await prepareProof(
      circuit,
      provingKey,
      Alice,
      [alice30, ZERO_UTXO],
      [nullifier, ZERO_UTXO],
      [toBob, change],
      root,
      mps,
      [Bob, Alice],
    );

    await expect(
      blockedUntilUnpaused(() =>
        zeto
          .connect(Alice.signer)
          .transfer(
            [nullifier.hash],
            [toBob.hash, change.hash],
            encodeToBytes(root, proof),
            "0x",
          ),
      ),
    )
      .to.emit(zeto, "UTXOTransfer")
      .withArgs(
        [nullifier.hash],
        [toBob.hash, change.hash],
        Alice.ethAddress,
        "0x",
      );
    await smt.add(toBob.hash, toBob.hash);
    await smt.add(change.hash, change.hash);
  });

  it("withdraw reverts while paused, and the same withdraw succeeds after unpause", async function () {
    const nullifier = newNullifier(alice70, Alice);
    const change = newUTXO(20, Alice);
    const { root, merkleProofs: mps } = await merkleProofs(alice70);
    const { nullifiers, outputCommitments, encodedProof } =
      await prepareNullifierWithdrawProof(
        Alice,
        [alice70, ZERO_UTXO],
        [nullifier, ZERO_UTXO],
        change,
        root,
        mps,
      );

    const tx = blockedUntilUnpaused(() =>
      zeto
        .connect(Alice.signer)
        .withdraw(
          50,
          nullifiers,
          outputCommitments[0],
          encodeToBytesForWithdraw(root, encodedProof),
          "0x",
        ),
    );
    await expect(tx)
      .to.emit(zeto, "UTXOWithdraw")
      .withArgs(50, nullifiers, change.hash, Alice.ethAddress, "0x");
    await expect(tx).to.changeTokenBalances(
      erc20,
      [Alice.signer, zeto],
      [50, -50],
    );
    await smt.add(change.hash, change.hash);
  });

  it("owner calls stay open while paused", async function () {
    await (await zeto.pause()).wait();

    const minted = newUTXO(10, Alice);
    await doMint(zeto, deployer, [minted]);
    await smt.add(minted.hash, minted.hash);
    expect(await zeto.getRoot()).to.equal((await smt.root()).bigInt());

    const impl = await (
      await getLinkedContractFactory(HARNESS, libraries)
    ).deploy();
    await (await zeto.upgradeToAndCall(impl.target, "0x")).wait();
    expect(
      await upgrades.erc1967.getImplementationAddress(zeto.target),
    ).to.equal(impl.target);
    expect(await zeto.paused()).to.be.true;
  });

  describe("locks", function () {
    const CREATE_ARGS =
      "tuple(bytes32 txId, uint256[] inputs, uint256[] outputs, uint256[] lockedOutputs, bytes proof)";
    const SPEND_ARGS =
      "tuple(bytes32 txId, uint256[] lockedOutputs, uint256[] outputs, bytes proof, bytes data)";
    let lockId: string;
    let locked: UTXO;

    it("createLock reverts while paused, and the same lock is created after unpause", async function () {
      const note = newUTXO(40, Alice);
      await doMint(zeto, deployer, [note]);
      await smt.add(note.hash, note.hash);

      const nullifier = newNullifier(note, Alice);
      locked = newUTXO(40, Alice);
      const { root, merkleProofs: mps } = await merkleProofs(note);
      const proof = await prepareProof(
        circuit,
        provingKey,
        Alice,
        [note, ZERO_UTXO],
        [nullifier, ZERO_UTXO],
        [locked, ZERO_UTXO],
        root,
        mps,
        [Alice, Alice],
      );
      const createArgs = AbiCoder.defaultAbiCoder().encode(
        [CREATE_ARGS],
        [
          {
            txId: ethers.hexlify(ethers.randomBytes(32)),
            inputs: [nullifier.hash],
            outputs: [],
            lockedOutputs: [locked.hash],
            proof: encodeToBytes(root, proof),
          },
        ],
      );
      lockId = await zeto.connect(Alice.signer).computeLockId(createArgs);

      await (
        await blockedUntilUnpaused(() =>
          zeto
            .connect(Alice.signer)
            .createLock(createArgs, ethers.ZeroHash, ethers.ZeroHash, "0x"),
        )
      ).wait();
      expect(await zeto.isLockActive(lockId)).to.be.true;
    });

    it("spendLock and cancelLock revert while paused, and the same spend succeeds after unpause", async function () {
      const toBob = newUTXO(15, Bob);
      const change = newUTXO(25, Alice);
      const proof = await prepareLockedProof(
        lockedCircuit,
        lockedProvingKey,
        Alice,
        [locked, ZERO_UTXO],
        [toBob, change],
        [Bob, Alice],
      );
      const settleArgs = AbiCoder.defaultAbiCoder().encode(
        [SPEND_ARGS],
        [
          {
            txId: ethers.hexlify(ethers.randomBytes(32)),
            lockedOutputs: [],
            outputs: [toBob.hash, change.hash],
            proof: encodeLockedProof(proof),
            data: "0x",
          },
        ],
      );
      const spend = () =>
        zeto.connect(Alice.signer).spendLock(lockId, settleArgs, "0x");

      await (await zeto.pause()).wait();
      await expect(
        zeto.connect(Alice.signer).cancelLock(lockId, settleArgs, "0x"),
      ).to.be.revertedWithCustomError(zeto, "EnforcedPause");
      await expect(spend()).to.be.revertedWithCustomError(
        zeto,
        "EnforcedPause",
      );
      expect(await zeto.isLockActive(lockId)).to.be.true;

      await (await zeto.unpause()).wait();
      await expect(spend())
        .to.emit(zeto, "LockSpent")
        .withArgs(lockId, Alice.ethAddress, "0x");
      expect(await zeto.isLockActive(lockId)).to.be.false;
    });
  });
});
