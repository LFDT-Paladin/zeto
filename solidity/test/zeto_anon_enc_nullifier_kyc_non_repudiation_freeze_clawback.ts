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

// Prerequisites — generate circuit artifacts before running:
//
//   cd zkp/circuits && npm i
//   export CIRCUITS_ROOT=<path> PROVING_KEYS_ROOT=<path> PTAU_DOWNLOAD_PATH=<path>
//   npm run gen -- -c anon_enc_nullifier_kyc_non_repudiation_freeze_clawback
//   npm run gen -- -c deposit_kyc_non_repudiation_freeze_clawback
//   npm run gen -- -c withdraw_nullifier_kyc_non_repudiation_freeze_clawback
//   npm run gen -- -c forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback
//
// Then run:  CIRCUITS_ROOT=<path> PROVING_KEYS_ROOT=<path> npx hardhat test test/zeto_anon_enc_nullifier_kyc_non_repudiation_freeze_clawback.ts

import { artifacts, ethers, upgrades } from "hardhat";
import { Signer, BigNumberish, AbiCoder } from "ethers";
import { expect } from "chai";
import {
  poseidonDecrypt,
  Poseidon,
  newClawbackUTXO as newClawbackNote,
  newEncryptionNonce,
  kycHash,
} from "zeto-js";
import {
  genKeypair,
  formatPrivKeyForBabyJub,
  genEcdhSharedKey,
  stringifyBigInts,
} from "maci-crypto";
import { Merkletree, InMemoryDB, str2Bytes } from "@iden3/js-merkletree";
import {
  UTXO,
  User,
  newUser,
  newClawbackUTXO,
  newNullifier,
  computeClawbackNullifier,
  ZERO_UTXO,
} from "./lib/utils";
import {
  ProveResult,
  complianceProof,
  generateProof,
  kycProof,
  proveDeposit,
  proveForcedTransfer,
  proveTransfer,
  proveWithdraw,
  utxoProof,
} from "./utils";
import { deployZeto } from "./lib/deploy";
import { deployFungible } from "../scripts/deploy_upgradeable";
import { getLinkedContractFactory } from "../scripts/lib/common";
import { deployDependencies } from "../scripts/tokens/Zeto_AnonEncNullifierKycNonRepudiationFreezeClawback";

// ── constants ──

const TOKEN = "Zeto_AnonEncNullifierKycNonRepudiationFreezeClawback";
// The ID the shared token's clawback authority key is registered under. The
// shared token never rotates it, so it is the only ID a seizure can name.
const CLAWBACK_KEY_ID = 1n;
// The ID the shared token's arbiter key is registered under. A throwaway key
// takes ID 1 first, so an event that swaps the two key IDs fails its check.
const ARBITER_KEY_ID = 2n;

const poseidonHash2 = Poseidon.poseidon2;
const poseidonHash3 = Poseidon.poseidon3;

const STATUS_ACTIVE = 1n;
const STATUS_FROZEN = 2n;
const SMT_HEIGHT_UTXO = 32;
const SMT_HEIGHT_IDENTITY = 20;
const SMT_HEIGHT_COMPLIANCE = 20;

// The domain tag the prototype circuits hashed into every clawback nullifier.
// The token must never record a nullifier under it.
const PROTOTYPE_DOMAIN_TAG =
  21455947405572920533869930548514094044543253524099188107381343679564123236615n;

const PROOF_TUPLE = "tuple(uint256[2] pA, uint256[2][2] pB, uint256[2] pC)";

// A structurally valid transfer proof blob whose every field is zero. Used
// where the call must be refused before the proof is ever looked at, so the
// contents do not matter but the encoding does.
const DUMMY_TRANSFER_PROOF = new AbiCoder().encode(
  [
    "uint256",
    "uint256[]",
    "uint256",
    "uint256[2]",
    "uint256[]",
    "uint256[]",
    "uint256[]",
    PROOF_TUPLE,
  ],
  [
    0,
    [0, 0],
    0,
    [0, 0],
    [0],
    [0],
    [0],
    {
      pA: [0, 0],
      pB: [
        [0, 0],
        [0, 0],
      ],
      pC: [0, 0],
    },
  ],
);

// ── SMT helpers ──

async function addComplianceLeaf(
  smt: Merkletree,
  pubKey: BigInt[],
  status: bigint,
) {
  await smt.add(
    poseidonHash2([pubKey[0], pubKey[1]]),
    poseidonHash3([pubKey[0], pubKey[1], status]),
  );
}

/** Track UTXO hashes in multiple local SMTs (mirrors on-chain insertions). */
async function trackUtxos(smts: Merkletree[], ...utxos: UTXO[]) {
  for (const u of utxos) {
    if (u.hash === 0n) continue;
    for (const smt of smts) await smt.add(u.hash, u.hash);
  }
}

// ── ABI encoders (must match abi.decode in KycNonRepudiationFreezeClawbackCodec._decode*) ──

function encodeTransferProof(
  root: BigNumberish,
  clawbackNulls: BigInt[],
  nonce: BigNumberish,
  ecdhPub: BigNumberish[],
  encRecv: BigNumberish[],
  encArb: BigNumberish[],
  encClawback: BigNumberish[],
  proof: object,
) {
  return new AbiCoder().encode(
    [
      "uint256",
      "uint256[]",
      "uint256",
      "uint256[2]",
      "uint256[]",
      "uint256[]",
      "uint256[]",
      PROOF_TUPLE,
    ],
    [root, clawbackNulls, nonce, ecdhPub, encRecv, encArb, encClawback, proof],
  );
}

function encodeDepositProof(
  nonce: BigNumberish,
  ecdhPub: BigNumberish[],
  encRecv: BigNumberish[],
  encArb: BigNumberish[],
  encClawback: BigNumberish[],
  proof: object,
) {
  return new AbiCoder().encode(
    [
      "uint256",
      "uint256[2]",
      "uint256[]",
      "uint256[]",
      "uint256[]",
      PROOF_TUPLE,
    ],
    [nonce, ecdhPub, encRecv, encArb, encClawback, proof],
  );
}

function encodeWithdrawProof(
  root: BigNumberish,
  clawbackNulls: BigInt[],
  nonce: BigNumberish,
  ecdhPub: BigNumberish[],
  encArb: BigNumberish[],
  encClawback: BigNumberish[],
  proof: object,
) {
  return new AbiCoder().encode(
    [
      "uint256",
      "uint256[]",
      "uint256",
      "uint256[2]",
      "uint256[]",
      "uint256[]",
      PROOF_TUPLE,
    ],
    [root, clawbackNulls, nonce, ecdhPub, encArb, encClawback, proof],
  );
}

function encodeForcedTransferProof(
  clawbackNulls: BigInt[],
  root: BigNumberish,
  enabled: number[],
  nonce: BigNumberish,
  ecdhPub: BigNumberish[],
  encRecv: BigNumberish[],
  encArb: BigNumberish[],
  encClawback: BigNumberish[],
  proof: object,
) {
  return new AbiCoder().encode(
    [
      "uint256[]",
      "uint256",
      "uint256[]",
      "uint256",
      "uint256[2]",
      "uint256[]",
      "uint256[]",
      "uint256[]",
      PROOF_TUPLE,
    ],
    [
      clawbackNulls,
      root,
      enabled,
      nonce,
      ecdhPub,
      encRecv,
      encArb,
      encClawback,
      proof,
    ],
  );
}

// ── helpers for decrypting from proof output signals ──

function toBigInts(arr: BigNumberish[]): BigInt[] {
  return arr.map((x) => BigInt(x));
}

function decryptAuthority(
  ciphertext: BigNumberish[],
  privKey: BigInt,
  ephPubKey: BigInt[],
  nonce: bigint,
) {
  const shared = genEcdhSharedKey(privKey, ephPubKey);
  return poseidonDecrypt(toBigInts(ciphertext), shared, nonce, 14);
}

function findEvent(zeto: any, result: any, name: string) {
  const events = result.logs
    .map((l: any) => zeto.interface.parseLog(l))
    .filter(Boolean);
  return events.find((e: any) => e!.name === name);
}

// ── test suite ──

describe("Zeto_AnonEncNullifierKycNonRepudiationFreezeClawback: KYC, compliance, non-repudiation, freeze and clawback", function () {
  let deployer: Signer;
  let Alice: User;
  let Bob: User;
  let Charlie: User;
  let Arbiter: User;
  let ClawbackAuthority: User;
  let erc20: any;
  let zeto: any;

  // Local mirrors of on-chain SMTs
  let smtAlice: Merkletree;
  let smtBob: Merkletree;
  let smtKyc: Merkletree;
  let smtCompAllActive: Merkletree;
  let smtCompAliceFrozen: Merkletree;
  let smtCompBobFrozen: Merkletree;
  let Stranger: User;

  before(async function () {
    this.timeout(600000);
    const [d, a, b, c, e, f] = await ethers.getSigners();
    deployer = d;
    Alice = await newUser(a);
    Bob = await newUser(b);
    Charlie = await newUser(c);
    Arbiter = await newUser(e);
    ClawbackAuthority = await newUser(f);

    ({ deployer, zeto, erc20 } = await deployZeto(TOKEN));

    // Register identities (KYC)
    for (const user of [Alice, Bob, Charlie]) {
      await (
        await zeto.connect(deployer).register(user.babyJubPublicKey, "0x")
      ).wait();
    }

    // Both authorities are configured here rather than by whichever block runs
    // first, so no later block depends on the order the file happens to be in.
    // The one case that needs them unset deploys its own token.
    await (
      await zeto
        .connect(deployer)
        .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey)
    ).wait();
    await (await zeto.connect(deployer).setArbiter(genKeypair().pubKey)).wait();
    await (
      await zeto.connect(deployer).setArbiter(Arbiter.babyJubPublicKey)
    ).wait();

    // Local KYC SMT mirror
    smtKyc = new Merkletree(
      new InMemoryDB(str2Bytes("kyc")),
      true,
      SMT_HEIGHT_IDENTITY,
    );
    for (const user of [Alice, Bob, Charlie]) {
      const h = kycHash(user.babyJubPublicKey);
      await smtKyc.add(h, h);
    }

    // Compliance: all ACTIVE
    smtCompAllActive = new Merkletree(
      new InMemoryDB(str2Bytes("comp-active")),
      true,
      SMT_HEIGHT_COMPLIANCE,
    );
    for (const user of [Alice, Bob, Charlie]) {
      await addComplianceLeaf(
        smtCompAllActive,
        user.babyJubPublicKey,
        STATUS_ACTIVE,
      );
    }
    // The proof paths need the all-active root on-chain, so it is set here
    // rather than by whichever block runs first.
    const activeRoot = (
      await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
    ).root;
    await (
      await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
    ).wait();

    // Compliance: Alice FROZEN, Bob+Charlie ACTIVE
    smtCompAliceFrozen = new Merkletree(
      new InMemoryDB(str2Bytes("comp-frozen")),
      true,
      SMT_HEIGHT_COMPLIANCE,
    );
    await addComplianceLeaf(
      smtCompAliceFrozen,
      Alice.babyJubPublicKey,
      STATUS_FROZEN,
    );
    await addComplianceLeaf(
      smtCompAliceFrozen,
      Bob.babyJubPublicKey,
      STATUS_ACTIVE,
    );
    await addComplianceLeaf(
      smtCompAliceFrozen,
      Charlie.babyJubPublicKey,
      STATUS_ACTIVE,
    );

    // Compliance: Bob FROZEN, Alice+Charlie ACTIVE
    smtCompBobFrozen = new Merkletree(
      new InMemoryDB(str2Bytes("comp-bob-frozen")),
      true,
      SMT_HEIGHT_COMPLIANCE,
    );
    await addComplianceLeaf(
      smtCompBobFrozen,
      Alice.babyJubPublicKey,
      STATUS_ACTIVE,
    );
    await addComplianceLeaf(
      smtCompBobFrozen,
      Bob.babyJubPublicKey,
      STATUS_FROZEN,
    );
    await addComplianceLeaf(
      smtCompBobFrozen,
      Charlie.babyJubPublicKey,
      STATUS_ACTIVE,
    );

    // Stranger: not KYC-registered, no compliance leaf
    Stranger = await newUser((await ethers.getSigners())[8]);

    // UTXO SMTs (per-user local mirrors)
    smtAlice = new Merkletree(
      new InMemoryDB(str2Bytes("alice")),
      true,
      SMT_HEIGHT_UTXO,
    );
    smtBob = new Merkletree(
      new InMemoryDB(str2Bytes("bob")),
      true,
      SMT_HEIGHT_UTXO,
    );
  });

  /**
   * A token whose forced-transfer verifier is not registered. The suite's
   * deployment helper registers it, so this deploys the proxy itself.
   */
  async function deployWithoutForcedTransferVerifier() {
    const {
      deployer: d,
      args,
      libraries,
      forcedTransferVerifier,
    } = await deployDependencies();
    const factory = await getLinkedContractFactory(TOKEN, libraries);
    // The implementation calls `_disableInitializers()` in its constructor,
    // so `initialize` only ever runs behind a proxy.
    const proxy = await upgrades.deployProxy(factory.connect(d), args, {
      kind: "uups",
      initializer: "initialize",
      unsafeAllow: ["delegatecall", "external-library-linking"],
    } as any);
    await proxy.waitForDeployment();
    const token: any = await ethers.getContractAt(
      TOKEN,
      await proxy.getAddress(),
    );
    return { d, token, forcedTransferVerifier };
  }

  // ── deployment and admin ──

  describe("deployment and admin", function () {
    // The shared token has both authorities set in the top-level before, so
    // the cases about establishing them run against a token of their own
    // rather than depending on this block running before the rest of the file.
    async function freshToken() {
      const { deployer: d, zeto: token } = await deployZeto(TOKEN);
      return { d, token };
    }

    /**
     * One call per proof path, each with a proof that the authority checks
     * run before. The transfer and withdraw proofs must decode as far as
     * their clawback nullifiers, which are recorded first.
     */
    function everyProofPath(token: any) {
      return [
        () =>
          token
            .connect(Alice.signer)
            .transfer([1], [1], DUMMY_TRANSFER_PROOF, "0x"),
        () => token.connect(Alice.signer).deposit(1, [1, 2], "0x", "0x"),
        () =>
          token
            .connect(Alice.signer)
            .withdraw(1, [1], 2, DUMMY_TRANSFER_PROOF, "0x"),
        () =>
          token
            .connect(deployer)
            .forcedTransfer(CLAWBACK_KEY_ID, [1], "0x", "0x"),
      ];
    }

    it("every proof path reverts with ArbiterNotSet until an arbiter is set", async function () {
      const { d, token } = await freshToken();
      await (
        await token
          .connect(d)
          .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey)
      ).wait();
      for (const call of everyProofPath(token)) {
        await expect(call()).to.be.revertedWithCustomError(
          token,
          "ArbiterNotSet",
        );
      }

      // With the arbiter set, the same call gets past the check and fails on
      // the placeholder proof instead.
      await (
        await token.connect(d).setArbiter(Arbiter.babyJubPublicKey)
      ).wait();
      await expect(everyProofPath(token)[0]())
        .to.be.revertedWithCustomError(token, "InvalidProofFieldArity")
        .withArgs(8, 1);
    });

    it("every proof path reverts with ClawbackAuthorityNotSet until a clawback authority is set", async function () {
      const { d, token } = await freshToken();
      await (
        await token.connect(d).setArbiter(Arbiter.babyJubPublicKey)
      ).wait();
      for (const call of everyProofPath(token)) {
        await expect(call()).to.be.revertedWithCustomError(
          token,
          "ClawbackAuthorityNotSet",
        );
      }

      await (
        await token
          .connect(d)
          .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey)
      ).wait();
      await expect(everyProofPath(token)[0]())
        .to.be.revertedWithCustomError(token, "InvalidProofFieldArity")
        .withArgs(8, 1);
    });

    it("forcedTransfer reverts with ForcedTransferVerifierNotSet until the verifier is registered", async function () {
      const { d, token, forcedTransferVerifier } =
        await deployWithoutForcedTransferVerifier();
      await (
        await token
          .connect(d)
          .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey)
      ).wait();
      await (
        await token.connect(d).setArbiter(Arbiter.babyJubPublicKey)
      ).wait();
      expect(await token.getForcedTransferVerifier()).to.equal(
        ethers.ZeroAddress,
      );
      await expect(
        token.connect(d).forcedTransfer(CLAWBACK_KEY_ID, [1], "0x", "0x"),
      ).to.be.revertedWithCustomError(token, "ForcedTransferVerifierNotSet");

      await expect(
        token.connect(d).setForcedTransferVerifier(forcedTransferVerifier),
      )
        .to.emit(token, "ForcedTransferVerifierSet")
        .withArgs(forcedTransferVerifier);
      expect(await token.getForcedTransferVerifier()).to.equal(
        forcedTransferVerifier,
      );
      // Past the verifier check, the call reaches the codec, which refuses
      // a proof with one clawback nullifier.
      const oneNullifier = encodeForcedTransferProof(
        [0n],
        0,
        [0, 0],
        0,
        [0, 0],
        [],
        [],
        [],
        {
          pA: [0, 0],
          pB: [
            [0, 0],
            [0, 0],
          ],
          pC: [0, 0],
        },
      );
      await expect(
        token
          .connect(d)
          .forcedTransfer(CLAWBACK_KEY_ID, [1], oneNullifier, "0x"),
      )
        .to.be.revertedWithCustomError(token, "InvalidProofFieldArity")
        .withArgs(2, 1);
      await expect(
        token.connect(d).setForcedTransferVerifier(forcedTransferVerifier),
      ).to.be.revertedWithCustomError(
        token,
        "ForcedTransferVerifierAlreadySet",
      );
    });

    it("addClawbackAuthority registers the first key under ID 1", async function () {
      const { d, token } = await freshToken();
      expect(await token.getCurrentClawbackKeyId()).to.equal(0);
      expect(await token.getCurrentClawbackAuthority()).to.deep.equal([0n, 0n]);
      await expect(
        token
          .connect(d)
          .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey),
      )
        .to.emit(token, "ClawbackAuthorityUpdated")
        .withArgs(ClawbackAuthority.babyJubPublicKey, CLAWBACK_KEY_ID);
      expect(await token.getCurrentClawbackKeyId()).to.equal(CLAWBACK_KEY_ID);
      expect(await token.getCurrentClawbackAuthority()).to.deep.equal(
        ClawbackAuthority.babyJubPublicKey,
      );
    });

    it("setArbiter rotates key and increments keyId", async function () {
      const { d, token } = await freshToken();
      await expect(token.connect(d).setArbiter(Arbiter.babyJubPublicKey))
        .to.emit(token, "ArbiterUpdated")
        .withArgs(Arbiter.babyJubPublicKey, 1);
      expect(await token.getArbiterKeyId()).to.equal(1);

      // Rotate — keyId increments, and the first key stays resolvable.
      const tmpArbiter = await newUser((await ethers.getSigners())[7]);
      await expect(token.connect(d).setArbiter(tmpArbiter.babyJubPublicKey))
        .to.emit(token, "ArbiterUpdated")
        .withArgs(tmpArbiter.babyJubPublicKey, 2);
      expect(await token.getArbiterKeyId()).to.equal(2);
      expect(await token.getArbiter()).to.deep.equal(
        tmpArbiter.babyJubPublicKey,
      );
      expect(await token.getArbiterKey(1)).to.deep.equal(
        Arbiter.babyJubPublicKey,
      );
    });

    it("setComplianceRoot updates root and emits event", async function () {
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await expect(zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x"))
        .to.emit(zeto, "ComplianceRootUpdated")
        .withArgs(activeRoot, frozenRoot, "0x");
      expect(await zeto.getComplianceRoot()).to.equal(frozenRoot);

      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });
  });

  // ── authority key validation ──

  describe("authority key validation", function () {
    // BabyJubJub is defined over the BN254 scalar field; the generated verifiers
    // reject any public signal at or above it.
    const FIELD =
      21888242871839275222246405745257275088548364400416034343698204186575808495617n;

    // Each pair is unusable as an authority key: identity / x == 0 (the circuits
    // constrain xIsZero === 0), off-curve, or a coordinate at the field bound.
    const BAD_KEYS: Array<[string, [bigint, bigint]]> = [
      ["identity (0, 1)", [0n, 1n]],
      ["x == 0", [0n, FIELD - 1n]],
      ["zero pair", [0n, 0n]],
      ["off-curve (1, 1)", [1n, 1n]],
      ["x at the field bound", [FIELD, 1n]],
      ["y at the field bound", [1n, FIELD]],
    ];

    it("addClawbackAuthority rejects an unusable key without taking an ID", async function () {
      // A fresh token, so the shared fixture's key is untouched.
      const { deployer: d, zeto: fresh } = await deployZeto(TOKEN);

      // A key off the curve would become current and leave every proof path
      // unusable until the next rotation.
      await expect(fresh.connect(d).addClawbackAuthority([0n, 1n]))
        .to.be.revertedWithCustomError(fresh, "InvalidBabyJubKey")
        .withArgs(0n, 1n);

      // The rejected key took no ID, so the real key still lands under the
      // first ID.
      await expect(
        fresh
          .connect(d)
          .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey),
      )
        .to.emit(fresh, "ClawbackAuthorityUpdated")
        .withArgs(ClawbackAuthority.babyJubPublicKey, CLAWBACK_KEY_ID);
    });

    it("addClawbackAuthority rejects every unusable key shape", async function () {
      const { deployer: d, zeto: fresh } = await deployZeto(TOKEN);
      for (const [label, key] of BAD_KEYS) {
        await expect(
          fresh.connect(d).addClawbackAuthority(key),
          label,
        ).to.be.revertedWithCustomError(fresh, "InvalidBabyJubKey");
      }
    });

    it("setArbiter rejects every unusable key shape and keeps the current key", async function () {
      const before = await zeto.getArbiter();
      const keyIdBefore = await zeto.getArbiterKeyId();
      for (const [label, key] of BAD_KEYS) {
        await expect(
          zeto.connect(deployer).setArbiter(key),
          label,
        ).to.be.revertedWithCustomError(zeto, "InvalidBabyJubKey");
      }
      // No partial write and no keyId churn from the rejected calls.
      const after = await zeto.getArbiter();
      expect(after[0]).to.equal(before[0]);
      expect(after[1]).to.equal(before[1]);
      expect(await zeto.getArbiterKeyId()).to.equal(keyIdBefore);
    });

    it("both setters still accept a real on-curve key", async function () {
      const { deployer: d, zeto: fresh } = await deployZeto(TOKEN);
      await expect(fresh.connect(d).setArbiter(Arbiter.babyJubPublicKey))
        .to.emit(fresh, "ArbiterUpdated")
        .withArgs(Arbiter.babyJubPublicKey, 1);
      await expect(
        fresh
          .connect(d)
          .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey),
      )
        .to.emit(fresh, "ClawbackAuthorityUpdated")
        .withArgs(ClawbackAuthority.babyJubPublicKey, CLAWBACK_KEY_ID);
    });
  });

  // ── upgrade and configuration surface ──

  describe("upgrade and configuration surface", function () {
    it("the compiled ABI has no codec or facet setter and carries all four operation events", async function () {
      const { abi } = await artifacts.readArtifact(TOKEN);
      const named = (type: string) =>
        abi.filter((e: any) => e.type === type).map((e: any) => e.name);

      expect(named("function")).to.not.include("setCodec");
      expect(named("function")).to.not.include("setTransferFacet");
      // Positive control: the same lookup does find the token's own setters.
      expect(named("function")).to.include.members([
        "setArbiter",
        "addClawbackAuthority",
        "setForcedTransferVerifier",
      ]);
      expect(named("event")).to.include.members([
        "UTXOTransferFreezeClawback",
        "UTXODepositFreezeClawback",
        "UTXOWithdrawFreezeClawback",
        "UTXOForcedTransferFreezeClawback",
      ]);
    });

    it("initialize reverts on the implementation and on a second call", async function () {
      // The token has no constructor of its own. The lock comes from the
      // `_disableInitializers()` it inherits, which stops a takeover of the
      // bare implementation.
      const { args, libraries } = await deployDependencies();
      const impl: any = await (
        await getLinkedContractFactory(TOKEN, libraries)
      ).deploy();
      await expect(impl.initialize(...args)).to.be.revertedWithCustomError(
        impl,
        "InvalidInitialization",
      );
      await expect(zeto.initialize(...args)).to.be.revertedWithCustomError(
        zeto,
        "InvalidInitialization",
      );
    });

    it("the configuration setters and the upgrade are owner-only", async function () {
      const { d, token, forcedTransferVerifier } =
        await deployWithoutForcedTransferVerifier();
      const stranger = Alice.signer;
      const strangerAddr = await stranger.getAddress();

      for (const call of [
        () =>
          token
            .connect(stranger)
            .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey),
        () => token.connect(stranger).setArbiter(Arbiter.babyJubPublicKey),
        () =>
          token
            .connect(stranger)
            .setForcedTransferVerifier(forcedTransferVerifier),
        () => token.connect(stranger).setComplianceRoot(1, "0x"),
        () => token.connect(stranger).upgradeToAndCall(strangerAddr, "0x"),
      ]) {
        await expect(call())
          .to.be.revertedWithCustomError(token, "OwnableUnauthorizedAccount")
          .withArgs(strangerAddr);
      }

      // The refused calls registered no key and left the one-shot verifier
      // slot free.
      expect(await token.clawbackAuthorityCount()).to.equal(0);
      await (
        await token
          .connect(d)
          .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey)
      ).wait();
      await (
        await token.connect(d).setForcedTransferVerifier(forcedTransferVerifier)
      ).wait();
    });
  });

  // ── deposit ──

  describe("deposit", function () {
    it("deposits ERC-20 into two UTXOs; both authorities decrypt the deposit event's ciphertext", async function () {
      this.timeout(600000);
      const utxo30 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      const utxo70 = newClawbackUTXO(70, Alice, ClawbackAuthority);

      await (await erc20.connect(deployer).mint(Alice.ethAddress, 100)).wait();
      await (
        await erc20.connect(Alice.signer).approve(zeto.target, 100)
      ).wait();

      const ephKp = genKeypair();
      const dp = await proveDeposit(
        [utxo30, utxo70],
        [Alice, Alice],
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      const result = await (
        await zeto
          .connect(Alice.signer)
          .deposit(
            100,
            dp.outputCommitments,
            encodeDepositProof(
              dp.encryptionNonce,
              dp.ecdhPublicKey,
              dp.encRecv!,
              dp.encArb!,
              dp.encClawback,
              dp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      expect(result!.status).to.equal(1);

      await trackUtxos([smtAlice, smtBob], utxo30, utxo70);

      // The ciphertext event follows the UTXOMint that {_mint} emits.
      const names = result!.logs
        .map((l: any) => zeto.interface.parseLog(l)?.name)
        .filter(Boolean);
      expect(names).to.deep.equal(["UTXOMint", "UTXODepositFreezeClawback"]);
      const ev = findEvent(zeto, result!, "UTXODepositFreezeClawback");
      expect(ev!.args.outputs).to.deep.equal(dp.outputCommitments);
      expect(ev!.args.arbiterKeyId).to.equal(ARBITER_KEY_ID);
      expect(ev!.args.clawbackKeyId).to.equal(CLAWBACK_KEY_ID);
      expect(ev!.args.submitter).to.equal(Alice.ethAddress);

      // Arbiter decrypts 14-element plaintext (input fields zeroed per deposit schema)
      const arbPlain = decryptAuthority(
        ev!.args.encryptedValuesForArbiter,
        Arbiter.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(arbPlain[2]).to.equal(0n); // in1Value zeroed
      expect(arbPlain[3]).to.equal(0n); // in1Salt zeroed
      expect(arbPlain[10]).to.equal(30n); // out1Value
      expect(arbPlain[12]).to.equal(70n); // out2Value

      const cbPlain = decryptAuthority(
        ev!.args.encryptedValuesForClawbackAuthority,
        ClawbackAuthority.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(cbPlain).to.deep.equal(arbPlain);

      // Alice decrypts her first output from the receiver ciphertext.
      const alicePlain = poseidonDecrypt(
        toBigInts(ev!.args.encryptedValuesForReceiver).slice(0, 4),
        genEcdhSharedKey(Alice.babyJubPrivateKey, ephKp.pubKey),
        ev!.args.encryptionNonce,
        2,
      );
      expect(alicePlain[0]).to.equal(30n);
      expect(alicePlain[1]).to.equal(utxo30.salt);
    });
  });

  // ── transfer ──

  describe("transfer", function () {
    let utxoBob50: UTXO;
    let utxoAliceChange50: UTXO;
    let transferClawbackNullifiers: BigInt[];
    let transferOwnerNullifiers: BigInt[];

    it("transfers Alice→Bob; all three ciphertext streams decryptable; both nullifier types marked", async function () {
      this.timeout(600000);
      const utxo30 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      const utxo70 = newClawbackUTXO(70, Alice, ClawbackAuthority);
      await (
        await zeto.connect(deployer).mint([utxo30.hash, utxo70.hash], "0x")
      ).wait();
      await trackUtxos([smtAlice, smtBob], utxo30, utxo70);

      utxoBob50 = newClawbackUTXO(50, Bob, ClawbackAuthority);
      utxoAliceChange50 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const ephKp = genKeypair();

      const tp = await proveTransfer(
        Alice,
        [utxo30, utxo70],
        [utxoBob50, utxoAliceChange50],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );
      transferOwnerNullifiers = tp.nullifiers!;
      transferClawbackNullifiers = tp.clawbackNullifiers;

      const result = await (
        await zeto.connect(Alice.signer).transfer(
          tp.nullifiers!.filter((n) => n !== 0n),
          tp.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            tp.utxosRoot!,
            tp.clawbackNullifiers,
            tp.encryptionNonce,
            tp.ecdhPublicKey,
            tp.encRecv!,
            tp.encArb!,
            tp.encClawback,
            tp.encodedProof,
          ),
          "0x",
        )
      ).wait();

      // Verify event shape
      const ev = findEvent(zeto, result!, "UTXOTransferFreezeClawback");
      expect(ev).to.not.be.undefined;
      expect(ev!.args.arbiterKeyId).to.equal(ARBITER_KEY_ID);
      expect(ev!.args.clawbackKeyId).to.equal(CLAWBACK_KEY_ID);
      expect(ev!.args.clawbackNullifiers).to.deep.equal(tp.clawbackNullifiers);

      // Arbiter decrypts full 14-element plaintext
      const arbPlain = decryptAuthority(
        ev!.args.encryptedValuesForArbiter,
        Arbiter.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(arbPlain[0]).to.equal(Alice.babyJubPublicKey[0]); // senderPubX
      expect(arbPlain[2]).to.equal(30n); // in1Value
      expect(arbPlain[4]).to.equal(70n); // in2Value
      expect(arbPlain[10]).to.equal(50n); // out1Value (Bob)
      expect(arbPlain[12]).to.equal(50n); // out2Value (Alice change)

      // The clawback authority decrypts identical plaintext via different ECDH key
      const cbPlain = decryptAuthority(
        ev!.args.encryptedValuesForClawbackAuthority,
        ClawbackAuthority.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(cbPlain).to.deep.equal(arbPlain);

      // Receiver (Bob) decrypts their per-output ciphertext
      const bobShared = genEcdhSharedKey(Bob.babyJubPrivateKey, ephKp.pubKey);
      const bobPlain = poseidonDecrypt(
        toBigInts(ev!.args.encryptedValuesForReceiver).slice(0, 4),
        bobShared,
        ev!.args.encryptionNonce,
        2,
      );
      expect(bobPlain[0]).to.equal(50n);
      expect(bobPlain[1]).to.equal(utxoBob50.salt);

      await trackUtxos([smtAlice, smtBob], utxoBob50, utxoAliceChange50);

      // Both nullifier types marked spent
      for (const n of transferOwnerNullifiers) {
        if (n !== 0n) expect(await zeto.ownerNullifierSpent(n)).to.be.true;
      }
      for (const n of transferClawbackNullifiers) {
        if (n !== 0n) expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }
      expect(
        await zeto.isSpent(
          transferOwnerNullifiers[0],
          transferClawbackNullifiers[0],
        ),
      ).to.be.true;

      // The verified proof published each note's nullifier under the clawback
      // domain tag, and nothing under the prototype's tag was recorded.
      const shared = genEcdhSharedKey(
        Alice.babyJubPrivateKey,
        ClawbackAuthority.babyJubPublicKey,
      );
      for (const [i, note] of [utxo30, utxo70].entries()) {
        expect(transferClawbackNullifiers[i]).to.equal(
          computeClawbackNullifier(
            Alice.babyJubPrivateKey,
            ClawbackAuthority.babyJubPublicKey,
            note.hash,
          ),
        );
        const prototypeNullifier = poseidonHash3([
          note.hash,
          poseidonHash2([shared[0], shared[1]]),
          PROTOTYPE_DOMAIN_TAG,
        ]);
        expect(await zeto.clawbackNullifierSpent(prototypeNullifier)).to.be
          .false;
      }
    });
  });

  // ── withdraw ──

  describe("withdraw", function () {
    it("partial withdrawal; both authorities decrypt the withdraw event's ciphertext; both nullifier types marked", async function () {
      this.timeout(600000);
      const utxo40 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      const utxo60 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      await (
        await zeto.connect(deployer).mint([utxo40.hash, utxo60.hash], "0x")
      ).wait();
      await trackUtxos([smtAlice, smtBob], utxo40, utxo60);
      // `mint` backs the notes with no ERC-20, so fund the payout here.
      await (await erc20.connect(deployer).mint(zeto.target, 80)).wait();

      const changeUtxo = newClawbackUTXO(20, Alice, ClawbackAuthority); // withdraw 80, keep 20
      const ephKp = genKeypair();
      const wp = await proveWithdraw(
        Alice,
        [utxo40, utxo60],
        changeUtxo,
        80,
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      const result = await (
        await zeto
          .connect(Alice.signer)
          .withdraw(
            80,
            wp.ownerNullifiers!,
            wp.changeCommitment,
            encodeWithdrawProof(
              wp.utxosRoot!,
              wp.clawbackNullifiers,
              wp.encryptionNonce,
              wp.ecdhPublicKey,
              wp.encArb!,
              wp.encClawback,
              wp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      expect(result!.status).to.equal(1);

      // The ciphertext event follows UTXOWithdraw, which follows the payout.
      const names = result!.logs
        .map((l: any) => zeto.interface.parseLog(l)?.name)
        .filter(Boolean);
      expect(names).to.deep.equal([
        "UTXOWithdraw",
        "UTXOWithdrawFreezeClawback",
      ]);
      const ev = findEvent(zeto, result!, "UTXOWithdrawFreezeClawback");
      expect(ev!.args.inputs).to.deep.equal(wp.ownerNullifiers);
      expect(ev!.args.output).to.equal(changeUtxo.hash);
      expect(ev!.args.clawbackNullifiers).to.deep.equal(wp.clawbackNullifiers);
      expect(ev!.args.arbiterKeyId).to.equal(ARBITER_KEY_ID);
      expect(ev!.args.clawbackKeyId).to.equal(CLAWBACK_KEY_ID);
      expect(ev!.args.submitter).to.equal(Alice.ethAddress);

      // Arbiter decrypts 14-element authority plaintext from withdraw
      const arbPlain = decryptAuthority(
        ev!.args.encryptedValuesForArbiter,
        Arbiter.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(arbPlain[0]).to.equal(Alice.babyJubPublicKey[0]); // senderPubX
      expect(arbPlain[10]).to.equal(20n); // changeValue
      expect(arbPlain[11]).to.equal(changeUtxo.salt); // changeSalt
      expect(arbPlain[12]).to.equal(0n); // virtual output value
      expect(arbPlain[13]).to.equal(0n); // virtual output salt

      // The clawback authority decrypts identical plaintext via different ECDH key
      const cbPlain = decryptAuthority(
        ev!.args.encryptedValuesForClawbackAuthority,
        ClawbackAuthority.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(cbPlain).to.deep.equal(arbPlain);

      // Both nullifier types marked
      for (const n of wp.ownerNullifiers!) {
        if (n !== 0n) expect(await zeto.ownerNullifierSpent(n)).to.be.true;
      }
      for (const n of wp.clawbackNullifiers) {
        if (n !== 0n) expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }

      await trackUtxos([smtAlice, smtBob], changeUtxo);
    });
  });

  // ── forced transfer (seizure lifecycle) ──

  describe("forced transfer (seizure lifecycle)", function () {
    let seizedUtxo1: UTXO;
    let seizedUtxo2: UTXO;
    let seizedClawbackNullifiers: BigInt[];
    let seizedOwnerNullifiers: BigInt[];

    it("setup: mint UTXOs for Alice (who will be frozen)", async function () {
      seizedUtxo1 = newClawbackUTXO(25, Alice, ClawbackAuthority);
      seizedUtxo2 = newClawbackUTXO(75, Alice, ClawbackAuthority);
      await (
        await zeto
          .connect(deployer)
          .mint([seizedUtxo1.hash, seizedUtxo2.hash], "0x")
      ).wait();
      await trackUtxos([smtAlice, smtBob], seizedUtxo1, seizedUtxo2);
      seizedOwnerNullifiers = [seizedUtxo1, seizedUtxo2].map(
        (u) => newNullifier(u, Alice).hash,
      );
    });

    it("freeze: update compliance root to FROZEN for Alice", async function () {
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();
      expect(await zeto.getComplianceRoot()).to.equal(frozenRoot);
    });

    it("seize: forcedTransfer redirects Alice's UTXOs to Bob; only clawback nullifiers marked", async function () {
      this.timeout(600000);
      const seizureOutput = newClawbackUTXO(100, Bob, ClawbackAuthority);
      const ephKp = genKeypair();

      const fp = await proveForcedTransfer(
        Alice,
        [seizedUtxo1, seizedUtxo2],
        [seizureOutput, ZERO_UTXO],
        [Bob, Bob],
        smtAlice,
        smtKyc,
        smtCompAliceFrozen,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );
      seizedClawbackNullifiers = fp.clawbackNullifiers;

      const result = await (
        await zeto
          .connect(deployer)
          .forcedTransfer(
            CLAWBACK_KEY_ID,
            fp.outputCommitments,
            encodeForcedTransferProof(
              fp.clawbackNullifiers,
              fp.utxosRoot!,
              fp.enabledInputs!,
              fp.encryptionNonce,
              fp.ecdhPublicKey,
              fp.encRecv!,
              fp.encArb!,
              fp.encClawback,
              fp.encodedProof,
            ),
            "0x",
          )
      ).wait();

      // Event uses clawback nullifiers as inputs (not commitments — those are private witnesses)
      const ev = findEvent(zeto, result!, "UTXOForcedTransferFreezeClawback");
      expect(ev).to.not.be.undefined;
      expect(
        ev!.args.clawbackNullifiers.map((n: any) => BigInt(n)),
      ).to.deep.equal(seizedClawbackNullifiers);
      expect(ev!.args.arbiterKeyId).to.equal(ARBITER_KEY_ID);
      expect(ev!.args.seizureClawbackKeyId).to.equal(CLAWBACK_KEY_ID);
      expect(ev!.args.outputClawbackKeyId).to.equal(CLAWBACK_KEY_ID);
      expect(ev!.args.outputs).to.deep.equal(fp.outputCommitments);

      // Arbiter decrypts: senderPub = seized owner's key (Alice, not the clawback authority)
      const arbPlain = decryptAuthority(
        ev!.args.encryptedValuesForArbiter,
        Arbiter.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(arbPlain[0]).to.equal(Alice.babyJubPublicKey[0]);
      expect(arbPlain[1]).to.equal(Alice.babyJubPublicKey[1]);

      // Only clawback nullifiers marked (not owner — the clawback authority can't compute them)
      for (const n of seizedClawbackNullifiers) {
        if (n !== 0n) expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }
      for (const n of seizedOwnerNullifiers) {
        expect(await zeto.ownerNullifierSpent(n)).to.be.false;
      }
      // OR semantics: isSpent returns true even though only the clawback side is marked
      expect(
        await zeto.isSpent(
          seizedOwnerNullifiers[0],
          seizedClawbackNullifiers[0],
        ),
      ).to.be.true;

      await trackUtxos([smtAlice, smtBob], seizureOutput);
    });

    it("Alice cannot spend seized UTXOs — clawback nullifiers already spent", async function () {
      this.timeout(600000);

      // Restore ACTIVE compliance root so Alice can attempt a transfer
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();

      // Alice generates a valid transfer proof (she has the private key)
      const ephKp = genKeypair();
      const tp = await proveTransfer(
        Alice,
        [seizedUtxo1, seizedUtxo2],
        [
          newClawbackUTXO(25, Bob, ClawbackAuthority),
          newClawbackUTXO(75, Bob, ClawbackAuthority),
        ],
        [Bob, Bob],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      // Contract rejects: clawback nullifiers already marked by forcedTransfer
      await expect(
        zeto.connect(Alice.signer).transfer(
          tp.nullifiers!.filter((n) => n !== 0n),
          tp.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            tp.utxosRoot!,
            tp.clawbackNullifiers,
            tp.encryptionNonce,
            tp.ecdhPublicKey,
            tp.encRecv!,
            tp.encArb!,
            tp.encClawback,
            tp.encodedProof,
          ),
          "0x",
        ),
      )
        .to.be.revertedWithCustomError(zeto, "ClawbackNullifierAlreadySpent")
        .withArgs(seizedClawbackNullifiers[0]);
    });

    it("non-owner cannot call forcedTransfer", async function () {
      await expect(
        zeto
          .connect(Alice.signer)
          .forcedTransfer(CLAWBACK_KEY_ID, [1n], "0x", "0x"),
      )
        .to.be.revertedWithCustomError(zeto, "OwnableUnauthorizedAccount")
        .withArgs(Alice.ethAddress);
    });
  });

  // ── nullifier spend semantics ──

  describe("nullifier spend semantics", function () {
    it("fresh nullifiers report not spent via all three read APIs", async function () {
      const n = 999999999n;
      expect(await zeto.ownerNullifierSpent(n)).to.be.false;
      expect(await zeto.clawbackNullifierSpent(n)).to.be.false;
      expect(await zeto.isSpent(n, n)).to.be.false;
    });

    it("a note the owner has spent can no longer be seized", async function () {
      this.timeout(600000);
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
      const u1 = newClawbackUTXO(10, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(90, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      const out1 = newClawbackUTXO(10, Bob, ClawbackAuthority);
      const out2 = newClawbackUTXO(90, Bob, ClawbackAuthority);
      const tp = await proveTransfer(
        Alice,
        [u1, u2],
        [out1, out2],
        [Bob, Bob],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      await (
        await zeto
          .connect(Alice.signer)
          .transfer(
            tp.nullifiers!,
            tp.outputCommitments,
            encodeTransferProof(
              tp.utxosRoot!,
              tp.clawbackNullifiers,
              tp.encryptionNonce,
              tp.ecdhPublicKey,
              tp.encRecv!,
              tp.encArb!,
              tp.encClawback,
              tp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      await trackUtxos([smtAlice, smtBob], out1, out2);

      // The clawback authority now seizes the same notes. Its ECDH with the
      // owner's key derives the clawback nullifiers the owner already spent.
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();
      const fp = await proveForcedTransfer(
        Alice,
        [u1, u2],
        [newClawbackUTXO(100, Charlie, ClawbackAuthority), ZERO_UTXO],
        [Charlie, Charlie],
        smtAlice,
        smtKyc,
        smtCompAliceFrozen,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      expect(fp.clawbackNullifiers).to.deep.equal(tp.clawbackNullifiers);

      await expect(
        zeto
          .connect(deployer)
          .forcedTransfer(
            CLAWBACK_KEY_ID,
            fp.outputCommitments,
            encodeForcedTransferProof(
              fp.clawbackNullifiers,
              fp.utxosRoot!,
              fp.enabledInputs!,
              fp.encryptionNonce,
              fp.ecdhPublicKey,
              fp.encRecv!,
              fp.encArb!,
              fp.encClawback,
              fp.encodedProof,
            ),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "ClawbackNullifierAlreadySpent")
        .withArgs(tp.clawbackNullifiers[0]);

      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });
  });

  // ═══════════════════════════════════════════════════════════════
  // Negative & edge-case tests
  // ═══════════════════════════════════════════════════════════════

  /** Helper: expect a proof generator to throw a circuit constraint error. */
  async function expectCircuitReject(proofFn: () => Promise<unknown>) {
    try {
      await proofFn();
      expect.fail("should have thrown");
    } catch (e: any) {
      expect(e.message).to.contain("Error in template");
    }
  }

  /** Mint UTXOs via admin and track them in all local SMTs. */
  async function mintAndTrack(utxos: UTXO[]) {
    await mintInto(zeto, deployer, [smtAlice, smtBob], utxos);
  }

  /** {mintAndTrack} against an arbitrary token and set of local mirrors. */
  async function mintInto(
    token: any,
    owner: Signer,
    smts: Merkletree[],
    utxos: UTXO[],
  ) {
    // The circuits are 2-in / 2-out, so mint takes exactly two
    // commitments. Asserting rather than slicing means a third one is a test
    // error instead of a note that quietly never exists.
    expect(utxos.length).to.be.at.most(2);
    const hashes: bigint[] = utxos.map((u) => BigInt(u.hash as any));
    while (hashes.length < 2) hashes.push(0n);
    await (await token.connect(owner).mint(hashes, "0x")).wait();
    await trackUtxos(smts, ...utxos);
  }

  // A pause test that fails before it unpauses would otherwise leave the
  // shared token paused and fail every test after it.
  afterEach(async function () {
    if (await zeto.paused())
      await (await zeto.connect(deployer).unpause()).wait();
  });

  /**
   * Pauses the shared token, checks that `send` reverts EnforcedPause,
   * unpauses, and returns the same call sent again.
   */
  async function blockedUntilUnpaused(send: () => Promise<any>) {
    await (await zeto.connect(deployer).pause()).wait();
    await expect(send()).to.be.revertedWithCustomError(zeto, "EnforcedPause");
    await (await zeto.connect(deployer).unpause()).wait();
    return send();
  }

  /**
   * A fully configured token backed by `erc20Address`, with an empty
   * commitments tree and a matching local mirror.
   *
   * {ZetoFungible.setERC20} is one-shot -- a second call reverts
   * {ERC20AlreadySet} -- so a block that needs a non-standard backing asset
   * cannot re-point the suite's shared token and deploys its own instead. The
   * identity registrations are replayed in the same order so the on-chain
   * identities root still matches `smtKyc`.
   */
  async function deployTokenBackedBy(erc20Address: string, mirror: string) {
    const { deployer: owner, zeto: token } = await deployFungible(
      TOKEN,
      erc20Address,
    );
    for (const user of [Alice, Bob, Charlie]) {
      await (
        await token.connect(owner).register(user.babyJubPublicKey, "0x")
      ).wait();
    }
    await (
      await token
        .connect(owner)
        .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey)
    ).wait();
    await (
      await token.connect(owner).setArbiter(Arbiter.babyJubPublicKey)
    ).wait();
    const activeRoot = (
      await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
    ).root;
    await (
      await token.connect(owner).setComplianceRoot(activeRoot, "0x")
    ).wait();
    const smt = new Merkletree(
      new InMemoryDB(str2Bytes(mirror)),
      true,
      SMT_HEIGHT_UTXO,
    );
    return { owner, token, smt };
  }

  // ── KYC gating ──

  describe("KYC gating", function () {
    it("transfer fails at circuit level if sender is not KYC-registered", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(50, Stranger, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Stranger, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      await expectCircuitReject(() =>
        proveTransfer(
          Stranger,
          [u1, u2],
          [
            newClawbackUTXO(50, Alice, ClawbackAuthority),
            newClawbackUTXO(50, Alice, ClawbackAuthority),
          ],
          [Alice, Alice],
          smtAlice,
          smtKyc,
          smtCompAllActive,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });

    it("transfer fails at circuit level if recipient is not KYC-registered", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      await expectCircuitReject(() =>
        proveTransfer(
          Alice,
          [u1, u2],
          [
            newClawbackUTXO(50, Stranger, ClawbackAuthority),
            newClawbackUTXO(50, Alice, ClawbackAuthority),
          ],
          [Stranger, Alice],
          smtAlice,
          smtKyc,
          smtCompAllActive,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });

    it("deposit fails at circuit level if recipient is not KYC-registered", async function () {
      this.timeout(600000);
      await expectCircuitReject(() =>
        proveDeposit(
          [
            newClawbackUTXO(50, Stranger, ClawbackAuthority),
            newClawbackUTXO(50, Stranger, ClawbackAuthority),
          ],
          [Stranger, Stranger],
          smtKyc,
          smtCompAllActive,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });
  });

  // ── compliance gating ──

  describe("compliance gating", function () {
    it("transfer fails at circuit level if sender is FROZEN", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      await expectCircuitReject(() =>
        proveTransfer(
          Alice,
          [u1, u2],
          [
            newClawbackUTXO(50, Bob, ClawbackAuthority),
            newClawbackUTXO(50, Alice, ClawbackAuthority),
          ],
          [Bob, Alice],
          smtAlice,
          smtKyc,
          smtCompAliceFrozen,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });

    it("transfer fails at circuit level if recipient is FROZEN", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      await expectCircuitReject(() =>
        proveTransfer(
          Alice,
          [u1, u2],
          [
            newClawbackUTXO(50, Bob, ClawbackAuthority),
            newClawbackUTXO(50, Alice, ClawbackAuthority),
          ],
          [Bob, Alice],
          smtAlice,
          smtKyc,
          smtCompBobFrozen,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });

    it("withdraw fails at circuit level if sender is FROZEN", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      await expectCircuitReject(() =>
        proveWithdraw(
          Alice,
          [u1, u2],
          newClawbackUTXO(20, Alice, ClawbackAuthority),
          80,
          smtAlice,
          smtKyc,
          smtCompAliceFrozen,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });

    it("deposit fails at circuit level if recipient is FROZEN", async function () {
      this.timeout(600000);
      await expectCircuitReject(() =>
        proveDeposit(
          [
            newClawbackUTXO(50, Bob, ClawbackAuthority),
            newClawbackUTXO(50, Bob, ClawbackAuthority),
          ],
          [Bob, Bob],
          smtKyc,
          smtCompBobFrozen,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });
  });

  // ── value conservation ──

  describe("value conservation", function () {
    it("deposit fails on-chain when amount != sum(outputValues)", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Alice, ClawbackAuthority);

      // Generate proof normally — circuit output `out` = 90
      const ephKp = genKeypair();
      const dp = await proveDeposit(
        [u1, u2],
        [Alice, Alice],
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      // Mint enough ERC-20 for the mismatched amount
      await (await erc20.connect(deployer).mint(Alice.ethAddress, 100)).wait();
      await (
        await erc20.connect(Alice.signer).approve(zeto.target, 100)
      ).wait();

      // Submit with amount=100 but proof binds to out=90 → verifier rejects
      await expect(
        zeto
          .connect(Alice.signer)
          .deposit(
            100,
            dp.outputCommitments,
            encodeDepositProof(
              dp.encryptionNonce,
              dp.ecdhPublicKey,
              dp.encRecv!,
              dp.encArb!,
              dp.encClawback,
              dp.encodedProof,
            ),
            "0x",
          ),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");
    });
  });

  // ── forced transfer edge cases ──

  describe("forced transfer edge cases", function () {
    it("forced transfer fails at circuit level with inputs from two different owners", async function () {
      this.timeout(600000);
      const aliceUtxo = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const bobUtxo = newClawbackUTXO(50, Bob, ClawbackAuthority);
      await mintAndTrack([aliceUtxo, bobUtxo]);

      await expectCircuitReject(() =>
        proveForcedTransfer(
          Alice,
          [aliceUtxo, bobUtxo],
          [newClawbackUTXO(100, Charlie, ClawbackAuthority), ZERO_UTXO],
          [Charlie, Charlie],
          smtAlice,
          smtKyc,
          smtCompAliceFrozen,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });

    it("forced transfer succeeds with change back to the same FROZEN owner", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(25, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(75, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // Ensure on-chain compliance root is Alice-frozen
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();

      const seizureOut = newClawbackUTXO(80, Bob, ClawbackAuthority);
      const changeOut = newClawbackUTXO(20, Alice, ClawbackAuthority);
      const ephKp = genKeypair();

      const fp = await proveForcedTransfer(
        Alice,
        [u1, u2],
        [seizureOut, changeOut],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAliceFrozen,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      const result = await (
        await zeto
          .connect(deployer)
          .forcedTransfer(
            CLAWBACK_KEY_ID,
            fp.outputCommitments,
            encodeForcedTransferProof(
              fp.clawbackNullifiers,
              fp.utxosRoot!,
              fp.enabledInputs!,
              fp.encryptionNonce,
              fp.ecdhPublicKey,
              fp.encRecv!,
              fp.encArb!,
              fp.encClawback,
              fp.encodedProof,
            ),
            "0x",
          )
      ).wait();

      const ev = findEvent(zeto, result!, "UTXOForcedTransferFreezeClawback");
      expect(ev).to.not.be.undefined;

      // Clawback nullifiers marked spent
      for (const n of fp.clawbackNullifiers) {
        if (n !== 0n) expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }

      await trackUtxos([smtAlice, smtBob], seizureOut, changeOut);

      // Restore all-active root for subsequent tests
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });

    it("forced transfer succeeds with full-balance seizure (zero-change slot with [0,0] key)", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // Ensure on-chain compliance root is Alice-frozen
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();

      const seizureOutput = newClawbackUTXO(100, Bob, ClawbackAuthority);
      const ephKp = genKeypair();

      // Build proof manually to inject [0,0] as the zero-slot owner key
      const inputCommitments = [u1, u2].map((u) => u.hash);
      const clawbackNullifiers = inputCommitments.map((c) =>
        computeClawbackNullifier(
          ClawbackAuthority.babyJubPrivateKey,
          Alice.babyJubPublicKey,
          c,
        ),
      );
      const enabledInputs = inputCommitments.map((c) => (c !== 0n ? 1 : 0));
      const encryptionNonce = newEncryptionNonce() as BigNumberish;

      // KYC/compliance proofs: [seizedOwner, output0Owner, output1Owner]
      // output1 is zero-commitment → gated off, but the merkle proof arrays must still be well-formed
      const actors = [Alice, Bob, Bob];
      const kycProofs = await Promise.all(
        actors.map((a) => kycProof(smtKyc, a.babyJubPublicKey)),
      );
      const compProofs = await Promise.all(
        actors.map((a) =>
          complianceProof(smtCompAliceFrozen, a.babyJubPublicKey),
        ),
      );
      const utxoProofs = await Promise.all(
        inputCommitments.map((c) => utxoProof(smtAlice, c)),
      );

      const { encodedProof, publicSignals } = await generateProof(
        "forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback",
        {
          clawbackNullifiers,
          outputCommitments: [seizureOutput.hash, 0n],
          utxosRoot: utxoProofs[0].root,
          identitiesRoot: kycProofs[0].root,
          complianceRoot: compProofs[0].root,
          enabledInputs,
          seizureAuthorityPublicKey: ClawbackAuthority.babyJubPublicKey,
          arbiterPublicKey: Arbiter.babyJubPublicKey,
          clawbackAuthorityPublicKey: ClawbackAuthority.babyJubPublicKey,
          inputCommitments,
          inputValues: [u1, u2].map((u) => BigInt(u.value || 0)),
          inputSalts: [u1, u2].map((u) => u.salt || 0n),
          seizedOwnerPublicKey: Alice.babyJubPublicKey,
          seizureAuthorityPrivateKey: ClawbackAuthority.formattedPrivateKey,
          utxosMerkleProof: utxoProofs.map((p) => p.siblings),
          identitiesMerkleProof: kycProofs.map((p) => p.siblings),
          complianceMerkleProof: compProofs.map((p) => p.siblings),
          outputValues: [BigInt(seizureOutput.value || 0), 0n],
          outputSalts: [seizureOutput.salt || 0n, 0n],
          outputOwnerPublicKeys: [Bob.babyJubPublicKey, [0n, 0n]],
          ...stringifyBigInts({
            encryptionNonce,
            ecdhPrivateKey: formatPrivKeyForBabyJub(ephKp.privKey),
          }),
        },
      );

      const ecdhPublicKey = publicSignals.slice(0, 2);
      const encRecv = publicSignals.slice(2, 10);
      const encArb = publicSignals.slice(10, 26);
      const encClawback = publicSignals.slice(26, 42);

      const result = await (
        await zeto
          .connect(deployer)
          .forcedTransfer(
            CLAWBACK_KEY_ID,
            [seizureOutput.hash, 0n],
            encodeForcedTransferProof(
              clawbackNullifiers,
              utxoProofs[0].root,
              enabledInputs,
              encryptionNonce,
              ecdhPublicKey,
              encRecv,
              encArb,
              encClawback,
              encodedProof,
            ),
            "0x",
          )
      ).wait();

      const ev = findEvent(zeto, result!, "UTXOForcedTransferFreezeClawback");
      expect(ev).to.not.be.undefined;

      for (const n of clawbackNullifiers) {
        if (n !== 0n) expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }

      await trackUtxos([smtAlice, smtBob], seizureOutput);

      // Restore active root
      const activeRoot2 = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot2, "0x")
      ).wait();
    });

    it("forced transfer fails at circuit level when output goes to a FROZEN non-seized party", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // Both Alice and Bob frozen
      const smtCompBothFrozen = new Merkletree(
        new InMemoryDB(str2Bytes("comp-both-frozen")),
        true,
        SMT_HEIGHT_COMPLIANCE,
      );
      await addComplianceLeaf(
        smtCompBothFrozen,
        Alice.babyJubPublicKey,
        STATUS_FROZEN,
      );
      await addComplianceLeaf(
        smtCompBothFrozen,
        Bob.babyJubPublicKey,
        STATUS_FROZEN,
      );
      await addComplianceLeaf(
        smtCompBothFrozen,
        Charlie.babyJubPublicKey,
        STATUS_ACTIVE,
      );

      // Bob is FROZEN but is NOT the seized owner → circuit expects ACTIVE for Bob → fails
      await expectCircuitReject(() =>
        proveForcedTransfer(
          Alice,
          [u1, u2],
          [newClawbackUTXO(100, Bob, ClawbackAuthority), ZERO_UTXO],
          [Bob, Bob],
          smtAlice,
          smtKyc,
          smtCompBothFrozen,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
        ),
      );
    });
  });

  // ── stale root rejection ──

  describe("stale root rejection", function () {
    it("transfer fails on-chain with stale compliance root", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(70, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // Generate proof against current (all-active) compliance root
      const ephKp = genKeypair();
      const tp = await proveTransfer(
        Alice,
        [u1, u2],
        [
          newClawbackUTXO(50, Bob, ClawbackAuthority),
          newClawbackUTXO(50, Alice, ClawbackAuthority),
        ],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      // Swap compliance root on-chain before submitting
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();

      // Proof was generated against old root → pi mismatch → verifier rejects
      await expect(
        zeto.connect(Alice.signer).transfer(
          tp.nullifiers!.filter((n) => n !== 0n),
          tp.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            tp.utxosRoot!,
            tp.clawbackNullifiers,
            tp.encryptionNonce,
            tp.ecdhPublicKey,
            tp.encRecv!,
            tp.encArb!,
            tp.encClawback,
            tp.encodedProof,
          ),
          "0x",
        ),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");

      // Restore active root
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });

    // The UTXO Merkle root the token validates is the one the codec decodes and
    // copies into pi, so a root the tree has never held is refused before the
    // verifier is reached, on both proof paths. UTXORootNotFound is declared by
    // NullifierStorage, which is where validateRoot ends up, so the assertion
    // reads it off that interface rather than the token's.
    const UNKNOWN_ROOT = 123456789n;
    let storageInterface: any;

    before(async function () {
      storageInterface = await ethers.getContractAt(
        "NullifierStorage",
        ethers.ZeroAddress,
      );
    });

    it("transfer is refused when the proof names a root the tree never held", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(70, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      const ephKp = genKeypair();
      const tp = await proveTransfer(
        Alice,
        [u1, u2],
        [
          newClawbackUTXO(50, Bob, ClawbackAuthority),
          newClawbackUTXO(50, Alice, ClawbackAuthority),
        ],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      await expect(
        zeto.connect(Alice.signer).transfer(
          tp.nullifiers!.filter((n) => n !== 0n),
          tp.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            UNKNOWN_ROOT,
            tp.clawbackNullifiers,
            tp.encryptionNonce,
            tp.ecdhPublicKey,
            tp.encRecv!,
            tp.encArb!,
            tp.encClawback,
            tp.encodedProof,
          ),
          "0x",
        ),
      )
        .to.be.revertedWithCustomError(storageInterface, "UTXORootNotFound")
        .withArgs(UNKNOWN_ROOT);
    });

    it("withdraw is refused when the proof names a root the tree never held", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      const ephKp = genKeypair();
      const wp = await proveWithdraw(
        Alice,
        [u1, u2],
        newClawbackUTXO(20, Alice, ClawbackAuthority),
        80,
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      await expect(
        zeto
          .connect(Alice.signer)
          .withdraw(
            80,
            wp.ownerNullifiers!,
            wp.changeCommitment,
            encodeWithdrawProof(
              UNKNOWN_ROOT,
              wp.clawbackNullifiers,
              wp.encryptionNonce,
              wp.ecdhPublicKey,
              wp.encArb!,
              wp.encClawback,
              wp.encodedProof,
            ),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(storageInterface, "UTXORootNotFound")
        .withArgs(UNKNOWN_ROOT);
    });
  });

  // ── disabled-slot gating ──

  describe("disabled-slot gating", function () {
    it("transfer with one zero input and one zero output succeeds (padding slots skipped)", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(100, Alice, ClawbackAuthority);
      await mintAndTrack([u1]);

      const ephKp = genKeypair();
      const tp = await proveTransfer(
        Alice,
        [u1, ZERO_UTXO],
        [
          newClawbackUTXO(50, Bob, ClawbackAuthority),
          newClawbackUTXO(50, Alice, ClawbackAuthority),
        ],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      const result = await (
        await zeto.connect(Alice.signer).transfer(
          tp.nullifiers!.filter((n) => n !== 0n),
          tp.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            tp.utxosRoot!,
            tp.clawbackNullifiers,
            tp.encryptionNonce,
            tp.ecdhPublicKey,
            tp.encRecv!,
            tp.encArb!,
            tp.encClawback,
            tp.encodedProof,
          ),
          "0x",
        )
      ).wait();
      expect(result!.status).to.equal(1);

      // A zero-input slot is a disabled slot, so its nullifiers stay unspent
      expect(await zeto.ownerNullifierSpent(tp.nullifiers![1])).to.be.false;
      expect(await zeto.clawbackNullifierSpent(tp.clawbackNullifiers[1])).to.be
        .false;

      await trackUtxos(
        [smtAlice, smtBob],
        ...tp.outputCommitments
          .filter((c) => c !== 0n)
          .map((c) => ({ hash: c, value: 50 }) as UTXO),
      );
    });
  });

  // ── clawback-nullifier duplicate rejection ──

  describe("clawback-nullifier duplicate rejection", function () {
    // The token records the clawback nullifiers before the verifier runs, so
    // the contract's own verdict on a repeated tag is observable independently
    // of the circuit. The owner-nullifier and output-commitment domains have
    // always rejected an in-batch duplicate (lib/storage/nullifier.sol); these
    // cases pin that the third domain does too, and that a zero tag -- which
    // marks a disabled slot -- stays exempt.
    //
    // The proof blobs here are synthetic: every field the contract reads before
    // the clawback-nullifier check is valid, and the Groth16 proof is not.
    // A submission that gets past the check therefore reverts InvalidProof,
    // which is exactly the signal that the tag check did not fire.
    const DUMMY_PROOF = {
      pA: [1n, 2n],
      pB: [
        [3n, 4n],
        [5n, 6n],
      ],
      pC: [7n, 8n],
    };
    const words = (n: number, base: bigint) =>
      Array.from({ length: n }, (_, i) => base + BigInt(i));

    // Canonical ciphertext arities for the three tag-carrying circuits.
    const ENC_RECEIVER = 8;
    const ENC_AUTHORITY = 16;

    const TAG = 0x5eed1234n;
    const OTHER_TAG = 0x5eed5678n;

    /** Fresh, unspent nullifiers and unused output commitments per case. */
    let seq = 0;
    const fresh = () => {
      seq += 1;
      return {
        nullifiers: [
          0x100000n + BigInt(seq) * 2n,
          0x100001n + BigInt(seq) * 2n,
        ],
        outputs: [0x200000n + BigInt(seq) * 2n, 0x200001n + BigInt(seq) * 2n],
      };
    };

    const transferBlob = async (enfN: bigint[]) =>
      encodeTransferProof(
        await zeto.getRoot(),
        enfN as unknown as BigInt[],
        1,
        [1, 2],
        words(ENC_RECEIVER, 3000n),
        words(ENC_AUTHORITY, 4000n),
        words(ENC_AUTHORITY, 5000n),
        DUMMY_PROOF,
      );

    const withdrawBlob = async (enfN: bigint[]) =>
      encodeWithdrawProof(
        await zeto.getRoot(),
        enfN as unknown as BigInt[],
        1,
        [1, 2],
        words(ENC_AUTHORITY, 4000n),
        words(ENC_AUTHORITY, 5000n),
        DUMMY_PROOF,
      );

    const forcedBlob = async (enfN: bigint[]) =>
      encodeForcedTransferProof(
        enfN as unknown as BigInt[],
        await zeto.getRoot(),
        [1, 1],
        1,
        [1, 2],
        words(ENC_RECEIVER, 3000n),
        words(ENC_AUTHORITY, 4000n),
        words(ENC_AUTHORITY, 5000n),
        DUMMY_PROOF,
      );

    it("transfer rejects a tag repeated within the batch", async function () {
      const { nullifiers, outputs } = fresh();
      await expect(
        zeto
          .connect(Alice.signer)
          .transfer(nullifiers, outputs, await transferBlob([TAG, TAG]), "0x"),
      )
        .to.be.revertedWithCustomError(zeto, "ClawbackNullifierAlreadySpent")
        .withArgs(TAG);
    });

    it("withdraw rejects a tag repeated within the batch", async function () {
      const { nullifiers, outputs } = fresh();
      await expect(
        zeto
          .connect(Alice.signer)
          .withdraw(
            10,
            nullifiers,
            outputs[0],
            await withdrawBlob([TAG, TAG]),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "ClawbackNullifierAlreadySpent")
        .withArgs(TAG);
    });

    it("forcedTransfer rejects a tag repeated within the batch", async function () {
      const { outputs } = fresh();
      await expect(
        zeto
          .connect(deployer)
          .forcedTransfer(
            CLAWBACK_KEY_ID,
            outputs,
            await forcedBlob([TAG, TAG]),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "ClawbackNullifierAlreadySpent")
        .withArgs(TAG);
    });

    it("two disabled slots are not treated as a duplicate", async function () {
      // After the disabled-slot gating fix a zero tag means "slot off", and a
      // batch may legitimately carry more than one. This must reach the
      // verifier, not the duplicate check.
      const { nullifiers, outputs } = fresh();
      await expect(
        zeto
          .connect(Alice.signer)
          .transfer(nullifiers, outputs, await transferBlob([0n, 0n]), "0x"),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");
    });

    it("one live tag beside a disabled slot is accepted", async function () {
      const { nullifiers, outputs } = fresh();
      await expect(
        zeto
          .connect(Alice.signer)
          .transfer(nullifiers, outputs, await transferBlob([TAG, 0n]), "0x"),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");
    });

    it("two distinct tags are accepted", async function () {
      const { nullifiers, outputs } = fresh();
      await expect(
        zeto
          .connect(Alice.signer)
          .transfer(
            nullifiers,
            outputs,
            await transferBlob([TAG, OTHER_TAG]),
            "0x",
          ),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");

      // The failed proof rolled back the records made before verification.
      expect(await zeto.clawbackNullifierSpent(TAG)).to.be.false;
      expect(await zeto.clawbackNullifierSpent(OTHER_TAG)).to.be.false;
    });
  });

  // ── clawback key binding ──

  describe("clawback key binding", function () {
    // Every note a proof creates binds the clawback key the token injects.
    // Each case proves the same operation twice: once with its new notes and
    // its clawback key public input set to a key the token never registered,
    // which the verifier refuses, and once under the registered key, which
    // succeeds. The cases show that the token injects its registered key. The
    // witness tests show that the circuits bind every new note to that input.
    let Other: User;

    before(async function () {
      Other = await newUser((await ethers.getSigners())[9]);
    });

    it("deposit refuses a proof made under an unregistered clawback key", async function () {
      this.timeout(600000);
      await (await erc20.connect(deployer).mint(Alice.ethAddress, 100)).wait();
      await (
        await erc20.connect(Alice.signer).approve(zeto.target, 100)
      ).wait();

      const deposit = async (authority: User) => {
        const outputs = [
          newClawbackUTXO(60, Alice, authority),
          newClawbackUTXO(40, Alice, authority),
        ];
        const dp = await proveDeposit(
          outputs,
          [Alice, Alice],
          smtKyc,
          smtCompAllActive,
          Arbiter,
          authority,
          genKeypair(),
        );
        const submit = () =>
          zeto
            .connect(Alice.signer)
            .deposit(
              100,
              dp.outputCommitments,
              encodeDepositProof(
                dp.encryptionNonce,
                dp.ecdhPublicKey,
                dp.encRecv!,
                dp.encArb!,
                dp.encClawback,
                dp.encodedProof,
              ),
              "0x",
            );
        return { outputs, submit };
      };

      await expect(
        (await deposit(Other)).submit(),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");

      const honest = await deposit(ClawbackAuthority);
      await (await honest.submit()).wait();
      await trackUtxos([smtAlice, smtBob], ...honest.outputs);
    });

    it("transfer refuses a proof made under an unregistered clawback key", async function () {
      this.timeout(600000);
      const transfer = async (authority: User) => {
        const inputs = [
          newClawbackUTXO(30, Alice, authority),
          newClawbackUTXO(70, Alice, authority),
        ];
        await mintAndTrack(inputs);
        const outputs = [
          newClawbackUTXO(50, Bob, authority),
          newClawbackUTXO(50, Alice, authority),
        ];
        const tp = await proveTransfer(
          Alice,
          inputs,
          outputs,
          [Bob, Alice],
          smtAlice,
          smtKyc,
          smtCompAllActive,
          Arbiter,
          authority,
          genKeypair(),
        );
        const submit = () =>
          zeto
            .connect(Alice.signer)
            .transfer(
              tp.nullifiers!,
              tp.outputCommitments,
              encodeTransferProof(
                tp.utxosRoot!,
                tp.clawbackNullifiers,
                tp.encryptionNonce,
                tp.ecdhPublicKey,
                tp.encRecv!,
                tp.encArb!,
                tp.encClawback,
                tp.encodedProof,
              ),
              "0x",
            );
        return { outputs, submit };
      };

      await expect(
        (await transfer(Other)).submit(),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");

      const honest = await transfer(ClawbackAuthority);
      await (await honest.submit()).wait();
      await trackUtxos([smtAlice, smtBob], ...honest.outputs);
    });

    it("withdraw refuses a proof made under an unregistered clawback key", async function () {
      this.timeout(600000);
      // `mint` backs the notes with no ERC-20, so fund the payout here.
      await (await erc20.connect(deployer).mint(zeto.target, 80)).wait();

      const withdraw = async (authority: User) => {
        const inputs = [
          newClawbackUTXO(40, Alice, authority),
          newClawbackUTXO(60, Alice, authority),
        ];
        await mintAndTrack(inputs);
        const change = newClawbackUTXO(20, Alice, authority);
        const wp = await proveWithdraw(
          Alice,
          inputs,
          change,
          80,
          smtAlice,
          smtKyc,
          smtCompAllActive,
          Arbiter,
          authority,
          genKeypair(),
        );
        const submit = () =>
          zeto
            .connect(Alice.signer)
            .withdraw(
              80,
              wp.ownerNullifiers!,
              wp.changeCommitment,
              encodeWithdrawProof(
                wp.utxosRoot!,
                wp.clawbackNullifiers,
                wp.encryptionNonce,
                wp.ecdhPublicKey,
                wp.encArb!,
                wp.encClawback,
                wp.encodedProof,
              ),
              "0x",
            );
        return { change, submit };
      };

      await expect(
        (await withdraw(Other)).submit(),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");

      const honest = await withdraw(ClawbackAuthority);
      await (await honest.submit()).wait();
      await trackUtxos([smtAlice, smtBob], honest.change);
    });

    it("forcedTransfer refuses a proof whose new notes bind an unregistered clawback key", async function () {
      this.timeout(600000);
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();

      // The registered authority seizes in both proofs, so only the key the
      // new note binds differs.
      const seize = async (current: User) => {
        const seized = [
          newClawbackUTXO(50, Alice, ClawbackAuthority),
          newClawbackUTXO(50, Alice, ClawbackAuthority),
        ];
        await mintAndTrack(seized);
        const output = newClawbackUTXO(100, Charlie, current);
        const fp = await proveForcedTransfer(
          Alice,
          seized,
          [output, ZERO_UTXO],
          [Charlie, Charlie],
          smtAlice,
          smtKyc,
          smtCompAliceFrozen,
          Arbiter,
          ClawbackAuthority,
          genKeypair(),
          current,
        );
        const submit = () =>
          zeto
            .connect(deployer)
            .forcedTransfer(
              CLAWBACK_KEY_ID,
              fp.outputCommitments,
              encodeForcedTransferProof(
                fp.clawbackNullifiers,
                fp.utxosRoot!,
                fp.enabledInputs!,
                fp.encryptionNonce,
                fp.ecdhPublicKey,
                fp.encRecv!,
                fp.encArb!,
                fp.encClawback,
                fp.encodedProof,
              ),
              "0x",
            );
        return { output, submit };
      };

      await expect((await seize(Other)).submit()).to.be.revertedWithCustomError(
        zeto,
        "InvalidProof",
      );

      const honest = await seize(ClawbackAuthority);
      await (await honest.submit()).wait();
      await trackUtxos([smtAlice, smtBob], honest.output);

      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });
  });

  // ── forced transfer access control ──

  describe("forced transfer access control", function () {
    it("the forced-transfer circuit rejects a clawback private key that does not match the public key", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // FakeClawbackAuthority: different private key → BabyPbk(fakePriv) != seizureAuthorityPublicKey → constraint fails
      const FakeClawbackAuthority = await newUser(
        (await ethers.getSigners())[9],
      );

      await expectCircuitReject(async () => {
        const inputCommitments = [u1, u2].map((u) => u.hash);
        const clawbackNullifiers = inputCommitments.map((c) =>
          computeClawbackNullifier(
            FakeClawbackAuthority.babyJubPrivateKey,
            Alice.babyJubPublicKey,
            c,
          ),
        );
        const enabledInputs = inputCommitments.map((c) => (c !== 0n ? 1 : 0));
        const encryptionNonce = newEncryptionNonce() as BigNumberish;
        const ephKp = genKeypair();
        const out1 = newClawbackUTXO(100, Charlie, ClawbackAuthority);

        const actors = [Alice, Charlie, Charlie];
        const kycProofs = await Promise.all(
          actors.map((a) => kycProof(smtKyc, a.babyJubPublicKey)),
        );
        const compProofs = await Promise.all(
          actors.map((a) =>
            complianceProof(smtCompAliceFrozen, a.babyJubPublicKey),
          ),
        );
        const utxoProofs = await Promise.all(
          inputCommitments.map((c) => utxoProof(smtAlice, c)),
        );

        await generateProof(
          "forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback",
          {
            clawbackNullifiers,
            outputCommitments: [out1.hash, ZERO_UTXO.hash],
            utxosRoot: utxoProofs[0].root,
            identitiesRoot: kycProofs[0].root,
            complianceRoot: compProofs[0].root,
            enabledInputs,
            seizureAuthorityPublicKey: ClawbackAuthority.babyJubPublicKey, // real on-chain clawback authority key
            arbiterPublicKey: Arbiter.babyJubPublicKey,
            clawbackAuthorityPublicKey: ClawbackAuthority.babyJubPublicKey,
            inputCommitments,
            inputValues: [u1, u2].map((u) => BigInt(u.value || 0)),
            inputSalts: [u1, u2].map((u) => u.salt || 0n),
            seizedOwnerPublicKey: Alice.babyJubPublicKey,
            seizureAuthorityPrivateKey:
              FakeClawbackAuthority.formattedPrivateKey, // WRONG key
            utxosMerkleProof: utxoProofs.map((p) => p.siblings),
            identitiesMerkleProof: kycProofs.map((p) => p.siblings),
            complianceMerkleProof: compProofs.map((p) => p.siblings),
            outputValues: [BigInt(out1.value || 0), 0n],
            outputSalts: [out1.salt || 0n, 0n],
            outputOwnerPublicKeys: [
              Charlie.babyJubPublicKey,
              Charlie.babyJubPublicKey,
            ],
            ...stringifyBigInts({
              encryptionNonce,
              ecdhPrivateKey: formatPrivKeyForBabyJub(ephKp.privKey),
            }),
          },
        );
      });
    });

    it("forcedTransfer rejects a proof made under a key other than the registered clawback authority", async function () {
      this.timeout(600000);
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();

      // Each proof is valid for the key it is made under: the seized notes and
      // the new note all bind that key. The token injects the registered key,
      // so only a proof under that key verifies.
      const seize = async (authority: User) => {
        const seized = [
          newClawbackUTXO(50, Alice, authority),
          newClawbackUTXO(50, Alice, authority),
        ];
        await mintAndTrack(seized);
        const output = newClawbackUTXO(100, Charlie, authority);
        const fp = await proveForcedTransfer(
          Alice,
          seized,
          [output, ZERO_UTXO],
          [Charlie, Charlie],
          smtAlice,
          smtKyc,
          smtCompAliceFrozen,
          Arbiter,
          authority,
          genKeypair(),
        );
        const submit = () =>
          zeto
            .connect(deployer)
            .forcedTransfer(
              CLAWBACK_KEY_ID,
              fp.outputCommitments,
              encodeForcedTransferProof(
                fp.clawbackNullifiers,
                fp.utxosRoot!,
                fp.enabledInputs!,
                fp.encryptionNonce,
                fp.ecdhPublicKey,
                fp.encRecv!,
                fp.encArb!,
                fp.encClawback,
                fp.encodedProof,
              ),
              "0x",
            );
        return { output, submit };
      };

      const attacker = await newUser((await ethers.getSigners())[9]);
      const forged = await seize(attacker);
      await expect(forged.submit()).to.be.revertedWithCustomError(
        zeto,
        "InvalidProof",
      );

      // Positive control: the same seizure under the registered key succeeds.
      const honest = await seize(ClawbackAuthority);
      await (await honest.submit()).wait();
      await trackUtxos([smtAlice, smtBob], honest.output);

      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });

    it("forcedTransfer rejects a key ID no clawback authority key is registered under", async function () {
      for (const keyId of [0n, CLAWBACK_KEY_ID + 1n]) {
        await expect(
          zeto.connect(deployer).forcedTransfer(keyId, [1n], "0x", "0x"),
        )
          .to.be.revertedWithCustomError(zeto, "UnknownAuthorityKey")
          .withArgs(keyId);
      }
    });
  });

  // ── proof-field arity ──

  describe("proof-field arity", function () {
    // Every circuit has a fixed public-signal layout, and the codec fills a
    // fixed-size `pi` sequentially from caller-controlled dynamic lengths. A
    // length-preserving shift between two adjacent dynamic fields would yield
    // a public input vector bit-identical to a genuine proof's while the token
    // records different values. The codec's own tests pin each field's arity;
    // these pin that the token reaches those checks on every path.

    const DUMMY_PROOF = {
      pA: [1n, 2n],
      pB: [
        [3n, 4n],
        [5n, 6n],
      ],
      pC: [7n, 8n],
    };
    const words = (n: number, base: bigint) =>
      Array.from({ length: n }, (_, i) => base + BigInt(i));
    const ENC_RECEIVER = 8;
    const ENC_AUTHORITY = 16;

    const transferBlob = async () =>
      encodeTransferProof(
        await zeto.getRoot(),
        [0n, 0n],
        1,
        [1, 2],
        words(ENC_RECEIVER, 3000n),
        words(ENC_AUTHORITY, 4000n),
        words(ENC_AUTHORITY, 5000n),
        DUMMY_PROOF,
      );

    it("transfer rejects more than two inputs", async function () {
      // A third input pads the call to the batch size, which this token has
      // no circuit for.
      await expect(
        zeto
          .connect(Alice.signer)
          .transfer([0xa1, 0xa2, 0xa3], [0xb1], await transferBlob(), "0x"),
      )
        .to.be.revertedWithCustomError(zeto, "InvalidProofFieldArity")
        .withArgs(2, 10);
    });

    it("withdraw rejects more than two inputs", async function () {
      await expect(
        zeto
          .connect(Alice.signer)
          .withdraw(
            1,
            [0xa1, 0xa2, 0xa3],
            0xb1,
            encodeWithdrawProof(
              await zeto.getRoot(),
              [0n, 0n],
              1,
              [1, 2],
              words(ENC_AUTHORITY, 4000n),
              words(ENC_AUTHORITY, 5000n),
              DUMMY_PROOF,
            ),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "InvalidProofFieldArity")
        .withArgs(2, 10);
    });

    it("forcedTransfer rejects more than two seized notes", async function () {
      await expect(
        zeto
          .connect(deployer)
          .forcedTransfer(
            CLAWBACK_KEY_ID,
            [0xb1],
            encodeForcedTransferProof(
              [0xc1n, 0xc2n, 0xc3n],
              await zeto.getRoot(),
              [1, 1],
              1,
              [1, 2],
              words(ENC_RECEIVER, 3000n),
              words(ENC_AUTHORITY, 4000n),
              words(ENC_AUTHORITY, 5000n),
              DUMMY_PROOF,
            ),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "InvalidProofFieldArity")
        .withArgs(2, 3);
    });

    it("deposit rejects a third output commitment", async function () {
      await expect(
        zeto
          .connect(Alice.signer)
          .deposit(
            1,
            [0xb1, 0xb2, 0xb3],
            encodeDepositProof(
              1,
              [1, 2],
              words(ENC_RECEIVER, 3000n),
              words(ENC_AUTHORITY, 4000n),
              words(ENC_AUTHORITY, 5000n),
              DUMMY_PROOF,
            ),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "InvalidProofFieldArity")
        .withArgs(2, 3);
    });
    it("arity-shifted transfer proof cannot desynchronize the two nullifier families", async function () {
      this.timeout(600000);
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();

      const u1 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // 1. Spend both notes honestly. Both nullifier families are now marked.
      const ephKp1 = genKeypair();
      const honest = await proveTransfer(
        Alice,
        [u1, u2],
        [
          newClawbackUTXO(60, Bob, ClawbackAuthority),
          newClawbackUTXO(40, Alice, ClawbackAuthority),
        ],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp1,
      );
      await (
        await zeto.connect(Alice.signer).transfer(
          honest.nullifiers!.filter((n) => n !== 0n),
          honest.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            honest.utxosRoot!,
            honest.clawbackNullifiers,
            honest.encryptionNonce,
            honest.ecdhPublicKey,
            honest.encRecv!,
            honest.encArb!,
            honest.encClawback,
            honest.encodedProof,
          ),
          "0x",
        )
      ).wait();
      await trackUtxos(
        [smtAlice, smtBob],
        ...honest.outputCommitments
          .filter((c) => c !== 0n)
          .map((c) => ({ hash: c, value: 50 }) as UTXO),
      );

      const ownerN = honest.nullifiers!;
      const clawbackN = honest.clawbackNullifiers;
      expect(await zeto.ownerNullifierSpent(ownerN[0])).to.be.true;
      expect(await zeto.clawbackNullifierSpent(clawbackN[0])).to.be.true;

      // 2. Build a second genuine proof spending the very same notes again.
      const stolen1 = newClawbackUTXO(60, Bob, ClawbackAuthority);
      const stolen2 = newClawbackUTXO(40, Bob, ClawbackAuthority);
      const ephKp2 = genKeypair();
      const replay = await proveTransfer(
        Alice,
        [u1, u2],
        [stolen1, stolen2],
        [Bob, Bob],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp2,
      );

      // Submitted honestly it is rejected: the notes are spent.
      await expect(
        zeto.connect(Alice.signer).transfer(
          replay.nullifiers!.filter((n) => n !== 0n),
          replay.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            replay.utxosRoot!,
            replay.clawbackNullifiers,
            replay.encryptionNonce,
            replay.ecdhPublicKey,
            replay.encRecv!,
            replay.encArb!,
            replay.encClawback,
            replay.encodedProof,
          ),
          "0x",
        ),
      )
        .to.be.revertedWithCustomError(zeto, "ClawbackNullifierAlreadySpent")
        .withArgs(replay.clawbackNullifiers[0]);

      // 3. Re-pack the same proof bytes so the codec would shift the two
      //    nullifier families by exactly two slots. pi would be bit-identical
      //    to the honest vector, so the Groth16 proof would still verify, but
      //    the contract would mark the clawback tags in the owner mapping and
      //    mark nothing at all in the clawback mapping — re-spending fully
      //    spent notes.
      const shiftedEncClawback = [
        ...(replay.encClawback as any[]),
        ownerN[0],
        ownerN[1],
      ];
      expect(shiftedEncClawback.length).to.equal(ENC_AUTHORITY + 2);

      await expect(
        zeto.connect(Alice.signer).transfer(
          clawbackN as any, // clawback tags posing as owner nullifiers
          replay.outputCommitments.filter((c) => c !== 0n),
          encodeTransferProof(
            replay.utxosRoot!,
            [], // clawback nullifiers emptied to preserve total length
            replay.encryptionNonce,
            replay.ecdhPublicKey,
            replay.encRecv!,
            replay.encArb!,
            shiftedEncClawback,
            replay.encodedProof,
          ),
          "0x",
        ),
      )
        .to.be.revertedWithCustomError(zeto, "InvalidProofFieldArity")
        .withArgs(2, 0);

      // The notes stayed spent and no new commitment was created.
      expect(await zeto.ownerNullifierSpent(clawbackN[0])).to.be.false;
      for (const c of replay.outputCommitments) {
        if (c !== 0n) expect(await zeto.spent(c)).to.equal(0n); // UTXOStatus.UNKNOWN
      }
    });
  });

  // ── withdraw checks-effects-interactions ──

  describe("withdraw reentrancy", function () {
    let malicious: any;
    // This block needs the pool backed by a callback-capable ERC-20, and
    // `setERC20` is one-shot, so it runs against its own token instance with
    // its own commitments mirror.
    let zeto: any;
    let deployer: Signer;
    let smt: Merkletree;

    async function mintAndTrack(utxos: UTXO[]) {
      await mintInto(zeto, deployer, [smt], utxos);
    }

    before(async function () {
      this.timeout(600000);
      malicious = await (
        await ethers.getContractFactory("ReentrantWithdrawERC20")
      ).deploy();
      await malicious.waitForDeployment();
      ({
        owner: deployer,
        token: zeto,
        smt,
      } = await deployTokenBackedBy(malicious.target, "reentrancy"));
      // Fund the pool's reserves.
      await (await malicious.mint(zeto.target, 1000)).wait();
    });

    it("a reentrant ERC-20 callback cannot redeem the same note twice", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // Full withdrawal: the change slot is zero, so the nested call inserts no
      // leaf and cannot be stopped by a duplicate-commitment revert. That keeps
      // the ordering defect, rather than output validation, the thing under test.
      const ephKp = genKeypair();
      const wp = await proveWithdraw(
        Alice,
        [u1, u2],
        ZERO_UTXO,
        100,
        smt,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      const proofBytes = encodeWithdrawProof(
        wp.utxosRoot!,
        wp.clawbackNullifiers,
        wp.encryptionNonce,
        wp.ecdhPublicKey,
        wp.encArb!,
        wp.encClawback,
        wp.encodedProof,
      );
      const args = [
        100,
        wp.ownerNullifiers!,
        wp.changeCommitment,
        proofBytes,
        "0x",
      ];

      // The nested call comes from the token, so its msg.sender is the token.
      // Bind a second proof to that recipient; otherwise the nested call would
      // fail the recipient binding and never reach the spend check under test.
      const nested = await proveWithdraw(
        Alice,
        [u1, u2],
        ZERO_UTXO,
        100,
        smt,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
        malicious.target,
      );
      await (
        await malicious.arm(
          zeto.target,
          zeto.interface.encodeFunctionData("withdraw", [
            100,
            nested.ownerNullifiers!,
            nested.changeCommitment,
            encodeWithdrawProof(
              nested.utxosRoot!,
              nested.clawbackNullifiers,
              nested.encryptionNonce,
              nested.ecdhPublicKey,
              nested.encArb!,
              nested.encClawback,
              nested.encodedProof,
            ),
            "0x",
          ] as any),
        )
      ).wait();

      const poolBefore = await malicious.balanceOf(zeto.target);
      await (
        await zeto.connect(Alice.signer).withdraw(...(args as any))
      ).wait();
      const poolAfter = await malicious.balanceOf(zeto.target);

      // The callback fired, but the note must only ever pay out once.
      expect(await malicious.reentered()).to.be.true;
      expect(await malicious.reentrySucceeded()).to.be.false;
      expect(poolBefore - poolAfter).to.equal(100n);

      // Both nullifier families are marked exactly once by the outer call.
      for (const n of wp.ownerNullifiers!) {
        if (n !== 0n) expect(await zeto.ownerNullifierSpent(n)).to.be.true;
      }
      for (const n of wp.clawbackNullifiers) {
        if (n !== 0n) expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }

      // Replaying the proof stops on its clawback nullifiers, which are
      // recorded before the owner nullifiers are checked.
      await expect(zeto.connect(Alice.signer).withdraw(...(args as any)))
        .to.be.revertedWithCustomError(zeto, "ClawbackNullifierAlreadySpent")
        .withArgs(wp.clawbackNullifiers[0]);
    });

    it("a failing ERC-20 transfer reverts the whole withdrawal", async function () {
      this.timeout(600000);
      // A pool backed by a token it holds no reserves of, so the payout fails.
      const empty = await (
        await ethers.getContractFactory("ReentrantWithdrawERC20")
      ).deploy();
      await empty.waitForDeployment();
      const {
        owner: emptyOwner,
        token: emptyZeto,
        smt: emptySmt,
      } = await deployTokenBackedBy(empty.target, "reentrancy-empty");

      const u1 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(50, Alice, ClawbackAuthority);
      await mintInto(emptyZeto, emptyOwner, [emptySmt], [u1, u2]);

      const ephKp = genKeypair();
      const wp = await proveWithdraw(
        Alice,
        [u1, u2],
        ZERO_UTXO,
        100,
        emptySmt,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      await expect(
        emptyZeto
          .connect(Alice.signer)
          .withdraw(
            100,
            wp.ownerNullifiers!,
            wp.changeCommitment,
            encodeWithdrawProof(
              wp.utxosRoot!,
              wp.clawbackNullifiers,
              wp.encryptionNonce,
              wp.ecdhPublicKey,
              wp.encArb!,
              wp.encClawback,
              wp.encodedProof,
            ),
            "0x",
          ),
      ).to.be.revertedWithCustomError(empty, "ERC20InsufficientBalance");

      // The revert rolls the spend back: both notes remain spendable.
      for (const n of wp.ownerNullifiers!) {
        if (n !== 0n)
          expect(await emptyZeto.ownerNullifierSpent(n)).to.be.false;
      }
      for (const n of wp.clawbackNullifiers) {
        if (n !== 0n)
          expect(await emptyZeto.clawbackNullifierSpent(n)).to.be.false;
      }
    });

    it("a partial withdrawal with a change note still succeeds", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(70, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      const changeUtxo = newClawbackUTXO(25, Alice, ClawbackAuthority);
      const ephKp = genKeypair();
      const wp = await proveWithdraw(
        Alice,
        [u1, u2],
        changeUtxo,
        75,
        smt,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );

      const before = await malicious.balanceOf(Alice.ethAddress);
      await (
        await zeto
          .connect(Alice.signer)
          .withdraw(
            75,
            wp.ownerNullifiers!,
            wp.changeCommitment,
            encodeWithdrawProof(
              wp.utxosRoot!,
              wp.clawbackNullifiers,
              wp.encryptionNonce,
              wp.ecdhPublicKey,
              wp.encArb!,
              wp.encClawback,
              wp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      expect((await malicious.balanceOf(Alice.ethAddress)) - before).to.equal(
        75n,
      );
      await trackUtxos([smt], changeUtxo);
    });
  });

  // ── verification without spending ──

  describe("constructPublicSignalsAndVerifyProof", function () {
    before(async function () {
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });

    it("verifies a transfer proof without recording any nullifier", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(35, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(65, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      const out1 = newClawbackUTXO(65, Bob, ClawbackAuthority);
      const out2 = newClawbackUTXO(35, Alice, ClawbackAuthority);
      const tp = await proveTransfer(
        Alice,
        [u1, u2],
        [out1, out2],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      const proofBytes = encodeTransferProof(
        tp.utxosRoot!,
        tp.clawbackNullifiers,
        tp.encryptionNonce,
        tp.ecdhPublicKey,
        tp.encRecv!,
        tp.encArb!,
        tp.encClawback,
        tp.encodedProof,
      );
      const args = [tp.nullifiers!, tp.outputCommitments, proofBytes, false];

      // The proof verifies, so the reads below follow a call that ran in full.
      expect(
        await zeto
          .connect(Alice.signer)
          .constructPublicSignalsAndVerifyProof.staticCall(...args),
      ).to.be.true;
      await (
        await zeto
          .connect(Alice.signer)
          .constructPublicSignalsAndVerifyProof(...args)
      ).wait();
      for (const n of tp.clawbackNullifiers) {
        expect(await zeto.clawbackNullifierSpent(n)).to.be.false;
      }
      for (const n of tp.nullifiers!) {
        expect(await zeto.ownerNullifierSpent(n)).to.be.false;
      }

      // Nothing was spent, so the same proof still transfers the notes.
      await (
        await zeto
          .connect(Alice.signer)
          .transfer(tp.nullifiers!, tp.outputCommitments, proofBytes, "0x")
      ).wait();
      for (const n of tp.clawbackNullifiers) {
        expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }
      await trackUtxos([smtAlice, smtBob], out1, out2);
    });
  });

  // ── arbiter rotation and upgrade ──

  describe("arbiter rotation and UUPS upgrade", function () {
    // Rotating the arbiter changes the key every later proof is sealed to, so
    // this block runs against a token of its own. Its second case upgrades the
    // token the first case left behind.
    let owner: Signer;
    let token: any;
    let smt: Merkletree;
    let NewArbiter: User;
    let aliceChange: UTXO;
    let spent: { owner: BigInt[]; clawback: BigInt[] };

    before(async function () {
      this.timeout(600000);
      ({ owner, token, smt } = await deployTokenBackedBy(
        erc20.target,
        "arbiter-rotation",
      ));
      NewArbiter = await newUser((await ethers.getSigners())[7]);
    });

    it("after a rotation, proofs are sealed to the new arbiter and events carry its key ID", async function () {
      this.timeout(600000);
      await expect(token.connect(owner).setArbiter(NewArbiter.babyJubPublicKey))
        .to.emit(token, "ArbiterUpdated")
        .withArgs(NewArbiter.babyJubPublicKey, 2);

      const u1 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      await mintInto(token, owner, [smt], [u1, u2]);
      const toBob = newClawbackUTXO(70, Bob, ClawbackAuthority);
      aliceChange = newClawbackUTXO(30, Alice, ClawbackAuthority);
      const submit = (tp: ProveResult) =>
        token
          .connect(Alice.signer)
          .transfer(
            tp.nullifiers!,
            tp.outputCommitments,
            encodeTransferProof(
              tp.utxosRoot!,
              tp.clawbackNullifiers,
              tp.encryptionNonce,
              tp.ecdhPublicKey,
              tp.encRecv!,
              tp.encArb!,
              tp.encClawback,
              tp.encodedProof,
            ),
            "0x",
          );

      // A proof sealed to the arbiter the token no longer injects is refused.
      const stale = await proveTransfer(
        Alice,
        [u1, u2],
        [toBob, aliceChange],
        [Bob, Alice],
        smt,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      await expect(submit(stale)).to.be.revertedWithCustomError(
        token,
        "InvalidProof",
      );

      const ephKp = genKeypair();
      const tp = await proveTransfer(
        Alice,
        [u1, u2],
        [toBob, aliceChange],
        [Bob, Alice],
        smt,
        smtKyc,
        smtCompAllActive,
        NewArbiter,
        ClawbackAuthority,
        ephKp,
      );
      const result = await (await submit(tp)).wait();
      await trackUtxos([smt], toBob, aliceChange);
      spent = { owner: tp.nullifiers!, clawback: tp.clawbackNullifiers };

      const ev = findEvent(token, result!, "UTXOTransferFreezeClawback");
      expect(ev!.args.arbiterKeyId).to.equal(2);
      const arbPlain = decryptAuthority(
        ev!.args.encryptedValuesForArbiter,
        NewArbiter.babyJubPrivateKey,
        ephKp.pubKey,
        ev!.args.encryptionNonce,
      );
      expect(arbPlain[0]).to.equal(Alice.babyJubPublicKey[0]); // senderPubX
      expect(arbPlain[2]).to.equal(60n); // in1Value
      expect(arbPlain[4]).to.equal(40n); // in2Value

      // The earlier key stays resolvable by the ID its events carry.
      expect(await token.getArbiterKey(1)).to.deep.equal(
        Arbiter.babyJubPublicKey,
      );
    });

    it("a UUPS upgrade keeps the keys, roots, and spent sets", async function () {
      this.timeout(600000);
      const implBefore = await upgrades.erc1967.getImplementationAddress(
        token.target,
      );
      const roots = async () => [
        await token.getRoot(),
        await token.getIdentitiesRoot(),
        await token.getComplianceRoot(),
      ];
      const rootsBefore = await roots();
      const verifierBefore = await token.getForcedTransferVerifier();

      // Upgrading through the plugin also validates the new implementation
      // and its storage layout against the deployed one.
      const { libraries } = await deployDependencies();
      const factory = await getLinkedContractFactory(TOKEN, libraries);
      await upgrades.upgradeProxy(token.target, factory.connect(owner), {
        kind: "uups",
        unsafeAllow: ["delegatecall", "external-library-linking"],
        redeployImplementation: "always",
      } as any);
      expect(
        await upgrades.erc1967.getImplementationAddress(token.target),
      ).to.not.equal(implBefore);

      expect(await roots()).to.deep.equal(rootsBefore);
      expect(await token.getForcedTransferVerifier()).to.equal(verifierBefore);
      expect(await token.getArbiterKeyId()).to.equal(2);
      expect(await token.getArbiter()).to.deep.equal(
        NewArbiter.babyJubPublicKey,
      );
      expect(await token.getArbiterKey(1)).to.deep.equal(
        Arbiter.babyJubPublicKey,
      );
      for (const n of spent.owner) {
        expect(await token.ownerNullifierSpent(n)).to.be.true;
      }
      for (const n of spent.clawback) {
        expect(await token.clawbackNullifierSpent(n)).to.be.true;
      }
      expect(await token.clawbackAuthorityCount()).to.equal(1);
      expect(await token.getClawbackAuthority(CLAWBACK_KEY_ID)).to.deep.equal(
        ClawbackAuthority.babyJubPublicKey,
      );
      await expect(token.connect(owner).setERC20(erc20.target))
        .to.be.revertedWithCustomError(token, "ERC20AlreadySet")
        .withArgs(erc20.target);

      // The upgraded token still spends a note created before the upgrade.
      const tp = await proveTransfer(
        Alice,
        [aliceChange, ZERO_UTXO],
        [
          newClawbackUTXO(10, Bob, ClawbackAuthority),
          newClawbackUTXO(20, Alice, ClawbackAuthority),
        ],
        [Bob, Alice],
        smt,
        smtKyc,
        smtCompAllActive,
        NewArbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      await (
        await token.connect(Alice.signer).transfer(
          tp.nullifiers!.filter((n) => n !== 0n),
          tp.outputCommitments,
          encodeTransferProof(
            tp.utxosRoot!,
            tp.clawbackNullifiers,
            tp.encryptionNonce,
            tp.ecdhPublicKey,
            tp.encRecv!,
            tp.encArb!,
            tp.encClawback,
            tp.encodedProof,
          ),
          "0x",
        )
      ).wait();
      expect(await token.clawbackNullifierSpent(tp.clawbackNullifiers[0])).to.be
        .true;
    });
  });
  // ── clawback authority rotation ──

  describe("clawback authority rotation", function () {
    // A rotation changes the key every later note binds, so this block runs
    // against a token of its own. Its cases run in order: the first acts
    // under the first key, the second rotates, and each later case uses the
    // notes and nullifiers the first left behind. The last cases retire the
    // first key and then rotate away from the second.
    const NEW_CLAWBACK_KEY_ID = 2n;
    // The arbiter rotates twice, so an event that swaps the arbiter and
    // clawback key IDs fails its check.
    const NEW_ARBITER_KEY_ID = 3n;

    let owner: Signer;
    let token: any;
    let smt: Merkletree;
    let NewClawbackAuthority: User;
    let NewArbiter: User;
    let spentByAlice: UTXO[];
    let aliceSpend: ProveResult;
    let seizedByFirstKey: UTXO[];
    let firstKeySeizure: ProveResult;
    let staleInput: UTXO;
    let staleTransfer: ProveResult;
    let deposited: UTXO[];

    before(async function () {
      this.timeout(600000);
      ({ owner, token, smt } = await deployTokenBackedBy(
        erc20.target,
        "clawback-rotation",
      ));
      const signers = await ethers.getSigners();
      NewClawbackAuthority = await newUser(signers[7]);
      NewArbiter = await newUser(signers[9]);
    });

    function transfer(tp: ProveResult) {
      return token.connect(Alice.signer).transfer(
        tp.nullifiers!.filter((n) => n !== 0n),
        tp.outputCommitments,
        encodeTransferProof(
          tp.utxosRoot!,
          tp.clawbackNullifiers,
          tp.encryptionNonce,
          tp.ecdhPublicKey,
          tp.encRecv!,
          tp.encArb!,
          tp.encClawback,
          tp.encodedProof,
        ),
        "0x",
      );
    }

    function seize(
      clawbackKeyId: bigint,
      fp: ProveResult,
      forcedTransfer = token.connect(owner).forcedTransfer,
    ) {
      return forcedTransfer(
        clawbackKeyId,
        fp.outputCommitments,
        encodeForcedTransferProof(
          fp.clawbackNullifiers,
          fp.utxosRoot!,
          fp.enabledInputs!,
          fp.encryptionNonce,
          fp.ecdhPublicKey,
          fp.encRecv!,
          fp.encArb!,
          fp.encClawback,
          fp.encodedProof,
        ),
        "0x",
      );
    }

    async function setCompliance(comp: Merkletree) {
      const root = (await complianceProof(comp, Alice.babyJubPublicKey)).root;
      await (await token.connect(owner).setComplianceRoot(root, "0x")).wait();
    }

    /**
     * Recovers output `slot` of an operation event as its owner's wallet
     * does, from the event alone: decrypts the receiver ciphertext with the
     * event's ephemeral key, then recomputes the commitment under the key that
     * `clawbackKeyId` names.
     */
    async function commitmentFromEvent(
      ev: any,
      slot: number,
      owner: User,
      clawbackKeyId: bigint,
    ) {
      const [value, salt] = poseidonDecrypt(
        toBigInts(ev.args.encryptedValuesForReceiver).slice(
          4 * slot,
          4 * slot + 4,
        ),
        genEcdhSharedKey(
          owner.babyJubPrivateKey,
          toBigInts(ev.args.ecdhPublicKey),
        ),
        ev.args.encryptionNonce,
        2,
      );
      return newClawbackNote(
        value,
        owner.babyJubPublicKey,
        [...(await token.getClawbackAuthority(clawbackKeyId))],
        salt,
      ).hash;
    }

    it("setup: under the first key, Alice spends one pair of notes and the first key seizes another", async function () {
      this.timeout(600000);
      spentByAlice = [
        newClawbackUTXO(30, Alice, ClawbackAuthority),
        newClawbackUTXO(70, Alice, ClawbackAuthority),
      ];
      seizedByFirstKey = [
        newClawbackUTXO(40, Alice, ClawbackAuthority),
        newClawbackUTXO(60, Alice, ClawbackAuthority),
      ];
      staleInput = newClawbackUTXO(50, Alice, ClawbackAuthority);
      await mintInto(token, owner, [smt], spentByAlice);
      await mintInto(token, owner, [smt], seizedByFirstKey);
      await mintInto(token, owner, [smt], [staleInput]);

      const toBob = [
        newClawbackUTXO(30, Bob, ClawbackAuthority),
        newClawbackUTXO(70, Bob, ClawbackAuthority),
      ];
      aliceSpend = await proveTransfer(
        Alice,
        spentByAlice,
        toBob,
        [Bob, Bob],
        smt,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      await (await transfer(aliceSpend)).wait();
      await trackUtxos([smt], ...toBob);

      await setCompliance(smtCompAliceFrozen);
      const toCharlie = newClawbackUTXO(100, Charlie, ClawbackAuthority);
      firstKeySeizure = await proveForcedTransfer(
        Alice,
        seizedByFirstKey,
        [toCharlie, ZERO_UTXO],
        [Charlie, Charlie],
        smt,
        smtKyc,
        smtCompAliceFrozen,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      await (await seize(CLAWBACK_KEY_ID, firstKeySeizure)).wait();
      await trackUtxos([smt], toCharlie);
      await setCompliance(smtCompAllActive);

      // Built now and submitted after the rotation. It seals to the arbiter
      // in force at submission, so the clawback key its outputs bind is the
      // only stale input.
      staleTransfer = await proveTransfer(
        Alice,
        [staleInput, ZERO_UTXO],
        [
          newClawbackUTXO(20, Bob, ClawbackAuthority),
          newClawbackUTXO(30, Alice, ClawbackAuthority),
        ],
        [Bob, Alice],
        smt,
        smtKyc,
        smtCompAllActive,
        NewArbiter,
        ClawbackAuthority,
        genKeypair(),
      );
    });

    it("addClawbackAuthority makes the new key current and keeps the first key resolvable", async function () {
      await expect(
        token
          .connect(owner)
          .addClawbackAuthority(NewClawbackAuthority.babyJubPublicKey),
      )
        .to.emit(token, "ClawbackAuthorityUpdated")
        .withArgs(NewClawbackAuthority.babyJubPublicKey, NEW_CLAWBACK_KEY_ID);

      expect(await token.getCurrentClawbackKeyId()).to.equal(
        NEW_CLAWBACK_KEY_ID,
      );
      expect(await token.getCurrentClawbackAuthority()).to.deep.equal(
        NewClawbackAuthority.babyJubPublicKey,
      );
      expect(await token.clawbackAuthorityCount()).to.equal(2);
      expect(await token.getClawbackAuthority(CLAWBACK_KEY_ID)).to.deep.equal(
        ClawbackAuthority.babyJubPublicKey,
      );
      expect(
        await token.getClawbackAuthorityKeyId(
          ClawbackAuthority.babyJubPublicKey,
        ),
      ).to.equal(CLAWBACK_KEY_ID);
      expect(
        await token.getClawbackAuthorityKeyId(
          NewClawbackAuthority.babyJubPublicKey,
        ),
      ).to.equal(NEW_CLAWBACK_KEY_ID);
      expect(
        await token.getClawbackAuthorityKeyId(Arbiter.babyJubPublicKey),
      ).to.equal(0);

      // Key ID 0 and an ID past the last one name no key, for the lookup and
      // for a seizure alike.
      for (const keyId of [0n, NEW_CLAWBACK_KEY_ID + 1n]) {
        await expect(token.getClawbackAuthority(keyId))
          .to.be.revertedWithCustomError(token, "UnknownAuthorityKey")
          .withArgs(keyId);
        await expect(
          token.connect(owner).forcedTransfer(keyId, [1n], "0x", "0x"),
        )
          .to.be.revertedWithCustomError(token, "UnknownAuthorityKey")
          .withArgs(keyId);
      }

      // Neither key can be registered again, and the refusal changes nothing.
      for (const [key, keyId] of [
        [ClawbackAuthority.babyJubPublicKey, CLAWBACK_KEY_ID],
        [NewClawbackAuthority.babyJubPublicKey, NEW_CLAWBACK_KEY_ID],
      ] as const) {
        await expect(token.connect(owner).addClawbackAuthority(key))
          .to.be.revertedWithCustomError(token, "AuthorityKeyAlreadyRegistered")
          .withArgs(keyId);
      }
      expect(await token.getCurrentClawbackKeyId()).to.equal(
        NEW_CLAWBACK_KEY_ID,
      );
      expect(await token.clawbackAuthorityCount()).to.equal(2);

      await (await token.connect(owner).setArbiter(genKeypair().pubKey)).wait();
      await expect(token.connect(owner).setArbiter(NewArbiter.babyJubPublicKey))
        .to.emit(token, "ArbiterUpdated")
        .withArgs(NewArbiter.babyJubPublicKey, NEW_ARBITER_KEY_ID);
    });

    it("Alice cannot spend a note the first key seized, under either key", async function () {
      this.timeout(600000);
      const outputs = [
        newClawbackUTXO(40, Bob, NewClawbackAuthority),
        newClawbackUTXO(60, Bob, NewClawbackAuthority),
      ];
      const prove = (inputAuthority: User) =>
        proveTransfer(
          Alice,
          seizedByFirstKey,
          outputs,
          [Bob, Bob],
          smt,
          smtKyc,
          smtCompAllActive,
          NewArbiter,
          NewClawbackAuthority,
          genKeypair(),
          [inputAuthority, inputAuthority],
        );

      // Under the key the notes bind, she derives the clawback nullifiers
      // the seizure recorded.
      const tp = await prove(ClawbackAuthority);
      expect(tp.clawbackNullifiers).to.deep.equal(
        firstKeySeizure.clawbackNullifiers,
      );
      await expect(transfer(tp))
        .to.be.revertedWithCustomError(token, "ClawbackNullifierAlreadySpent")
        .withArgs(firstKeySeizure.clawbackNullifiers[0]);

      // The new key would derive fresh ones, but the commitments bind the
      // first key, so no proof opens them under the new one.
      await expectCircuitReject(() => prove(NewClawbackAuthority));
    });

    it("neither key can seize a note Alice spent under the first key", async function () {
      this.timeout(600000);
      await setCompliance(smtCompAliceFrozen);
      const outputs = [
        newClawbackUTXO(100, Charlie, NewClawbackAuthority),
        ZERO_UTXO,
      ];
      const prove = (seizer: User) =>
        proveForcedTransfer(
          Alice,
          spentByAlice,
          outputs,
          [Charlie, Charlie],
          smt,
          smtKyc,
          smtCompAliceFrozen,
          NewArbiter,
          seizer,
          genKeypair(),
          NewClawbackAuthority,
        );

      // The new key cannot open notes that bind the first key.
      await expectCircuitReject(() => prove(NewClawbackAuthority));

      // The first key derives the clawback nullifiers Alice's spend recorded.
      const fp = await prove(ClawbackAuthority);
      expect(fp.clawbackNullifiers).to.deep.equal(
        aliceSpend.clawbackNullifiers,
      );
      await expect(seize(CLAWBACK_KEY_ID, fp))
        .to.be.revertedWithCustomError(token, "ClawbackNullifierAlreadySpent")
        .withArgs(aliceSpend.clawbackNullifiers[0]);
    });

    it("the first key seizes a note it binds, and every new note binds the new key", async function () {
      this.timeout(600000);
      await setCompliance(smtCompAliceFrozen);
      const seized = [
        newClawbackUTXO(60, Alice, ClawbackAuthority),
        newClawbackUTXO(40, Alice, ClawbackAuthority),
      ];
      await mintInto(token, owner, [smt], seized);
      const toBob = newClawbackUTXO(70, Bob, NewClawbackAuthority);
      const changeBack = newClawbackUTXO(30, Alice, NewClawbackAuthority);
      const ephKp = genKeypair();
      const fp = await proveForcedTransfer(
        Alice,
        seized,
        [toBob, changeBack],
        [Bob, Alice],
        smt,
        smtKyc,
        smtCompAliceFrozen,
        NewArbiter,
        ClawbackAuthority,
        ephKp,
        NewClawbackAuthority,
      );

      // The token injects the key the call names as the seizure key, so the
      // same proof under the new key's ID fails verification.
      await expect(
        seize(NEW_CLAWBACK_KEY_ID, fp),
      ).to.be.revertedWithCustomError(token, "InvalidProof");
      expect(await token.clawbackNullifierSpent(fp.clawbackNullifiers[0])).to.be
        .false;

      const result = await (await seize(CLAWBACK_KEY_ID, fp)).wait();
      await trackUtxos([smt], toBob, changeBack);
      for (const n of fp.clawbackNullifiers) {
        expect(await token.clawbackNullifierSpent(n)).to.be.true;
      }

      const ev = findEvent(token, result!, "UTXOForcedTransferFreezeClawback");
      expect(ev!.args.arbiterKeyId).to.equal(NEW_ARBITER_KEY_ID);
      expect(ev!.args.seizureClawbackKeyId).to.equal(CLAWBACK_KEY_ID);
      expect(ev!.args.outputClawbackKeyId).to.equal(NEW_CLAWBACK_KEY_ID);
      expect(ev!.args.outputs).to.deep.equal([toBob.hash, changeBack.hash]);
      const outputKeyId = ev!.args.outputClawbackKeyId;
      expect(await commitmentFromEvent(ev, 0, Bob, outputKeyId)).to.equal(
        toBob.hash,
      );
      expect(await commitmentFromEvent(ev, 1, Alice, outputKeyId)).to.equal(
        changeBack.hash,
      );

      // The transaction secrets are sealed to the new key, not the seizing one.
      const ecdh = toBigInts(ev!.args.ecdhPublicKey);
      const cbPlain = decryptAuthority(
        ev!.args.encryptedValuesForClawbackAuthority,
        NewClawbackAuthority.babyJubPrivateKey,
        ecdh,
        ev!.args.encryptionNonce,
      );
      expect(cbPlain).to.deep.equal(
        decryptAuthority(
          ev!.args.encryptedValuesForArbiter,
          NewArbiter.babyJubPrivateKey,
          ecdh,
          ev!.args.encryptionNonce,
        ),
      );
      expect(cbPlain.slice(0, 2)).to.deep.equal(Alice.babyJubPublicKey);
    });

    it("a deposit binds the new key, and its event alone recovers the notes", async function () {
      this.timeout(600000);
      await setCompliance(smtCompAllActive);
      deposited = [
        newClawbackUTXO(60, Alice, NewClawbackAuthority),
        newClawbackUTXO(40, Alice, NewClawbackAuthority),
      ];
      await (await erc20.connect(deployer).mint(Alice.ethAddress, 100)).wait();
      await (
        await erc20.connect(Alice.signer).approve(token.target, 100)
      ).wait();
      const dp = await proveDeposit(
        deposited,
        [Alice, Alice],
        smtKyc,
        smtCompAllActive,
        NewArbiter,
        NewClawbackAuthority,
        genKeypair(),
      );
      const result = await (
        await token
          .connect(Alice.signer)
          .deposit(
            100,
            dp.outputCommitments,
            encodeDepositProof(
              dp.encryptionNonce,
              dp.ecdhPublicKey,
              dp.encRecv!,
              dp.encArb!,
              dp.encClawback,
              dp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      await trackUtxos([smt], ...deposited);

      const ev = findEvent(token, result!, "UTXODepositFreezeClawback");
      expect(ev!.args.arbiterKeyId).to.equal(NEW_ARBITER_KEY_ID);
      expect(ev!.args.clawbackKeyId).to.equal(NEW_CLAWBACK_KEY_ID);
      for (const [i, note] of deposited.entries()) {
        expect(
          await commitmentFromEvent(ev, i, Alice, ev!.args.clawbackKeyId),
        ).to.equal(note.hash);
      }
    });

    it("a proof built before the rotation is refused, and a spend of notes under both keys succeeds", async function () {
      this.timeout(600000);
      await setCompliance(smtCompAllActive);
      // Its new notes bind the first key, which the token no longer injects.
      await expect(transfer(staleTransfer)).to.be.revertedWithCustomError(
        token,
        "InvalidProof",
      );
      expect(
        await token.clawbackNullifierSpent(staleTransfer.clawbackNullifiers[0]),
      ).to.be.false;

      const toBob = newClawbackUTXO(80, Bob, NewClawbackAuthority);
      const change = newClawbackUTXO(30, Alice, NewClawbackAuthority);
      const tp = await proveTransfer(
        Alice,
        [staleInput, deposited[0]],
        [toBob, change],
        [Bob, Alice],
        smt,
        smtKyc,
        smtCompAllActive,
        NewArbiter,
        NewClawbackAuthority,
        genKeypair(),
        [ClawbackAuthority, NewClawbackAuthority],
      );
      // Each input derives its clawback nullifier under the key it binds.
      expect(tp.clawbackNullifiers[0]).to.equal(
        staleTransfer.clawbackNullifiers[0],
      );
      const result = await (await transfer(tp)).wait();
      await trackUtxos([smt], toBob, change);
      for (const n of tp.clawbackNullifiers) {
        expect(await token.clawbackNullifierSpent(n)).to.be.true;
      }

      const ev = findEvent(token, result!, "UTXOTransferFreezeClawback");
      expect(ev!.args.arbiterKeyId).to.equal(NEW_ARBITER_KEY_ID);
      expect(ev!.args.clawbackKeyId).to.equal(NEW_CLAWBACK_KEY_ID);
      expect(
        await commitmentFromEvent(ev, 0, Bob, ev!.args.clawbackKeyId),
      ).to.equal(toBob.hash);
      expect(
        await commitmentFromEvent(ev, 1, Alice, ev!.args.clawbackKeyId),
      ).to.equal(change.hash);
    });

    it("a withdrawal spends notes under both keys, and its event alone recovers the change", async function () {
      this.timeout(600000);
      await setCompliance(smtCompAllActive);
      const firstKeyNote = newClawbackUTXO(20, Alice, ClawbackAuthority);
      await mintInto(token, owner, [smt], [firstKeyNote]);
      const change = newClawbackUTXO(10, Alice, NewClawbackAuthority);
      const balanceBefore = await erc20.balanceOf(Alice.ethAddress);
      const wp = await proveWithdraw(
        Alice,
        [firstKeyNote, deposited[1]],
        change,
        50,
        smt,
        smtKyc,
        smtCompAllActive,
        NewArbiter,
        NewClawbackAuthority,
        genKeypair(),
        undefined,
        [ClawbackAuthority, NewClawbackAuthority],
      );
      const result = await (
        await token
          .connect(Alice.signer)
          .withdraw(
            50,
            wp.ownerNullifiers!,
            wp.changeCommitment,
            encodeWithdrawProof(
              wp.utxosRoot!,
              wp.clawbackNullifiers,
              wp.encryptionNonce,
              wp.ecdhPublicKey,
              wp.encArb!,
              wp.encClawback,
              wp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      await trackUtxos([smt], change);
      expect(await erc20.balanceOf(Alice.ethAddress)).to.equal(
        balanceBefore + 50n,
      );
      for (const n of wp.clawbackNullifiers) {
        expect(await token.clawbackNullifierSpent(n)).to.be.true;
      }

      // A withdrawal publishes no receiver ciphertext, so the clawback
      // authority recovers the change from its own copy.
      const ev = findEvent(token, result!, "UTXOWithdrawFreezeClawback");
      expect(ev!.args.arbiterKeyId).to.equal(NEW_ARBITER_KEY_ID);
      expect(ev!.args.clawbackKeyId).to.equal(NEW_CLAWBACK_KEY_ID);
      const p = decryptAuthority(
        ev!.args.encryptedValuesForClawbackAuthority,
        NewClawbackAuthority.babyJubPrivateKey,
        toBigInts(ev!.args.ecdhPublicKey),
        ev!.args.encryptionNonce,
      );
      expect(
        newClawbackNote(
          p[10],
          [p[0], p[1]],
          [...(await token.getClawbackAuthority(ev!.args.clawbackKeyId))],
          p[11],
        ).hash,
      ).to.equal(ev!.args.output);
      expect(ev!.args.output).to.equal(change.hash);
    });

    it("retireClawbackAuthority refuses the current key, an unknown ID, and a non-owner", async function () {
      await expect(
        token.connect(owner).retireClawbackAuthority(NEW_CLAWBACK_KEY_ID),
      )
        .to.be.revertedWithCustomError(token, "CannotRetireCurrentAuthorityKey")
        .withArgs(NEW_CLAWBACK_KEY_ID);
      for (const keyId of [0n, NEW_CLAWBACK_KEY_ID + 1n]) {
        await expect(token.connect(owner).retireClawbackAuthority(keyId))
          .to.be.revertedWithCustomError(token, "UnknownAuthorityKey")
          .withArgs(keyId);
        expect(await token.isClawbackAuthorityRetired(keyId)).to.be.false;
        expect(await token.isClawbackAuthorityActive(keyId)).to.be.false;
      }
      for (const call of [
        () =>
          token.connect(Alice.signer).retireClawbackAuthority(CLAWBACK_KEY_ID),
        () =>
          token
            .connect(Alice.signer)
            .rotateAndRetireClawbackAuthority(genKeypair().pubKey),
      ]) {
        await expect(call())
          .to.be.revertedWithCustomError(token, "OwnableUnauthorizedAccount")
          .withArgs(Alice.ethAddress);
      }

      // The refused calls retired nothing and registered nothing.
      for (const keyId of [CLAWBACK_KEY_ID, NEW_CLAWBACK_KEY_ID]) {
        expect(await token.isClawbackAuthorityRetired(keyId)).to.be.false;
        expect(await token.isClawbackAuthorityActive(keyId)).to.be.true;
      }
      expect(await token.clawbackAuthorityCount()).to.equal(2);
    });

    it("a retired key cannot seize a note it binds, and the note's owner still spends it into the new key", async function () {
      this.timeout(600000);
      const notes = [
        newClawbackUTXO(25, Alice, ClawbackAuthority),
        newClawbackUTXO(75, Alice, ClawbackAuthority),
      ];
      await mintInto(token, owner, [smt], notes);

      await setCompliance(smtCompAliceFrozen);
      const fp = await proveForcedTransfer(
        Alice,
        notes,
        [newClawbackUTXO(100, Charlie, NewClawbackAuthority), ZERO_UTXO],
        [Charlie, Charlie],
        smt,
        smtKyc,
        smtCompAliceFrozen,
        NewArbiter,
        ClawbackAuthority,
        genKeypair(),
        NewClawbackAuthority,
      );
      // The seizure goes through while the first key is active.
      await seize(
        CLAWBACK_KEY_ID,
        fp,
        token.connect(owner).forcedTransfer.staticCall,
      );

      await expect(
        token.connect(owner).retireClawbackAuthority(CLAWBACK_KEY_ID),
      )
        .to.emit(token, "ClawbackAuthorityKeyRetired")
        .withArgs(CLAWBACK_KEY_ID);
      expect(await token.isClawbackAuthorityRetired(CLAWBACK_KEY_ID)).to.be
        .true;
      expect(await token.isClawbackAuthorityActive(CLAWBACK_KEY_ID)).to.be
        .false;
      expect(await token.isClawbackAuthorityActive(NEW_CLAWBACK_KEY_ID)).to.be
        .true;
      expect(await token.getCurrentClawbackKeyId()).to.equal(
        NEW_CLAWBACK_KEY_ID,
      );
      // A retired key stays resolvable, so the key IDs past events carry do.
      expect(await token.getClawbackAuthority(CLAWBACK_KEY_ID)).to.deep.equal(
        ClawbackAuthority.babyJubPublicKey,
      );

      await expect(seize(CLAWBACK_KEY_ID, fp))
        .to.be.revertedWithCustomError(token, "ClawbackAuthorityRetired")
        .withArgs(CLAWBACK_KEY_ID);
      for (const n of fp.clawbackNullifiers) {
        expect(await token.clawbackNullifierSpent(n)).to.be.false;
      }
      await setCompliance(smtCompAllActive);

      const toBob = newClawbackUTXO(60, Bob, NewClawbackAuthority);
      const change = newClawbackUTXO(40, Alice, NewClawbackAuthority);
      const tp = await proveTransfer(
        Alice,
        notes,
        [toBob, change],
        [Bob, Alice],
        smt,
        smtKyc,
        smtCompAllActive,
        NewArbiter,
        NewClawbackAuthority,
        genKeypair(),
        [ClawbackAuthority, ClawbackAuthority],
      );
      expect(tp.clawbackNullifiers).to.deep.equal(fp.clawbackNullifiers);
      await (await transfer(tp)).wait();
      await trackUtxos([smt], toBob, change);
      for (const n of tp.clawbackNullifiers) {
        expect(await token.clawbackNullifierSpent(n)).to.be.true;
      }
    });

    it("a retired key can be neither retired again nor registered again", async function () {
      await expect(
        token.connect(owner).retireClawbackAuthority(CLAWBACK_KEY_ID),
      )
        .to.be.revertedWithCustomError(token, "AuthorityKeyAlreadyRetired")
        .withArgs(CLAWBACK_KEY_ID);
      for (const call of [
        () =>
          token
            .connect(owner)
            .addClawbackAuthority(ClawbackAuthority.babyJubPublicKey),
        () =>
          token
            .connect(owner)
            .rotateAndRetireClawbackAuthority(
              ClawbackAuthority.babyJubPublicKey,
            ),
      ]) {
        await expect(call())
          .to.be.revertedWithCustomError(token, "AuthorityKeyAlreadyRegistered")
          .withArgs(CLAWBACK_KEY_ID);
      }

      // The refused rotation left the current key in force and active.
      expect(await token.getCurrentClawbackKeyId()).to.equal(
        NEW_CLAWBACK_KEY_ID,
      );
      expect(await token.isClawbackAuthorityActive(NEW_CLAWBACK_KEY_ID)).to.be
        .true;
      expect(await token.clawbackAuthorityCount()).to.equal(2);
    });

    it("rotateAndRetireClawbackAuthority makes a new key current and retires the previous one in one call", async function () {
      const { deployer: d, zeto: fresh } = await deployZeto(TOKEN);
      await expect(
        fresh
          .connect(d)
          .rotateAndRetireClawbackAuthority(ClawbackAuthority.babyJubPublicKey),
      ).to.be.revertedWithCustomError(fresh, "NoCurrentAuthorityKey");
      expect(await fresh.clawbackAuthorityCount()).to.equal(0);

      // An unusable key reverts the whole call, so the previous key is not
      // retired either.
      await expect(
        token.connect(owner).rotateAndRetireClawbackAuthority([0n, 1n]),
      )
        .to.be.revertedWithCustomError(token, "InvalidBabyJubKey")
        .withArgs(0n, 1n);
      expect(await token.isClawbackAuthorityActive(NEW_CLAWBACK_KEY_ID)).to.be
        .true;

      const thirdKey = genKeypair().pubKey;
      const THIRD_CLAWBACK_KEY_ID = 3n;
      await expect(
        token.connect(owner).rotateAndRetireClawbackAuthority(thirdKey),
      )
        .to.emit(token, "ClawbackAuthorityUpdated")
        .withArgs(thirdKey, THIRD_CLAWBACK_KEY_ID)
        .and.to.emit(token, "ClawbackAuthorityKeyRetired")
        .withArgs(NEW_CLAWBACK_KEY_ID);
      expect(await token.getCurrentClawbackKeyId()).to.equal(
        THIRD_CLAWBACK_KEY_ID,
      );
      expect(await token.getCurrentClawbackAuthority()).to.deep.equal(thirdKey);
      expect(await token.clawbackAuthorityCount()).to.equal(3);
      expect(await token.isClawbackAuthorityRetired(NEW_CLAWBACK_KEY_ID)).to.be
        .true;
      expect(await token.isClawbackAuthorityActive(NEW_CLAWBACK_KEY_ID)).to.be
        .false;
      expect(await token.isClawbackAuthorityActive(THIRD_CLAWBACK_KEY_ID)).to.be
        .true;

      // The key it retired can no longer seize, and the new key cannot be
      // retired while it is current.
      await expect(
        token
          .connect(owner)
          .forcedTransfer(NEW_CLAWBACK_KEY_ID, [1n], "0x", "0x"),
      )
        .to.be.revertedWithCustomError(token, "ClawbackAuthorityRetired")
        .withArgs(NEW_CLAWBACK_KEY_ID);
      await expect(
        token.connect(owner).retireClawbackAuthority(THIRD_CLAWBACK_KEY_ID),
      )
        .to.be.revertedWithCustomError(token, "CannotRetireCurrentAuthorityKey")
        .withArgs(THIRD_CLAWBACK_KEY_ID);
    });
  });

  // ── deposit collateral conservation ──

  describe("deposit collateral", function () {
    let feeToken: any;
    // `setERC20` is one-shot, so the fee-on-transfer backing asset needs its
    // own token instance rather than a swap on the shared one.
    let zeto: any;
    let deployer: Signer;
    let smt: Merkletree;

    /** Build a genuine 2-output deposit proof summing to `amount`. */
    async function depositProofFor(amount: number) {
      const half = amount / 2;
      const o1 = newClawbackUTXO(half, Alice, ClawbackAuthority);
      const o2 = newClawbackUTXO(amount - half, Alice, ClawbackAuthority);
      const ephKp = genKeypair();
      const dp = await proveDeposit(
        [o1, o2],
        [Alice, Alice],
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );
      return { dp, utxos: [o1, o2] };
    }

    before(async function () {
      this.timeout(600000);
      feeToken = await (
        await ethers.getContractFactory("FeeOnTransferERC20")
      ).deploy();
      await feeToken.waitForDeployment();
      await (await feeToken.mint(Alice.ethAddress, 100000)).wait();
      ({
        owner: deployer,
        token: zeto,
        smt,
      } = await deployTokenBackedBy(feeToken.target, "deposit-collateral"));
    });

    it("rejects a deposit that credits less than the proof-bound amount", async function () {
      this.timeout(600000);
      await (await feeToken.setFeeBps(100)).wait(); // 1% withheld
      const { dp } = await depositProofFor(100);
      await (
        await feeToken.connect(Alice.signer).approve(zeto.target, 100)
      ).wait();

      await expect(
        zeto
          .connect(Alice.signer)
          .deposit(
            100,
            dp.outputCommitments,
            encodeDepositProof(
              dp.encryptionNonce,
              dp.ecdhPublicKey,
              dp.encRecv!,
              dp.encArb!,
              dp.encClawback,
              dp.encodedProof,
            ),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "InsufficientDepositCredited")
        .withArgs(100n, 99n);

      // No commitment was created from the short collateral.
      for (const c of dp.outputCommitments) {
        if (c !== 0n) expect(await zeto.spent(c)).to.equal(0n); // UTXOStatus.UNKNOWN
      }
    });

    it("accepts a deposit from a zero-fee token and credits the full amount", async function () {
      this.timeout(600000);
      await (await feeToken.setFeeBps(0)).wait();
      const { dp, utxos } = await depositProofFor(100);
      await (
        await feeToken.connect(Alice.signer).approve(zeto.target, 100)
      ).wait();

      const poolBefore = await feeToken.balanceOf(zeto.target);
      await (
        await zeto
          .connect(Alice.signer)
          .deposit(
            100,
            dp.outputCommitments,
            encodeDepositProof(
              dp.encryptionNonce,
              dp.ecdhPublicKey,
              dp.encRecv!,
              dp.encArb!,
              dp.encClawback,
              dp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      expect((await feeToken.balanceOf(zeto.target)) - poolBefore).to.equal(
        100n,
      );
      await trackUtxos([smt], ...utxos);
    });

    it("accepts a deposit of an exact odd amount", async function () {
      this.timeout(600000);
      await (await feeToken.setFeeBps(0)).wait();
      const { dp, utxos } = await depositProofFor(64);
      await (
        await feeToken.connect(Alice.signer).approve(zeto.target, 64)
      ).wait();

      const poolBefore = await feeToken.balanceOf(zeto.target);
      await (
        await zeto
          .connect(Alice.signer)
          .deposit(
            64,
            dp.outputCommitments,
            encodeDepositProof(
              dp.encryptionNonce,
              dp.ecdhPublicKey,
              dp.encRecv!,
              dp.encArb!,
              dp.encClawback,
              dp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      expect((await feeToken.balanceOf(zeto.target)) - poolBefore).to.equal(
        64n,
      );
      await trackUtxos([smt], ...utxos);
    });

    it("rejects a deposit whose transferFrom reports failure without reverting", async function () {
      this.timeout(600000);
      await (await feeToken.setFeeBps(0)).wait();
      await (await feeToken.setFailTransferFrom(true)).wait();
      const { dp } = await depositProofFor(100);
      await (
        await feeToken.connect(Alice.signer).approve(zeto.target, 100)
      ).wait();

      await expect(
        zeto
          .connect(Alice.signer)
          .deposit(
            100,
            dp.outputCommitments,
            encodeDepositProof(
              dp.encryptionNonce,
              dp.ecdhPublicKey,
              dp.encRecv!,
              dp.encArb!,
              dp.encClawback,
              dp.encodedProof,
            ),
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "SafeERC20FailedOperation")
        .withArgs(feeToken.target);

      await (await feeToken.setFailTransferFrom(false)).wait();
    });
  });

  // ── withdrawal recipient binding ──

  describe("withdraw recipient binding", function () {
    before(async function () {
      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
      await (await erc20.connect(deployer).mint(zeto.target, 10000)).wait();
    });

    it("another submitter cannot front-run a pending withdrawal", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(35, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(65, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // Alice builds a withdrawal for herself, as she would before broadcasting.
      const ephKp = genKeypair();
      const wp = await proveWithdraw(
        Alice,
        [u1, u2],
        ZERO_UTXO,
        100,
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        ephKp,
      );
      const payload = [
        100,
        wp.ownerNullifiers!,
        wp.changeCommitment,
        encodeWithdrawProof(
          wp.utxosRoot!,
          wp.clawbackNullifiers,
          wp.encryptionNonce,
          wp.ecdhPublicKey,
          wp.encArb!,
          wp.encClawback,
          wp.encodedProof,
        ),
        "0x",
      ];

      // Bob copies the pending payload verbatim and submits it first. The
      // contract injects his address as the recipient signal, which no longer
      // matches the one Alice bound, so the proof does not verify.
      const bobBefore = await erc20.balanceOf(Bob.ethAddress);
      await expect(
        zeto.connect(Bob.signer).withdraw(...(payload as any)),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");
      expect(await erc20.balanceOf(Bob.ethAddress)).to.equal(bobBefore);

      // The notes are untouched, so Alice's own withdrawal still goes through.
      for (const n of wp.ownerNullifiers!) {
        if (n !== 0n) expect(await zeto.ownerNullifierSpent(n)).to.be.false;
      }
      const aliceBefore = await erc20.balanceOf(Alice.ethAddress);
      await (
        await zeto.connect(Alice.signer).withdraw(...(payload as any))
      ).wait();
      expect((await erc20.balanceOf(Alice.ethAddress)) - aliceBefore).to.equal(
        100n,
      );
    });

    it("a withdrawal bound to a third party is only usable by that party", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(20, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);

      // Alice binds the payout to Bob; only Bob may execute it.
      const wp = await proveWithdraw(
        Alice,
        [u1, u2],
        ZERO_UTXO,
        50,
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
        Bob.ethAddress,
      );
      const payload = [
        50,
        wp.ownerNullifiers!,
        wp.changeCommitment,
        encodeWithdrawProof(
          wp.utxosRoot!,
          wp.clawbackNullifiers,
          wp.encryptionNonce,
          wp.ecdhPublicKey,
          wp.encArb!,
          wp.encClawback,
          wp.encodedProof,
        ),
        "0x",
      ];

      await expect(
        zeto.connect(Alice.signer).withdraw(...(payload as any)),
      ).to.be.revertedWithCustomError(zeto, "InvalidProof");

      const bobBefore = await erc20.balanceOf(Bob.ethAddress);
      await (
        await zeto.connect(Bob.signer).withdraw(...(payload as any))
      ).wait();
      expect((await erc20.balanceOf(Bob.ethAddress)) - bobBefore).to.equal(50n);
    });
  });

  // ── global pause ──

  describe("global pause", function () {
    it("pause and unpause are owner-only and revert when repeated", async function () {
      await expect(zeto.connect(Alice.signer).pause())
        .to.be.revertedWithCustomError(zeto, "OwnableUnauthorizedAccount")
        .withArgs(Alice.ethAddress);
      expect(await zeto.paused()).to.be.false;

      await expect(zeto.connect(deployer).pause())
        .to.emit(zeto, "Paused")
        .withArgs(await deployer.getAddress());
      expect(await zeto.paused()).to.be.true;
      await expect(
        zeto.connect(deployer).pause(),
      ).to.be.revertedWithCustomError(zeto, "EnforcedPause");

      await expect(zeto.connect(Alice.signer).unpause())
        .to.be.revertedWithCustomError(zeto, "OwnableUnauthorizedAccount")
        .withArgs(Alice.ethAddress);
      expect(await zeto.paused()).to.be.true;

      await expect(zeto.connect(deployer).unpause())
        .to.emit(zeto, "Unpaused")
        .withArgs(await deployer.getAddress());
      expect(await zeto.paused()).to.be.false;
      await expect(
        zeto.connect(deployer).unpause(),
      ).to.be.revertedWithCustomError(zeto, "ExpectedPause");
    });

    it("deposit reverts while paused, and the same deposit succeeds after unpause", async function () {
      this.timeout(600000);
      const utxo30 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      const utxo70 = newClawbackUTXO(70, Alice, ClawbackAuthority);
      await (await erc20.connect(deployer).mint(Alice.ethAddress, 100)).wait();
      await (
        await erc20.connect(Alice.signer).approve(zeto.target, 100)
      ).wait();
      const dp = await proveDeposit(
        [utxo30, utxo70],
        [Alice, Alice],
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );

      await expect(
        blockedUntilUnpaused(() =>
          zeto
            .connect(Alice.signer)
            .deposit(
              100,
              dp.outputCommitments,
              encodeDepositProof(
                dp.encryptionNonce,
                dp.ecdhPublicKey,
                dp.encRecv!,
                dp.encArb!,
                dp.encClawback,
                dp.encodedProof,
              ),
              "0x",
            ),
        ),
      ).to.changeTokenBalances(erc20, [Alice.signer, zeto], [-100, 100]);
      await trackUtxos([smtAlice, smtBob], utxo30, utxo70);
    });

    it("transfer reverts while paused, and the same transfer succeeds after unpause", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(30, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(70, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);
      const toBob = newClawbackUTXO(50, Bob, ClawbackAuthority);
      const change = newClawbackUTXO(50, Alice, ClawbackAuthority);
      const tp = await proveTransfer(
        Alice,
        [u1, u2],
        [toBob, change],
        [Bob, Alice],
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );

      await (
        await blockedUntilUnpaused(() =>
          zeto
            .connect(Alice.signer)
            .transfer(
              tp.nullifiers!,
              tp.outputCommitments,
              encodeTransferProof(
                tp.utxosRoot!,
                tp.clawbackNullifiers,
                tp.encryptionNonce,
                tp.ecdhPublicKey,
                tp.encRecv!,
                tp.encArb!,
                tp.encClawback,
                tp.encodedProof,
              ),
              "0x",
            ),
        )
      ).wait();
      for (const n of tp.nullifiers!) {
        expect(await zeto.ownerNullifierSpent(n)).to.be.true;
      }
      for (const n of tp.clawbackNullifiers) {
        expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }
      await trackUtxos([smtAlice, smtBob], toBob, change);
    });

    it("withdraw reverts while paused, and the same withdraw succeeds after unpause", async function () {
      this.timeout(600000);
      const u1 = newClawbackUTXO(40, Alice, ClawbackAuthority);
      const u2 = newClawbackUTXO(60, Alice, ClawbackAuthority);
      await mintAndTrack([u1, u2]);
      // `mint` backs the notes with no ERC-20, so fund the payout here.
      await (await erc20.connect(deployer).mint(zeto.target, 80)).wait();
      const change = newClawbackUTXO(20, Alice, ClawbackAuthority);
      const wp = await proveWithdraw(
        Alice,
        [u1, u2],
        change,
        80,
        smtAlice,
        smtKyc,
        smtCompAllActive,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );

      await expect(
        blockedUntilUnpaused(() =>
          zeto
            .connect(Alice.signer)
            .withdraw(
              80,
              wp.ownerNullifiers!,
              wp.changeCommitment,
              encodeWithdrawProof(
                wp.utxosRoot!,
                wp.clawbackNullifiers,
                wp.encryptionNonce,
                wp.ecdhPublicKey,
                wp.encArb!,
                wp.encClawback,
                wp.encodedProof,
              ),
              "0x",
            ),
        ),
      ).to.changeTokenBalances(erc20, [Alice.signer, zeto], [80, -80]);
      await trackUtxos([smtAlice, smtBob], change);
    });

    it("forcedTransfer and the owner's configuration calls stay open while paused", async function () {
      this.timeout(600000);
      await (await zeto.connect(deployer).pause()).wait();

      const seized1 = newClawbackUTXO(25, Alice, ClawbackAuthority);
      const seized2 = newClawbackUTXO(75, Alice, ClawbackAuthority);
      await mintAndTrack([seized1, seized2]);
      const frozenRoot = (
        await complianceProof(smtCompAliceFrozen, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(frozenRoot, "0x")
      ).wait();
      expect(await zeto.getComplianceRoot()).to.equal(frozenRoot);

      const seizureOutput = newClawbackUTXO(100, Bob, ClawbackAuthority);
      const fp = await proveForcedTransfer(
        Alice,
        [seized1, seized2],
        [seizureOutput, ZERO_UTXO],
        [Bob, Bob],
        smtAlice,
        smtKyc,
        smtCompAliceFrozen,
        Arbiter,
        ClawbackAuthority,
        genKeypair(),
      );
      await (
        await zeto
          .connect(deployer)
          .forcedTransfer(
            CLAWBACK_KEY_ID,
            fp.outputCommitments,
            encodeForcedTransferProof(
              fp.clawbackNullifiers,
              fp.utxosRoot!,
              fp.enabledInputs!,
              fp.encryptionNonce,
              fp.ecdhPublicKey,
              fp.encRecv!,
              fp.encArb!,
              fp.encClawback,
              fp.encodedProof,
            ),
            "0x",
          )
      ).wait();
      for (const n of fp.clawbackNullifiers) {
        expect(await zeto.clawbackNullifierSpent(n)).to.be.true;
      }
      expect(await zeto.paused()).to.be.true;
      await trackUtxos([smtAlice, smtBob], seizureOutput);

      const activeRoot = (
        await complianceProof(smtCompAllActive, Alice.babyJubPublicKey)
      ).root;
      await (
        await zeto.connect(deployer).setComplianceRoot(activeRoot, "0x")
      ).wait();
    });
  });

  // ── inherited lock paths ──

  describe("inherited lock paths", function () {
    // The token does not support locking. There is no locked-transfer
    // circuit, so the deployment configures the lock verifier to the zero
    // address; under the lock-identifier model `createLock` never reaches that
    // verifier, and the inherited hook would instead build a seven-signal
    // public-input vector for a verifier that expects fifty-eight. An
    // accidental refusal is not a security property, so both {ZetoLockable}
    // hooks are overridden to revert {LockingNotSupported} and no lock can
    // ever come into existence. These tests pin every entry point of the
    // lifecycle, so a future change to the inherited chain cannot quietly open
    // a route that bypasses the token's proofs, the KYC and compliance checks,
    // and the dual-nullifier state transition.
    const CREATE_LOCK_ARGS =
      "tuple(bytes32 txId,uint256[] inputs,uint256[] outputs," +
      "uint256[] lockedOutputs,bytes proof)";
    const SPEND_LOCK_ARGS =
      "tuple(bytes32 txId,uint256[] lockedOutputs,uint256[] outputs," +
      "bytes proof,bytes data)";
    const TX_ID = ethers.zeroPadValue("0x01", 32);
    const NO_LOCK = ethers.zeroPadValue("0x02", 32);

    const createArgs = new AbiCoder().encode(
      [CREATE_LOCK_ARGS],
      [[TX_ID, [1], [2], [3], DUMMY_TRANSFER_PROOF]],
    );
    const spendArgs = new AbiCoder().encode(
      [SPEND_LOCK_ARGS],
      [[TX_ID, [3], [2], DUMMY_TRANSFER_PROOF, "0x"]],
    );
    const txIdArgs = new AbiCoder().encode(["tuple(bytes32 txId)"], [[TX_ID]]);

    it("createLock reverts because the token has no lock circuit", async function () {
      await expect(
        zeto
          .connect(Alice.signer)
          .createLock(createArgs, ethers.ZeroHash, ethers.ZeroHash, "0x"),
      ).to.be.revertedWithCustomError(zeto, "LockingNotSupported");
    });

    it("createLock reverts EnforcedPause while paused, then LockingNotSupported after unpause", async function () {
      await expect(
        blockedUntilUnpaused(() =>
          zeto
            .connect(Alice.signer)
            .createLock(createArgs, ethers.ZeroHash, ethers.ZeroHash, "0x"),
        ),
      ).to.be.revertedWithCustomError(zeto, "LockingNotSupported");
    });

    it("spendLock reverts because no lock can exist to spend", async function () {
      await expect(
        zeto.connect(Alice.signer).spendLock(NO_LOCK, spendArgs, "0x"),
      )
        .to.be.revertedWithCustomError(zeto, "LockNotActive")
        .withArgs(NO_LOCK);
    });

    it("cancelLock reverts because no lock can exist to cancel", async function () {
      await expect(
        zeto.connect(Alice.signer).cancelLock(NO_LOCK, spendArgs, "0x"),
      )
        .to.be.revertedWithCustomError(zeto, "LockNotActive")
        .withArgs(NO_LOCK);
    });

    it("updateLock reverts because no lock can exist to update", async function () {
      await expect(
        zeto
          .connect(Alice.signer)
          .updateLock(
            NO_LOCK,
            txIdArgs,
            ethers.ZeroHash,
            ethers.ZeroHash,
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "LockNotActive")
        .withArgs(NO_LOCK);
    });

    it("delegateLock reverts because nothing can ever be locked", async function () {
      await expect(
        zeto
          .connect(Alice.signer)
          .delegateLock(NO_LOCK, txIdArgs, Bob.ethAddress, "0x"),
      )
        .to.be.revertedWithCustomError(zeto, "LockNotActive")
        .withArgs(NO_LOCK);
    });

    it("the locked-transfer hook is unreachable from outside", async function () {
      // `zetoLockTransferLocked` is `onlySelf`, so an external caller is
      // rejected before the hook body runs; the body itself reverts
      // {LockingNotSupported}. Reaching it needs the library's self-call,
      // which only `spendLock` on an active lock ever makes.
      await expect(
        zeto
          .connect(Alice.signer)
          .zetoLockTransferLocked(
            NO_LOCK,
            [1],
            [2],
            [3],
            DUMMY_TRANSFER_PROOF,
            "0x",
          ),
      )
        .to.be.revertedWithCustomError(zeto, "NotSelf")
        .withArgs(Alice.ethAddress);
    });

    it("no lock path leaves any UTXO locked", async function () {
      expect((await zeto.locked(1))[0]).to.be.false;
      expect((await zeto.locked(2))[0]).to.be.false;
      expect((await zeto.locked(3))[0]).to.be.false;
      expect(await zeto.isLockActive(NO_LOCK)).to.be.false;
    });
  });
});
