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

const PROOF_TUPLE = "tuple(uint256[2] pA, uint256[2][2] pB, uint256[2] pC)";
const PROOF = {
  pA: [1n, 2n],
  pB: [
    [3n, 4n],
    [5n, 6n],
  ],
  pC: [7n, 8n],
};

const RECEIVER_CIPHERTEXT = 8;
const AUTHORITY_CIPHERTEXT = 16;
const SLOTS = 2;

// Every value below is distinct, so a public input written to the wrong slot
// shows up as a mismatch.
const words = (n: number, base: bigint) =>
  Array.from({ length: n }, (_, i) => base + BigInt(i));

const defaults = {
  root: 11n,
  clawbackNullifiers: [21n, 22n],
  enabled: [31n, 32n],
  nonce: 41n,
  ecdh: [51n, 52n],
  receiverCiphertext: words(RECEIVER_CIPHERTEXT, 3000n),
  arbiterCiphertext: words(AUTHORITY_CIPHERTEXT, 4000n),
  clawbackCiphertext: words(AUTHORITY_CIPHERTEXT, 5000n),
  nullifiers: [101n, 102n],
  outputs: [201n, 202n],
  amount: 301n,
  output: 401n,
};
type Fields = typeof defaults;

const ctx = {
  identitiesRoot: 501n,
  complianceRoot: 502n,
  arbiterPublicKey: [601n, 602n],
  clawbackAuthorityPublicKey: [701n, 702n],
  seizureAuthorityPublicKey: [711n, 712n],
  recipient: 801n,
};

const coder = AbiCoder.defaultAbiCoder();

function transferProof(o: Partial<Fields> = {}) {
  const f = { ...defaults, ...o };
  return coder.encode(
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
      f.root,
      f.clawbackNullifiers,
      f.nonce,
      f.ecdh,
      f.receiverCiphertext,
      f.arbiterCiphertext,
      f.clawbackCiphertext,
      PROOF,
    ],
  );
}

function depositProof(o: Partial<Fields> = {}) {
  const f = { ...defaults, ...o };
  return coder.encode(
    [
      "uint256",
      "uint256[2]",
      "uint256[]",
      "uint256[]",
      "uint256[]",
      PROOF_TUPLE,
    ],
    [
      f.nonce,
      f.ecdh,
      f.receiverCiphertext,
      f.arbiterCiphertext,
      f.clawbackCiphertext,
      PROOF,
    ],
  );
}

function withdrawProof(o: Partial<Fields> = {}) {
  const f = { ...defaults, ...o };
  return coder.encode(
    [
      "uint256",
      "uint256[]",
      "uint256",
      "uint256[2]",
      "uint256[]",
      "uint256[]",
      PROOF_TUPLE,
    ],
    [
      f.root,
      f.clawbackNullifiers,
      f.nonce,
      f.ecdh,
      f.arbiterCiphertext,
      f.clawbackCiphertext,
      PROOF,
    ],
  );
}

function forcedTransferProof(o: Partial<Fields> = {}) {
  const f = { ...defaults, ...o };
  return coder.encode(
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
      f.clawbackNullifiers,
      f.root,
      f.enabled,
      f.nonce,
      f.ecdh,
      f.receiverCiphertext,
      f.arbiterCiphertext,
      f.clawbackCiphertext,
      PROOF,
    ],
  );
}

function expectProofPoints(proof: any) {
  expect([...proof.pA]).to.deep.equal(PROOF.pA);
  expect(proof.pB.map((row: any) => [...row])).to.deep.equal(PROOF.pB);
  expect([...proof.pC]).to.deep.equal(PROOF.pC);
}

describe("KycNonRepudiationFreezeClawbackCodec", function () {
  let codec: any;
  let submitter: string;

  before(async function () {
    const [signer] = await ethers.getSigners();
    submitter = await signer.getAddress();
    const lib = await (
      await ethers.getContractFactory("KycNonRepudiationFreezeClawbackCodec")
    ).deploy();
    await lib.waitForDeployment();
    codec = await (
      await ethers.getContractFactory(
        "KycNonRepudiationFreezeClawbackCodecHarness",
        {
          libraries: {
            KycNonRepudiationFreezeClawbackCodec: await lib.getAddress(),
          },
        },
      )
    ).deploy();
    await codec.waitForDeployment();
  });

  const transfer = (o: Partial<Fields> = {}) =>
    codec.transferPublicInputs(
      o.nullifiers ?? defaults.nullifiers,
      o.outputs ?? defaults.outputs,
      transferProof(o),
      ctx,
    );
  const deposit = (o: Partial<Fields> = {}) =>
    codec.depositPublicInputs(
      defaults.amount,
      o.outputs ?? defaults.outputs,
      depositProof(o),
      ctx,
    );
  const withdraw = (o: Partial<Fields> = {}) =>
    codec.withdrawPublicInputs(
      defaults.amount,
      o.nullifiers ?? defaults.nullifiers,
      defaults.output,
      withdrawProof(o),
      ctx,
    );
  const forcedTransfer = (o: Partial<Fields> = {}) =>
    codec.forcedTransferPublicInputs(
      o.outputs ?? defaults.outputs,
      forcedTransferProof(o),
      ctx,
    );

  const d = defaults;
  const ciphertexts = (receiver: bigint[]) => [
    ...d.ecdh,
    ...receiver,
    ...d.arbiterCiphertext,
    ...d.clawbackCiphertext,
  ];

  describe("public input layout", function () {
    it("lays out the 58 transfer public inputs in circuit order", async function () {
      const [pi, proof, root] = await transfer();
      expect([...pi]).to.deep.equal([
        ...ciphertexts(d.receiverCiphertext),
        ...d.nullifiers,
        ...d.clawbackNullifiers,
        d.root,
        1n,
        1n,
        ctx.identitiesRoot,
        ctx.complianceRoot,
        ...d.outputs,
        d.nonce,
        ...ctx.arbiterPublicKey,
        ...ctx.clawbackAuthorityPublicKey,
      ]);
      expect(pi.length).to.equal(58);
      expect(root).to.equal(d.root);
      expectProofPoints(proof);
    });

    it("lays out the 52 deposit public inputs in circuit order", async function () {
      const [pi, proof] = await deposit();
      expect([...pi]).to.deep.equal([
        d.amount,
        ...ciphertexts(d.receiverCiphertext),
        ...d.outputs,
        ctx.identitiesRoot,
        ctx.complianceRoot,
        d.nonce,
        ...ctx.arbiterPublicKey,
        ...ctx.clawbackAuthorityPublicKey,
      ]);
      expect(pi.length).to.equal(52);
      expectProofPoints(proof);
    });

    it("lays out the 51 withdraw public inputs with the recipient last", async function () {
      const [pi, proof, root] = await withdraw();
      expect([...pi]).to.deep.equal([
        ...ciphertexts([]),
        d.amount,
        ...d.nullifiers,
        ...d.clawbackNullifiers,
        d.output,
        d.root,
        ctx.identitiesRoot,
        ctx.complianceRoot,
        1n,
        1n,
        d.nonce,
        ...ctx.arbiterPublicKey,
        ...ctx.clawbackAuthorityPublicKey,
        ctx.recipient,
      ]);
      expect(pi.length).to.equal(51);
      expect(root).to.equal(d.root);
      expectProofPoints(proof);
    });

    it("lays out the 58 forced-transfer public inputs in circuit order", async function () {
      const [pi, proof, clawbackNullifiers, root] = await forcedTransfer();
      expect([...pi]).to.deep.equal([
        ...ciphertexts(d.receiverCiphertext),
        ...d.clawbackNullifiers,
        ...d.outputs,
        d.root,
        ctx.identitiesRoot,
        ctx.complianceRoot,
        ...d.enabled,
        ...ctx.seizureAuthorityPublicKey,
        d.nonce,
        ...ctx.arbiterPublicKey,
        ...ctx.clawbackAuthorityPublicKey,
      ]);
      expect(pi.length).to.equal(58);
      expect([...clawbackNullifiers]).to.deep.equal(d.clawbackNullifiers);
      expect(root).to.equal(d.root);
      expectProofPoints(proof);
    });

    it("derives a 0 enabled flag from a zero owner nullifier", async function () {
      const nullifiers = [101n, 0n];
      const [transferPi] = await transfer({ nullifiers });
      expect([transferPi[47], transferPi[48]]).to.deep.equal([1n, 0n]);
      const [withdrawPi] = await withdraw({ nullifiers });
      expect([withdrawPi[43], withdrawPi[44]]).to.deep.equal([1n, 0n]);
    });
  });

  describe("clawback nullifier extraction", function () {
    it("returns the clawback nullifiers that the transfer and withdraw public inputs carry", async function () {
      const [transferPi] = await transfer();
      expect([
        ...(await codec.spendClawbackNullifiers(transferProof())),
      ]).to.deep.equal([transferPi[44], transferPi[45]]);

      const [withdrawPi] = await withdraw();
      expect([
        ...(await codec.spendClawbackNullifiers(withdrawProof())),
      ]).to.deep.equal([withdrawPi[37], withdrawPi[38]]);
    });

    it("reads the same clawback nullifiers as the transfer builder from a non-canonical encoding", async function () {
      // Points the clawback-nullifier offset at a second array appended past
      // the canonical encoding. ABI decoding follows any in-bounds offset, so
      // both readers must follow it to the same place.
      const canonical = transferProof();
      const offset = (canonical.length - 2) / 2;
      const head = canonical.slice(0, 2 + 64);
      const rest = canonical.slice(2 + 128);
      const appended = coder.encode(
        ["uint256", "uint256", "uint256"],
        [2n, 9001n, 9002n],
      );
      const proof =
        head +
        coder.encode(["uint256"], [offset]).slice(2) +
        rest +
        appended.slice(2);

      const extracted = [...(await codec.spendClawbackNullifiers(proof))];
      expect(extracted).to.deep.equal([9001n, 9002n]);
      const [pi] = await codec.transferPublicInputs(
        d.nullifiers,
        d.outputs,
        proof,
        ctx,
      );
      expect([pi[44], pi[45]]).to.deep.equal(extracted);
    });

    for (const len of [SLOTS - 1, SLOTS + 1]) {
      it(`rejects ${len} of ${SLOTS} clawback nullifiers`, async function () {
        await expect(
          codec.spendClawbackNullifiers(
            transferProof({ clawbackNullifiers: words(len, 9000n) }),
          ),
        )
          .to.be.revertedWithCustomError(codec, "InvalidProofFieldArity")
          .withArgs(SLOTS, len);
      });
    }
  });

  describe("field arity", function () {
    const cases: Array<
      [string, (o: Partial<Fields>) => Promise<any>, keyof Fields, number]
    > = [
      ["transfer", transfer, "clawbackNullifiers", SLOTS],
      ["transfer", transfer, "receiverCiphertext", RECEIVER_CIPHERTEXT],
      ["transfer", transfer, "arbiterCiphertext", AUTHORITY_CIPHERTEXT],
      ["transfer", transfer, "clawbackCiphertext", AUTHORITY_CIPHERTEXT],
      ["transfer", transfer, "nullifiers", SLOTS],
      ["transfer", transfer, "outputs", SLOTS],
      ["deposit", deposit, "receiverCiphertext", RECEIVER_CIPHERTEXT],
      ["deposit", deposit, "arbiterCiphertext", AUTHORITY_CIPHERTEXT],
      ["deposit", deposit, "clawbackCiphertext", AUTHORITY_CIPHERTEXT],
      ["deposit", deposit, "outputs", SLOTS],
      ["withdraw", withdraw, "clawbackNullifiers", SLOTS],
      ["withdraw", withdraw, "arbiterCiphertext", AUTHORITY_CIPHERTEXT],
      ["withdraw", withdraw, "clawbackCiphertext", AUTHORITY_CIPHERTEXT],
      ["withdraw", withdraw, "nullifiers", SLOTS],
      ["forcedTransfer", forcedTransfer, "clawbackNullifiers", SLOTS],
      ["forcedTransfer", forcedTransfer, "enabled", SLOTS],
      [
        "forcedTransfer",
        forcedTransfer,
        "receiverCiphertext",
        RECEIVER_CIPHERTEXT,
      ],
      [
        "forcedTransfer",
        forcedTransfer,
        "arbiterCiphertext",
        AUTHORITY_CIPHERTEXT,
      ],
      [
        "forcedTransfer",
        forcedTransfer,
        "clawbackCiphertext",
        AUTHORITY_CIPHERTEXT,
      ],
      ["forcedTransfer", forcedTransfer, "outputs", SLOTS],
    ];

    for (const [name, call, field, len] of cases) {
      for (const actual of [len - 1, len + 1]) {
        it(`${name} rejects ${actual} of ${len} ${field}`, async function () {
          await expect(call({ [field]: words(actual, 9000n) }))
            .to.be.revertedWithCustomError(codec, "InvalidProofFieldArity")
            .withArgs(len, actual);
        });
      }
    }

    it("transfer rejects a length-preserving shift between ciphertext and clawback nullifiers", async function () {
      // Two extra clawback-ciphertext words and no clawback nullifiers keep
      // the public input count at 58 while moving the owner nullifiers into
      // the clawback-nullifier slots.
      await expect(
        transfer({
          clawbackCiphertext: words(AUTHORITY_CIPHERTEXT + 2, 5000n),
          clawbackNullifiers: [],
        }),
      )
        .to.be.revertedWithCustomError(codec, "InvalidProofFieldArity")
        .withArgs(SLOTS, 0);
    });
  });

  describe("events", function () {
    const data = "0x1234";

    it("emits UTXOTransferFreezeClawback with the transfer ciphertexts", async function () {
      const inputs = [101n];
      const outputs = [201n];
      await expect(
        codec.emitTransfer(inputs, outputs, transferProof(), 3n, 4n, data),
      )
        .to.emit(codec, "UTXOTransferFreezeClawback")
        .withArgs(
          inputs,
          outputs,
          d.clawbackNullifiers,
          d.nonce,
          d.ecdh,
          d.receiverCiphertext,
          d.arbiterCiphertext,
          d.clawbackCiphertext,
          3n,
          4n,
          submitter,
          data,
        );
    });

    it("emits UTXODepositFreezeClawback with the deposit ciphertexts", async function () {
      await expect(codec.emitDeposit(d.outputs, depositProof(), 3n, 4n, data))
        .to.emit(codec, "UTXODepositFreezeClawback")
        .withArgs(
          d.outputs,
          d.nonce,
          d.ecdh,
          d.receiverCiphertext,
          d.arbiterCiphertext,
          d.clawbackCiphertext,
          3n,
          4n,
          submitter,
          data,
        );
    });

    it("emits UTXOWithdrawFreezeClawback with the withdraw ciphertexts", async function () {
      const inputs = [101n];
      await expect(
        codec.emitWithdraw(inputs, d.output, withdrawProof(), 3n, 4n, data),
      )
        .to.emit(codec, "UTXOWithdrawFreezeClawback")
        .withArgs(
          inputs,
          d.output,
          d.clawbackNullifiers,
          d.nonce,
          d.ecdh,
          d.arbiterCiphertext,
          d.clawbackCiphertext,
          3n,
          4n,
          submitter,
          data,
        );
    });

    it("emits UTXOForcedTransferFreezeClawback with both clawback key IDs", async function () {
      await expect(
        codec.emitForcedTransfer(
          d.outputs,
          forcedTransferProof(),
          3n,
          4n,
          5n,
          data,
        ),
      )
        .to.emit(codec, "UTXOForcedTransferFreezeClawback")
        .withArgs(
          d.clawbackNullifiers,
          d.outputs,
          d.nonce,
          d.ecdh,
          d.receiverCiphertext,
          d.arbiterCiphertext,
          d.clawbackCiphertext,
          3n,
          4n,
          5n,
          submitter,
          data,
        );
    });
  });
});
