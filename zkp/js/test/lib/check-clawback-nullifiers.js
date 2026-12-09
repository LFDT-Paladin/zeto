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

const { join } = require("path");
const { wasm: wasm_tester } = require("circom_tester");
const { genKeypair, formatPrivKeyForBabyJub } = require("maci-crypto");
const {
  Poseidon,
  newClawbackUTXO,
  clawbackNullifier,
  CLAWBACK_NULLIFIER_DOMAIN_TAG,
} = require("../../index.js");
const { newRejectionTracker } = require("../util/witness-errors.js");

// The curve identity. It satisfies the curve equation, and EscalarMulAny maps
// any x == 0 point to the identity, so its ECDH secret is public.
const IDENTITY_KEY = [0n, 1n];

// A pair that fails the twisted-Edwards equation.
const OFF_CURVE_KEY = [1n, 2n];

// The order of the prime-order subgroup. Like zero, it multiplies every
// subgroup key to the identity.
const SUB_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;

// The nullifier of a commitment whose shared secret is the curve identity,
// which anyone can compute.
function publicNullifier(commitment) {
  return Poseidon.poseidon3([
    commitment,
    Poseidon.poseidon2(IDENTITY_KEY),
    CLAWBACK_NULLIFIER_DOMAIN_TAG,
  ]);
}

async function accept(circuit, inputs) {
  const witness = await circuit.calculateWitness(inputs, true);
  await circuit.checkConstraints(witness);
}

// Compiles ClawbackNullifier alone, which derives a nullifier for any key and
// scalar. A rejected witness that carries its output breaks only the key or
// scalar check, not the derivation.
async function newDerivation() {
  const circuit = await wasm_tester(
    join(__dirname, "../circuits/clawback-nullifier.circom"),
  );
  await circuit.loadSymbols();
  return async (inputCommitment, counterpartyPublicKey, ecdhKey) => {
    const witness = await circuit.calculateWitness(
      { inputCommitment, counterpartyPublicKey, ecdhKey },
      true,
    );
    return witness[circuit.symbols["main.out"].varIdx];
  };
}

describe("CheckClawbackNullifiers circuit tests", () => {
  let circuit;
  let rejects;
  let derive;
  let owner;
  let clawback1;
  let clawback2;

  before(async function () {
    this.timeout(60000);

    circuit = await wasm_tester(
      join(__dirname, "../circuits/check-clawback-nullifiers.circom"),
    );
    rejects = newRejectionTracker();
    derive = await newDerivation();
    owner = genKeypair();
    clawback1 = genKeypair();
    clawback2 = genKeypair();
  });

  // Builds two notes owned by `owner`, bound to the given clawback keys, with
  // the nullifiers the owner publishes to spend them.
  function spend(clawbackKeys) {
    const commitments = clawbackKeys.map(
      (k, i) => newClawbackUTXO(100 + i, owner.pubKey, k.pubKey).hash,
    );
    return {
      clawbackNullifiers: commitments.map((c, i) =>
        clawbackNullifier(owner.privKey, clawbackKeys[i].pubKey, c),
      ),
      inputCommitments: commitments,
      clawbackPublicKeys: clawbackKeys.map((k) => k.pubKey),
      ecdhKey: formatPrivKeyForBabyJub(owner.privKey),
      enabled: [1, 1],
    };
  }

  it("two notes bound to one clawback key should pass", async () => {
    await accept(circuit, spend([clawback1, clawback1]));
  });

  it("notes bound to different clawback keys should pass in one spend", async () => {
    await accept(circuit, spend([clawback1, clawback2]));
  });

  it("a nullifier derived against another slot's key should be rejected", async () => {
    const inputs = spend([clawback1, clawback2]);
    await accept(circuit, inputs);
    await rejects(circuit, {
      ...inputs,
      clawbackPublicKeys: [clawback2.pubKey, clawback1.pubKey],
    });
  });

  it("a disabled slot with a [0, 0] key and a zero nullifier should pass", async () => {
    const inputs = spend([clawback1, clawback1]);
    await accept(circuit, {
      ...inputs,
      clawbackNullifiers: [inputs.clawbackNullifiers[0], 0n],
      clawbackPublicKeys: [clawback1.pubKey, [0n, 0n]],
      enabled: [1, 0],
    });
  });

  it("a disabled slot may not publish a nullifier", async () => {
    const inputs = spend([clawback1, clawback1]);
    const disabled = {
      ...inputs,
      clawbackNullifiers: [inputs.clawbackNullifiers[0], 0n],
      enabled: [1, 0],
    };
    await accept(circuit, disabled);
    await rejects(circuit, {
      ...disabled,
      clawbackNullifiers: inputs.clawbackNullifiers,
    });
  });

  it("an enabled slot may not suppress its nullifier to zero", async () => {
    const inputs = spend([clawback1, clawback1]);
    await accept(circuit, inputs);
    await rejects(circuit, {
      ...inputs,
      clawbackNullifiers: [inputs.clawbackNullifiers[0], 0n],
    });
  });

  it("an enabled slot keyed to the curve identity should be rejected", async () => {
    // With the identity as the clawback key, the derived nullifier depends on
    // public data only. The witness carries exactly that value, so the
    // constraints it breaks are the x != 0 checks on the key and on the
    // shared secret.
    const inputs = spend([clawback1, clawback1]);
    await accept(circuit, inputs);
    const c = inputs.inputCommitments[1];
    await rejects(circuit, {
      ...inputs,
      clawbackNullifiers: [inputs.clawbackNullifiers[0], publicNullifier(c)],
      clawbackPublicKeys: [clawback1.pubKey, IDENTITY_KEY],
    });
  });

  it("an enabled slot with an off-curve key should be rejected", async () => {
    const inputs = spend([clawback1, clawback1]);
    await accept(circuit, inputs);
    const c = inputs.inputCommitments[1];
    await rejects(circuit, {
      ...inputs,
      clawbackNullifiers: [
        inputs.clawbackNullifiers[0],
        await derive(c, OFF_CURVE_KEY, inputs.ecdhKey),
      ],
      clawbackPublicKeys: [clawback1.pubKey, OFF_CURVE_KEY],
    });
  });

  for (const ecdhKey of [0n, SUB_ORDER]) {
    it(`an ecdh key of ${ecdhKey === 0n ? "zero" : "the subgroup order"} should be rejected`, async () => {
      // The scalar makes every shared secret the identity, and the witness
      // carries the nullifiers that secret gives, so the only constraint it
      // breaks is the x != 0 check on the shared secret.
      const inputs = spend([clawback1, clawback1]);
      await accept(circuit, inputs);
      await rejects(circuit, {
        ...inputs,
        clawbackNullifiers: inputs.inputCommitments.map(publicNullifier),
        ecdhKey,
      });
    });
  }
});

describe("CheckClawbackNullifiersSharedKey circuit tests", () => {
  let circuit;
  let rejects;
  let derive;
  let owner;
  let clawback;

  before(async function () {
    this.timeout(60000);

    circuit = await wasm_tester(
      join(
        __dirname,
        "../circuits/check-clawback-nullifiers-shared-key.circom",
      ),
    );
    rejects = newRejectionTracker();
    derive = await newDerivation();
    owner = genKeypair();
    clawback = genKeypair();
  });

  // Builds a seizure of two notes owned by `owner`. The nullifiers are the ones
  // the owner would publish to spend the same notes.
  function seize() {
    const commitments = [100, 200].map(
      (v) => newClawbackUTXO(v, owner.pubKey, clawback.pubKey).hash,
    );
    return {
      clawbackNullifiers: commitments.map((c) =>
        clawbackNullifier(owner.privKey, clawback.pubKey, c),
      ),
      inputCommitments: commitments,
      counterpartyPublicKey: owner.pubKey,
      ecdhKey: formatPrivKeyForBabyJub(clawback.privKey),
      enabled: [1, 1],
    };
  }

  it("seizure should accept the nullifiers the owner would publish", async () => {
    await accept(circuit, seize());
  });

  it("a disabled slot must carry a zero nullifier", async () => {
    const inputs = seize();
    const disabled = {
      ...inputs,
      clawbackNullifiers: [inputs.clawbackNullifiers[0], 0n],
      enabled: [1, 0],
    };
    await accept(circuit, disabled);
    await rejects(circuit, {
      ...disabled,
      clawbackNullifiers: inputs.clawbackNullifiers,
    });
  });

  it("a tampered nullifier should be rejected", async () => {
    const inputs = seize();
    await accept(circuit, inputs);
    await rejects(circuit, {
      ...inputs,
      clawbackNullifiers: [
        inputs.clawbackNullifiers[0] + 1n,
        inputs.clawbackNullifiers[1],
      ],
    });
  });

  for (const ecdhKey of [0n, SUB_ORDER]) {
    it(`an ecdh key of ${ecdhKey === 0n ? "zero" : "the subgroup order"} should be rejected`, async () => {
      const inputs = seize();
      await accept(circuit, inputs);
      await rejects(circuit, {
        ...inputs,
        clawbackNullifiers: inputs.inputCommitments.map(publicNullifier),
        ecdhKey,
      });
    });
  }
});
