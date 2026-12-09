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

import { readFileSync } from "fs";
import * as path from "path";
import { AbiCoder, BigNumberish, keccak256, toUtf8Bytes } from "ethers";
import { groth16 } from "snarkjs";
import {
  loadCircuit,
  encodeProof,
  Poseidon,
  kycHash,
  newEncryptionNonce,
} from "zeto-js";
import {
  Keypair,
  formatPrivKeyForBabyJub,
  stringifyBigInts,
} from "maci-crypto";
import { Merkletree, ZERO_HASH } from "@iden3/js-merkletree";
import {
  User,
  UTXO,
  ZERO_UTXO,
  logger,
  newNullifier,
  computeClawbackNullifier,
} from "./lib/utils";

function provingKeysRoot() {
  const PROVING_KEYS_ROOT = process.env.PROVING_KEYS_ROOT;
  if (!PROVING_KEYS_ROOT) {
    throw new Error("PROVING_KEYS_ROOT env var is not set");
  }
  return PROVING_KEYS_ROOT;
}

export function loadProvingKeys(type: string) {
  const provingKeyFile = path.join(provingKeysRoot(), `${type}.zkey`);
  const verificationKey = JSON.parse(
    new TextDecoder().decode(
      readFileSync(path.join(provingKeysRoot(), `${type}-vkey.json`)),
    ),
  );
  return {
    provingKeyFile,
    verificationKey,
  };
}

export function inflateUtxos(outputUtxos: UTXO[]) {
  const desiredLength = outputUtxos.length > 2 ? 10 : 2;
  const inflatedOutputUtxos = [...outputUtxos];
  for (let i = 0; i < desiredLength - outputUtxos.length; i++) {
    inflatedOutputUtxos.push(ZERO_UTXO);
  }
  return inflatedOutputUtxos;
}

export function inflateOwners(owners: User[]) {
  const desiredLength = owners.length > 2 ? 10 : 2;
  const inflatedOwners = [...owners];
  for (let i = 0; i < desiredLength - owners.length; i++) {
    inflatedOwners.push(owners[0]); // use a random owner for the extra utxos
  }
  return inflatedOwners;
}

export async function prepareDepositProof(signer: User, outputs: [UTXO, UTXO]) {
  const outputCommitments: [BigNumberish, BigNumberish] = [
    outputs[0].hash,
    outputs[1].hash,
  ] as [BigNumberish, BigNumberish];
  const outputValues = [
    BigInt(outputs[0].value || 0),
    BigInt(outputs[1].value || 0),
  ];
  const outputSalts = [
    BigInt(outputs[0].salt || 0n),
    BigInt(outputs[1].salt || 0n),
  ];
  const outputOwnerPublicKeys: [
    [BigNumberish, BigNumberish],
    [BigNumberish, BigNumberish],
  ] = [
    signer.babyJubPublicKey,
    outputs[1].hash ? signer.babyJubPublicKey : [0n, 0n],
  ] as [[BigNumberish, BigNumberish], [BigNumberish, BigNumberish]];

  const inputObj = {
    outputCommitments,
    outputValues,
    outputSalts,
    outputOwnerPublicKeys,
  };

  const circuit = await loadCircuit("deposit");
  const { provingKeyFile } = loadProvingKeys("deposit");

  const startWitnessCalculation = Date.now();
  const witness = await circuit.calculateWTNSBin(inputObj, true);
  const timeWithnessCalculation = Date.now() - startWitnessCalculation;

  const startProofGeneration = Date.now();
  const { proof, publicSignals } = (await groth16.prove(
    provingKeyFile,
    witness,
  )) as { proof: BigNumberish[]; publicSignals: BigNumberish[] };
  const timeProofGeneration = Date.now() - startProofGeneration;

  logger.debug(
    `Witness calculation time: ${timeWithnessCalculation}ms. Proof generation time: ${timeProofGeneration}ms.`,
  );

  const encodedProof = encodeProof(proof);
  return {
    outputCommitments,
    encodedProof,
  };
}

export async function prepareDepositKycProof(
  signer: User,
  outputs: [UTXO, UTXO],
  identitiesRoot: BigInt,
  identitiesMerkleProof: BigInt[][],
) {
  const outputCommitments: [BigNumberish, BigNumberish] = [
    outputs[0].hash,
    outputs[1].hash,
  ] as [BigNumberish, BigNumberish];
  const outputValues = [
    BigInt(outputs[0].value || 0),
    BigInt(outputs[1].value || 0),
  ];
  const outputSalts = [
    BigInt(outputs[0].salt || 0n),
    BigInt(outputs[1].salt || 0n),
  ];
  const outputOwnerPublicKeys: [
    [BigNumberish, BigNumberish],
    [BigNumberish, BigNumberish],
  ] = [
    signer.babyJubPublicKey,
    outputs[1].hash ? signer.babyJubPublicKey : [0n, 0n],
  ] as [[BigNumberish, BigNumberish], [BigNumberish, BigNumberish]];

  const inputObj = {
    outputCommitments,
    outputValues,
    outputSalts,
    outputOwnerPublicKeys,
    identitiesRoot,
    identitiesMerkleProof,
  };

  const circuit = await loadCircuit("deposit_kyc");
  const { provingKeyFile } = loadProvingKeys("deposit_kyc");

  const startWitnessCalculation = Date.now();
  const witness = await circuit.calculateWTNSBin(inputObj, true);
  const timeWithnessCalculation = Date.now() - startWitnessCalculation;

  const startProofGeneration = Date.now();
  const { proof, publicSignals } = (await groth16.prove(
    provingKeyFile,
    witness,
  )) as { proof: BigNumberish[]; publicSignals: BigNumberish[] };
  const timeProofGeneration = Date.now() - startProofGeneration;

  logger.debug(
    `Witness calculation time: ${timeWithnessCalculation}ms. Proof generation time: ${timeProofGeneration}ms.`,
  );

  const encodedProof = encodeProof(proof);
  return {
    outputCommitments,
    encodedProof,
  };
}

export async function prepareWithdrawProof(
  signer: User,
  inputs: UTXO[],
  output: UTXO,
) {
  const inputCommitments: BigNumberish[] = inputs.map(
    (input) => input.hash,
  ) as BigNumberish[];
  const inputValues = inputs.map((input) => BigInt(input.value || 0n));
  const inputSalts = inputs.map((input) => input.salt || 0n);
  const outputCommitments: [BigNumberish] = [output.hash] as [BigNumberish];
  const outputValues = [BigInt(output.value || 0n)];
  const outputOwnerPublicKeys: [[BigNumberish, BigNumberish]] = [
    signer.babyJubPublicKey,
  ] as [[BigNumberish, BigNumberish]];

  const inputObj = {
    inputCommitments,
    inputValues,
    inputSalts,
    inputOwnerPrivateKey: signer.formattedPrivateKey,
    outputCommitments,
    outputValues,
    outputSalts: [output.salt || 0n],
    outputOwnerPublicKeys,
  };

  let circuit = await loadCircuit("withdraw");
  let { provingKeyFile } = loadProvingKeys("withdraw");
  if (inputCommitments.length > 2) {
    circuit = await loadCircuit("withdraw_batch");
    ({ provingKeyFile } = loadProvingKeys("withdraw_batch"));
  }

  const startWitnessCalculation = Date.now();
  const witness = await circuit.calculateWTNSBin(inputObj, true);
  const timeWithnessCalculation = Date.now() - startWitnessCalculation;

  const startProofGeneration = Date.now();
  const { proof, publicSignals } = (await groth16.prove(
    provingKeyFile,
    witness,
  )) as { proof: BigNumberish[]; publicSignals: BigNumberish[] };
  const timeProofGeneration = Date.now() - startProofGeneration;

  logger.debug(
    `Witness calculation time: ${timeWithnessCalculation}ms. Proof generation time: ${timeProofGeneration}ms.`,
  );

  const encodedProof = encodeProof(proof);
  return {
    inputCommitments,
    outputCommitments,
    encodedProof,
  };
}

export async function prepareNullifierWithdrawProof(
  signer: User,
  inputs: UTXO[],
  _nullifiers: UTXO[],
  output: UTXO,
  root: BigInt,
  merkleProof: BigInt[][],
) {
  const nullifiers = _nullifiers.map(
    (nullifier) => nullifier.hash,
  ) as BigNumberish[];
  const inputCommitments: BigNumberish[] = inputs.map(
    (input) => input.hash,
  ) as BigNumberish[];
  const inputValues = inputs.map((input) => BigInt(input.value || 0n));
  const inputSalts = inputs.map((input) => input.salt || 0n);
  const outputCommitments: [BigNumberish] = [output.hash] as [BigNumberish];
  const outputValues = [BigInt(output.value || 0n)];
  const outputOwnerPublicKeys: [[BigNumberish, BigNumberish]] = [
    signer.babyJubPublicKey,
  ] as [[BigNumberish, BigNumberish]];

  const inputObj = {
    nullifiers,
    inputCommitments,
    inputValues,
    inputSalts,
    inputOwnerPrivateKey: signer.formattedPrivateKey,
    root,
    enabled: nullifiers.map((n) => (n !== 0n ? 1 : 0)),
    merkleProof,
    outputCommitments,
    outputValues,
    outputSalts: [output.salt || 0n],
    outputOwnerPublicKeys,
  };
  let circuit = await loadCircuit("withdraw_nullifier");
  let { provingKeyFile } = loadProvingKeys("withdraw_nullifier");
  if (inputCommitments.length > 2) {
    circuit = await loadCircuit("withdraw_nullifier_batch");
    ({ provingKeyFile } = loadProvingKeys("withdraw_nullifier_batch"));
  }

  const startWitnessCalculation = Date.now();
  const witness = await circuit.calculateWTNSBin(inputObj, true);
  const timeWithnessCalculation = Date.now() - startWitnessCalculation;

  const startProofGeneration = Date.now();
  const { proof, publicSignals } = (await groth16.prove(
    provingKeyFile,
    witness,
  )) as { proof: BigNumberish[]; publicSignals: BigNumberish[] };
  const timeProofGeneration = Date.now() - startProofGeneration;

  logger.debug(
    `Witness calculation time: ${timeWithnessCalculation}ms. Proof generation time: ${timeProofGeneration}ms.`,
  );

  const encodedProof = encodeProof(proof);
  return {
    nullifiers,
    outputCommitments,
    encodedProof,
  };
}

export async function prepareBurnProof(
  signer: User,
  inputs: UTXO[],
  output: UTXO,
) {
  const inputCommitments: BigNumberish[] = inputs.map(
    (input) => input.hash,
  ) as BigNumberish[];
  const inputValues = inputs.map((input) => BigInt(input.value || 0n));
  const inputSalts = inputs.map((input) => input.salt || 0n);

  const inputObj = {
    inputCommitments,
    inputValues,
    inputSalts,
    ownerPrivateKey: signer.formattedPrivateKey,
    outputCommitment: [output.hash],
    outputValue: [BigInt(output.value || 0n)],
    outputSalt: [output.salt || 0n],
  };

  let circuit = await loadCircuit("burn");
  let { provingKeyFile } = loadProvingKeys("burn");
  if (inputCommitments.length > 2) {
    circuit = await loadCircuit("burn_batch");
    ({ provingKeyFile } = loadProvingKeys("burn_batch"));
  }

  const startWitnessCalculation = Date.now();
  const witness = await circuit.calculateWTNSBin(inputObj, true);
  const timeWithnessCalculation = Date.now() - startWitnessCalculation;

  const startProofGeneration = Date.now();
  const { proof, publicSignals } = (await groth16.prove(
    provingKeyFile,
    witness,
  )) as { proof: BigNumberish[]; publicSignals: BigNumberish[] };
  const timeProofGeneration = Date.now() - startProofGeneration;

  logger.debug(
    `Witness calculation time: ${timeWithnessCalculation}ms. Proof generation time: ${timeProofGeneration}ms.`,
  );

  const encodedProof = encodeProof(proof);
  return {
    inputCommitments,
    outputCommitment: output.hash,
    encodedProof,
  };
}

export async function prepareNullifierBurnProof(
  signer: User,
  inputs: UTXO[],
  output: UTXO,
  _nullifiers: UTXO[],
  root: BigInt,
  merkleProof: BigInt[][],
) {
  const nullifiers = _nullifiers.map(
    (nullifier) => nullifier.hash,
  ) as BigNumberish[];
  const inputCommitments: BigNumberish[] = inputs.map(
    (input) => input.hash,
  ) as BigNumberish[];
  const inputValues = inputs.map((input) => BigInt(input.value || 0n));
  const inputSalts = inputs.map((input) => input.salt || 0n);

  const inputObj = {
    nullifiers,
    inputCommitments,
    inputValues,
    inputSalts,
    ownerPrivateKey: signer.formattedPrivateKey,
    root,
    enabled: nullifiers.map((n) => (n !== 0n ? 1 : 0)),
    merkleProof,
    outputCommitment: output.hash,
    outputValue: BigInt(output.value || 0n),
    outputSalt: output.salt || 0n,
  };

  let circuit = await loadCircuit("burn_nullifier");
  let { provingKeyFile } = loadProvingKeys("burn_nullifier");
  if (inputCommitments.length > 2) {
    circuit = await loadCircuit("burn_nullifier_batch");
    ({ provingKeyFile } = loadProvingKeys("burn_nullifier_batch"));
  }

  const startWitnessCalculation = Date.now();
  const witness = await circuit.calculateWTNSBin(inputObj, true);
  const timeWithnessCalculation = Date.now() - startWitnessCalculation;

  const startProofGeneration = Date.now();
  const { proof, publicSignals } = (await groth16.prove(
    provingKeyFile,
    witness,
  )) as { proof: BigNumberish[]; publicSignals: BigNumberish[] };
  const timeProofGeneration = Date.now() - startProofGeneration;

  logger.debug(
    `Witness calculation time: ${timeWithnessCalculation}ms. Proof generation time: ${timeProofGeneration}ms.`,
  );

  const encodedProof = encodeProof(proof);
  return {
    nullifiers,
    inputCommitments,
    outputCommitment: output.hash,
    encodedProof,
  };
}

export function encodeToBytesForDeposit(proof: any) {
  return new AbiCoder().encode(
    ["tuple(uint256[2] pA, uint256[2][2] pB, uint256[2] pC)"],
    [proof],
  );
}

export function encodeToBytesForWithdraw(root: any, proof: any) {
  return new AbiCoder().encode(
    ["uint256 root", "tuple(uint256[2] pA, uint256[2][2] pB, uint256[2] pC)"],
    [root, proof],
  );
}

// Domain-separation tags mirroring `_SPEND_HASH_DOMAIN` /
// `_CANCEL_HASH_DOMAIN` in `lib/zeto_fungible.sol`. Keep these strings
// in sync with the on-chain constants; otherwise computed commitments
// will not match what the contract expects.
const SPEND_HASH_DOMAIN = keccak256(toUtf8Bytes("Zeto.spendCommitment.v1"));
const CANCEL_HASH_DOMAIN = keccak256(toUtf8Bytes("Zeto.cancelCommitment.v1"));

function buildUnlockHash(
  lockedInputs: UTXO[],
  lockedOutputs: UTXO[],
  outputs: UTXO[],
  data: any,
  domain: string,
) {
  const abiCoder = new AbiCoder();
  // Hash each dynamic component with `abi.encode` rather than
  // `abi.encodePacked` so dynamic-length arrays cannot collide
  // (mirrors `_buildUnlockHash` in zeto_fungible.sol).
  return keccak256(
    abiCoder.encode(
      ["bytes32", "bytes32", "bytes32", "bytes32", "bytes32"],
      [
        domain,
        keccak256(abiCoder.encode(["uint256[]"], [lockedInputs.map((utxo) => utxo.hash)])),
        keccak256(abiCoder.encode(["uint256[]"], [lockedOutputs.map((utxo) => utxo.hash)])),
        keccak256(abiCoder.encode(["uint256[]"], [outputs.map((utxo) => utxo.hash)])),
        keccak256(data),
      ],
    ),
  );
}

/// Mirror of `IZetoLockableCapability.computeSpendHash`.
export function calculateSpendHash(lockedInputs: UTXO[], lockedOutputs: UTXO[], outputs: UTXO[], data: any) {
  return buildUnlockHash(lockedInputs, lockedOutputs, outputs, data, SPEND_HASH_DOMAIN);
}

/// Mirror of `IZetoLockableCapability.computeCancelHash`.
export function calculateCancelHash(lockedInputs: UTXO[], lockedOutputs: UTXO[], outputs: UTXO[], data: any) {
  return buildUnlockHash(lockedInputs, lockedOutputs, outputs, data, CANCEL_HASH_DOMAIN);
}
// Provers for the KYC, non-repudiation, freeze and clawback circuits. Each one
// binds every note it spends or creates to `clawbackAuthority`, which also
// authorizes a seizure.

async function smtProof(smt: Merkletree, key: BigInt) {
  const p = await smt.generateCircomVerifierProof(key, ZERO_HASH);
  return { siblings: p.siblings.map((s) => s.bigInt()), root: p.root.bigInt() };
}

export const kycProof = (smt: Merkletree, pubKey: BigInt[]) =>
  smtProof(smt, kycHash(pubKey));

export const complianceProof = (smt: Merkletree, pubKey: BigInt[]) =>
  smtProof(smt, Poseidon.poseidon2([pubKey[0], pubKey[1]]));

export const utxoProof = (smt: Merkletree, hash: BigInt) => smtProof(smt, hash);

// The clawback key each input slot commits to: its authority's key for a live
// note, and (0, 0) for a disabled slot, which the circuits pad in-circuit.
function inputClawbackPublicKeys(
  inputCommitments: BigInt[],
  inputAuthorities: User[],
) {
  return inputCommitments.map((c, i) =>
    c === 0n ? [0n, 0n] : inputAuthorities[i].babyJubPublicKey,
  );
}

export interface ProveResult {
  nullifiers?: BigInt[];
  ownerNullifiers?: BigInt[];
  clawbackNullifiers: BigInt[];
  outputCommitments: BigInt[];
  utxosRoot?: BigInt;
  enabledInputs?: number[];
  encryptionNonce: BigNumberish;
  ecdhPublicKey: BigNumberish[];
  encRecv?: BigNumberish[];
  encArb?: BigNumberish[];
  encClawback: BigNumberish[];
  changeCommitment?: BigInt;
  encodedProof: object;
}

export async function generateProof(circuitName: string, witness: object) {
  const circuit = await loadCircuit(circuitName);
  const { provingKeyFile } = loadProvingKeys(circuitName);
  const wtnsBin = await circuit.calculateWTNSBin(witness, true);
  const { proof, publicSignals } = (await groth16.prove(
    provingKeyFile,
    wtnsBin,
  )) as {
    proof: BigNumberish[];
    publicSignals: BigNumberish[];
  };
  return { encodedProof: encodeProof(proof), publicSignals };
}

export async function proveTransfer(
  sender: User,
  inputs: UTXO[],
  outputs: UTXO[],
  outputOwners: User[],
  utxoSmt: Merkletree,
  kycSmt: Merkletree,
  compSmt: Merkletree,
  arbiter: User,
  clawbackAuthority: User,
  ephKp: Keypair,
  // The authority each input note binds. Defaults to `clawbackAuthority`,
  // which every output binds.
  inputAuthorities: User[] = inputs.map(() => clawbackAuthority),
): Promise<ProveResult> {
  const inputCommitments = inputs.map((u) => u.hash);
  const nullifiers = inputs.map((u) =>
    u.hash === 0n
      ? ({ hash: 0n, value: 0, salt: 0n } as UTXO)
      : newNullifier(u, sender),
  );
  const clawbackNullifiers = inputCommitments.map((c, i) =>
    c === 0n
      ? (0n as BigInt)
      : computeClawbackNullifier(
          sender.babyJubPrivateKey,
          inputAuthorities[i].babyJubPublicKey,
          c,
        ),
  );
  const encryptionNonce = newEncryptionNonce() as BigNumberish;

  const actors = [sender, ...outputOwners];
  const kycProofs = await Promise.all(
    actors.map((a) => kycProof(kycSmt, a.babyJubPublicKey)),
  );
  const compProofs = await Promise.all(
    actors.map((a) => complianceProof(compSmt, a.babyJubPublicKey)),
  );
  const utxoProofs = await Promise.all(
    inputCommitments.map((c) => utxoProof(utxoSmt, c)),
  );

  const { encodedProof, publicSignals } = await generateProof(
    "anon_enc_nullifier_kyc_non_repudiation_freeze_clawback",
    {
      ownerNullifiers: nullifiers.map((n) => n.hash),
      clawbackNullifiers,
      inputCommitments,
      inputValues: inputs.map((u) => BigInt(u.value || 0)),
      inputSalts: inputs.map((u) => u.salt || 0n),
      inputClawbackPublicKeys: inputClawbackPublicKeys(
        inputCommitments,
        inputAuthorities,
      ),
      inputOwnerPrivateKey: sender.formattedPrivateKey,
      utxosRoot: utxoProofs[0].root,
      utxosMerkleProof: utxoProofs.map((p) => p.siblings),
      enabledInputs: nullifiers.map((n) => (n.hash !== 0n ? 1 : 0)),
      identitiesRoot: kycProofs[0].root,
      identitiesMerkleProof: kycProofs.map((p) => p.siblings),
      complianceRoot: compProofs[0].root,
      complianceMerkleProof: compProofs.map((p) => p.siblings),
      outputCommitments: outputs.map((u) => u.hash),
      outputValues: outputs.map((u) => BigInt(u.value || 0)),
      outputSalts: outputs.map((u) => u.salt || 0n),
      outputOwnerPublicKeys: outputOwners.map((o) => o.babyJubPublicKey),
      arbiterPublicKey: arbiter.babyJubPublicKey,
      clawbackAuthorityPublicKey: clawbackAuthority.babyJubPublicKey,
      ...stringifyBigInts({
        encryptionNonce,
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephKp.privKey),
      }),
    },
  );

  return {
    nullifiers: nullifiers.map((n) => n.hash),
    clawbackNullifiers,
    outputCommitments: outputs.map((u) => u.hash),
    utxosRoot: utxoProofs[0].root,
    encryptionNonce,
    ecdhPublicKey: publicSignals.slice(0, 2),
    encRecv: publicSignals.slice(2, 10),
    encArb: publicSignals.slice(10, 26),
    encClawback: publicSignals.slice(26, 42),
    encodedProof,
  };
}

export async function proveDeposit(
  outputs: UTXO[],
  outputOwners: User[],
  kycSmt: Merkletree,
  compSmt: Merkletree,
  arbiter: User,
  clawbackAuthority: User,
  ephKp: Keypair,
): Promise<ProveResult> {
  const encryptionNonce = newEncryptionNonce() as BigNumberish;
  const kycProofs = await Promise.all(
    outputOwners.map((o) => kycProof(kycSmt, o.babyJubPublicKey)),
  );
  const compProofs = await Promise.all(
    outputOwners.map((o) => complianceProof(compSmt, o.babyJubPublicKey)),
  );

  const { encodedProof, publicSignals } = await generateProof(
    "deposit_kyc_non_repudiation_freeze_clawback",
    {
      outputCommitments: outputs.map((u) => u.hash),
      outputValues: outputs.map((u) => BigInt(u.value || 0)),
      outputSalts: outputs.map((u) => u.salt || 0n),
      outputOwnerPublicKeys: outputOwners.map((o) => o.babyJubPublicKey),
      identitiesRoot: kycProofs[0].root,
      identitiesMerkleProof: kycProofs.map((p) => p.siblings),
      complianceRoot: compProofs[0].root,
      complianceMerkleProof: compProofs.map((p) => p.siblings),
      arbiterPublicKey: arbiter.babyJubPublicKey,
      clawbackAuthorityPublicKey: clawbackAuthority.babyJubPublicKey,
      ...stringifyBigInts({
        encryptionNonce,
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephKp.privKey),
      }),
    },
  );

  // publicSignals[0] = amount (circuit output "out")
  return {
    clawbackNullifiers: [],
    outputCommitments: outputs.map((u) => u.hash),
    encryptionNonce,
    ecdhPublicKey: publicSignals.slice(1, 3),
    encRecv: publicSignals.slice(3, 11),
    encArb: publicSignals.slice(11, 27),
    encClawback: publicSignals.slice(27, 43),
    encodedProof,
  };
}

export async function proveWithdraw(
  sender: User,
  inputs: UTXO[],
  changeOutput: UTXO,
  amount: number,
  utxoSmt: Merkletree,
  kycSmt: Merkletree,
  compSmt: Merkletree,
  arbiter: User,
  clawbackAuthority: User,
  ephKp: Keypair,
  // The address the contract will pay the ERC-20 to. It is a bound public
  // signal, so a proof is only usable by the account that submits as this
  // recipient. Defaults to the sender, who is the usual withdrawer.
  recipient?: string,
  // The authority each input note binds. Defaults to `clawbackAuthority`,
  // which the change note binds.
  inputAuthorities: User[] = inputs.map(() => clawbackAuthority),
): Promise<ProveResult> {
  const inputCommitments = inputs.map((u) => u.hash);
  const ownerNullifiers = inputs.map((u) => newNullifier(u, sender).hash);
  const clawbackNullifiers = inputCommitments.map((c, i) =>
    computeClawbackNullifier(
      sender.babyJubPrivateKey,
      inputAuthorities[i].babyJubPublicKey,
      c,
    ),
  );
  const encryptionNonce = newEncryptionNonce() as BigNumberish;

  // KYC/compliance: [sender, changeOutputOwner] — change always returns to sender
  const actors = [sender, sender];
  const kycProofs = await Promise.all(
    actors.map((a) => kycProof(kycSmt, a.babyJubPublicKey)),
  );
  const compProofs = await Promise.all(
    actors.map((a) => complianceProof(compSmt, a.babyJubPublicKey)),
  );
  const utxoProofs = await Promise.all(
    inputCommitments.map((c) => utxoProof(utxoSmt, c)),
  );

  const { encodedProof, publicSignals } = await generateProof(
    "withdraw_nullifier_kyc_non_repudiation_freeze_clawback",
    {
      amount,
      ownerNullifiers,
      clawbackNullifiers,
      outputCommitments: [changeOutput.hash],
      utxosRoot: utxoProofs[0].root,
      identitiesRoot: kycProofs[0].root,
      complianceRoot: compProofs[0].root,
      enabledInputs: ownerNullifiers.map((n) => (n !== 0n ? 1 : 0)),
      arbiterPublicKey: arbiter.babyJubPublicKey,
      clawbackAuthorityPublicKey: clawbackAuthority.babyJubPublicKey,
      recipient: BigInt(recipient ?? sender.ethAddress),
      inputCommitments,
      inputValues: inputs.map((u) => BigInt(u.value || 0)),
      inputSalts: inputs.map((u) => u.salt || 0n),
      inputClawbackPublicKeys: inputClawbackPublicKeys(
        inputCommitments,
        inputAuthorities,
      ),
      inputOwnerPrivateKey: sender.formattedPrivateKey,
      utxosMerkleProof: utxoProofs.map((p) => p.siblings),
      identitiesMerkleProof: kycProofs.map((p) => p.siblings),
      complianceMerkleProof: compProofs.map((p) => p.siblings),
      outputValues: [BigInt(changeOutput.value || 0)],
      outputSalts: [changeOutput.salt || 0n],
      outputOwnerPublicKeys: [sender.babyJubPublicKey],
      ...stringifyBigInts({
        encryptionNonce,
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephKp.privKey),
      }),
    },
  );

  return {
    ownerNullifiers,
    clawbackNullifiers,
    outputCommitments: [changeOutput.hash],
    changeCommitment: changeOutput.hash,
    utxosRoot: utxoProofs[0].root,
    encryptionNonce,
    ecdhPublicKey: publicSignals.slice(0, 2),
    encArb: publicSignals.slice(2, 18), // 16 elements (14-element plaintext)
    encClawback: publicSignals.slice(18, 34), // 16 elements (14-element plaintext)
    encodedProof,
  };
}

// `clawbackAuthority` seizes the inputs. The outputs bind `currentAuthority`,
// which defaults to the seizing authority.
export async function proveForcedTransfer(
  seizedOwner: User,
  inputs: UTXO[],
  outputs: UTXO[],
  outputOwners: User[],
  utxoSmt: Merkletree,
  kycSmt: Merkletree,
  compSmt: Merkletree,
  arbiter: User,
  clawbackAuthority: User,
  ephKp: Keypair,
  currentAuthority: User = clawbackAuthority,
): Promise<ProveResult> {
  const inputCommitments = inputs.map((u) => u.hash);
  const clawbackNullifiers = inputCommitments.map((c) =>
    computeClawbackNullifier(
      clawbackAuthority.babyJubPrivateKey,
      seizedOwner.babyJubPublicKey,
      c,
    ),
  );
  const enabledInputs = inputCommitments.map((c) => (c !== 0n ? 1 : 0));
  const encryptionNonce = newEncryptionNonce() as BigNumberish;

  // KYC/compliance: [seizedOwner, ...outputOwners]
  const actors = [seizedOwner, ...outputOwners];
  const kycProofs = await Promise.all(
    actors.map((a) => kycProof(kycSmt, a.babyJubPublicKey)),
  );
  const compProofs = await Promise.all(
    actors.map((a) => complianceProof(compSmt, a.babyJubPublicKey)),
  );
  const utxoProofs = await Promise.all(
    inputCommitments.map((c) => utxoProof(utxoSmt, c)),
  );

  const { encodedProof, publicSignals } = await generateProof(
    "forced_transfer_nullifier_kyc_non_repudiation_freeze_clawback",
    {
      clawbackNullifiers,
      outputCommitments: outputs.map((u) => u.hash),
      utxosRoot: utxoProofs[0].root,
      identitiesRoot: kycProofs[0].root,
      complianceRoot: compProofs[0].root,
      enabledInputs,
      seizureAuthorityPublicKey: clawbackAuthority.babyJubPublicKey,
      arbiterPublicKey: arbiter.babyJubPublicKey,
      clawbackAuthorityPublicKey: currentAuthority.babyJubPublicKey,
      inputCommitments,
      inputValues: inputs.map((u) => BigInt(u.value || 0)),
      inputSalts: inputs.map((u) => u.salt || 0n),
      seizedOwnerPublicKey: seizedOwner.babyJubPublicKey,
      seizureAuthorityPrivateKey: clawbackAuthority.formattedPrivateKey,
      utxosMerkleProof: utxoProofs.map((p) => p.siblings),
      identitiesMerkleProof: kycProofs.map((p) => p.siblings),
      complianceMerkleProof: compProofs.map((p) => p.siblings),
      outputValues: outputs.map((u) => BigInt(u.value || 0)),
      outputSalts: outputs.map((u) => u.salt || 0n),
      outputOwnerPublicKeys: outputOwners.map((o) => o.babyJubPublicKey),
      ...stringifyBigInts({
        encryptionNonce,
        ecdhPrivateKey: formatPrivKeyForBabyJub(ephKp.privKey),
      }),
    },
  );

  return {
    clawbackNullifiers,
    outputCommitments: outputs.map((u) => u.hash),
    enabledInputs,
    utxosRoot: utxoProofs[0].root,
    encryptionNonce,
    ecdhPublicKey: publicSignals.slice(0, 2),
    encRecv: publicSignals.slice(2, 10),
    encArb: publicSignals.slice(10, 26),
    encClawback: publicSignals.slice(26, 42),
    encodedProof,
  };
}
