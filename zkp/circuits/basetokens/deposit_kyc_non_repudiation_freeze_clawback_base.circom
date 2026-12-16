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
pragma circom 2.2.2;

include "../lib/check-positive.circom";
include "../lib/check-clawback-hashes.circom";
include "../lib/kyc.circom";
include "../lib/compliance-constants.circom";
include "../lib/compliance-status.circom";
include "../lib/check-output-slots.circom";
include "../lib/encrypt-outputs.circom";
include "../lib/authority-ciphertexts.circom";

// This circuit performs the following operations for a deposit:
// - check that each output commitment opens to a note bound to
//   clawbackAuthorityPublicKey, the clawback authority the contract injects,
//   and that output values are positive
// - compute the deposit amount as sum(outputValues) exposed as signal output
// - check all non-zero output owners are KYC-registered in the identities SMT
// - check all non-zero output owners have ACTIVE compliance status
// - validate every external public key lies on the BabyJubJub curve and has a
//   non-zero x coordinate. This is load-bearing, not defence-in-depth: Kyc and
//   ComplianceStatus gate on `publicKey[0] == 0`, and EscalarMulAny maps an
//   x == 0 point to the curve identity, so its ECDH secret is public
// - encrypt output UTXOs for their receivers
// - encrypt all secrets for the arbiter (non-repudiation) and for the clawback
//   authority (seizure capability)
template DepositFreezeClawback(nOutputs, nIdentitiesSMTLevels, nComplianceSMTLevels) {
  signal input outputCommitments[nOutputs];
  signal input outputValues[nOutputs];
  signal input outputSalts[nOutputs];
  signal input outputOwnerPublicKeys[nOutputs][2];
  // an ephemeral private key that is used to generate the shared ECDH key for encryption
  signal input ecdhPrivateKey;
  signal input identitiesRoot;
  signal input identitiesMerkleProof[nOutputs][nIdentitiesSMTLevels];
  signal input complianceRoot;
  signal input complianceMerkleProof[nOutputs][nComplianceSMTLevels];
  signal input encryptionNonce;
  signal input arbiterPublicKey[2];
  signal input clawbackAuthorityPublicKey[2];

  // the deposit amount: sum of output values; becomes publicInputs[0] in the verifier
  signal output out;

  // the output for the public key of the ephemeral private key used in generating ECDH shared key
  signal output ecdhPublicKey[2];

  // the output for the list of encrypted output UTXOs cipher texts
  signal output encryptedValuesForReceiver[nOutputs][4];

  // A deposit consumes no input UTXOs, so both input slots of the authority
  // plaintext are virtual and their fields are zeroed. That keeps the arbiter
  // and the clawback authority on a single decryption schema across every
  // operation type.
  //
  // The literal is the schema's input width, not a value derived from this
  // circuit's parameters.
  var nVirtualInputs = 2;
  var authorityPlaintextLength = 2 + 2 * nVirtualInputs + 4 * nOutputs;
  signal output encryptedValuesForArbiter[CipherTextLength(authorityPlaintextLength)];
  signal output encryptedValuesForClawbackAuthority[CipherTextLength(authorityPlaintextLength)];

  CheckPositive(nOutputs)(outputValues <== outputValues);

  var outputClawbackPublicKeys[nOutputs][2];
  for (var i = 0; i < nOutputs; i++) {
    outputClawbackPublicKeys[i] = clawbackAuthorityPublicKey;
  }
  CheckClawbackHashes(nOutputs)(commitmentHashes <== outputCommitments, values <== outputValues, salts <== outputSalts, ownerPublicKeys <== outputOwnerPublicKeys, clawbackPublicKeys <== outputClawbackPublicKeys);

  // Sum of output values → signal output `out` (becomes publicInputs[0]).
  // The contract binds this to the ERC-20 transfer amount, ensuring the
  // depositor locks exactly the value committed in the output UTXOs.
  var sumOutputs = 0;
  for (var i = 0; i < nOutputs; i++) {
    sumOutputs = sumOutputs + outputValues[i];
  }
  out <== sumOutputs;

  var enabledOutputs[nOutputs];
  enabledOutputs = CheckOutputSlots(nOutputs)(outputCommitments <== outputCommitments, outputValues <== outputValues, outputOwnerPublicKeys <== outputOwnerPublicKeys);

  // Commitment-zero gating: disabled output slots produce zero public keys,
  // which Kyc and ComplianceStatus skip via pubkey-zero gating.
  var ownerPublicKeys[nOutputs][2];
  for (var i = 0; i < nOutputs; i++) {
    ownerPublicKeys[i][0] = enabledOutputs[i] * outputOwnerPublicKeys[i][0];
    ownerPublicKeys[i][1] = enabledOutputs[i] * outputOwnerPublicKeys[i][1];
  }

  Kyc(nOutputs, nIdentitiesSMTLevels)(publicKeys <== ownerPublicKeys, root <== identitiesRoot, merkleProof <== identitiesMerkleProof);

  // STATUS=1 is a compile-time constant (ACTIVE), preventing prover substitution.
  ComplianceStatus(nOutputs, nComplianceSMTLevels, STATUS_ACTIVE())(publicKeys <== ownerPublicKeys, root <== complianceRoot, merkleProof <== complianceMerkleProof);

  CommitmentInputs() outAuxInputs[nOutputs];
  for (var i = 0; i < nOutputs; i++) {
    outAuxInputs[i].value <== outputValues[i];
    outAuxInputs[i].salt <== outputSalts[i];
    outAuxInputs[i].ownerPublicKey <== outputOwnerPublicKeys[i];
  }
  (ecdhPublicKey, encryptedValuesForReceiver) <== EncryptOutputs(nOutputs)(ecdhPrivateKey <== ecdhPrivateKey, encryptionNonce <== encryptionNonce, commitmentInputs <== outAuxInputs);

  // The sender slot of the authority plaintext carries ecdhPublicKey, which is
  // the ephemeral encryption key, not an attributable identity: ecdhPrivateKey
  // is chosen freely by the prover and is neither KYC-checked nor bound to any
  // registered key. Depositor attribution comes from msg.sender on-chain, which
  // the token's deposit event records. Do not read this field as the depositor.
  var virtualInputs[nVirtualInputs];
  for (var i = 0; i < nVirtualInputs; i++) {
    virtualInputs[i] = 0;
  }
  (encryptedValuesForArbiter, encryptedValuesForClawbackAuthority) <== AuthorityCiphertexts(nVirtualInputs, nOutputs)(
    senderPublicKey <== ecdhPublicKey,
    inputValues <== virtualInputs,
    inputSalts <== virtualInputs,
    outputOwnerPublicKeys <== outputOwnerPublicKeys,
    outputValues <== outputValues,
    outputSalts <== outputSalts,
    enabledOutputs <== enabledOutputs,
    ecdhPrivateKey <== ecdhPrivateKey,
    ecdhPublicKeyX <== ecdhPublicKey[0],
    encryptionNonce <== encryptionNonce,
    arbiterPublicKey <== arbiterPublicKey,
    clawbackAuthorityPublicKey <== clawbackAuthorityPublicKey
  );
}
