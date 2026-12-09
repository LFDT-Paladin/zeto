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
include "../lib/check-sum.circom";
include "../lib/check-nullifiers.circom";
include "../lib/check-smt-proof.circom";
include "../lib/check-non-zero.circom";
include "../lib/check-enabled-inputs.circom";
include "../lib/check-clawback-nullifiers.circom";
include "../lib/check-output-slots.circom";
include "../lib/kyc.circom";
include "../lib/compliance-constants.circom";
include "../lib/compliance-status.circom";
include "../lib/encrypt-outputs.circom";
include "../lib/authority-ciphertexts.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";

// This circuit performs the following operations:
// - derive the sender's public key from the sender's private key
// - check that each input commitment opens to a note owned by the sender and
//   bound to that input's clawback public key
// - check that each output commitment opens to a note bound to
//   clawbackAuthorityPublicKey, the clawback authority the contract injects
// - check the input and output values sum to the same amount (value conservation)
// - check the owner nullifiers are derived from the input values, salts, and owner private key
// - check the clawback nullifiers are derived via ECDH(ownerPriv, inputClawbackPublicKeys[i]),
//   one ECDH per input, so one spend can consume notes bound to clawback keys
//   from different rotation periods
// - check the input commitments exist in the UTXO Sparse Merkle Tree
// - validate every external public key lies on the BabyJubJub curve and has a
//   non-zero x coordinate. This is load-bearing, not defence-in-depth: Kyc and
//   ComplianceStatus gate on `publicKey[0] == 0`, and EscalarMulAny maps an
//   x == 0 point to the curve identity, so its ECDH secret is public
// - check sender + non-zero output owners are KYC-registered in the identities SMT
// - check sender + non-zero output owners have ACTIVE compliance status
// - encrypt output UTXOs for their receivers
// - encrypt all secrets for the arbiter (non-repudiation) and for the clawback
//   authority (seizure capability)
template Zeto(nInputs, nOutputs, nUTXOSMTLevels, nIdentitiesSMTLevels, nComplianceSMTLevels) {
  signal input ownerNullifiers[nInputs];
  signal input clawbackNullifiers[nInputs];
  signal input inputCommitments[nInputs];
  signal input inputValues[nInputs];
  signal input inputSalts[nInputs];
  // The clawback public key each input note commits to. A disabled slot
  // passes (0, 0).
  signal input inputClawbackPublicKeys[nInputs][2];
  // must be properly hashed and trimmed to be compatible with the BabyJub curve.
  // Reference: https://github.com/iden3/circomlib/blob/master/test/babyjub.js#L103
  signal input inputOwnerPrivateKey;
  // an ephemeral private key that is used to generate the shared ECDH key for encryption
  signal input ecdhPrivateKey;
  signal input utxosRoot;
  signal input utxosMerkleProof[nInputs][nUTXOSMTLevels];
  signal input enabledInputs[nInputs];
  signal input identitiesRoot;
  signal input identitiesMerkleProof[nOutputs + 1][nIdentitiesSMTLevels];
  signal input complianceRoot;
  signal input complianceMerkleProof[nOutputs + 1][nComplianceSMTLevels];
  signal input outputCommitments[nOutputs];
  signal input outputValues[nOutputs];
  signal input outputSalts[nOutputs];
  signal input outputOwnerPublicKeys[nOutputs][2];
  signal input encryptionNonce;
  signal input arbiterPublicKey[2];
  signal input clawbackAuthorityPublicKey[2];

  // the output for the public key of the ephemeral private key used in generating ECDH shared key
  signal output ecdhPublicKey[2];

  // the output for the list of encrypted output UTXOs cipher texts
  signal output encryptedValuesForReceiver[nOutputs][4];

  var authorityPlaintextLength = 2 + 2 * nInputs + 4 * nOutputs;
  signal output encryptedValuesForArbiter[CipherTextLength(authorityPlaintextLength)];
  signal output encryptedValuesForClawbackAuthority[CipherTextLength(authorityPlaintextLength)];

  // Single inputOwnerPrivateKey for all inputs → single-sender model. The
  // derived key is the owner in every input preimage, and its scalar is the
  // ECDH key for the clawback nullifiers.
  var inputOwnerPubKeyAx, inputOwnerPubKeyAy;
  (inputOwnerPubKeyAx, inputOwnerPubKeyAy) = BabyPbk()(in <== inputOwnerPrivateKey);

  // The sender's derived key must not be the curve identity either: Kyc and
  // ComplianceStatus gate on x == 0, so a zero owner scalar would skip the
  // sender's own registration and status checks.
  CheckNonZero()(in <== inputOwnerPubKeyAx);

  CheckPositive(nOutputs)(outputValues <== outputValues);

  // One enable flag per input slot, and every gate that could refuse the slot
  // follows it: commitment, owner nullifier, clawback nullifier, SMT inclusion
  // and the value that enters CheckSum.
  CheckEnabledInputs(nInputs)(enabled <== enabledInputs, commitments <== inputCommitments, values <== inputValues);
  CheckSlotTags(nInputs)(enabled <== enabledInputs, tags <== ownerNullifiers);

  var inputOwnerPublicKeys[nInputs][2];
  var outputClawbackPublicKeys[nOutputs][2];
  for (var i = 0; i < nInputs; i++) {
    inputOwnerPublicKeys[i] = [inputOwnerPubKeyAx, inputOwnerPubKeyAy];
  }
  for (var i = 0; i < nOutputs; i++) {
    outputClawbackPublicKeys[i] = clawbackAuthorityPublicKey;
  }
  CheckClawbackHashes(nInputs)(commitmentHashes <== inputCommitments, values <== inputValues, salts <== inputSalts, ownerPublicKeys <== inputOwnerPublicKeys, clawbackPublicKeys <== inputClawbackPublicKeys);
  CheckClawbackHashes(nOutputs)(commitmentHashes <== outputCommitments, values <== outputValues, salts <== outputSalts, ownerPublicKeys <== outputOwnerPublicKeys, clawbackPublicKeys <== outputClawbackPublicKeys);

  // Owner nullifier = Poseidon(3)([value, salt, ownerPrivKey]).
  // Shares (values, salts, privKey) with CheckClawbackHashes above, so
  // nullifiers are transitively bound to the same input commitments.
  CheckNullifiers(nInputs)(nullifiers <== ownerNullifiers, values <== inputValues, salts <== inputSalts, ownerPrivateKey <== inputOwnerPrivateKey);

  CheckSum(nInputs, nOutputs)(inputValues <== inputValues, outputValues <== outputValues);

  // The preceding constraints bind each nullifier to its input commitment.
  // This one binds the commitment to the sparse merkle tree at `utxosRoot`,
  // so an input must be a member of the committed UTXO set.
  CheckSMTProof(nInputs, nUTXOSMTLevels)(root <== utxosRoot, merkleProof <== utxosMerkleProof, enabled <== enabledInputs, leafNodeIndexes <== inputCommitments, leafNodeValues <== inputCommitments);

  var enabledOutputs[nOutputs];
  enabledOutputs = CheckOutputSlots(nOutputs)(outputCommitments <== outputCommitments, outputValues <== outputValues, outputOwnerPublicKeys <== outputOwnerPublicKeys);

  // Check that the owner public keys for inputs and outputs are
  // included in the identities Sparse Merkle Tree with the root `identitiesRoot`.
  // Zero-commitment gating: disabled output slots produce zero public keys,
  // which Kyc skips via pubkey-zero gating (mirrors kyc.circom pattern).
  var ownerPublicKeys[nOutputs + 1][2];
  ownerPublicKeys[0] = [inputOwnerPubKeyAx, inputOwnerPubKeyAy];
  for (var i = 0; i < nOutputs; i++) {
    ownerPublicKeys[i + 1][0] = enabledOutputs[i] * outputOwnerPublicKeys[i][0];
    ownerPublicKeys[i + 1][1] = enabledOutputs[i] * outputOwnerPublicKeys[i][1];
  }
  Kyc(nOutputs + 1, nIdentitiesSMTLevels)(publicKeys <== ownerPublicKeys, root <== identitiesRoot, merkleProof <== identitiesMerkleProof);

  // Check that sender + non-zero output owners have ACTIVE compliance status.
  // STATUS=1 is a compile-time constant (ACTIVE), preventing prover substitution.
  // Uses the same gated ownerPublicKeys array; ComplianceStatus skips zero keys.
  ComplianceStatus(nOutputs + 1, nComplianceSMTLevels, STATUS_ACTIVE())(publicKeys <== ownerPublicKeys, root <== complianceRoot, merkleProof <== complianceMerkleProof);

  // inputCommitments and inputClawbackPublicKeys are the arrays
  // CheckClawbackHashes opens, so each clawback nullifier is bound to the key
  // its own note commits to. DH symmetry:
  // ECDH(ownerPriv, clawbackPub) == ECDH(clawbackPriv, ownerPub).
  CheckClawbackNullifiers(nInputs)(clawbackNullifiers <== clawbackNullifiers, inputCommitments <== inputCommitments, clawbackPublicKeys <== inputClawbackPublicKeys, ecdhKey <== inputOwnerPrivateKey, enabled <== enabledInputs);

  CommitmentInputs() outAuxInputs[nOutputs];
  for (var i = 0; i < nOutputs; i++) {
    outAuxInputs[i].value <== outputValues[i];
    outAuxInputs[i].salt <== outputSalts[i];
    outAuxInputs[i].ownerPublicKey <== outputOwnerPublicKeys[i];
  }
  (ecdhPublicKey, encryptedValuesForReceiver) <== EncryptOutputs(nOutputs)(ecdhPrivateKey <== ecdhPrivateKey, encryptionNonce <== encryptionNonce, commitmentInputs <== outAuxInputs);

  (encryptedValuesForArbiter, encryptedValuesForClawbackAuthority) <== AuthorityCiphertexts(nInputs, nOutputs)(
    senderPublicKey <== [inputOwnerPubKeyAx, inputOwnerPubKeyAy],
    inputValues <== inputValues,
    inputSalts <== inputSalts,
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
