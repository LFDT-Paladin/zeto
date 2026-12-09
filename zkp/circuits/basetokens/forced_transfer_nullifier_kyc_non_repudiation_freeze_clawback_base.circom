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
include "../node_modules/circomlib/circuits/comparators.circom";

// This circuit performs the following operations for a forced transfer (seizure):
// - prove knowledge of the seizing clawback authority's private key:
//   BabyPbk(seizureAuthorityPrivateKey) == seizureAuthorityPublicKey, with a
//   non-zero x coordinate
// - check that each input commitment opens to a note owned by
//   seizedOwnerPublicKey and bound to seizureAuthorityPublicKey, so every seized
//   note belongs to one frozen owner and to the authority that seizes it
// - check that no note is seized twice in one proof
// - check that each output commitment opens to a note bound to
//   clawbackAuthorityPublicKey, the current clawback authority the contract
//   injects, including change back to the seized owner
// - check value conservation: sum(inputValues) == sum(outputValues)
// - check each enabled input commitment exists in the UTXO Sparse Merkle Tree
// - validate every external public key lies on the BabyJubJub curve and has a
//   non-zero x coordinate. This is load-bearing, not defence-in-depth: Kyc and
//   ComplianceStatus gate on `publicKey[0] == 0`, and EscalarMulAny maps an
//   x == 0 point to the curve identity, so its ECDH secret is public
// - check seized owner is KYC-registered and has FROZEN compliance status
// - check all non-zero output owners are KYC-registered in the identities SMT
// - check output compliance with ComplianceStatusChangeBack: change back to the
//   seized owner expects FROZEN, an output to anyone else expects ACTIVE
// - check clawback nullifiers via one shared ECDH(seizureAuthorityPriv, seizedOwnerPub)
// - encrypt output UTXOs for their receivers (per-receiver ECDH encryption)
// - encrypt all secrets for the arbiter (non-repudiation) and for the current
//   clawback authority (seizure capability over the new notes)
//
// The seizure key and the current key differ after a rotation: the authority
// seizes notes bound to the key they were minted under, and every note it
// creates binds the current key.
//
// No owner nullifiers in this circuit — the clawback authority does not know
// the owner's private key and cannot compute them. Only clawback nullifiers
// are used.
//
// Privacy: inputCommitments and seizedOwnerPublicKey are private witnesses — the
// on-chain transaction cannot be linked to specific UTXO history or identity.
//
// Binding: seizedOwnerPublicKey enters three constraint paths —
// CheckClawbackHashes (commitment preimage), ComplianceStatus (FROZEN
// assertion), and CheckClawbackNullifiersSharedKey (ECDH counterparty). A
// prover cannot misrepresent the seized identity without invalidating at least
// one of these.
template ForcedTransferFreezeClawback(nInputs, nOutputs, nUTXOSMTLevels, nIdentitiesSMTLevels, nComplianceSMTLevels) {
  signal input clawbackNullifiers[nInputs];
  signal input outputCommitments[nOutputs];
  signal input utxosRoot;
  signal input identitiesRoot;
  signal input complianceRoot;
  signal input enabledInputs[nInputs];
  signal input seizureAuthorityPublicKey[2];
  signal input encryptionNonce;
  signal input arbiterPublicKey[2];
  signal input clawbackAuthorityPublicKey[2];
  signal input inputCommitments[nInputs];
  signal input inputValues[nInputs];
  signal input inputSalts[nInputs];
  signal input seizedOwnerPublicKey[2];
  // must be properly hashed and trimmed to be compatible with the BabyJub curve.
  // Reference: https://github.com/iden3/circomlib/blob/master/test/babyjub.js#L103
  signal input seizureAuthorityPrivateKey;
  // an ephemeral private key that is used to generate the shared ECDH key for encryption
  signal input ecdhPrivateKey;
  signal input utxosMerkleProof[nInputs][nUTXOSMTLevels];
  // index 0: seized owner; indices 1..nOutputs: output owners (zero-commitment gated)
  signal input identitiesMerkleProof[nOutputs + 1][nIdentitiesSMTLevels];
  // index 0: seized owner (FROZEN check); indices 1..nOutputs: output owners (change-back mux)
  signal input complianceMerkleProof[nOutputs + 1][nComplianceSMTLevels];
  signal input outputValues[nOutputs];
  signal input outputSalts[nOutputs];
  signal input outputOwnerPublicKeys[nOutputs][2];

  // the output for the public key of the ephemeral private key used in generating ECDH shared key
  signal output ecdhPublicKey[2];

  // the output for the list of encrypted output UTXOs cipher texts
  signal output encryptedValuesForReceiver[nOutputs][4];

  var authorityPlaintextLength = 2 + 2 * nInputs + 4 * nOutputs;
  signal output encryptedValuesForArbiter[CipherTextLength(authorityPlaintextLength)];
  signal output encryptedValuesForClawbackAuthority[CipherTextLength(authorityPlaintextLength)];

  // Access-control gate: prove the prover holds the seizing authority's private
  // key. BabyPbk derives the public key; the equality constraint binds it to
  // the contract-injected public input. Without the private key, no valid proof.
  var seizureDerivedPubX, seizureDerivedPubY;
  (seizureDerivedPubX, seizureDerivedPubY) = BabyPbk()(in <== seizureAuthorityPrivateKey);
  seizureDerivedPubX === seizureAuthorityPublicKey[0];
  seizureDerivedPubY === seizureAuthorityPublicKey[1];
  // A scalar that is a multiple of the subgroup order derives the curve
  // identity, whose ECDH secret with any owner is public.
  CheckNonZero()(in <== seizureAuthorityPublicKey[0]);

  CheckPositive(nOutputs)(outputValues <== outputValues);

  // One enable flag per seized input slot, and every gate that could refuse the
  // slot follows it: commitment, clawback nullifier, SMT inclusion and the
  // value that enters CheckSum. This path has no owner nullifier to bind.
  CheckEnabledInputs(nInputs)(enabled <== enabledInputs, commitments <== inputCommitments, values <== inputValues);

  // Every seized note opens with the same owner and the same clawback key, so a
  // note from another owner, or one minted under another clawback key, fails
  // its commitment check.
  var inputOwnerPublicKeys[nInputs][2];
  var inputClawbackPublicKeys[nInputs][2];
  for (var i = 0; i < nInputs; i++) {
    inputOwnerPublicKeys[i] = seizedOwnerPublicKey;
    inputClawbackPublicKeys[i] = seizureAuthorityPublicKey;
  }
  CheckClawbackHashes(nInputs)(commitmentHashes <== inputCommitments, values <== inputValues, salts <== inputSalts, ownerPublicKeys <== inputOwnerPublicKeys, clawbackPublicKeys <== inputClawbackPublicKeys);

  // No note may be seized twice in one proof. Two copies of one note publish
  // the same clawback nullifier twice, and the contract refuses the repeat
  // with ClawbackNullifierAlreadySpent. The proof must not rely on that:
  // CheckSum counts the note's value once per slot, so the circuit refuses the
  // pair itself. Disabled slots are exempt: they all carry a zero commitment by
  // construction.
  var nInputPairs = nInputs * (nInputs - 1) \ 2;
  signal bothEnabled[nInputPairs];
  var pair = 0;
  for (var i = 0; i < nInputs; i++) {
    for (var j = i + 1; j < nInputs; j++) {
      var isSameCommitment;
      isSameCommitment = IsEqual()(in <== [inputCommitments[i], inputCommitments[j]]);
      bothEnabled[pair] <== enabledInputs[i] * enabledInputs[j];
      bothEnabled[pair] * isSameCommitment === 0;
      pair++;
    }
  }

  var outputClawbackPublicKeys[nOutputs][2];
  for (var i = 0; i < nOutputs; i++) {
    outputClawbackPublicKeys[i] = clawbackAuthorityPublicKey;
  }
  CheckClawbackHashes(nOutputs)(commitmentHashes <== outputCommitments, values <== outputValues, salts <== outputSalts, ownerPublicKeys <== outputOwnerPublicKeys, clawbackPublicKeys <== outputClawbackPublicKeys);

  CheckSum(nInputs, nOutputs)(inputValues <== inputValues, outputValues <== outputValues);

  // Each enabled input must exist in the UTXO Sparse Merkle Tree.
  // The proof is private (Merkle paths are private witnesses); only the root is public.
  CheckSMTProof(nInputs, nUTXOSMTLevels)(root <== utxosRoot, merkleProof <== utxosMerkleProof, enabled <== enabledInputs, leafNodeIndexes <== inputCommitments, leafNodeValues <== inputCommitments);

  var enabledOutputs[nOutputs];
  enabledOutputs = CheckOutputSlots(nOutputs)(outputCommitments <== outputCommitments, outputValues <== outputValues, outputOwnerPublicKeys <== outputOwnerPublicKeys);

  // seizedOwnerPublicKey enters ECDH as counterparty — must be validated.
  CheckBabyJubPublicKey()(publicKey <== seizedOwnerPublicKey);

  // Check that the seized owner and non-zero output owner public keys are
  // included in the identities Sparse Merkle Tree with the root `identitiesRoot`.
  // Zero-commitment gating: disabled output slots produce zero public keys,
  // which Kyc skips via pubkey-zero gating (mirrors kyc.circom pattern).
  var kycPublicKeys[nOutputs + 1][2];
  kycPublicKeys[0] = seizedOwnerPublicKey;
  for (var i = 0; i < nOutputs; i++) {
    kycPublicKeys[i + 1][0] = enabledOutputs[i] * outputOwnerPublicKeys[i][0];
    kycPublicKeys[i + 1][1] = enabledOutputs[i] * outputOwnerPublicKeys[i][1];
  }
  Kyc(nOutputs + 1, nIdentitiesSMTLevels)(publicKeys <== kycPublicKeys, root <== identitiesRoot, merkleProof <== identitiesMerkleProof);

  // Check that the seized owner has FROZEN compliance status.
  // STATUS=2 is a compile-time constant (FROZEN), preventing prover substitution.
  ComplianceStatus(1, nComplianceSMTLevels, STATUS_FROZEN())(publicKeys <== [seizedOwnerPublicKey], root <== complianceRoot, merkleProof <== [complianceMerkleProof[0]]);

  var gatedOutputOwnerPublicKeys[nOutputs][2];
  var outputComplianceMerkleProof[nOutputs][nComplianceSMTLevels];
  for (var i = 0; i < nOutputs; i++) {
    gatedOutputOwnerPublicKeys[i] = kycPublicKeys[i + 1];
    outputComplianceMerkleProof[i] = complianceMerkleProof[i + 1];
  }
  ComplianceStatusChangeBack(nOutputs, nComplianceSMTLevels)(seizedOwnerPublicKey <== seizedOwnerPublicKey, outputOwnerPublicKeys <== gatedOutputOwnerPublicKeys, root <== complianceRoot, merkleProof <== outputComplianceMerkleProof);

  // inputCommitments are the commitments CheckClawbackHashes opens against
  // seizureAuthorityPublicKey. The DH direction is inverted vs. transfer and
  // withdraw: ECDH(seizurePriv, ownerPub) == ECDH(ownerPriv, seizurePub), so
  // each nullifier equals the one the owner publishes when spending the note.
  CheckClawbackNullifiersSharedKey(nInputs)(clawbackNullifiers <== clawbackNullifiers, inputCommitments <== inputCommitments, counterpartyPublicKey <== seizedOwnerPublicKey, ecdhKey <== seizureAuthorityPrivateKey, enabled <== enabledInputs);

  CommitmentInputs() outAuxInputs[nOutputs];
  for (var i = 0; i < nOutputs; i++) {
    outAuxInputs[i].value <== outputValues[i];
    outAuxInputs[i].salt <== outputSalts[i];
    outAuxInputs[i].ownerPublicKey <== outputOwnerPublicKeys[i];
  }
  (ecdhPublicKey, encryptedValuesForReceiver) <== EncryptOutputs(nOutputs)(ecdhPrivateKey <== ecdhPrivateKey, encryptionNonce <== encryptionNonce, commitmentInputs <== outAuxInputs);

  // The sender slot of the authority plaintext records the seized owner, not
  // the clawback authority.
  (encryptedValuesForArbiter, encryptedValuesForClawbackAuthority) <== AuthorityCiphertexts(nInputs, nOutputs)(
    senderPublicKey <== seizedOwnerPublicKey,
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
