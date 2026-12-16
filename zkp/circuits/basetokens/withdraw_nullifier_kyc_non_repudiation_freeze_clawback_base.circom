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
include "../lib/check-nullifiers.circom";
include "../lib/check-smt-proof.circom";
include "../lib/check-non-zero.circom";
include "../lib/check-enabled-inputs.circom";
include "../lib/check-clawback-nullifiers.circom";
include "../lib/check-output-slots.circom";
include "../lib/kyc.circom";
include "../lib/compliance-constants.circom";
include "../lib/compliance-status.circom";
include "../lib/authority-ciphertexts.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";
include "../node_modules/circomlib/circuits/comparators.circom";

// This circuit performs the following operations for a withdrawal:
// - derive the sender's public key from the sender's private key
// - check that each input commitment opens to a note owned by the sender and
//   bound to that input's clawback public key
// - check that the change commitment opens to a note owned by the sender and
//   bound to clawbackAuthorityPublicKey, the clawback authority the contract
//   injects
// - check the owner nullifiers are derived from the input values, salts, and owner private key
// - check the clawback nullifiers are derived via ECDH(ownerPriv, inputClawbackPublicKeys[i]),
//   one ECDH per input, so one withdrawal can consume notes bound to clawback
//   keys from different rotation periods
// - check value conservation: sum(inputValues) == amount + sum(outputValues)
// - check the input commitments exist in the UTXO Sparse Merkle Tree
// - validate arbiterPublicKey, clawbackAuthorityPublicKey and the change output
//   owner key lie on the BabyJubJub curve and have a non-zero x coordinate
// - check sender is KYC-registered and has ACTIVE compliance status
// - check non-zero change output owner is KYC-registered and has ACTIVE compliance status
// - encrypt all secrets for the arbiter (non-repudiation) and for the clawback
//   authority (seizure capability)
//
// The authority plaintext pads the change output with nVirtualOutputs zeroed
// slots, so the arbiter and the clawback authority decrypt every operation
// with the same 2-in / 2-out schema.
//
// No per-receiver encryption (EncryptOutputs): the change output owner is
// constrained to be the sender, who already knows the preimage. That constraint
// is what makes the omission safe — without it the change could be sent to a
// third party who would hold a note whose preimage was never encrypted to them.
template WithdrawFreezeClawback(nInputs, nOutputs, nUTXOSMTLevels, nIdentitiesSMTLevels, nComplianceSMTLevels) {
  signal input amount;
  signal input ownerNullifiers[nInputs];
  signal input clawbackNullifiers[nInputs];
  signal input outputCommitments[nOutputs];
  signal input utxosRoot;
  signal input identitiesRoot;
  signal input complianceRoot;
  signal input enabledInputs[nInputs];
  signal input encryptionNonce;
  signal input arbiterPublicKey[2];
  signal input clawbackAuthorityPublicKey[2];
  // The address that will receive the withdrawn ERC-20, injected by the
  // contract as `uint256(uint160(msg.sender))`. Binding it into the proof stops
  // an observer from copying a pending withdrawal and taking the payout.
  // Declared last among the public inputs so it occupies the final public
  // signal.
  signal input recipient;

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
  signal input utxosMerkleProof[nInputs][nUTXOSMTLevels];
  signal input identitiesMerkleProof[nOutputs + 1][nIdentitiesSMTLevels];
  signal input complianceMerkleProof[nOutputs + 1][nComplianceSMTLevels];
  signal input outputValues[nOutputs];
  signal input outputSalts[nOutputs];
  signal input outputOwnerPublicKeys[nOutputs][2];

  // the output for the public key of the ephemeral private key used in generating ECDH shared key
  signal output ecdhPublicKey[2];

  var nVirtualOutputs = 2 - nOutputs;
  var nSchemaOutputs = nOutputs + nVirtualOutputs;
  var authorityPlaintextLength = 2 + 2 * nInputs + 4 * nSchemaOutputs;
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
  // and the value that enters the conservation sum.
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

  // Value conservation: sum(inputValues) == amount + sum(outputValues)
  // GreaterEqThan provides range validation (both sums fit in 100 bits,
  // preventing field-wraparound attacks); the equality binds the public amount.
  var sumInputs = 0;
  for (var i = 0; i < nInputs; i++) {
    sumInputs = sumInputs + inputValues[i];
  }
  var sumOutputs = 0;
  for (var i = 0; i < nOutputs; i++) {
    sumOutputs = sumOutputs + outputValues[i];
  }

  signal inputsCoverOutputs <== GreaterEqThan(100)(in <== [sumInputs, sumOutputs]);
  inputsCoverOutputs === 1;

  sumInputs === amount + sumOutputs;

  // The preceding constraints bind each nullifier to its input commitment.
  // This one binds the commitment to the sparse merkle tree at `utxosRoot`,
  // so an input must be a member of the committed UTXO set.
  CheckSMTProof(nInputs, nUTXOSMTLevels)(root <== utxosRoot, merkleProof <== utxosMerkleProof, enabled <== enabledInputs, leafNodeIndexes <== inputCommitments, leafNodeValues <== inputCommitments);

  var enabledOutputs[nOutputs];
  enabledOutputs = CheckOutputSlots(nOutputs)(outputCommitments <== outputCommitments, outputValues <== outputValues, outputOwnerPublicKeys <== outputOwnerPublicKeys);

  // Check that the sender and non-zero change output owners are
  // KYC-registered and have ACTIVE compliance status.
  // Zero-commitment gating: disabled output slots produce zero public keys,
  // which Kyc and ComplianceStatus skip via pubkey-zero gating.
  var ownerPublicKeys[nOutputs + 1][2];
  ownerPublicKeys[0] = [inputOwnerPubKeyAx, inputOwnerPubKeyAy];
  for (var i = 0; i < nOutputs; i++) {
    ownerPublicKeys[i + 1][0] = enabledOutputs[i] * outputOwnerPublicKeys[i][0];
    ownerPublicKeys[i + 1][1] = enabledOutputs[i] * outputOwnerPublicKeys[i][1];
  }

  // The change output belongs to the sender. This is the premise the missing
  // per-receiver encryption rests on, so it is enforced rather than assumed.
  // A disabled slot has no owner, so the binding applies only to live slots.
  for (var i = 0; i < nOutputs; i++) {
    enabledOutputs[i] * (outputOwnerPublicKeys[i][0] - inputOwnerPubKeyAx) === 0;
    enabledOutputs[i] * (outputOwnerPublicKeys[i][1] - inputOwnerPubKeyAy) === 0;
  }

  Kyc(nOutputs + 1, nIdentitiesSMTLevels)(publicKeys <== ownerPublicKeys, root <== identitiesRoot, merkleProof <== identitiesMerkleProof);

  // STATUS=1 is a compile-time constant (ACTIVE), preventing prover substitution.
  ComplianceStatus(nOutputs + 1, nComplianceSMTLevels, STATUS_ACTIVE())(publicKeys <== ownerPublicKeys, root <== complianceRoot, merkleProof <== complianceMerkleProof);

  // inputCommitments and inputClawbackPublicKeys are the arrays
  // CheckClawbackHashes opens, so each clawback nullifier is bound to the key
  // its own note commits to. DH symmetry:
  // ECDH(ownerPriv, clawbackPub) == ECDH(clawbackPriv, ownerPub).
  CheckClawbackNullifiers(nInputs)(clawbackNullifiers <== clawbackNullifiers, inputCommitments <== inputCommitments, clawbackPublicKeys <== inputClawbackPublicKeys, ecdhKey <== inputOwnerPrivateKey, enabled <== enabledInputs);

  // Derive the ECDH public key separately here because this circuit does not
  // use EncryptOutputs (which normally derives it). The authorities need this
  // public key to compute the shared secret.
  (ecdhPublicKey[0], ecdhPublicKey[1]) <== BabyPbk()(in <== ecdhPrivateKey);

  // Virtual output slots are disabled, so their fields enter the authority
  // plaintext as zero.
  var schemaOwnerPublicKeys[nSchemaOutputs][2];
  var schemaValues[nSchemaOutputs];
  var schemaSalts[nSchemaOutputs];
  var schemaEnabled[nSchemaOutputs];
  for (var i = 0; i < nSchemaOutputs; i++) {
    if (i < nOutputs) {
      schemaOwnerPublicKeys[i] = outputOwnerPublicKeys[i];
      schemaValues[i] = outputValues[i];
      schemaSalts[i] = outputSalts[i];
      schemaEnabled[i] = enabledOutputs[i];
    } else {
      schemaOwnerPublicKeys[i] = [0, 0];
      schemaValues[i] = 0;
      schemaSalts[i] = 0;
      schemaEnabled[i] = 0;
    }
  }
  (encryptedValuesForArbiter, encryptedValuesForClawbackAuthority) <== AuthorityCiphertexts(nInputs, nSchemaOutputs)(
    senderPublicKey <== [inputOwnerPubKeyAx, inputOwnerPubKeyAy],
    inputValues <== inputValues,
    inputSalts <== inputSalts,
    outputOwnerPublicKeys <== schemaOwnerPublicKeys,
    outputValues <== schemaValues,
    outputSalts <== schemaSalts,
    enabledOutputs <== schemaEnabled,
    ecdhPrivateKey <== ecdhPrivateKey,
    ecdhPublicKeyX <== ecdhPublicKey[0],
    encryptionNonce <== encryptionNonce,
    arbiterPublicKey <== arbiterPublicKey,
    clawbackAuthorityPublicKey <== clawbackAuthorityPublicKey
  );

  // `recipient` carries no circuit statement — the contract compares it against
  // msg.sender through the public inputs. It still needs a constraint, or the
  // optimizer removes the signal and drops it from the public signals.
  signal recipientSq;
  recipientSq <== recipient * recipient;
}
