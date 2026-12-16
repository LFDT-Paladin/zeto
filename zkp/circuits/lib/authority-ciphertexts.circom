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

include "./check-babyjub-public-key.circom";
include "./check-non-zero.circom";
include "./cipher-text-length.circom";
include "./ecdh.circom";
include "./encrypt.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";

// CheckBabyJubSubgroup checks that a point on the BabyJubJub curve lies in its
// prime-order subgroup:
//   - check that l * publicKey is the curve identity, where l is the order of
//     the subgroup
//
// The cofactor is 8 and l is odd, so a point carrying a small-order component
// T keeps l * T, which is not the identity, after multiplication by l.
//
// The multiplication runs over the complete twisted Edwards formulas of
// BabyDbl and BabyAdd, which have no exceptional inputs, with l fixed at
// compile time. Precondition: publicKey lies on the curve.
template CheckBabyJubSubgroup() {
  signal input publicKey[2];

  var SUBGROUP_ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041;

  // Left-to-right double-and-add over the 251 bits of l, whose top bit
  // starts the accumulator at publicKey.
  var acc[2] = publicKey;
  for (var i = 249; i >= 0; i--) {
    var doubled[2];
    (doubled[0], doubled[1]) = BabyDbl()(x <== acc[0], y <== acc[1]);
    if (((SUBGROUP_ORDER >> i) & 1) == 1) {
      (acc[0], acc[1]) = BabyAdd()(x1 <== doubled[0], y1 <== doubled[1], x2 <== publicKey[0], y2 <== publicKey[1]);
    } else {
      acc = doubled;
    }
  }
  acc[0] === 0;
  acc[1] === 1;
}

// AuthorityCiphertexts seals one transaction's note secrets to the arbiter and
// to the clawback authority:
//   - check that arbiterPublicKey and clawbackAuthorityPublicKey each lie on the
//     BabyJubJub curve and have a non-zero x coordinate
//   - check that clawbackAuthorityPublicKey lies in the prime-order subgroup
//   - check that ecdhPublicKeyX != 0
//   - check that each ciphertext is the encryption of the authority plaintext
//     under ECDH(ecdhPrivateKey, authority public key) and encryptionNonce
//
// The authority plaintext, 2 + 2 * nIn + 4 * nOut elements:
//
//   [senderX, senderY,
//    in1Value, in1Salt, ...,
//    out1OwnerX, out1OwnerY, ...,
//    out1Value, out1Salt, ...]
//
// A disabled output slot's owner key and salt enter the plaintext as zero. Its
// fields are prover-chosen and match no commitment, so publishing them would
// write an audit entry that reconciles against nothing.
//
// Every note a circuit mints binds clawbackAuthorityPublicKey, so the subgroup
// check covers the clawback key of every note. Owner scalars k and k + l open
// the same note, and for a key with a small-order component they derive
// different clawback nullifiers, which would let the owner spend the note
// twice.
//
// A zero x coordinate on the ephemeral public key means the ephemeral scalar is zero or a multiple
// of the subgroup order, which makes both shared secrets public.
//
// Preconditions, which the caller establishes:
//   - ecdhPublicKeyX is the x coordinate of BabyPbk(ecdhPrivateKey), the
//     ephemeral public key EncryptOutputs derives;
//   - enabledOutputs[i] is boolean, and a disabled slot's value is zero
//     (CheckOutputSlots).
template AuthorityCiphertexts(nIn, nOut) {
  signal input senderPublicKey[2];
  signal input inputValues[nIn];
  signal input inputSalts[nIn];
  signal input outputOwnerPublicKeys[nOut][2];
  signal input outputValues[nOut];
  signal input outputSalts[nOut];
  signal input enabledOutputs[nOut];
  signal input ecdhPrivateKey;
  signal input ecdhPublicKeyX;
  signal input encryptionNonce;
  signal input arbiterPublicKey[2];
  signal input clawbackAuthorityPublicKey[2];

  var plainTextLength = 2 + 2 * nIn + 4 * nOut;
  signal output encryptedValuesForArbiter[CipherTextLength(plainTextLength)];
  signal output encryptedValuesForClawbackAuthority[CipherTextLength(plainTextLength)];

  CheckBabyJubPublicKey()(publicKey <== arbiterPublicKey);
  CheckBabyJubPublicKey()(publicKey <== clawbackAuthorityPublicKey);
  CheckBabyJubSubgroup()(publicKey <== clawbackAuthorityPublicKey);
  CheckNonZero()(in <== ecdhPublicKeyX);

  var plainText[plainTextLength];
  plainText[0] = senderPublicKey[0];
  plainText[1] = senderPublicKey[1];
  var idx = 2;
  for (var i = 0; i < nIn; i++) {
    plainText[idx] = inputValues[i];
    plainText[idx + 1] = inputSalts[i];
    idx += 2;
  }
  for (var i = 0; i < nOut; i++) {
    plainText[idx] = enabledOutputs[i] * outputOwnerPublicKeys[i][0];
    plainText[idx + 1] = enabledOutputs[i] * outputOwnerPublicKeys[i][1];
    idx += 2;
  }
  for (var i = 0; i < nOut; i++) {
    plainText[idx] = outputValues[i];
    plainText[idx + 1] = enabledOutputs[i] * outputSalts[i];
    idx += 2;
  }

  var sharedSecretArbiter[2] = Ecdh()(privKey <== ecdhPrivateKey, pubKey <== arbiterPublicKey);
  encryptedValuesForArbiter <== SymmetricEncrypt(plainTextLength)(plainText <== plainText, key <== sharedSecretArbiter, nonce <== encryptionNonce);

  var sharedSecretClawback[2] = Ecdh()(privKey <== ecdhPrivateKey, pubKey <== clawbackAuthorityPublicKey);
  encryptedValuesForClawbackAuthority <== SymmetricEncrypt(plainTextLength)(plainText <== plainText, key <== sharedSecretClawback, nonce <== encryptionNonce);
}
