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
include "./clawback-nullifier.circom";

// CheckClawbackNullifiers checks the clawback nullifiers an owner publishes when
// spending notes, each derived against the clawback key that note binds:
//   - check that every enabled slot's clawback key lies on the BabyJubJub curve
//     and has a non-zero x coordinate
//   - check that clawbackNullifiers[i] is the clawback nullifier of
//     inputCommitments[i] under ECDH(ecdhKey, clawbackPublicKeys[i]) when slot i
//     is enabled, and zero when it is disabled
//   - check that each slot's ECDH shared secret has a non-zero x coordinate
//     (ClawbackNullifierKey), which refuses a zero ecdhKey or any multiple of
//     the subgroup order
//
// Each slot runs its own ECDH, so one spend can consume notes bound to
// different clawback keys after the authority rotates.
//
// A disabled slot has no note and its key may be (0, 0), which is not on the
// curve, so the gadget pads it with the BabyJubJub generator before the curve
// check and the ECDH. The caller passes (0, 0) and every enabled key is still
// checked in full.
//
// The slot is gated by the caller's enable flag, not by the nullifier being
// zero: reading a zero nullifier as a disabled slot would let a prover consume
// a real note while publishing no clawback nullifier.
//
// Preconditions, which the caller establishes:
//   - enabled[i] is boolean (CheckEnabledInputs);
//   - inputCommitments and clawbackPublicKeys are the arrays CheckClawbackHashes
//     opens, so each nullifier is bound to the key its note commits to;
//   - every enabled clawback key lies in the prime-order subgroup, which the
//     circuit that mints a note must check for the key it binds.
//     Owner scalars k and k + l derive the same public key, and only a
//     subgroup key gives them the same nullifier.
template CheckClawbackNullifiers(nInputs) {
  signal input clawbackNullifiers[nInputs];
  signal input inputCommitments[nInputs];
  signal input clawbackPublicKeys[nInputs][2];
  // The owner's private key, with formatPrivKeyForBabyJub already applied on
  // the JS side.
  signal input ecdhKey;
  signal input enabled[nInputs];

  signal checkedKeys[nInputs][2];
  for (var i = 0; i < nInputs; i++) {
    checkedKeys[i][0] <== enabled[i] * (clawbackPublicKeys[i][0] - BabyJubBase8X()) + BabyJubBase8X();
    checkedKeys[i][1] <== enabled[i] * (clawbackPublicKeys[i][1] - BabyJubBase8Y()) + BabyJubBase8Y();
    CheckBabyJubPublicKey()(publicKey <== checkedKeys[i]);

    var calculatedNullifier = ClawbackNullifier()(
      inputCommitment <== inputCommitments[i],
      counterpartyPublicKey <== checkedKeys[i],
      ecdhKey <== ecdhKey
    );
    clawbackNullifiers[i] === enabled[i] * calculatedNullifier;
  }
}

// CheckClawbackNullifiersSharedKey checks the clawback nullifiers the clawback
// authority publishes when seizing notes that all belong to one owner:
//   - check that clawbackNullifiers[i] is the clawback nullifier of
//     inputCommitments[i] under ECDH(ecdhKey, counterpartyPublicKey) when slot i
//     is enabled, and zero when it is disabled
//   - check that the ECDH shared secret has a non-zero x coordinate
//     (ClawbackNullifierKey)
//
// The counterparty is the same for every slot, so the shared key is derived
// once rather than per slot. By DH symmetry each nullifier equals the one the
// owner would publish when spending the same note.
//
// Preconditions, which the caller establishes:
//   - enabled[i] is boolean (CheckEnabledInputs);
//   - counterpartyPublicKey passes CheckBabyJubPublicKey.
template CheckClawbackNullifiersSharedKey(nInputs) {
  signal input clawbackNullifiers[nInputs];
  signal input inputCommitments[nInputs];
  signal input counterpartyPublicKey[2];
  // The clawback authority's private key, with formatPrivKeyForBabyJub already
  // applied on the JS side.
  signal input ecdhKey;
  signal input enabled[nInputs];

  signal k0;
  k0 <== ClawbackNullifierKey()(
    counterpartyPublicKey <== counterpartyPublicKey,
    ecdhKey <== ecdhKey
  );

  for (var i = 0; i < nInputs; i++) {
    var calculatedNullifier = ClawbackNullifierFromKey()(
      inputCommitment <== inputCommitments[i],
      k0 <== k0
    );
    clawbackNullifiers[i] === enabled[i] * calculatedNullifier;
  }
}
