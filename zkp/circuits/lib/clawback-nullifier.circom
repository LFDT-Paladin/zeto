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

include "../node_modules/circomlib/circuits/poseidon.circom";
include "./check-non-zero.circom";
include "./ecdh.circom";

// The clawback nullifier of a note. ECDH creates a shared secret between the
// caller's private key and a counterparty public key, and a domain-separated
// hash binds that secret to the commitment:
//
//   shared[2]         = ECDH(ecdhKey, counterpartyPublicKey)
//   k0                = Poseidon(2)([shared[0], shared[1]])
//   clawbackNullifier = Poseidon(3)([inputCommitment, k0, CLAWBACK_DOMAIN_TAG])
//
// DH symmetry: ECDH(ownerKey, clawbackPub) == ECDH(clawbackKey, ownerPub), so
// the owner spending a note and the clawback authority seizing it derive the
// same nullifier without coordination.
//
// The derivation is split at k0 because only the second half depends on the
// commitment: a caller checking several commitments against one counterparty
// pays for the ECDH once.
//
// CLAWBACK_DOMAIN_TAG in the third slot separates this hash from the owner
// nullifier Poseidon(3)([value, salt, privKey]), which has the same arity.

// ClawbackNullifierKey derives the commitment-independent half of the
// nullifier: the ECDH shared secret compressed to one field element.
// - check that the shared secret has a non-zero x coordinate
// - check that k0 = Poseidon(2)(ECDH(ecdhKey, counterpartyPublicKey))
//
// A shared secret with x == 0 is the curve identity or the order-2 point. A
// zero ecdhKey, or any multiple of the subgroup order applied to a subgroup
// key, derives the identity, whose nullifier follows from public data alone.
template ClawbackNullifierKey() {
    signal input counterpartyPublicKey[2];
    // The caller's private key, with formatPrivKeyForBabyJub already applied
    // on the JS side to hash and trim it for BabyJub.
    signal input ecdhKey;

    signal output k0;

    signal shared[2];
    shared <== Ecdh()(privKey <== ecdhKey, pubKey <== counterpartyPublicKey);
    CheckNonZero()(in <== shared[0]);

    k0 <== Poseidon(2)(inputs <== [shared[0], shared[1]]);
}

// ClawbackNullifierFromKey binds one commitment to an already-derived shared
// key. This is the only definition of the domain-separated nullifier hash.
// - check that out = Poseidon(3)(inputCommitment, k0, CLAWBACK_DOMAIN_TAG)
template ClawbackNullifierFromKey() {
    signal input inputCommitment;
    signal input k0;

    signal output out;

    // CLAWBACK_DOMAIN_TAG = keccak256("zeto.clawback.nullifier.v1") mod p
    // where p = 21888242871839275222246405745257275088548364400416034343698204186575808495617
    var CLAWBACK_DOMAIN_TAG = 16061739113060448803664589954734134963025560987479404322158183839232123072393;

    out <== Poseidon(3)(inputs <== [inputCommitment, k0, CLAWBACK_DOMAIN_TAG]);
}

// ClawbackNullifier composes the two halves for a single note.
// - check that out is the clawback nullifier of inputCommitment under
//   ECDH(ecdhKey, counterpartyPublicKey)
template ClawbackNullifier() {
    signal input inputCommitment;
    signal input counterpartyPublicKey[2];
    // The caller's private key, with formatPrivKeyForBabyJub already applied
    // on the JS side to hash and trim it for BabyJub.
    signal input ecdhKey;

    signal output out;

    signal k0;
    k0 <== ClawbackNullifierKey()(
        counterpartyPublicKey <== counterpartyPublicKey,
        ecdhKey <== ecdhKey
    );

    out <== ClawbackNullifierFromKey()(
        inputCommitment <== inputCommitment,
        k0 <== k0
    );
}
