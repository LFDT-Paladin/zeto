// Copyright © 2025 Kaleido, Inc.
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
pragma circom 2.2.2;

include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/jubjub.circom";

template PublicKeyFromSeed() {
    // Derives a key pair from a 256-bit seed. The private key is the number
    // made of bits 3 to 253 of the seed: 251 bits, which is always below the
    // order of the prime subgroup of the Jubjub curve (a 252-bit number).
    signal input seed[256];
    signal output publicKey[2];

    var privateKeyBits[251];
    for (var i = 0; i < 251; i++) {
        privateKeyBits[i] = seed[i + 3];
    }

    var privateKey = Bits2Num(251)(privateKeyBits);
    signal pubKeyAx, pubKeyAy;
    (pubKeyAx, pubKeyAy) <== JubjubPbk()(in <== privateKey);
    publicKey[0] <== pubKeyAx;
    publicKey[1] <== pubKeyAy;
}
