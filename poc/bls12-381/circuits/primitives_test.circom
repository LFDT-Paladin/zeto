// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.2;

include "./lib/poseidon.circom";
include "./lib/jubjub.circom";

// Exposes the BLS12-381 primitives so their outputs can be compared with the
// JS, Go and Solidity implementations (see scripts/test_circuits.js).
template PrimitivesTest() {
  signal input in2[2];
  signal input in3[3];
  signal input in4[4];
  signal input privateKey;
  signal output hash2;
  signal output hash3;
  signal output hash4;
  signal output publicKey[2];

  hash2 <== Poseidon(2)(in2);
  hash3 <== Poseidon(3)(in3);
  hash4 <== Poseidon(4)(in4);
  (publicKey[0], publicKey[1]) <== JubjubPbk()(privateKey);
}

component main = PrimitivesTest();
