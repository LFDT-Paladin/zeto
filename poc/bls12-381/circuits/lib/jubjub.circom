// Copyright © 2026 Kaleido, Inc.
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

include "bitify.circom";
include "compconstant.circom";
include "./jubjub_constants.circom";

// Adds the constant point (px, py) to a point on Jubjub, the twisted Edwards curve
//   -x^2 + y^2 = 1 + d x^2 y^2
// over the BLS12-381 scalar field. The addition law is complete on this curve
// (-1 is a square and d is not), so the denominators below are never zero as
// long as the input is on the curve.
template JubjubAddConst(px, py) {
  signal input x;
  signal input y;
  signal output xout;
  signal output yout;

  // d = -(10240/10241)
  var d = 19257038036680949359750312669786877991949435402254120286184196891950884077233;

  signal t <== x * y;
  var k = d * px * py;

  xout <-- (x * py + y * px) / (1 + k * t);
  (1 + k * t) * xout === x * py + y * px;
  yout <-- (y * py + x * px) / (1 - k * t);
  (1 - k * t) * yout === y * py + x * px;
}

// Derives the public key for a private key: in * BASE. Stands in for circomlib's
// BabyPbk, which is tied to Baby Jubjub and the BN254 field.
//
// Unlike BabyPbk, the private key must be below the order of the prime subgroup,
// so that a public key has exactly one private key. Circuits that hash the
// private key itself, such as a nullifier, rely on this: with a wider range,
// in and in + order would give the same public key but different hashes.
template JubjubPbk() {
  signal input in;
  signal output Ax;
  signal output Ay;

  // order of the prime subgroup, a 252-bit number
  var ORDER = 6554484396890773809930967563523245729705921265872317281365359162392183254199;
  var n = 252;
  var POWERS[n][2] = JUBJUB_BASE_POWERS();

  signal bits[n] <== Num2Bits(n)(in);

  // in <= ORDER - 1. CompConstant takes 254 bits and outputs 1 if they exceed the constant.
  component aboveMax = CompConstant(ORDER - 1);
  for (var i = 0; i < 254; i++) {
    aboveMax.in[i] <== i < n ? bits[i] : 0;
  }
  aboveMax.out === 0;

  // acc[i] = sum of bits[j] * 2^j * BASE for j < i, starting from the identity (0, 1)
  signal accX[n + 1];
  signal accY[n + 1];
  accX[0] <== 0;
  accY[0] <== 1;

  signal sumX[n];
  signal sumY[n];
  for (var i = 0; i < n; i++) {
    (sumX[i], sumY[i]) <== JubjubAddConst(POWERS[i][0], POWERS[i][1])(accX[i], accY[i]);
    accX[i + 1] <== accX[i] + bits[i] * (sumX[i] - accX[i]);
    accY[i + 1] <== accY[i] + bits[i] * (sumY[i] - accY[i]);
  }

  Ax <== accX[n];
  Ay <== accY[n];
}
