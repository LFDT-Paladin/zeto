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

// Jubjub: the twisted Edwards curve -x^2 + y^2 = 1 + d x^2 y^2 over the BLS12-381
// scalar field. It replaces Baby Jubjub, which only exists over the BN254 field.

const R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
// d = -(10240/10241)
const D =
  19257038036680949359750312669786877991949435402254120286184196891950884077233n;
// Order of the prime subgroup; the curve has 8 * ORDER points.
const ORDER =
  6554484396890773809930967563523245729705921265872317281365359162392183254199n;
// Generator of the prime subgroup (the one gnark-crypto uses).
const BASE = [
  8076246640662884909881801758704306714034609987455869804520522091855516602923n,
  13262374693698910701929044844600465831413122818447359594527400194675274060458n,
];
const IDENTITY = [0n, 1n];

const mod = (v) => ((v % R) + R) % R;
const inv = (a) => {
  let [r0, r1, s0, s1] = [mod(a), R, 1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1];
  }
  return mod(s0);
};

const isOnCurve = ([x, y]) =>
  mod(-x * x + y * y) === mod(1n + D * x * x * y * y);

// Complete addition: valid for every pair of points, including doubling.
function add([x1, y1], [x2, y2]) {
  const t = mod(D * x1 * x2 * y1 * y2);
  return [
    mod((x1 * y2 + y1 * x2) * inv(1n + t)),
    mod((y1 * y2 + x1 * x2) * inv(1n - t)),
  ];
}

function mul(point, scalar) {
  let acc = IDENTITY;
  let p = point;
  for (let k = BigInt(scalar); k > 0n; k >>= 1n) {
    if (k & 1n) acc = add(acc, p);
    p = add(p, p);
  }
  return acc;
}

// Private keys are scalars in [0, ORDER), as the JubjubPbk circuit template enforces.
function publicKey(privateKey) {
  const k = BigInt(privateKey);
  if (k < 0n || k >= ORDER)
    throw new Error("private key is not below the Jubjub subgroup order");
  return mul(BASE, k);
}

module.exports = {
  R,
  D,
  ORDER,
  BASE,
  IDENTITY,
  isOnCurve,
  add,
  mul,
  publicKey,
};
