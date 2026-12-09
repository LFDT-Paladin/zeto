// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Writes zkp/js/test/data/primitives.json: inputs and expected outputs from the JS
// implementations, which the circom, Go and Solidity tests must all reproduce.

const fs = require('fs');
const path = require('path');
const { createHash } = require('crypto');
const { poseidon, R } = require('../../../js/lib/poseidon');
const { publicKey, ORDER } = require('../../../js/lib/jubjub');

// deterministic pseudo-random field elements
const element = (label) => BigInt('0x' + createHash('sha512').update(label).digest('hex')) % R;

const poseidonVectors = [];
for (const n of [2, 3, 4]) {
  const cases = [
    Array.from({ length: n }, (_, i) => BigInt(i + 1)),
    Array(n).fill(0n),
    Array(n).fill(R - 1n),
    ...[0, 1, 2].map((c) => Array.from({ length: n }, (_, i) => element(`poseidon-${n}-${c}-${i}`))),
  ];
  for (const inputs of cases) {
    poseidonVectors.push({ inputs: inputs.map(String), output: poseidon(inputs).toString() });
  }
}

const privateKeys = [0n, 1n, 2n, 12345n, ORDER - 1n, element('key-0') % ORDER, element('key-1') % ORDER];
// Not below the subgroup order: every implementation must refuse these.
const invalidPrivateKeys = [ORDER, ORDER + 12345n, (1n << 252n) - 1n, (1n << 252n) + 1n, (1n << 253n) - 1n, R - 1n];
const jubjubVectors = privateKeys.map((k) => {
  const [x, y] = publicKey(k);
  return { privateKey: k.toString(), publicKey: [x.toString(), y.toString()] };
});

const file = path.join(__dirname, '../../../js/test/data/primitives.json');
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, JSON.stringify({ poseidon: poseidonVectors, jubjub: jubjubVectors, jubjubInvalidPrivateKeys: invalidPrivateKeys.map(String) }, null, 1));
console.log(`wrote ${file}`);
