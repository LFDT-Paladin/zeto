// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Compiles circuits/primitives_test.circom for BLS12-381 and checks that its
// witness reproduces every vector in testdata/vectors.json.
// Needs circom on the PATH and circomlib in zkp/circuits/node_modules.

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const build = path.join(root, 'build');
const circomlib = path.join(root, '../../zkp/circuits/node_modules/circomlib/circuits');
const vectors = JSON.parse(fs.readFileSync(path.join(root, 'testdata/vectors.json'), 'utf8'));

async function main() {
  fs.mkdirSync(build, { recursive: true });
  const out = execFileSync(
    'circom',
    [path.join(root, 'circuits/primitives_test.circom'), '--wasm', '--r1cs', '--prime', 'bls12381', '-l', circomlib, '-o', build],
    { encoding: 'utf8' }
  );
  console.log(out.split('\n').filter((l) => /constraints/.test(l)).join('\n'));

  const js = path.join(build, 'primitives_test_js');
  const calculator = await require(path.join(js, 'witness_calculator.js'))(fs.readFileSync(path.join(js, 'primitives_test.wasm')));

  const byArity = (n) => vectors.poseidon.filter((v) => v.inputs.length === n);
  const [p2, p3, p4] = [byArity(2), byArity(3), byArity(4)];
  const cases = Math.max(p2.length, p3.length, p4.length, vectors.jubjub.length);
  let failures = 0;
  for (let i = 0; i < cases; i++) {
    const [v2, v3, v4, key] = [p2[i % p2.length], p3[i % p3.length], p4[i % p4.length], vectors.jubjub[i % vectors.jubjub.length]];
    const witness = await calculator.calculateWitness({ in2: v2.inputs, in3: v3.inputs, in4: v4.inputs, privateKey: key.privateKey }, 1);
    // outputs follow the constant 1 at the start of the witness
    const got = witness.slice(1, 6).map(String);
    const want = [v2.output, v3.output, v4.output, ...key.publicKey];
    const ok = got.every((v, j) => v === want[j]);
    if (!ok) failures++;
    console.log(`case ${i}: ${ok ? 'ok' : `MISMATCH got ${got} want ${want}`}`);
  }
  // Keys at or above the subgroup order must not have a witness.
  for (const privateKey of vectors.jubjubInvalidPrivateKeys) {
    let rejected = false;
    try {
      await calculator.calculateWitness({ in2: p2[0].inputs, in3: p3[0].inputs, in4: p4[0].inputs, privateKey }, 1);
    } catch (e) {
      rejected = true;
    }
    if (!rejected) failures++;
    console.log(`invalid key ${privateKey.slice(0, 12)}...: ${rejected ? 'rejected' : 'ACCEPTED'}`);
  }
  if (failures) throw new Error(`${failures} checks failed`);
  console.log(`all ${cases} cases match, ${vectors.jubjubInvalidPrivateKeys.length} invalid keys rejected`);
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
