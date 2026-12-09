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

// Builds Zeto circuits for BLS12-381 from the unmodified sources in zkp/circuits.
//
// The Zeto circuits include circomlib's poseidon.circom and babyjub.circom by
// relative path, and those are tied to BN254. Instead of editing the circuits,
// this script assembles a copy of the source tree in which those two circomlib
// files are replaced by shims over the BLS12-381 implementations in
// circuits/lib (the "overlay"), then compiles with --prime bls12381.
//
// For each circuit it writes to build/zeto/: the witness generator (wasm), a
// test proving key and the verification key; and to the Solidity project a
// verifier contract. The proving keys come from a locally generated powers of
// tau and a single contribution: for tests only.
//
// usage: node build_zeto.js [circuit ...]     (default: anon deposit withdraw)
// Needs circom on the PATH, and npm install done in zkp/circuits.

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const zetoCircuits = path.join(root, '../../zkp/circuits');
const build = path.join(root, 'build');
const overlay = path.join(build, 'zeto-src');
const out = path.join(build, 'zeto');
const solidityOut = path.join(root, '../../solidity/contracts/test/bls12381');
const snarkjs = path.join(zetoCircuits, 'node_modules/.bin/snarkjs');
const ptau = path.join(build, 'pot.ptau');
const PTAU_POWER = 16;

const circuits = process.argv.length > 2 ? process.argv.slice(2) : ['anon', 'deposit', 'withdraw'];

const run = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
const camel = (name) => name.replace(/(^|_)([a-z])/g, (_, __, c) => c.toUpperCase());

function assembleOverlay() {
  fs.rmSync(overlay, { recursive: true, force: true });
  fs.mkdirSync(overlay, { recursive: true });
  for (const entry of fs.readdirSync(zetoCircuits, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith('.circom')) {
      fs.copyFileSync(path.join(zetoCircuits, entry.name), path.join(overlay, entry.name));
    }
  }
  for (const dir of ['lib', 'basetokens']) {
    fs.cpSync(path.join(zetoCircuits, dir), path.join(overlay, dir), { recursive: true });
  }
  const circomlib = path.join(overlay, 'node_modules/circomlib/circuits');
  fs.cpSync(path.join(zetoCircuits, 'node_modules/circomlib/circuits'), circomlib, { recursive: true });

  // the BLS12-381 implementations, and the shims that put them in circomlib's place
  fs.cpSync(path.join(root, 'circuits/lib'), path.join(circomlib, 'bls12381'), { recursive: true });
  fs.writeFileSync(
    path.join(circomlib, 'poseidon.circom'),
    `// BLS12-381 overlay: replaces circomlib's BN254 Poseidon.
pragma circom 2.2.2;

include "./bls12381/poseidon.circom";
`
  );
  fs.writeFileSync(
    path.join(circomlib, 'babyjub.circom'),
    `// BLS12-381 overlay: replaces circomlib's Baby Jubjub, which only exists over BN254.
pragma circom 2.2.2;

include "./bls12381/jubjub.circom";

// Zeto circuits derive owner public keys with BabyPbk. Over BLS12-381 the
// embedded curve is Jubjub, and the private key must be below its subgroup order.
template BabyPbk() {
  signal input in;
  signal output Ax;
  signal output Ay;
  (Ax, Ay) <== JubjubPbk()(in);
}
`
  );
  return circomlib;
}

function ensurePtau() {
  if (fs.existsSync(ptau)) return;
  console.log(`generating a test powers of tau for BLS12-381 (2^${PTAU_POWER}); this takes the best part of an hour`);
  const [p0, p1] = [path.join(build, 'pot0.ptau'), path.join(build, 'pot1.ptau')];
  run(snarkjs, ['powersoftau', 'new', 'bls12381', String(PTAU_POWER), p0]);
  run(snarkjs, ['powersoftau', 'contribute', p0, p1, '--name=test', '-e=test entropy, not secret']);
  run(snarkjs, ['powersoftau', 'prepare', 'phase2', p1, ptau]);
}

function buildCircuit(name, circomlib) {
  const compileOut = run('circom', [
    path.join(overlay, `${name}.circom`), '--r1cs', '--wasm', '--prime', 'bls12381', '-l', circomlib, '-o', out,
  ]);
  const constraints = compileOut.match(/non-linear constraints: (\d+)/);
  const r1cs = path.join(out, `${name}.r1cs`);
  const zkey0 = path.join(out, `${name}_0.zkey`);
  const zkey = path.join(out, `${name}.zkey`);
  const vkey = path.join(out, `${name}-vkey.json`);
  run(snarkjs, ['groth16', 'setup', r1cs, ptau, zkey0]);
  run(snarkjs, ['zkey', 'contribute', zkey0, zkey, '--name=test', '-e=test entropy, not secret']);
  fs.rmSync(zkey0);
  run(snarkjs, ['zkey', 'export', 'verificationkey', zkey, vkey]);
  fs.copyFileSync(path.join(out, `${name}_js`, `${name}.wasm`), path.join(out, `${name}.wasm`));
  run('node', [
    path.join(__dirname, 'gen_verifier.js'), vkey, `Groth16VerifierBLS12381_${camel(name)}`,
    path.join(solidityOut, `verifier_${name}.sol`), '--zeto',
  ]);
  console.log(`${name}: ${constraints ? constraints[1] : '?'} non-linear constraints`);
}

fs.mkdirSync(out, { recursive: true });
const circomlib = assembleOverlay();
ensurePtau();
for (const name of circuits) buildCircuit(name, circomlib);
