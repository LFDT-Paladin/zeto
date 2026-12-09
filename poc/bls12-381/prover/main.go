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

// Command prover is a spike: a Groth16 prover over BLS12-381 that consumes the
// snarkjs .zkey and circom .wtns files directly, and writes snarkjs-format proofs.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: prover <circuit.zkey> <witness.wtns> <proof.json> <public.json>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3], os.Args[4]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(zkeyPath, wtnsPath, proofPath, publicPath string) error {
	start := time.Now()
	zkeyBytes, err := os.ReadFile(zkeyPath)
	if err != nil {
		return err
	}
	zkey, err := ParseZKey(zkeyBytes)
	if err != nil {
		return fmt.Errorf("parsing zkey: %w", err)
	}
	wtnsBytes, err := os.ReadFile(wtnsPath)
	if err != nil {
		return err
	}
	witness, err := ParseWitness(wtnsBytes)
	if err != nil {
		return fmt.Errorf("parsing witness: %w", err)
	}
	loaded := time.Now()

	proof, public, err := Prove(zkey, witness)
	if err != nil {
		return err
	}
	proved := time.Now()

	if err := writeJSON(proofPath, proof); err != nil {
		return err
	}
	if err := writeJSON(publicPath, public); err != nil {
		return err
	}
	fmt.Printf("constraints domain=%d vars=%d public=%d load=%s prove=%s\n",
		zkey.DomainSize, zkey.NVars, zkey.NPublic, loaded.Sub(start).Round(time.Millisecond), proved.Sub(loaded).Round(time.Millisecond))
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
