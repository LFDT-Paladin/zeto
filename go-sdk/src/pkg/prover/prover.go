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

// Package prover generates Groth16 proofs for the Zeto circuits, from the
// proving keys (.zkey) that snarkjs generates and the witnesses (.wtns) that
// circom witness calculators generate. The prover is the go-circom-prover
// module: this package gives it under the import path of the SDK.
package prover

import (
	"github.com/LFDT-Paladin/go-circom-prover/pkg/prover"
)

// ProvingKey is the proving key of a circuit. Parse it once, then call its
// Prove or ProveFile method for each witness.
type ProvingKey = prover.ProvingKey

// Proof is the snarkjs JSON encoding of a Groth16 proof.
type Proof = prover.Proof

// ZKProof is a proof with the public signals it was generated for.
type ZKProof = prover.ZKProof

// ParseProvingKey reads a proving key from the content of a .zkey file.
func ParseProvingKey(data []byte) (*ProvingKey, error) {
	return prover.ParseProvingKey(data)
}

// LoadProvingKey reads a proving key from a .zkey file.
func LoadProvingKey(path string) (*ProvingKey, error) {
	return prover.LoadProvingKey(path)
}

// Prove generates a proof from the content of a proving key (.zkey) file and
// of a witness (.wtns) file.
func Prove(provingKey []byte, witness []byte) (*ZKProof, error) {
	return prover.Prove(provingKey, witness)
}
