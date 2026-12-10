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

package crypto

import (
	"math/big"

	"github.com/LFDT-Paladin/smt/pkg/crypto/bls12381"
)

// The Poseidon hash of the circuits is over the scalar field of BLS12-381. Its
// implementation is in the smt module, next to the sparse merkle tree that
// uses it.

// Poseidon hashes field elements: the first element of the permuted state.
// It is the hash the Poseidon circuit template computes.
func Poseidon(inputs ...*big.Int) (*big.Int, error) {
	return bls12381.Poseidon(inputs...)
}

// PoseidonEx returns the first nOuts elements of the permuted state, as the
// PoseidonEx circuit template does.
func PoseidonEx(inputs []*big.Int, nOuts int) ([]*big.Int, error) {
	return bls12381.PoseidonEx(inputs, nOuts)
}

// FieldModulus returns the prime of the field that the circuits work in.
func FieldModulus() *big.Int {
	return bls12381.FieldModulus()
}

// IsFieldElement tells whether v is a canonical element of the field of the
// circuits: in the range [0, FieldModulus()).
func IsFieldElement(v *big.Int) bool {
	return bls12381.IsFieldElement(v)
}
