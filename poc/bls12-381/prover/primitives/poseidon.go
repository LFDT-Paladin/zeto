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

// Package primitives holds the hash and key derivation that Zeto circuits use,
// re-instantiated over the BLS12-381 scalar field. They stand in for the BN254-only
// go-iden3-crypto Poseidon and Baby Jubjub.
package primitives

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

//go:embed poseidon_constants.json
var poseidonConstantsJSON []byte

type poseidonInstance struct {
	roundsP int
	c       []fr.Element
	m       [][]fr.Element
}

var loadPoseidon = sync.OnceValues(func() (map[int]*poseidonInstance, error) {
	var raw struct {
		Prime     string `json:"prime"`
		RoundsF   int    `json:"roundsF"`
		Instances map[int]struct {
			RoundsP int        `json:"roundsP"`
			C       []string   `json:"C"`
			M       [][]string `json:"M"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(poseidonConstantsJSON, &raw); err != nil {
		return nil, err
	}
	if raw.Prime != fr.Modulus().String() || raw.RoundsF != poseidonRoundsF {
		return nil, fmt.Errorf("poseidon constants are not for the BLS12-381 scalar field")
	}
	instances := make(map[int]*poseidonInstance, len(raw.Instances))
	for t, in := range raw.Instances {
		inst := &poseidonInstance{roundsP: in.RoundsP, c: make([]fr.Element, len(in.C)), m: make([][]fr.Element, len(in.M))}
		for i, s := range in.C {
			if _, err := inst.c[i].SetString(s); err != nil {
				return nil, err
			}
		}
		for i, row := range in.M {
			inst.m[i] = make([]fr.Element, len(row))
			for j, s := range row {
				if _, err := inst.m[i][j].SetString(s); err != nil {
					return nil, err
				}
			}
		}
		if len(inst.c) != (poseidonRoundsF+inst.roundsP)*t || len(inst.m) != t {
			return nil, fmt.Errorf("malformed poseidon constants for width %d", t)
		}
		instances[t] = inst
	}
	return instances, nil
})

const poseidonRoundsF = 8

// Poseidon hashes field elements with the plain Poseidon permutation: state
// [0, inputs...], x^5 S-box, the first state element is the result. Inputs must
// be canonical: in the range [0, r).
func Poseidon(inputs ...*big.Int) (*big.Int, error) {
	instances, err := loadPoseidon()
	if err != nil {
		return nil, err
	}
	t := len(inputs) + 1
	inst, ok := instances[t]
	if !ok {
		return nil, fmt.Errorf("no poseidon instance for %d inputs", len(inputs))
	}
	state := make([]fr.Element, t)
	for i, in := range inputs {
		if in.Sign() < 0 || in.Cmp(fr.Modulus()) >= 0 {
			return nil, fmt.Errorf("poseidon input %d is not a field element", i)
		}
		state[i+1].SetBigInt(in)
	}
	next := make([]fr.Element, t)
	var tmp fr.Element
	for r := 0; r < poseidonRoundsF+inst.roundsP; r++ {
		full := r < poseidonRoundsF/2 || r >= poseidonRoundsF/2+inst.roundsP
		for i := range state {
			state[i].Add(&state[i], &inst.c[r*t+i])
			if full || i == 0 {
				tmp.Square(&state[i]).Square(&tmp)
				state[i].Mul(&state[i], &tmp)
			}
		}
		for i := range next {
			next[i].SetZero()
			for j := range state {
				next[i].Add(&next[i], tmp.Mul(&inst.m[i][j], &state[j]))
			}
		}
		state, next = next, state
	}
	return state[0].BigInt(new(big.Int)), nil
}
