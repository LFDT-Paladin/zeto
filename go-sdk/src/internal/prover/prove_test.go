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

package prover

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The fixtures in testdata are for the circuit "c <== a * b" with b public,
// compiled with "circom --prime bls12381". The proving key and verification key
// come from snarkjs, the witness is for a = 3 and b = 11.

type verificationKey struct {
	Alpha1 []string   `json:"vk_alpha_1"`
	Beta2  [][]string `json:"vk_beta_2"`
	Gamma2 [][]string `json:"vk_gamma_2"`
	Delta2 [][]string `json:"vk_delta_2"`
	IC     [][]string `json:"IC"`
}

func g1(t *testing.T, p []string) bls12381.G1Affine {
	t.Helper()
	require.Len(t, p, 3)
	require.Equal(t, "1", p[2])
	var a bls12381.G1Affine
	_, err := a.X.SetString(p[0])
	require.NoError(t, err)
	_, err = a.Y.SetString(p[1])
	require.NoError(t, err)
	require.True(t, a.IsOnCurve() && a.IsInSubGroup())
	return a
}

func g2(t *testing.T, p [][]string) bls12381.G2Affine {
	t.Helper()
	require.Len(t, p, 3)
	require.Equal(t, []string{"1", "0"}, p[2])
	var a bls12381.G2Affine
	_, err := a.X.A0.SetString(p[0][0])
	require.NoError(t, err)
	_, err = a.X.A1.SetString(p[0][1])
	require.NoError(t, err)
	_, err = a.Y.A0.SetString(p[1][0])
	require.NoError(t, err)
	_, err = a.Y.A1.SetString(p[1][1])
	require.NoError(t, err)
	require.True(t, a.IsOnCurve() && a.IsInSubGroup())
	return a
}

// verify is the Groth16 verification equation:
// e(A, B) = e(alpha, beta) * e(sum(pub_i * IC_i), gamma) * e(C, delta)
func verify(t *testing.T, vkeyPath string, proof *ZKProof) bool {
	t.Helper()
	data, err := os.ReadFile(vkeyPath)
	require.NoError(t, err)
	var vk verificationKey
	require.NoError(t, json.Unmarshal(data, &vk))
	require.Len(t, vk.IC, len(proof.PubSignals)+1)

	vkX := g1(t, vk.IC[0])
	for i, s := range proof.PubSignals {
		v, ok := new(big.Int).SetString(s, 10)
		require.True(t, ok)
		require.Negative(t, v.Cmp(fr.Modulus()))
		ic := g1(t, vk.IC[i+1])
		ic.ScalarMultiplication(&ic, v)
		vkX.Add(&vkX, &ic)
	}
	a := g1(t, proof.Proof.A)
	a.Neg(&a)
	ok, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{a, g1(t, vk.Alpha1), vkX, g1(t, proof.Proof.C)},
		[]bls12381.G2Affine{g2(t, proof.Proof.B), g2(t, vk.Beta2), g2(t, vk.Gamma2), g2(t, vk.Delta2)},
	)
	require.NoError(t, err)
	return ok
}

func TestProve(t *testing.T) {
	pk, err := LoadProvingKey("testdata/multiplier.zkey")
	require.NoError(t, err)

	proof, err := pk.ProveFile("testdata/multiplier.wtns")
	require.NoError(t, err)
	assert.Equal(t, "groth16", proof.Proof.Protocol)
	assert.Equal(t, "bls12381", proof.Proof.Curve)
	// the output c = a * b, then the public input b
	assert.Equal(t, []string{"33", "11"}, proof.PubSignals)
	assert.True(t, verify(t, "testdata/multiplier-vkey.json", proof))

	// the proof is for these public signals only
	forged := &ZKProof{Proof: proof.Proof, PubSignals: []string{"34", "11"}}
	assert.False(t, verify(t, "testdata/multiplier-vkey.json", forged))

	// proofs are blinded: two proofs for the same witness differ, and both verify
	proof2, err := pk.ProveFile("testdata/multiplier.wtns")
	require.NoError(t, err)
	assert.NotEqual(t, proof.Proof.A, proof2.Proof.A)
	assert.NotEqual(t, proof.Proof.C, proof2.Proof.C)
	assert.True(t, verify(t, "testdata/multiplier-vkey.json", proof2))
}

func TestProveFromBytes(t *testing.T) {
	zkey, err := os.ReadFile("testdata/multiplier.zkey")
	require.NoError(t, err)
	wtns, err := os.ReadFile("testdata/multiplier.wtns")
	require.NoError(t, err)

	proof, err := Prove(zkey, wtns)
	require.NoError(t, err)
	assert.True(t, verify(t, "testdata/multiplier-vkey.json", proof))

	// the JSON encoding is the one of snarkjs
	data, err := json.Marshal(proof.Proof)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(data, &decoded))
	assert.Len(t, decoded["pi_a"], 3)
	assert.Len(t, decoded["pi_b"], 3)
	assert.Len(t, decoded["pi_c"], 3)
	assert.Equal(t, "groth16", decoded["protocol"])
	assert.Equal(t, "bls12381", decoded["curve"])
}

func TestProveRejectsAWitnessThatBreaksTheConstraints(t *testing.T) {
	pk, err := LoadProvingKey("testdata/multiplier.zkey")
	require.NoError(t, err)
	wtns, err := os.ReadFile("testdata/multiplier.wtns")
	require.NoError(t, err)
	w, err := parseWitness(wtns)
	require.NoError(t, err)
	require.Len(t, w, 4)

	// change the output c: the prover does not check the constraints, so the
	// proof is generated, but it must not verify
	w[1].SetUint64(34)
	proof, err := pk.prove(w)
	require.NoError(t, err)
	assert.Equal(t, []string{"34", "11"}, proof.PubSignals)
	assert.False(t, verify(t, "testdata/multiplier-vkey.json", proof))
}

func TestProveFail(t *testing.T) {
	zkey, err := os.ReadFile("testdata/multiplier.zkey")
	require.NoError(t, err)
	wtns, err := os.ReadFile("testdata/multiplier.wtns")
	require.NoError(t, err)
	pk, err := ParseProvingKey(zkey)
	require.NoError(t, err)

	_, err = Prove(wtns, wtns)
	assert.EqualError(t, err, "parsing proving key: not a zkey file")
	_, err = Prove(zkey, zkey)
	assert.EqualError(t, err, "parsing witness: not a wtns file")
	_, err = Prove(nil, wtns)
	assert.EqualError(t, err, "parsing proving key: not a zkey file")

	for _, n := range []int{11, 20, 100, len(zkey) / 2, len(zkey) - 1} {
		_, err = ParseProvingKey(zkey[:n])
		assert.Error(t, err, "proving key truncated to %d bytes", n)
	}
	for _, n := range []int{11, 20, 60, len(wtns) - 1} {
		_, err = pk.Prove(wtns[:n])
		assert.Error(t, err, "witness truncated to %d bytes", n)
	}

	// a witness with the wrong number of values
	w, err := parseWitness(wtns)
	require.NoError(t, err)
	_, err = pk.prove(w[:3])
	assert.EqualError(t, err, "witness has 3 values, circuit expects 4")

	_, err = LoadProvingKey("testdata/missing.zkey")
	assert.Error(t, err)
	_, err = pk.ProveFile("testdata/missing.wtns")
	assert.Error(t, err)
}

func TestParseRejectsOtherCurves(t *testing.T) {
	zkey, err := os.ReadFile("testdata/multiplier.zkey")
	require.NoError(t, err)
	wtns, err := os.ReadFile("testdata/multiplier.wtns")
	require.NoError(t, err)

	// the prime of the witness follows the 12-byte file header, the 12-byte
	// section header and the 4-byte element size
	other := append([]byte{}, wtns...)
	other[28] ^= 2
	_, err = parseWitness(other)
	assert.EqualError(t, err, "witness was not computed over the field of the circuits")

	// a groth16 proving key of snarkjs for another curve: the base field has 32 bytes
	sections, err := readSections(zkey, "zkey")
	require.NoError(t, err)
	require.Equal(t, byte(48), sections[zkeySectionGrothHeader][0])
	other = append([]byte{}, zkey...)
	for i := 12; i < len(other)-16; i++ {
		// find the groth16 header section: id 2, then its size, then n8q = 48
		if other[i] == 2 && other[i+1] == 0 && other[i+2] == 0 && other[i+3] == 0 && other[i+12] == 48 && other[i+13] == 0 {
			other[i+12] = 32
			break
		}
	}
	_, err = ParseProvingKey(other)
	assert.EqualError(t, err, "base field is 32 bytes, expected 48: not a proving key for the curve of the circuits")
}
