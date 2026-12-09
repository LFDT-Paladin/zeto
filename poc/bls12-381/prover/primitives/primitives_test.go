// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package primitives

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

type vectors struct {
	Poseidon []struct {
		Inputs []string `json:"inputs"`
		Output string   `json:"output"`
	} `json:"poseidon"`
	Jubjub []struct {
		PrivateKey string   `json:"privateKey"`
		PublicKey  []string `json:"publicKey"`
	} `json:"jubjub"`
	JubjubInvalidPrivateKeys []string `json:"jubjubInvalidPrivateKeys"`
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	data, err := os.ReadFile("../../testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Poseidon) == 0 || len(v.Jubjub) == 0 {
		t.Fatal("no test vectors")
	}
	return &v
}

func mustBig(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("bad number %q", s)
	}
	return v
}

func TestPoseidonMatchesVectors(t *testing.T) {
	for i, c := range loadVectors(t).Poseidon {
		inputs := make([]*big.Int, len(c.Inputs))
		for j, s := range c.Inputs {
			inputs[j] = mustBig(t, s)
		}
		got, err := Poseidon(inputs...)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if got.String() != c.Output {
			t.Errorf("vector %d (%d inputs): got %s, want %s", i, len(inputs), got, c.Output)
		}
	}
}

func TestPoseidonRejectsBadInput(t *testing.T) {
	r := mustBig(t, "52435875175126190479447740508185965837690552500527637822603658699938581184513")
	if _, err := Poseidon(big.NewInt(1), r); err == nil {
		t.Error("expected an error for an input equal to the field modulus")
	}
	if _, err := Poseidon(big.NewInt(1), big.NewInt(-1)); err == nil {
		t.Error("expected an error for a negative input")
	}
	if _, err := Poseidon(make([]*big.Int, 9)...); err == nil {
		t.Error("expected an error for an unsupported number of inputs")
	}
}

func TestPublicKeyMatchesVectors(t *testing.T) {
	for i, c := range loadVectors(t).Jubjub {
		x, y, err := PublicKey(mustBig(t, c.PrivateKey))
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if x.String() != c.PublicKey[0] || y.String() != c.PublicKey[1] {
			t.Errorf("vector %d: got (%s, %s), want %v", i, x, y, c.PublicKey)
		}
	}
}

func TestPublicKeyRejectsKeysNotBelowTheOrder(t *testing.T) {
	invalid := loadVectors(t).JubjubInvalidPrivateKeys
	if len(invalid) == 0 {
		t.Fatal("no invalid key vectors")
	}
	for _, k := range append(invalid, "-1") {
		if _, _, err := PublicKey(mustBig(t, k)); err == nil {
			t.Errorf("expected an error for private key %s", k)
		}
	}
}
