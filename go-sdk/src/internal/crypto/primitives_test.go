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
	data, err := os.ReadFile("testdata/vectors.json")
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

func TestPublicKeyFromScalarMatchesVectors(t *testing.T) {
	for i, c := range loadVectors(t).Jubjub {
		p, err := PublicKeyFromScalar(mustBig(t, c.PrivateKey))
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if p.X.String() != c.PublicKey[0] || p.Y.String() != c.PublicKey[1] {
			t.Errorf("vector %d: got (%s, %s), want %v", i, p.X, p.Y, c.PublicKey)
		}
	}
}

func TestPublicKeyFromScalarRejectsKeysNotBelowTheOrder(t *testing.T) {
	invalid := loadVectors(t).JubjubInvalidPrivateKeys
	if len(invalid) == 0 {
		t.Fatal("no invalid key vectors")
	}
	for _, k := range append(invalid, "-1") {
		if _, err := PublicKeyFromScalar(mustBig(t, k)); err == nil {
			t.Errorf("expected an error for private key %s", k)
		}
	}
}

func TestPoseidonEx(t *testing.T) {
	inputs := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901), big.NewInt(3456789012), big.NewInt(4567890123)}
	result, err := PoseidonEx(inputs, 4)
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{
		"10812055353291230211678811600257631706159019345048753834695826208201816667277",
		"9016266924520048005990397696738022603479061979331100578354247192944803383569",
		"30556322157198085699120256634468901272911079455855203910930294958870449805830",
		"29829789962860527464997988301891218807096624586116488056995448952817912855653",
	}
	if len(result) != len(expected) {
		t.Fatalf("expected %d outputs, got %d", len(expected), len(result))
	}
	for i, e := range expected {
		if result[i].String() != e {
			t.Errorf("output %d: expected %s, got %s", i, e, result[i])
		}
	}
}

func TestPoseidonExFirstOutputIsTheHash(t *testing.T) {
	inputs := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)}
	hash, err := Poseidon(inputs...)
	if err != nil {
		t.Fatal(err)
	}
	for nOuts := 1; nOuts <= 4; nOuts++ {
		out, err := PoseidonEx(inputs, nOuts)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != nOuts || out[0].Cmp(hash) != 0 {
			t.Errorf("%d outputs: got %v, want the first to be %s", nOuts, out, hash)
		}
	}
	for _, nOuts := range []int{0, 5} {
		if _, err := PoseidonEx(inputs, nOuts); err == nil {
			t.Errorf("expected an error for %d outputs", nOuts)
		}
	}
}

func TestPrivateKeyScalar(t *testing.T) {
	// the largest key: the expected values come from formatPrivKey() and genPubKey() of the JS library
	var k PrivateKey
	for i := range k {
		k[i] = 0xff
	}
	if got := k.Scalar().String(); got != "4365854490173040654744536428792730448269323145811170256246478247246014318570" {
		t.Errorf("got scalar %s", got)
	}
	pub := k.Public()
	if pub.X.String() != "685036684545927596577531027858237864495144392662682484304221304929666817952" || pub.Y.String() != "8138911317748883716447460467203257949537074640743163692114739322035467944345" {
		t.Errorf("got public key (%s, %s)", pub.X, pub.Y)
	}

	// the zero key gives 1, never 0
	k = PrivateKey{}
	if got := k.Scalar().String(); got != "1" {
		t.Errorf("got scalar %s", got)
	}

	for range 20 {
		k = NewPrivateKey()
		if s := k.Scalar(); s.Sign() <= 0 || s.Cmp(SubgroupOrder()) >= 0 {
			t.Errorf("scalar %s is out of range", s)
		}
	}
	if SubgroupOrder().String() != "6554484396890773809930967563523245729705921265872317281365359162392183254199" {
		t.Errorf("got subgroup order %s", SubgroupOrder())
	}
}
