package crypto

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPoseidonHasher(t *testing.T) {
	h := NewPoseidonHasher()
	inputs := []*big.Int{big.NewInt(1), big.NewInt(2)}
	expected, err := Poseidon(inputs...)
	assert.NoError(t, err)
	actual, err := h.Hash(inputs)
	assert.NoError(t, err)
	assert.Equal(t, expected, actual)

	m := h.Modulus()
	assert.Equal(t, FieldModulus(), m)
	assert.False(t, h.CheckInRange(m))
	assert.True(t, h.CheckInRange(new(big.Int).Sub(m, big.NewInt(1))))
	assert.False(t, h.CheckInRange(big.NewInt(-1)))
}

type poseidonVector struct {
	Inputs []string `json:"inputs"`
	Output string   `json:"output"`
}

// the vectors are shared with the JS library and the circuits
func loadPoseidonVectors(t *testing.T) []poseidonVector {
	t.Helper()
	data, err := os.ReadFile("../../internal/crypto/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Poseidon []poseidonVector `json:"poseidon"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Poseidon) == 0 {
		t.Fatal("no test vectors")
	}
	return v.Poseidon
}

func mustBig(t *testing.T, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("bad number %q", s)
	}
	return v
}

func TestFieldModulus(t *testing.T) {
	r, _ := new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
	if FieldModulus().Cmp(r) != 0 {
		t.Errorf("got field modulus %s", FieldModulus())
	}
	if IsFieldElement(r) || IsFieldElement(big.NewInt(-1)) {
		t.Error("expected the modulus and negative numbers not to be field elements")
	}
	if !IsFieldElement(big.NewInt(0)) || !IsFieldElement(new(big.Int).Sub(r, big.NewInt(1))) || !IsFieldElement(NewSalt()) {
		t.Error("expected 0, r - 1 and a salt to be field elements")
	}
}

func TestPoseidonMatchesVectors(t *testing.T) {
	for i, c := range loadPoseidonVectors(t) {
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
