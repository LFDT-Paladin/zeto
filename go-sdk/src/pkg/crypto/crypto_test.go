package crypto

import (
	"math/big"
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
