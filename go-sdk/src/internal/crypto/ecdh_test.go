// Copyright © 2024 Kaleido, Inc.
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
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
)

func bigInt(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("bad number " + s)
	}
	return v
}

// The expected values come from formatPrivKey(), genPubKey() and
// genEcdhSharedKey() of the JS library, in zkp/js/lib/keys.js
func TestGenerateECDHSharedSecret(t *testing.T) {
	privKeyBytes, _ := hex.DecodeString("071ee2e78079dc65acedf508c6b7925fc9da9256b1fa587904f023dbd90f14f6")
	privKey := PrivateKey(privKeyBytes)
	assert.Equal(t, "3220761387978375038746038998154211555260026265342776441834943870026499691767", privKey.Scalar().Text(10))
	assert.Equal(t, &PublicKey{
		X: bigInt("5260539744521493924852689008478244797008751886472139602677302676786574670835"),
		Y: bigInt("47430427217732641268346664895470492365387207698753523392258904039518855484176"),
	}, privKey.Public())

	otherPartyPrivKeyBytes, _ := hex.DecodeString("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
	otherPartyPrivKey := PrivateKey(otherPartyPrivKeyBytes)
	otherPartyPublicKey := &PublicKey{
		X: bigInt("1151724846562297051619539512679005019661819613146918368410800527230930876224"),
		Y: bigInt("38625574957052422553826589569477523241410768015819437875439524847300686149628"),
	}
	assert.Equal(t, otherPartyPublicKey, otherPartyPrivKey.Public())

	expected := &Point{
		X: bigInt("8038063692232026057993489135950191924407211164937527937952530362534842014259"),
		Y: bigInt("1595944091894140095327033982761468978923783549028539622713850955822298712401"),
	}
	sharedSecret, err := GenerateECDHSharedSecret(&privKey, otherPartyPublicKey)
	assert.NoError(t, err)
	assert.Equal(t, expected, sharedSecret)

	// the other party derives the same secret
	sharedSecret, err = GenerateECDHSharedSecret(&otherPartyPrivKey, privKey.Public())
	assert.NoError(t, err)
	assert.Equal(t, expected, sharedSecret)
}

func TestGenerateECDHSharedSecretFail_BadPublicKey(t *testing.T) {
	privKey := NewPrivateKey()

	_, err := GenerateECDHSharedSecret(&privKey, &PublicKey{X: big.NewInt(1), Y: big.NewInt(2)})
	assert.EqualError(t, err, "point is not on the curve")

	_, err = GenerateECDHSharedSecret(&privKey, &PublicKey{X: FieldModulus(), Y: big.NewInt(1)})
	assert.EqualError(t, err, "point coordinates are not field elements")

	_, err = GenerateECDHSharedSecret(&privKey, nil)
	assert.EqualError(t, err, "point coordinates are not field elements")
}
