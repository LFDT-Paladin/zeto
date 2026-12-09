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
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPoseidonEx(t *testing.T) {
	inputs := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901), big.NewInt(3456789012), big.NewInt(4567890123)}
	result, err := PoseidonEx(inputs, 4)
	assert.NoError(t, err)
	v1, _ := new(big.Int).SetString("10812055353291230211678811600257631706159019345048753834695826208201816667277", 10)
	v2, _ := new(big.Int).SetString("9016266924520048005990397696738022603479061979331100578354247192944803383569", 10)
	v3, _ := new(big.Int).SetString("30556322157198085699120256634468901272911079455855203910930294958870449805830", 10)
	v4, _ := new(big.Int).SetString("29829789962860527464997988301891218807096624586116488056995448952817912855653", 10)
	assert.Equal(t, result, []*big.Int{v1, v2, v3, v4})
}

// The expected values in the tests below come from poseidonEncrypt() of the JS
// library, in zkp/js/lib/util.js
func TestPoseidonEncrypt(t *testing.T) {
	x, _ := new(big.Int).SetString("2225468530552752510522780019536893048169408270351832766087923920964657502364", 10)
	y, _ := new(big.Int).SetString("18264896395019517559018400396898398442219687903646821466907778802937824776999", 10)
	key := []*big.Int{x, y}
	nonce, _ := new(big.Int).SetString("220373351579243596212522709113509916796", 10)
	msg := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901)}
	cipherText, err := PoseidonEncrypt(msg, key, nonce)
	assert.NoError(t, err)
	assert.Equal(t, "35935762698260300778645104043129544168365950382300315770180741393071559787933", cipherText[0].Text(10))
	assert.Equal(t, "43198672446631444585325468372118967781968057037737494968085484081584851998532", cipherText[1].Text(10))
	assert.Equal(t, "22052375612244915749880695690913697133826181569815839814810579476003130133063", cipherText[2].Text(10))
	assert.Equal(t, "50853130926417437900950799886758243400498693026067604491495266019697216197980", cipherText[3].Text(10))
}

func TestPoseidonDecrypt(t *testing.T) {
	x, _ := new(big.Int).SetString("2225468530552752510522780019536893048169408270351832766087923920964657502364", 10)
	y, _ := new(big.Int).SetString("18264896395019517559018400396898398442219687903646821466907778802937824776999", 10)
	key := []*big.Int{x, y}
	nonce, _ := new(big.Int).SetString("220373351579243596212522709113509916796", 10)
	c1, _ := new(big.Int).SetString("35935762698260300778645104043129544168365950382300315770180741393071559787933", 10)
	c2, _ := new(big.Int).SetString("43198672446631444585325468372118967781968057037737494968085484081584851998532", 10)
	c3, _ := new(big.Int).SetString("22052375612244915749880695690913697133826181569815839814810579476003130133063", 10)
	c4, _ := new(big.Int).SetString("50853130926417437900950799886758243400498693026067604491495266019697216197980", 10)
	cipherText := []*big.Int{c1, c2, c3, c4}
	msg, err := PoseidonDecrypt(cipherText, key, nonce, 2)
	assert.NoError(t, err)
	assert.Equal(t, "1234567890", msg[0].Text(10))
	assert.Equal(t, "2345678901", msg[1].Text(10))
}

func TestPoseidonEncryptDecryptWithLongMessages_3n(t *testing.T) {
	nonce := NewEncryptionNonce()
	x, _ := new(big.Int).SetString("14104886431895638088879904796248988944763544789684292755064599086710742631244", 10)
	y, _ := new(big.Int).SetString("12567888666920372522142016384715158971908391387943244674769979344082830343251", 10)
	sharedKey := []*big.Int{x, y}

	// Encrypt a message of length 3n and bigger than 3
	msg := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901), big.NewInt(3456789012), big.NewInt(4567890123), big.NewInt(5678901234), big.NewInt(6789012345)}
	cipherText, err := PoseidonEncrypt(msg, sharedKey, nonce)
	assert.NoError(t, err)
	assert.Equal(t, 7, len(cipherText))

	// Decrypt the message
	decryptedMsg, err := PoseidonDecrypt(cipherText, sharedKey, nonce, 6)
	assert.NoError(t, err)
	assert.Equal(t, 6, len(decryptedMsg))
	assert.Equal(t, "1234567890", decryptedMsg[0].Text(10))
	assert.Equal(t, "2345678901", decryptedMsg[1].Text(10))
	assert.Equal(t, "3456789012", decryptedMsg[2].Text(10))
	assert.Equal(t, "4567890123", decryptedMsg[3].Text(10))
	assert.Equal(t, "5678901234", decryptedMsg[4].Text(10))
	assert.Equal(t, "6789012345", decryptedMsg[5].Text(10))
}

func TestPoseidonEncryptDecryptWithLongMessages_3nPlus1(t *testing.T) {
	nonce := NewEncryptionNonce()
	x, _ := new(big.Int).SetString("14104886431895638088879904796248988944763544789684292755064599086710742631244", 10)
	y, _ := new(big.Int).SetString("12567888666920372522142016384715158971908391387943244674769979344082830343251", 10)
	sharedKey := []*big.Int{x, y}

	// Encrypt a message of length 3n+1 and bigger than 3
	msg := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901), big.NewInt(3456789012), big.NewInt(4567890123), big.NewInt(5678901234), big.NewInt(6789012345), big.NewInt(7890123456)}
	cipherText, err := PoseidonEncrypt(msg, sharedKey, nonce)
	assert.NoError(t, err)
	assert.Equal(t, 10, len(cipherText))

	// Decrypt the message
	decryptedMsg, err := PoseidonDecrypt(cipherText, sharedKey, nonce, 7)
	assert.NoError(t, err)
	assert.Equal(t, 7, len(decryptedMsg))
	assert.Equal(t, "1234567890", decryptedMsg[0].Text(10))
	assert.Equal(t, "2345678901", decryptedMsg[1].Text(10))
	assert.Equal(t, "3456789012", decryptedMsg[2].Text(10))
	assert.Equal(t, "4567890123", decryptedMsg[3].Text(10))
	assert.Equal(t, "5678901234", decryptedMsg[4].Text(10))
	assert.Equal(t, "6789012345", decryptedMsg[5].Text(10))
	assert.Equal(t, "7890123456", decryptedMsg[6].Text(10))
}

func TestPoseidonEncryptDecryptWithLongMessages_3nPlus2(t *testing.T) {
	nonce := NewEncryptionNonce()
	x, _ := new(big.Int).SetString("14104886431895638088879904796248988944763544789684292755064599086710742631244", 10)
	y, _ := new(big.Int).SetString("12567888666920372522142016384715158971908391387943244674769979344082830343251", 10)
	sharedKey := []*big.Int{x, y}

	// Encrypt a message of length 3n+2 and bigger than 3
	msg := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901), big.NewInt(3456789012), big.NewInt(4567890123), big.NewInt(5678901234), big.NewInt(6789012345), big.NewInt(7890123456), big.NewInt(8901234567)}
	cipherText, err := PoseidonEncrypt(msg, sharedKey, nonce)
	assert.NoError(t, err)
	assert.Equal(t, 10, len(cipherText))

	// Decrypt the message
	decryptedMsg, err := PoseidonDecrypt(cipherText, sharedKey, nonce, 8)
	assert.NoError(t, err)
	assert.Equal(t, 8, len(decryptedMsg))
	assert.Equal(t, "1234567890", decryptedMsg[0].Text(10))
	assert.Equal(t, "2345678901", decryptedMsg[1].Text(10))
	assert.Equal(t, "3456789012", decryptedMsg[2].Text(10))
	assert.Equal(t, "4567890123", decryptedMsg[3].Text(10))
	assert.Equal(t, "5678901234", decryptedMsg[4].Text(10))
	assert.Equal(t, "6789012345", decryptedMsg[5].Text(10))
	assert.Equal(t, "7890123456", decryptedMsg[6].Text(10))
	assert.Equal(t, "8901234567", decryptedMsg[7].Text(10))
}

func TestPoseidonEncryptFail_WrongKeyLength(t *testing.T) {
	nonce := NewEncryptionNonce()
	x, _ := new(big.Int).SetString("14104886431895638088879904796248988944763544789684292755064599086710742631244", 10)
	y, _ := new(big.Int).SetString("12567888666920372522142016384715158971908391387943244674769979344082830343251", 10)
	sharedKey := []*big.Int{x, y, big.NewInt(0)}

	msg := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901), big.NewInt(3456789012)}
	_, err := PoseidonEncrypt(msg, sharedKey, nonce)
	assert.EqualError(t, err, "the key must have 2 elements, but got 3")
}

func TestPoseidonDecryptFail_WrongKeyLength(t *testing.T) {
	nonce := NewEncryptionNonce()
	x, _ := new(big.Int).SetString("14104886431895638088879904796248988944763544789684292755064599086710742631244", 10)
	y, _ := new(big.Int).SetString("12567888666920372522142016384715158971908391387943244674769979344082830343251", 10)
	sharedKey := []*big.Int{x, y, big.NewInt(0)}

	cipherText := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901), big.NewInt(3456789012)}
	_, err := PoseidonDecrypt(cipherText, sharedKey, nonce, 2)
	assert.EqualError(t, err, "the key must have 2 elements, but got 3")
}

func TestPoseidonDecryptFail_WrongCipherTextLength(t *testing.T) {
	nonce := NewEncryptionNonce()
	x, _ := new(big.Int).SetString("14104886431895638088879904796248988944763544789684292755064599086710742631244", 10)
	y, _ := new(big.Int).SetString("12567888666920372522142016384715158971908391387943244674769979344082830343251", 10)
	sharedKey := []*big.Int{x, y}

	cipherText := []*big.Int{big.NewInt(0), big.NewInt(0), big.NewInt(0)}
	_, err := PoseidonDecrypt(cipherText, sharedKey, nonce, 3)
	assert.EqualError(t, err, "the length of the cipher text must be 3n+1, but got 3")
}

func TestPoseidonDecryptFail_DecryptedPaddingNotZero(t *testing.T) {
	// using the wrong key to decrypt the message to cause the padding to be not zero
	x, _ := new(big.Int).SetString("2225468530552752510522780019536893048169408270351832766087923920964657502364", 10)
	y, _ := new(big.Int).SetString("18264896395019517559018400396898398442219687903646821466907778802937824776999", 10)
	key := []*big.Int{x, y}
	nonce, _ := new(big.Int).SetString("220373351579243596212522709113509916796", 10)
	c1, _ := new(big.Int).SetString("28751863802328529822500621817190248786022369916511203278244965520995306100644", 10)
	c2, _ := new(big.Int).SetString("7733940600341270984536528071333539854273195583321669998197086812983590100802", 10)
	c3, _ := new(big.Int).SetString("42743505371212769044605855055564013863573105354720221494288238681556978992910", 10)
	c4, _ := new(big.Int).SetString("47072702429562924854155374209429686595507486317240442076420642021352839805656", 10)
	c5, _ := new(big.Int).SetString("38897013472093657929852476387377142855766905326217016835976453819963428113359", 10)
	c6, _ := new(big.Int).SetString("37881673857929216559393225694522477817082322361202497643873138688630334379337", 10)
	c7, _ := new(big.Int).SetString("24198609698153505468013249428181206169881580462026635220367104244293282903273", 10)

	cipherText := []*big.Int{c1, c2, c3, c4, c5, c6, c7}
	_, err := PoseidonDecrypt(cipherText, key, nonce, 4)
	assert.EqualError(t, err, "the last two elements of the decrypted text must be 0")

	_, err = PoseidonDecrypt(cipherText, key, nonce, 5)
	assert.EqualError(t, err, "the last element of the decrypted text must be 0")
}

func TestPoseidonDecryptFail_LastCipherTextCheck(t *testing.T) {
	x, _ := new(big.Int).SetString("2225468530552752510522780019536893048169408270351832766087923920964657502364", 10)
	y, _ := new(big.Int).SetString("18264896395019517559018400396898398442219687903646821466907778802937824776999", 10)
	key := []*big.Int{x, y}
	nonce, _ := new(big.Int).SetString("220373351579243596212522709113509916796", 10)
	c1, _ := new(big.Int).SetString("35935762698260300778645104043129544168365950382300315770180741393071559787933", 10)
	c2, _ := new(big.Int).SetString("43198672446631444585325468372118967781968057037737494968085484081584851998532", 10)
	c3, _ := new(big.Int).SetString("22052375612244915749880695690913697133826181569815839814810579476003130133063", 10)
	c4, _ := new(big.Int).SetString("50853130926417437900950799886758243400498693026067604491495266019697216197980", 10)
	c4 = c4.Add(c4, big.NewInt(1))
	cipherText := []*big.Int{c1, c2, c3, c4}
	_, err := PoseidonDecrypt(cipherText, key, nonce, 2)
	assert.EqualError(t, err, "the last element of the cipher text does not match the 2nd element of the state from the last round")
}

func TestPoseidonEncryptFail_NonceTooBig(t *testing.T) {
	nonce := new(big.Int).Lsh(big.NewInt(1), 128)
	x, _ := new(big.Int).SetString("2225468530552752510522780019536893048169408270351832766087923920964657502364", 10)
	y, _ := new(big.Int).SetString("18264896395019517559018400396898398442219687903646821466907778802937824776999", 10)
	sharedKey := []*big.Int{x, y}

	msg := []*big.Int{big.NewInt(1234567890), big.NewInt(2345678901)}
	_, err := PoseidonEncrypt(msg, sharedKey, nonce)
	assert.EqualError(t, err, "the nonce must be less than 2^128, but got 340282366920938463463374607431768211456")
}

func TestPoseidonDecryptFail_NonceTooBig(t *testing.T) {
	nonce := new(big.Int).Lsh(big.NewInt(1), 128)
	x, _ := new(big.Int).SetString("2225468530552752510522780019536893048169408270351832766087923920964657502364", 10)
	y, _ := new(big.Int).SetString("18264896395019517559018400396898398442219687903646821466907778802937824776999", 10)
	sharedKey := []*big.Int{x, y}

	c1, _ := new(big.Int).SetString("35935762698260300778645104043129544168365950382300315770180741393071559787933", 10)
	c2, _ := new(big.Int).SetString("43198672446631444585325468372118967781968057037737494968085484081584851998532", 10)
	c3, _ := new(big.Int).SetString("22052375612244915749880695690913697133826181569815839814810579476003130133063", 10)
	c4, _ := new(big.Int).SetString("50853130926417437900950799886758243400498693026067604491495266019697216197980", 10)
	cipherText := []*big.Int{c1, c2, c3, c4}
	_, err := PoseidonDecrypt(cipherText, sharedKey, nonce, 2)
	assert.EqualError(t, err, "the nonce must be less than 2^128, but got 340282366920938463463374607431768211456")
}

func TestPoseidonDecryptFail_LengthOutOfRange(t *testing.T) {
	nonce := NewEncryptionNonce()
	x, _ := new(big.Int).SetString("2225468530552752510522780019536893048169408270351832766087923920964657502364", 10)
	y, _ := new(big.Int).SetString("18264896395019517559018400396898398442219687903646821466907778802937824776999", 10)
	sharedKey := []*big.Int{x, y}

	c1, _ := new(big.Int).SetString("35935762698260300778645104043129544168365950382300315770180741393071559787933", 10)
	c2, _ := new(big.Int).SetString("43198672446631444585325468372118967781968057037737494968085484081584851998532", 10)
	c3, _ := new(big.Int).SetString("22052375612244915749880695690913697133826181569815839814810579476003130133063", 10)
	c4, _ := new(big.Int).SetString("50853130926417437900950799886758243400498693026067604491495266019697216197980", 10)
	cipherText := []*big.Int{c1, c2, c3, c4}
	_, err := PoseidonDecrypt(cipherText, sharedKey, nonce, 0)
	assert.EqualError(t, err, "the length must be between 1 and 3 (length of cipher text array - 1), but got 0")

	_, err = PoseidonDecrypt(cipherText, sharedKey, nonce, 5)
	assert.EqualError(t, err, "the length must be between 1 and 3 (length of cipher text array - 1), but got 5")
}

func TestPoseidonEncryptDecryptMatchesJS(t *testing.T) {
	// the output of poseidonEncrypt([1, 2, 3, 4, 5, 6, r - 1], key, 5) of the JS library
	x, _ := new(big.Int).SetString("14104886431895638088879904796248988944763544789684292755064599086710742631244", 10)
	y, _ := new(big.Int).SetString("12567888666920372522142016384715158971908391387943244674769979344082830343251", 10)
	key := []*big.Int{x, y}
	nonce := big.NewInt(5)
	msg := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4), big.NewInt(5), big.NewInt(6), new(big.Int).Sub(FieldModulus(), big.NewInt(1))}
	expected := []string{
		"9585585073017567693438034715040361402281553311925728320915023700552919107492",
		"46511239047211048987440798359003097874247094404505028423189407879165046515745",
		"9470102949189821983211463257276788665451552591704676375334348923851490977021",
		"31706037534277566176667424806492224919939838983570219614551622290601952293846",
		"49178931703958013739218680935941497332310594027816051538487383274231133297704",
		"20105156885644578569068907156301619292408174830797015871463817918023764018861",
		"14391785692323735395529872139599806085365612244066336778905603928850847566238",
		"42529777922621000954204602478901311418138516579652186002139332591373989587567",
		"2323444113283137265559899059375876559845918516869807749103758234073515804388",
		"11234076642578711881018590866182312272246623299434705061310766334305364748783",
	}
	cipherText, err := PoseidonEncrypt(msg, key, nonce)
	assert.NoError(t, err)
	assert.Equal(t, len(expected), len(cipherText))
	for i, c := range cipherText {
		assert.Equal(t, expected[i], c.Text(10))
	}

	decrypted, err := PoseidonDecrypt(cipherText, key, nonce, len(msg))
	assert.NoError(t, err)
	assert.Equal(t, msg, decrypted)
}
