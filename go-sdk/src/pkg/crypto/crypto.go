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

	"github.com/LFDT-Paladin/zeto/go-sdk/internal/crypto"
)

// Point is a point of Jubjub, the twisted Edwards curve whose base field is
// the field of the circuits.
type Point = crypto.Point

// PublicKey is a point of the prime subgroup of the curve.
type PublicKey = crypto.PublicKey

// PrivateKey is 32 bytes of secret key material. Its Scalar() is the private
// key in the form the circuits use.
type PrivateKey = crypto.PrivateKey

// NewPrivateKey generates a random private key.
func NewPrivateKey() PrivateKey {
	return crypto.NewPrivateKey()
}

// PublicKeyFromScalar derives the public key from a private key scalar, which
// must be below SubgroupOrder().
func PublicKeyFromScalar(scalar *big.Int) (*PublicKey, error) {
	return crypto.PublicKeyFromScalar(scalar)
}

// SubgroupOrder returns the order of the prime subgroup of the curve.
func SubgroupOrder() *big.Int {
	return crypto.SubgroupOrder()
}

// FieldModulus returns the prime of the field that the circuits work in.
func FieldModulus() *big.Int {
	return crypto.FieldModulus()
}

// IsFieldElement tells whether v is in the range [0, FieldModulus()).
func IsFieldElement(v *big.Int) bool {
	return crypto.IsFieldElement(v)
}

// Poseidon hashes field elements, as the Poseidon circuit template does.
func Poseidon(inputs ...*big.Int) (*big.Int, error) {
	return crypto.Poseidon(inputs...)
}

// PoseidonEx returns the first nOuts elements of the permuted Poseidon state,
// as the PoseidonEx circuit template does.
func PoseidonEx(inputs []*big.Int, nOuts int) ([]*big.Int, error) {
	return crypto.PoseidonEx(inputs, nOuts)
}

// PoseidonHasher is the Poseidon hash of the Zeto circuits in the form that a
// sparse merkle tree takes its hash function: it satisfies the Hasher and
// FieldHasher interfaces of the github.com/LFDT-Paladin/smt module.
type PoseidonHasher struct{}

func NewPoseidonHasher() *PoseidonHasher {
	return &PoseidonHasher{}
}

func (h *PoseidonHasher) Hash(inputs []*big.Int) (*big.Int, error) {
	return crypto.Poseidon(inputs...)
}

// CheckInRange tells if the value is an element of the field of the circuits
func (h *PoseidonHasher) CheckInRange(a *big.Int) bool {
	return crypto.IsFieldElement(a)
}

// Modulus returns the order of the field of the circuits
func (h *PoseidonHasher) Modulus() *big.Int {
	return crypto.FieldModulus()
}

// NewSalt returns a random element of the field of the circuits.
func NewSalt() *big.Int {
	return crypto.NewSalt()
}

func NewEncryptionNonce() *big.Int {
	return crypto.NewEncryptionNonce()
}

func PoseidonEncrypt(msg []*big.Int, key []*big.Int, nonce *big.Int) ([]*big.Int, error) {
	return crypto.PoseidonEncrypt(msg, key, nonce)
}

func PoseidonDecrypt(ciphertext []*big.Int, key []*big.Int, nonce *big.Int, length int) ([]*big.Int, error) {
	return crypto.PoseidonDecrypt(ciphertext, key, nonce, length)
}

func GenerateECDHSharedSecret(privKey *PrivateKey, pubKey *PublicKey) (*Point, error) {
	return crypto.GenerateECDHSharedSecret(privKey, pubKey)
}

func BytesToBits(data []byte) []uint8 {
	return crypto.BytesToBits(data)
}

func BitsToBytes(bits []uint8) ([]byte, error) {
	return crypto.BitsToBytes(bits)
}

func RecoverMlkemCiphertextBytes(ciphertext []string) ([]byte, error) {
	return crypto.RecoverMlkemCiphertextBytes(ciphertext)
}

func PublicKeyFromSeed(seed []byte) (*PublicKey, error) {
	return crypto.PublicKeyFromSeed(seed)
}
