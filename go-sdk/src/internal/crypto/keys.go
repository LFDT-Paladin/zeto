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
	"crypto/rand"
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
)

// Point is a point of Jubjub, the twisted Edwards curve whose base field is
// the field of the circuits.
type Point struct {
	X *big.Int
	Y *big.Int
}

// PublicKey is a point of the prime subgroup of the curve.
type PublicKey Point

// PrivateKey is 32 bytes of secret key material. The number that multiplies
// the generator of the curve, and that circuits take as the private key, is
// derived from it by Scalar().
type PrivateKey [32]byte

// SubgroupOrder returns the order of the prime subgroup of the curve.
func SubgroupOrder() *big.Int {
	curve := twistededwards.GetEdwardsCurve()
	return new(big.Int).Set(&curve.Order)
}

// NewPrivateKey generates a random private key.
func NewPrivateKey() PrivateKey {
	var k PrivateKey
	if _, err := rand.Read(k[:]); err != nil {
		panic(err)
	}
	return k
}

// Scalar returns the private key in the form the circuits use: a number in
// the range [1, subgroup order). It reads the key as a big-endian number and
// reduces it, like formatPrivKey() of the JS library.
func (k *PrivateKey) Scalar() *big.Int {
	curve := twistededwards.GetEdwardsCurve()
	s := new(big.Int).SetBytes(k[:])
	s.Mod(s, new(big.Int).Sub(&curve.Order, big.NewInt(1)))
	return s.Add(s, big.NewInt(1))
}

// Public returns the public key of the private key.
func (k *PrivateKey) Public() *PublicKey {
	// the scalar is always in range
	p, _ := PublicKeyFromScalar(k.Scalar())
	return p
}

// Point returns the public key as a curve point.
func (p *PublicKey) Point() *Point {
	return (*Point)(p)
}

// PublicKeyFromScalar multiplies the generator of the prime subgroup by the
// private key scalar. Like the circuits, it only accepts scalars below the
// order of the subgroup.
func PublicKeyFromScalar(scalar *big.Int) (*PublicKey, error) {
	curve := twistededwards.GetEdwardsCurve()
	if scalar == nil || scalar.Sign() < 0 || scalar.Cmp(&curve.Order) >= 0 {
		return nil, errors.New("private key is not below the order of the curve's subgroup")
	}
	var p twistededwards.PointAffine
	p.ScalarMultiplication(&curve.Base, scalar)
	return (*PublicKey)(fromAffine(&p)), nil
}

func fromAffine(p *twistededwards.PointAffine) *Point {
	return &Point{X: p.X.BigInt(new(big.Int)), Y: p.Y.BigInt(new(big.Int))}
}

// toAffine checks that the coordinates are field elements of a point on the curve.
func (p *Point) toAffine() (*twistededwards.PointAffine, error) {
	if p == nil || !IsFieldElement(p.X) || !IsFieldElement(p.Y) {
		return nil, errors.New("point coordinates are not field elements")
	}
	var a twistededwards.PointAffine
	a.X.SetBigInt(p.X)
	a.Y.SetBigInt(p.Y)
	if !a.IsOnCurve() {
		return nil, errors.New("point is not on the curve")
	}
	return &a, nil
}

// NewSalt returns a random element of the field of the circuits.
func NewSalt() *big.Int {
	return newRandomNumberInRange(fr.Modulus())
}

func newRandomNumberInRange(max *big.Int) *big.Int {
	v, err := rand.Int(rand.Reader, max)
	if err != nil {
		panic(err)
	}
	return v
}
