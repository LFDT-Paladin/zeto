// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package primitives

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
)

// PublicKey derives the Jubjub public key for a private key: the scalar times
// the generator of the prime subgroup. Like the JubjubPbk circuit template, it
// only accepts private keys below the subgroup order.
func PublicKey(privateKey *big.Int) (x, y *big.Int, err error) {
	curve := twistededwards.GetEdwardsCurve()
	if privateKey.Sign() < 0 || privateKey.Cmp(&curve.Order) >= 0 {
		return nil, nil, errors.New("private key is not below the Jubjub subgroup order")
	}
	var p twistededwards.PointAffine
	p.ScalarMultiplication(&curve.Base, privateKey)
	return p.X.BigInt(new(big.Int)), p.Y.BigInt(new(big.Int)), nil
}
