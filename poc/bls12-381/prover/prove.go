// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Proof is the snarkjs JSON encoding of a Groth16 proof.
type Proof struct {
	PiA      []string   `json:"pi_a"`
	PiB      [][]string `json:"pi_b"`
	PiC      []string   `json:"pi_c"`
	Protocol string     `json:"protocol"`
	Curve    string     `json:"curve"`
}

// Prove follows the snarkjs/rapidsnark Groth16 algorithm, so that it can use the
// H query exactly as snarkjs wrote it to the zkey (evaluations on the odd coset).
func Prove(zkey *ZKey, w []fr.Element) (*Proof, []string, error) {
	if uint32(len(w)) != zkey.NVars {
		return nil, nil, fmt.Errorf("witness has %d values, circuit expects %d", len(w), zkey.NVars)
	}
	n := int(zkey.DomainSize)
	if n == 0 || n&(n-1) != 0 {
		return nil, nil, errors.New("domain size is not a power of two")
	}

	// Evaluations of A, B and C=A*B over the domain, one per constraint.
	a := make([]fr.Element, n)
	b := make([]fr.Element, n)
	c := make([]fr.Element, n)
	var t fr.Element
	for i := range zkey.Coeffs {
		co := &zkey.Coeffs[i]
		t.Mul(&co.Value, &w[co.Signal])
		if co.Matrix == 0 {
			a[co.Constraint].Add(&a[co.Constraint], &t)
		} else {
			b[co.Constraint].Add(&b[co.Constraint], &t)
		}
	}
	for i := range c {
		c[i].Mul(&a[i], &b[i])
	}

	// Move each polynomial to the coset shifted by the 2n-th root of unity, where
	// the vanishing polynomial is constant, and compute h = a*b - c there.
	logN := bits.TrailingZeros(uint(n))
	omega := snarkjsRootOfUnity(logN)
	shift := snarkjsRootOfUnity(logN + 1)
	var wg sync.WaitGroup
	for _, p := range [][]fr.Element{a, b, c} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			toCoset(p, omega, shift)
		}()
	}
	wg.Wait()
	h := a
	for i := range h {
		h[i].Mul(&a[i], &b[i]).Sub(&h[i], &c[i])
	}

	cfg := ecc.MultiExpConfig{NbTasks: runtime.NumCPU()}
	var piA, piB1, piC, piH bls12381.G1Jac
	var piB bls12381.G2Jac
	if _, err := piA.MultiExp(zkey.A, w, cfg); err != nil {
		return nil, nil, err
	}
	if _, err := piB1.MultiExp(zkey.B1, w, cfg); err != nil {
		return nil, nil, err
	}
	if _, err := piB.MultiExp(zkey.B2, w, cfg); err != nil {
		return nil, nil, err
	}
	if _, err := piC.MultiExp(zkey.C, w[zkey.NPublic+1:], cfg); err != nil {
		return nil, nil, err
	}
	if _, err := piH.MultiExp(zkey.H, h, cfg); err != nil {
		return nil, nil, err
	}

	// Blinding: fresh r, s per proof give zero knowledge.
	var r, s fr.Element
	if _, err := r.SetRandom(); err != nil {
		return nil, nil, err
	}
	if _, err := s.SetRandom(); err != nil {
		return nil, nil, err
	}
	rBig, sBig, rsBig := new(big.Int), new(big.Int), new(big.Int)
	r.BigInt(rBig)
	s.BigInt(sBig)
	var rs fr.Element
	rs.Mul(&r, &s).BigInt(rsBig)

	var alpha1, beta1, delta1, tmp1 bls12381.G1Jac
	alpha1.FromAffine(&zkey.Alpha1)
	beta1.FromAffine(&zkey.Beta1)
	delta1.FromAffine(&zkey.Delta1)
	var beta2, delta2, tmp2 bls12381.G2Jac
	beta2.FromAffine(&zkey.Beta2)
	delta2.FromAffine(&zkey.Delta2)

	// A = alpha + sum(A_i w_i) + r*delta
	piA.AddAssign(&alpha1).AddAssign(tmp1.ScalarMultiplication(&delta1, rBig))
	// B = beta + sum(B_i w_i) + s*delta, in G2 and in G1
	piB.AddAssign(&beta2).AddAssign(tmp2.ScalarMultiplication(&delta2, sBig))
	piB1.AddAssign(&beta1).AddAssign(tmp1.ScalarMultiplication(&delta1, sBig))
	// C = sum(C_i w_i) + H + s*A + r*B1 - r*s*delta
	piC.AddAssign(&piH)
	piC.AddAssign(tmp1.ScalarMultiplication(&piA, sBig))
	piC.AddAssign(tmp1.ScalarMultiplication(&piB1, rBig))
	piC.SubAssign(tmp1.ScalarMultiplication(&delta1, rsBig))

	var aAff, cAff bls12381.G1Affine
	var bAff bls12381.G2Affine
	aAff.FromJacobian(&piA)
	bAff.FromJacobian(&piB)
	cAff.FromJacobian(&piC)

	proof := &Proof{
		PiA: []string{aAff.X.String(), aAff.Y.String(), "1"},
		PiB: [][]string{
			{bAff.X.A0.String(), bAff.X.A1.String()},
			{bAff.Y.A0.String(), bAff.Y.A1.String()},
			{"1", "0"},
		},
		PiC:      []string{cAff.X.String(), cAff.Y.String(), "1"},
		Protocol: "groth16",
		Curve:    "bls12381",
	}
	public := make([]string, zkey.NPublic)
	for i := range public {
		public[i] = w[i+1].String()
	}
	return proof, public, nil
}

// snarkjsRootOfUnity returns the primitive 2^k-th root of unity that ffjavascript
// uses: nqr^((r-1)/2^s) for the smallest quadratic non-residue nqr, squared down
// from the 2-adicity s. The zkey's H query is only valid for this choice of roots.
func snarkjsRootOfUnity(k int) fr.Element {
	rMinus1 := new(big.Int).Sub(fr.Modulus(), big.NewInt(1))
	half := new(big.Int).Rsh(rMinus1, 1)
	var nqr, one, probe fr.Element
	one.SetOne()
	nqr.SetUint64(2)
	for probe.Exp(nqr, half); probe.Equal(&one); probe.Exp(nqr, half) {
		nqr.Add(&nqr, &one)
	}
	s := int(rMinus1.TrailingZeroBits())
	var root fr.Element
	root.Exp(nqr, new(big.Int).Rsh(rMinus1, uint(s)))
	for i := s; i > k; i-- {
		root.Square(&root)
	}
	return root
}

// toCoset takes evaluations over the domain generated by omega and returns, in
// place, the evaluations of the same polynomial over shift * domain.
func toCoset(p []fr.Element, omega, shift fr.Element) {
	n := len(p)
	var omegaInv, nInv, scale fr.Element
	omegaInv.Inverse(&omega)
	fft(p, omegaInv)
	nInv.SetUint64(uint64(n))
	nInv.Inverse(&nInv)
	scale = nInv
	for i := range p {
		p[i].Mul(&p[i], &scale)
		scale.Mul(&scale, &shift)
	}
	fft(p, omega)
}

// fft is an in-place iterative radix-2 transform with the given primitive root.
func fft(p []fr.Element, root fr.Element) {
	n := len(p)
	logN := bits.TrailingZeros(uint(n))
	for i := 0; i < n; i++ {
		j := int(bits.Reverse64(uint64(i)) >> (64 - logN))
		if logN == 0 {
			j = 0
		}
		if i < j {
			p[i], p[j] = p[j], p[i]
		}
	}
	twiddles := make([]fr.Element, n/2)
	if n > 1 {
		twiddles[0].SetOne()
		for i := 1; i < n/2; i++ {
			twiddles[i].Mul(&twiddles[i-1], &root)
		}
	}
	var u, v fr.Element
	for size := 2; size <= n; size <<= 1 {
		halfSize, step := size/2, n/size
		for start := 0; start < n; start += size {
			for k := 0; k < halfSize; k++ {
				u = p[start+k]
				v.Mul(&p[start+k+halfSize], &twiddles[k*step])
				p[start+k].Add(&u, &v)
				p[start+k+halfSize].Sub(&u, &v)
			}
		}
	}
}
