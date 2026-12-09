package main

import (
	"runtime"
	"sync"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Fixed-base scalar multiplication with one precomputed table per window of the
// scalar: table[k][d-1] = d * 2^(window*k) * G for d = 1 .. 2^window-1. A multiplication
// is then one mixed addition per window and no doubling, which is several times faster
// than gnark-crypto's BatchScalarMultiplicationG1/G2 (those keep one table and still do
// all the doublings for every scalar).
const (
	window   = 12
	nWindows = (fr.Bits + window - 1) / window
)

// digit returns the k-th window of a scalar given as little-endian 64-bit limbs.
func digit(bits *[fr.Limbs]uint64, k int) int {
	off := k * window
	limb, shift := off/64, off%64
	d := bits[limb] >> shift
	if shift+window > 64 && limb+1 < fr.Limbs {
		d |= bits[limb+1] << (64 - shift)
	}
	return int(d & (1<<window - 1))
}

// inParallel runs f over [0,n) split in one range per core.
func inParallel(n int, f func(lo, hi int)) {
	parts := min(runtime.GOMAXPROCS(0), n)
	size := (n + parts - 1) / max(parts, 1)
	var wg sync.WaitGroup
	for lo := 0; lo < n; lo += size {
		hi := min(lo+size, n)
		wg.Add(1)
		go func() {
			defer wg.Done()
			f(lo, hi)
		}()
	}
	wg.Wait()
}

type fixedBaseG1 [nWindows][]bls12381.G1Affine

func newFixedBaseG1(g bls12381.G1Affine) *fixedBaseG1 {
	var t fixedBaseG1
	jac := make([]bls12381.G1Jac, 1<<window)
	for k := range t {
		jac[0].FromAffine(&g)
		for d := 1; d < len(jac); d++ {
			jac[d] = jac[d-1]
			jac[d].AddMixed(&g)
		}
		aff := bls12381.BatchJacobianToAffineG1(jac)
		t[k] = aff[:len(aff)-1]
		g = aff[len(aff)-1] // 2^window * g, the base of the next window
	}
	return &t
}

// mul sets out[i] = scalars[i] * G.
func (t *fixedBaseG1) mul(scalars []fr.Element, out []bls12381.G1Affine) {
	inParallel(len(scalars), func(lo, hi int) {
		jac := make([]bls12381.G1Jac, hi-lo)
		for i := range jac {
			bits := scalars[lo+i].Bits()
			for k := range t {
				if d := digit(&bits, k); d != 0 {
					jac[i].AddMixed(&t[k][d-1])
				}
			}
		}
		copy(out[lo:hi], bls12381.BatchJacobianToAffineG1(jac))
	})
}

type fixedBaseG2 [nWindows][]bls12381.G2Affine

func newFixedBaseG2(g bls12381.G2Affine) *fixedBaseG2 {
	var t fixedBaseG2
	jac := make([]bls12381.G2Jac, 1<<window)
	for k := range t {
		jac[0].FromAffine(&g)
		for d := 1; d < len(jac); d++ {
			jac[d] = jac[d-1]
			jac[d].AddMixed(&g)
		}
		aff := make([]bls12381.G2Affine, len(jac))
		g2ToAffine(jac, aff)
		t[k] = aff[:len(aff)-1]
		g = aff[len(aff)-1]
	}
	return &t
}

func (t *fixedBaseG2) mul(scalars []fr.Element, out []bls12381.G2Affine) {
	inParallel(len(scalars), func(lo, hi int) {
		jac := make([]bls12381.G2Jac, hi-lo)
		for i := range jac {
			bits := scalars[lo+i].Bits()
			for k := range t {
				if d := digit(&bits, k); d != 0 {
					jac[i].AddMixed(&t[k][d-1])
				}
			}
		}
		g2ToAffine(jac, out[lo:hi])
	})
}

// g2ToAffine normalizes points with a single field inversion. gnark-crypto has this
// for G1 only. Infinity becomes (0,0).
func g2ToAffine(in []bls12381.G2Jac, out []bls12381.G2Affine) {
	var acc bls12381.E2
	acc.SetOne()
	for i := range in {
		if in[i].Z.IsZero() {
			continue
		}
		out[i].X = acc // product of the Z before this one
		acc.Mul(&acc, &in[i].Z)
	}
	acc.Inverse(&acc)
	for i := len(in) - 1; i >= 0; i-- {
		if in[i].Z.IsZero() {
			out[i] = bls12381.G2Affine{}
			continue
		}
		var zInv, zInv2 bls12381.E2
		zInv.Mul(&out[i].X, &acc)
		acc.Mul(&acc, &in[i].Z)
		zInv2.Square(&zInv)
		out[i].X.Mul(&in[i].X, &zInv2)
		out[i].Y.Mul(&in[i].Y, &zInv2)
		out[i].Y.Mul(&out[i].Y, &zInv)
	}
}
