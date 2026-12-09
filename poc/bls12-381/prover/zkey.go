// Copyright © 2026 Kaleido, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Section ids of the snarkjs Groth16 .zkey container.
const (
	zkeySectionHeader      = 1
	zkeySectionGrothHeader = 2
	zkeySectionCoeffs      = 4
	zkeySectionA           = 5
	zkeySectionB1          = 6
	zkeySectionB2          = 7
	zkeySectionC           = 8
	zkeySectionH           = 9

	wtnsSectionHeader = 1
	wtnsSectionData   = 2
)

// Coeff is one non-zero entry of the R1CS A or B matrix.
type Coeff struct {
	Matrix     uint32 // 0 = A, 1 = B
	Constraint uint32
	Signal     uint32
	Value      fr.Element
}

// ZKey is the proving key as laid out by snarkjs.
type ZKey struct {
	NVars, NPublic, DomainSize uint32
	Alpha1, Beta1, Delta1      bls12381.G1Affine
	Beta2, Delta2              bls12381.G2Affine
	Coeffs                     []Coeff
	A, B1, C, H                []bls12381.G1Affine
	B2                         []bls12381.G2Affine
}

// readSections splits an iden3 binary container ("zkey", "wtns") into its sections.
func readSections(data []byte, magic string) (map[uint32][]byte, error) {
	if len(data) < 12 || string(data[:4]) != magic {
		return nil, fmt.Errorf("not a %s file", magic)
	}
	n := binary.LittleEndian.Uint32(data[8:12])
	sections := make(map[uint32][]byte, n)
	pos := uint64(12)
	for i := uint32(0); i < n; i++ {
		if pos+12 > uint64(len(data)) {
			return nil, errors.New("truncated section header")
		}
		id := binary.LittleEndian.Uint32(data[pos:])
		size := binary.LittleEndian.Uint64(data[pos+4:])
		pos += 12
		if size > uint64(len(data))-pos {
			return nil, errors.New("truncated section")
		}
		sections[id] = data[pos : pos+size]
		pos += size
	}
	return sections, nil
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil || len(r.b) < n {
		r.err = errors.New("unexpected end of section")
		return make([]byte, n)
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }

func leToBig(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

// fpMont loads a base field element that snarkjs stored as little-endian bytes in
// Montgomery form, which is gnark-crypto's in-memory layout.
func (r *reader) fpMont() fp.Element {
	b := r.take(fp.Bytes)
	var e fp.Element
	for i := range e {
		e[i] = binary.LittleEndian.Uint64(b[i*8:])
	}
	return e
}

// g1 reads an affine point; snarkjs encodes infinity as (0,0), as gnark-crypto does.
func (r *reader) g1() bls12381.G1Affine {
	var p bls12381.G1Affine
	p.X = r.fpMont()
	p.Y = r.fpMont()
	return p
}

func (r *reader) g2() bls12381.G2Affine {
	var p bls12381.G2Affine
	p.X.A0 = r.fpMont()
	p.X.A1 = r.fpMont()
	p.Y.A0 = r.fpMont()
	p.Y.A1 = r.fpMont()
	return p
}

func (r *reader) g1s(n uint32) []bls12381.G1Affine {
	out := make([]bls12381.G1Affine, n)
	for i := range out {
		out[i] = r.g1()
	}
	return out
}

// ParseZKey reads a snarkjs Groth16 proving key generated for BLS12-381.
func ParseZKey(data []byte) (*ZKey, error) {
	s, err := readSections(data, "zkey")
	if err != nil {
		return nil, err
	}
	if h := s[zkeySectionHeader]; len(h) < 4 || binary.LittleEndian.Uint32(h) != 1 {
		return nil, errors.New("not a groth16 zkey")
	}

	r := &reader{b: s[zkeySectionGrothHeader]}
	if n8q := r.u32(); n8q != fp.Bytes {
		return nil, fmt.Errorf("base field is %d bytes, expected %d: not a BLS12-381 zkey", n8q, fp.Bytes)
	}
	if q := leToBig(r.take(fp.Bytes)); q.Cmp(fp.Modulus()) != 0 {
		return nil, errors.New("base field modulus is not BLS12-381")
	}
	if n8r := r.u32(); n8r != fr.Bytes {
		return nil, fmt.Errorf("scalar field is %d bytes, expected %d", n8r, fr.Bytes)
	}
	if rr := leToBig(r.take(fr.Bytes)); rr.Cmp(fr.Modulus()) != 0 {
		return nil, errors.New("scalar field modulus is not BLS12-381")
	}
	z := &ZKey{}
	z.NVars = r.u32()
	z.NPublic = r.u32()
	z.DomainSize = r.u32()
	z.Alpha1 = r.g1()
	z.Beta1 = r.g1()
	z.Beta2 = r.g2()
	r.g2() // gamma2, only needed by the verifier
	z.Delta1 = r.g1()
	z.Delta2 = r.g2()
	if r.err != nil {
		return nil, r.err
	}

	// Coefficients are written as value*R^2 (plain integer), R being the Montgomery
	// radix, so that snarkjs can multiply them by a non-Montgomery witness directly.
	rInv := new(big.Int).Lsh(big.NewInt(1), fr.Bytes*8)
	rInv.ModInverse(rInv, fr.Modulus())
	var r2Inv fr.Element
	r2Inv.SetBigInt(rInv.Mul(rInv, rInv))

	r = &reader{b: s[zkeySectionCoeffs]}
	z.Coeffs = make([]Coeff, r.u32())
	for i := range z.Coeffs {
		c := &z.Coeffs[i]
		c.Matrix = r.u32()
		c.Constraint = r.u32()
		c.Signal = r.u32()
		c.Value.SetBigInt(leToBig(r.take(fr.Bytes)))
		c.Value.Mul(&c.Value, &r2Inv)
		if c.Matrix > 1 || c.Constraint >= z.DomainSize || c.Signal >= z.NVars {
			return nil, errors.New("coefficient out of range")
		}
	}
	if r.err != nil {
		return nil, r.err
	}

	for _, sec := range []struct {
		id  uint32
		n   uint32
		dst *[]bls12381.G1Affine
	}{
		{zkeySectionA, z.NVars, &z.A},
		{zkeySectionB1, z.NVars, &z.B1},
		{zkeySectionC, z.NVars - z.NPublic - 1, &z.C},
		{zkeySectionH, z.DomainSize, &z.H},
	} {
		r = &reader{b: s[sec.id]}
		*sec.dst = r.g1s(sec.n)
		if r.err != nil {
			return nil, fmt.Errorf("section %d: %w", sec.id, r.err)
		}
	}
	r = &reader{b: s[zkeySectionB2]}
	z.B2 = make([]bls12381.G2Affine, z.NVars)
	for i := range z.B2 {
		z.B2[i] = r.g2()
	}
	return z, r.err
}

// ParseWitness reads a circom .wtns file into scalar field elements.
func ParseWitness(data []byte) ([]fr.Element, error) {
	s, err := readSections(data, "wtns")
	if err != nil {
		return nil, err
	}
	r := &reader{b: s[wtnsSectionHeader]}
	if n8 := r.u32(); n8 != fr.Bytes {
		return nil, fmt.Errorf("witness field is %d bytes, expected %d", n8, fr.Bytes)
	}
	if p := leToBig(r.take(fr.Bytes)); p.Cmp(fr.Modulus()) != 0 {
		return nil, errors.New("witness was not computed over the BLS12-381 scalar field")
	}
	n := r.u32()
	if r.err != nil {
		return nil, r.err
	}
	r = &reader{b: s[wtnsSectionData]}
	w := make([]fr.Element, n)
	for i := range w {
		w[i].SetBigInt(leToBig(r.take(fr.Bytes)))
	}
	return w, r.err
}
