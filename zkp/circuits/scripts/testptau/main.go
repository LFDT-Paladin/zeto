// Command ptau writes a powers-of-tau file for BLS12-381 in the snarkjs ".ptau"
// format, already "prepared for phase 2", so that `snarkjs groth16 setup` accepts it.
//
// !!! INSECURE - FOR TESTING ONLY !!!
//
// The toxic waste (tau, alpha, beta) is derived deterministically from a seed string
// that is in this source file. Anyone can recompute it and forge proofs for any
// circuit set up from a file produced by this tool. Never use the output for anything
// but tests. A real ceremony (snarkjs powersoftau new / contribute / beacon /
// prepare phase2) is the only way to get a usable file; it is just slow, which is the
// reason this tool exists.
//
// Because the scalars are known, every point in the file is a known multiple of the
// generator. That makes generation a set of fixed-base multiplications (fixedbase.go), and the
// Lagrange-basis sections are obtained by evaluating the Lagrange polynomials at tau in
// the scalar field: no FFT over the group is needed.
//
// File layout (snarkjs 0.7.5: powersoftau_new.js, powersoftau_preparephase2.js,
// powersoftau_utils.js; N = 2^power):
//
//	"ptau", u32 version=1, u32 nSections=11, then sections as {u32 id, u64 size, data}
//	 1 header      u32 n8=48, q (48 bytes LE), u32 power, u32 ceremonyPower
//	 2 tauG1       2N-1 points  tau^i * G1
//	 3 tauG2       N points     tau^i * G2
//	 4 alphaTauG1  N points     alpha * tau^i * G1
//	 5 betaTauG1   N points     beta * tau^i * G1
//	 6 betaG2      1 point      beta * G2
//	 7 contributions  u32 count (0 here, as written by `powersoftau new`)
//	12 tauG1 in Lagrange basis: for p = 0..power the 2^p points L_i(tau) * G1 over the
//	   domain of size 2^p, then one more block of 2^(power+1) points for the domain of
//	   size 2N, computed from the 2N-1 available powers with the missing top
//	   coefficient taken as zero. Total 4N-1 points.
//	13 tauG2, 14 alphaTauG1, 15 betaTauG1 in Lagrange basis: blocks p = 0..power only,
//	   2N-1 points each.
//
// Points are affine, uncompressed, each coordinate little-endian in Montgomery form
// (what ffjavascript calls "LEM"), infinity is all zeroes. That is gnark-crypto's
// in-memory representation, so limbs are written out as they are.
//
// The block for the domain of size n = 2^p starts at point offset n-1 of its section,
// which is where `groth16 setup` (zkey_new.js) reads it from.
package main

import (
	"bufio"
	"crypto/sha512"
	"encoding/binary"
	"flag"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"strconv"
	"time"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	// defaultSeed is public on purpose: see the warning at the top of this file.
	defaultSeed = "zeto insecure test-only powers of tau for bls12-381"

	// maxPower is the limit snarkjs itself puts on `powersoftau new`.
	maxPower = 28

	// chunk is the number of points computed and held in memory at a time.
	chunk = 1 << 17

	g1Size = 2 * fp.Bytes
	g2Size = 4 * fp.Bytes
)

// A segment is a run of consecutive points of a section. fill writes the scalars of
// points start .. start+len(out)-1 of the segment into out, and may be called for
// disjoint ranges concurrently.
type segment struct {
	n    int
	fill func(start int, out []fr.Element)
}

// powers returns the segment m, m*x, m*x^2, ...
func powers(n int, x, m fr.Element) segment {
	return segment{n: n, fill: func(start int, out []fr.Element) {
		var cur fr.Element
		cur.Exp(x, big.NewInt(int64(start)))
		cur.Mul(&cur, &m)
		for i := range out {
			out[i] = cur
			cur.Mul(&cur, &x)
		}
	}}
}

// rootsOfUnity returns w[0..s], w[p] being the primitive 2^p-th root of unity that
// ffjavascript uses (wasm_field1.js): w[s] = nqr^t, where r-1 = 2^s * t with t odd and
// nqr is the smallest quadratic non-residue, counting up from 2. This is not the root
// gnark-crypto uses, and the Lagrange basis has to be over snarkjs's domain.
func rootsOfUnity() []fr.Element {
	one := big.NewInt(1)
	rMinus1 := new(big.Int).Sub(fr.Modulus(), one)
	half := new(big.Int).Rsh(rMinus1, 1)

	var nqr, e fr.Element
	nqr.SetUint64(2)
	for e.Exp(nqr, half); e.IsOne(); e.Exp(nqr, half) {
		nqr.Add(&nqr, new(fr.Element).SetOne())
	}

	s := 0
	t := new(big.Int).Set(rMinus1)
	for t.Bit(0) == 0 {
		t.Rsh(t, 1)
		s++
	}
	w := make([]fr.Element, s+1)
	w[s].Exp(nqr, t)
	for i := s - 1; i >= 0; i-- {
		w[i].Square(&w[i+1])
	}
	if !w[0].IsOne() {
		panic("root of unity computation is wrong")
	}
	return w
}

// lagrange returns the segment m*L_i(tau), i = 0..n-1, over the domain {w^i} of size n:
//
//	L_i(tau) = (1/n) * sum_j tau^j * w^(-i*j) = w^i * (tau^n - 1) / (n * (tau - w^i))
//
// which is what snarkjs gets from an inverse FFT of the points tau^j * G.
//
// With dropTop, the term of the sum for j = n-1 is left out, i.e. (1/n) * tau^(n-1) * w^i
// is subtracted. That is the last block of section 12: snarkjs only has 2N-1 powers of
// tau in G1 and pads the input of the size-2N inverse FFT with the point at infinity.
func lagrange(n int, w, tau, m fr.Element, dropTop bool) segment {
	var nInv, c, d fr.Element
	nInv.SetUint64(uint64(n))
	nInv.Inverse(&nInv)
	c.Exp(tau, big.NewInt(int64(n)))
	c.Sub(&c, new(fr.Element).SetOne())
	c.Mul(&c, &nInv).Mul(&c, &m) // m * (tau^n - 1) / n
	if dropTop {
		d.Exp(tau, big.NewInt(int64(n-1)))
		d.Mul(&d, &nInv).Mul(&d, &m) // m * tau^(n-1) / n
	}
	return segment{n: n, fill: func(start int, out []fr.Element) {
		var wi fr.Element
		wi.Exp(w, big.NewInt(int64(start)))
		ws := make([]fr.Element, len(out))
		for i := range out {
			ws[i] = wi
			out[i].Sub(&tau, &wi)
			if out[i].IsZero() {
				// tau is a root of unity of the domain: cannot happen for a hashed seed.
				panic("tau is in the evaluation domain, use another seed")
			}
			wi.Mul(&wi, &w)
		}
		inv := fr.BatchInvert(out)
		for i := range out {
			out[i].Mul(&inv[i], &c)
			out[i].Sub(&out[i], &d)
			out[i].Mul(&out[i], &ws[i])
		}
	}}
}

// lagrangeBlocks returns the blocks for the domains of size 2^0 .. 2^maxP.
func lagrangeBlocks(maxP int, w []fr.Element, tau, m fr.Element) []segment {
	var segs []segment
	for p := 0; p <= maxP; p++ {
		segs = append(segs, lagrange(1<<p, w[p], tau, m, false))
	}
	return segs
}

func count(segs []segment) uint64 {
	var n uint64
	for _, s := range segs {
		n += uint64(s.n)
	}
	return n
}

func putFp(b []byte, e *fp.Element) {
	for i, limb := range e {
		binary.LittleEndian.PutUint64(b[i*8:], limb)
	}
}

type writer struct {
	w   *bufio.Writer
	err error
	g1  *fixedBaseG1
	g2  *fixedBaseG2
}

func (w *writer) write(b []byte) {
	if w.err == nil {
		_, w.err = w.w.Write(b)
	}
}

func (w *writer) u32(v uint32) { w.write(binary.LittleEndian.AppendUint32(nil, v)) }
func (w *writer) u64(v uint64) { w.write(binary.LittleEndian.AppendUint64(nil, v)) }

func (w *writer) section(id uint32, size uint64) {
	w.u32(id)
	w.u64(size)
}

// points writes a section of scalar multiples of the generator of G1 or G2.
func (w *writer) points(id uint32, name string, g2 bool, segs []segment) {
	started := time.Now()
	total := count(segs)
	size := g1Size
	if g2 {
		size = g2Size
	}
	w.section(id, total*uint64(size))

	scalars := make([]fr.Element, chunk)
	buf := make([]byte, chunk*size)
	var p1 []bls12381.G1Affine
	var p2 []bls12381.G2Affine
	if g2 {
		p2 = make([]bls12381.G2Affine, chunk)
	} else {
		p1 = make([]bls12381.G1Affine, chunk)
	}
	for _, s := range segs {
		for start := 0; start < s.n && w.err == nil; start += chunk {
			n := min(chunk, s.n-start)
			sc := scalars[:n]
			inParallel(n, func(lo, hi int) { s.fill(start+lo, sc[lo:hi]) })
			if g2 {
				w.g2.mul(sc, p2[:n])
				inParallel(n, func(lo, hi int) {
					for i := lo; i < hi; i++ {
						p, b := &p2[i], buf[i*size:]
						putFp(b, &p.X.A0)
						putFp(b[fp.Bytes:], &p.X.A1)
						putFp(b[2*fp.Bytes:], &p.Y.A0)
						putFp(b[3*fp.Bytes:], &p.Y.A1)
					}
				})
			} else {
				w.g1.mul(sc, p1[:n])
				inParallel(n, func(lo, hi int) {
					for i := lo; i < hi; i++ {
						p, b := &p1[i], buf[i*size:]
						putFp(b, &p.X)
						putFp(b[fp.Bytes:], &p.Y)
					}
				})
			}
			w.write(buf[:n*size])
		}
	}
	fmt.Printf("  section %2d %-22s %9d points  %v\n", id, name, total, time.Since(started).Round(time.Millisecond))
}

// derive maps the seed and a label to a non-zero scalar.
func derive(seed, label string) fr.Element {
	var e fr.Element
	for ctr := 0; ; ctr++ {
		h := sha512.Sum512([]byte(fmt.Sprintf("%s|%s|%d", seed, label, ctr)))
		e.SetBytes(h[:])
		if !e.IsZero() {
			return e
		}
	}
}

func generate(power int, seed, out string) error {
	tau, alpha, beta := derive(seed, "tau"), derive(seed, "alpha"), derive(seed, "beta")
	var one fr.Element
	one.SetOne()
	w := rootsOfUnity()
	if power+1 >= len(w) {
		return fmt.Errorf("power %d is too big for the scalar field", power)
	}
	n := 1 << power

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	_, _, g1Gen, g2Gen := bls12381.Generators()
	wr := &writer{w: bufio.NewWriterSize(f, 1<<22), g1: newFixedBaseG1(g1Gen), g2: newFixedBaseG2(g2Gen)}

	wr.write([]byte("ptau"))
	wr.u32(1)  // version
	wr.u32(11) // number of sections

	wr.section(1, 4+fp.Bytes+4+4)
	wr.u32(fp.Bytes)
	q := fp.Modulus().FillBytes(make([]byte, fp.Bytes))
	for i, j := 0, len(q)-1; i < j; i, j = i+1, j-1 {
		q[i], q[j] = q[j], q[i]
	}
	wr.write(q)
	wr.u32(uint32(power))
	wr.u32(uint32(power)) // ceremonyPower, as `prepare phase2` writes it

	wr.points(2, "tauG1", false, []segment{powers(2*n-1, tau, one)})
	wr.points(3, "tauG2", true, []segment{powers(n, tau, one)})
	wr.points(4, "alphaTauG1", false, []segment{powers(n, tau, alpha)})
	wr.points(5, "betaTauG1", false, []segment{powers(n, tau, beta)})
	wr.points(6, "betaG2", true, []segment{powers(1, tau, beta)})

	// No contributions, as in a file fresh from `powersoftau new`. `groth16 setup`
	// does not read this section. `powersoftau verify` rejects such a file by design.
	wr.section(7, 4)
	wr.u32(0)

	tauG1 := lagrangeBlocks(power, w, tau, one)
	tauG1 = append(tauG1, lagrange(2*n, w[power+1], tau, one, true))
	wr.points(12, "tauG1 (Lagrange)", false, tauG1)
	wr.points(13, "tauG2 (Lagrange)", true, lagrangeBlocks(power, w, tau, one))
	wr.points(14, "alphaTauG1 (Lagrange)", false, lagrangeBlocks(power, w, tau, alpha))
	wr.points(15, "betaTauG1 (Lagrange)", false, lagrangeBlocks(power, w, tau, beta))

	if wr.err == nil {
		wr.err = wr.w.Flush()
	}
	if wr.err != nil {
		return wr.err
	}
	return f.Close()
}

const warning = `WARNING: INSECURE, FOR TESTING ONLY. tau, alpha and beta are derived from a public
seed, so proofs can be forged for any circuit set up from this file. Never use it in production.`

func main() {
	seed := flag.String("seed", defaultSeed, "string that tau, alpha and beta are derived from")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: ptau [-seed string] <power> <out.ptau>\n\n"+
			"Writes a BLS12-381 powers-of-tau file of 2^power, prepared for phase 2, in the snarkjs format.\n\n%s\n\n", warning)
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 2 {
		flag.Usage()
		os.Exit(2)
	}
	power, err := strconv.Atoi(flag.Arg(0))
	if err != nil || power < 1 || power > maxPower {
		fmt.Fprintf(os.Stderr, "power must be a number from 1 to %d\n", maxPower)
		os.Exit(2)
	}

	fmt.Println(warning)
	fmt.Printf("generating BLS12-381 powers of tau, power %d, on %d cores\n", power, runtime.GOMAXPROCS(0))
	started := time.Now()
	if err := generate(power, *seed, flag.Arg(1)); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Remove(flag.Arg(1))
		os.Exit(1)
	}
	fmt.Printf("wrote %s in %v\n", flag.Arg(1), time.Since(started).Round(time.Millisecond))
	fmt.Println(warning)
}
