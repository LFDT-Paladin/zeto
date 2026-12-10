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
	"fmt"
	"math/big"
)

const TWO_POW_128 = "340282366920938463463374607431768211456"

func NewEncryptionNonce() *big.Int {
	// per https://drive.google.com/file/d/1EVrP3DzoGbmzkRmYnyEDcIQcXVU7GlOd/view
	// the encrpition nonce should be in the range [0, 2^128)
	max, _ := new(big.Int).SetString(TWO_POW_128, 10)
	return newRandomNumberInRange(max)
}

func BytesToBits(data []byte) []uint8 {
	bits := make([]uint8, len(data)*8)
	for i, b := range data {
		for j := 0; j < 8; j++ {
			// For little-endian bit order within each byte:
			// The j-th bit (0-7) of the current byte 'b'
			// is extracted using a bitwise AND with a left-shifted 1.
			// The result is true if the bit is set, false otherwise.
			bits[i*8+j] = (b >> j) & 1
		}
	}
	return bits
}

func BitsToBytes(bits []uint8) ([]byte, error) {
	if len(bits)%8 != 0 {
		return nil, fmt.Errorf("bits length must be a multiple of 8, got %d", len(bits))
	}
	data := make([]byte, len(bits)/8)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b |= bits[i+j] << j
		}
		data[i/8] = b
	}
	return data, nil
}

// RecoverMlkemCiphertextBytes turns the ML-KEM ciphertext, as the circuit
// outputs it, back into bytes. Each signal packs a fixed number of ciphertext
// bytes, least significant first: 31 in every signal but the last, which has
// 24. A signal whose high bytes are zero still stands for that many bytes.
func RecoverMlkemCiphertextBytes(ciphertextStrs []string) ([]byte, error) {
	var ciphertextBytes []byte
	for i, str := range ciphertextStrs {
		v, OK := new(big.Int).SetString(str, 10)
		if !OK {
			return nil, fmt.Errorf("failed to parse big.Int from string: %s", str)
		}
		size, name := 248/8, "ciphertext"
		if i == len(ciphertextStrs)-1 {
			size, name = 192/8, "last ciphertext"
		}
		if v.Sign() < 0 || len(v.Bytes()) > size {
			return nil, fmt.Errorf("expected %s to be up to %d bytes, got %d bytes", name, size, len(v.Bytes()))
		}
		vBytes := v.FillBytes(make([]byte, size))
		reverseSlice(vBytes)
		ciphertextBytes = append(ciphertextBytes, vBytes...)
	}
	return ciphertextBytes, nil
}

// the seed is a 32-byte array, which is trimmed to fit the group order
// and then used to generate a valid EC point.
// This is based on https://datatracker.ietf.org/doc/html/rfc8032#page-13,
// but the SHA-512 step is skipped.
// PublicKeyFromSeed derives a public key from a 32-byte seed, as the
// PublicKeyFromSeed circuit template does: the private key is the number made
// of bits 3 to 253 of the seed, in the little-endian bit order, which is
// always below the order of the curve's subgroup.
func PublicKeyFromSeed(seed []byte) (*PublicKey, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("the seed must be 32 bytes, but got %d", len(seed))
	}
	scalar := new(big.Int)
	for i, bit := range BytesToBits(seed)[3:254] {
		scalar.SetBit(scalar, i, uint(bit))
	}
	return PublicKeyFromScalar(scalar)
}

func reverseSlice(s []byte) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}
