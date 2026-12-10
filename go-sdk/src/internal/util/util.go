package util

import (
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/LFDT-Paladin/go-circom-prover/pkg/prover"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/hyperledger-firefly/signer/pkg/abi"
)

// EncodedProof is a proof in the layout of the Proof struct of the Zeto
// contracts, which is the encoding of the EIP-2537 precompiles: every
// coordinate of a point is a base field element that takes two 32-byte words,
// the most significant first. pA and pC are (x, y), pB is (x.c0, x.c1, y.c0, y.c1).
type EncodedProof struct {
	PA [4]string `json:"pA"`
	PB [8]string `json:"pB"`
	PC [4]string `json:"pC"`
}

// EncodeProofToBytes encodes the ZKProof to bytes for contract interaction
func EncodeToBytes_Anon(proof *prover.Proof) ([]byte, error) {
	proofStruct, err := convertProof(proof)
	if err != nil {
		return nil, err
	}
	jsonObj := map[string]interface{}{
		"proof": proofStruct,
	}
	proofJSONBytes, _ := json.Marshal(jsonObj)

	// Create the ABI type with explicit components using shared function
	proofType := createProofType()

	// Use abi.Arguments to pack the data
	arguments := abi.ParameterArray{proofType}
	proofBytes, err := arguments.EncodeABIDataJSON(proofJSONBytes)
	if err != nil {
		return nil, err
	}

	return proofBytes, nil
}

func EncodeToBytes_Nullifier(root *big.Int, proof *prover.Proof) ([]byte, error) {
	proofStruct, err := convertProof(proof)
	if err != nil {
		return nil, err
	}
	jsonObj := map[string]interface{}{
		"root":  "0x" + root.Text(16),
		"proof": proofStruct,
	}
	proofJSONBytes, _ := json.Marshal(jsonObj)

	// Create ABI types for each parameter using shared functions
	rootType := createUint256Type("root")
	proofType := createProofType()

	// Pack the data using ABI encoding (matching TypeScript parameter order)
	arguments := abi.ParameterArray{rootType, proofType}

	proofBytes, err := arguments.EncodeABIDataJSON(proofJSONBytes)
	if err != nil {
		return nil, err
	}

	return proofBytes, nil
}

func EncodeToBytes_Qurrency(root *big.Int, encryptionNonce *big.Int, encryptedValues []*big.Int, encapsulatedSharedSecret [25]*big.Int, proof *prover.Proof) ([]byte, error) {
	proofStruct, err := convertProof(proof)
	if err != nil {
		return nil, err
	}
	jsonObj := map[string]interface{}{
		"root":            "0x" + root.Text(16),
		"encryptionNonce": "0x" + encryptionNonce.Text(16),
		"encryptedValues": func() []string {
			values := make([]string, len(encryptedValues))
			for i, v := range encryptedValues {
				values[i] = "0x" + v.Text(16)
			}
			return values
		}(),
		"encapsulatedSharedSecret": func() []string {
			values := make([]string, len(encapsulatedSharedSecret))
			for i, v := range encapsulatedSharedSecret {
				values[i] = "0x" + v.Text(16)
			}
			return values
		}(),
		"proof": proofStruct,
	}
	proofJSONBytes, _ := json.Marshal(jsonObj)

	// Create ABI types for each parameter using shared functions
	rootType := createUint256Type("root")
	encryptionNonceType := createUint256Type("encryptionNonce")
	encryptedValuesType := createUint256ArrayType("encryptedValues")
	encapsulatedSharedSecretType := createUint256Array25Type("encapsulatedSharedSecret")
	proofType := createProofType()

	// Pack the data using ABI encoding (matching TypeScript parameter order)
	arguments := abi.ParameterArray{
		rootType,
		encryptionNonceType,
		encryptedValuesType,
		encapsulatedSharedSecretType,
		proofType,
	}

	proofBytes, err := arguments.EncodeABIDataJSON(proofJSONBytes)
	if err != nil {
		return nil, err
	}

	return proofBytes, nil
}

func convertProof(proof *prover.Proof) (*EncodedProof, error) {
	if proof == nil {
		return nil, fmt.Errorf("proof cannot be nil")
	}

	// the proof has the points in projective coordinates, with z = 1:
	// A and C are [x, y, 1], B is [[x.c0, x.c1], [y.c0, y.c1], [1, 0]]
	coordinates := []string{
		proof.A[0], proof.A[1],
		proof.B[0][0], proof.B[0][1], proof.B[1][0], proof.B[1][1],
		proof.C[0], proof.C[1],
	}
	words := make([]string, 0, 2*len(coordinates))
	for _, coordinate := range coordinates {
		high, low, err := fieldElementWords(coordinate)
		if err != nil {
			return nil, err
		}
		words = append(words, high, low)
	}

	proofStruct := EncodedProof{}
	copy(proofStruct.PA[:], words[:4])
	copy(proofStruct.PB[:], words[4:12])
	copy(proofStruct.PC[:], words[12:])
	return &proofStruct, nil
}

var twoPow256 = new(big.Int).Lsh(big.NewInt(1), 256)

// fieldElementWords splits a base field element, given as a decimal string,
// into the two 32-byte words of its 64-byte big-endian encoding.
func fieldElementWords(value string) (high, low string, err error) {
	v, ok := new(big.Int).SetString(value, 10)
	if !ok || v.Sign() < 0 || v.Cmp(fp.Modulus()) >= 0 {
		return "", "", fmt.Errorf("invalid coordinate in the proof: %q", value)
	}
	h, l := new(big.Int).DivMod(v, twoPow256, new(big.Int))
	return "0x" + h.Text(16), "0x" + l.Text(16), nil
}

func createProofType() *abi.Parameter {
	t := &abi.Parameter{
		Type: "tuple",
		Name: "proof",
		Components: abi.ParameterArray{
			{Name: "pA", Type: "uint256[4]"},
			{Name: "pB", Type: "uint256[8]"},
			{Name: "pC", Type: "uint256[4]"},
		},
	}
	return t
}

// createUint256Type creates the common uint256 ABI type
func createUint256Type(name string) *abi.Parameter {
	t := &abi.Parameter{
		Type: "uint256",
		Name: name,
	}
	return t
}

// createUint256ArrayType creates the common uint256[] ABI type
func createUint256ArrayType(name string) *abi.Parameter {
	t := &abi.Parameter{
		Type: "uint256[]",
		Name: name,
	}
	return t
}

// createUint256Array2Type creates the common uint256[2] ABI type
func createUint256Array25Type(name string) *abi.Parameter {
	t := &abi.Parameter{
		Type: "uint256[25]",
		Name: name,
	}
	return t
}
