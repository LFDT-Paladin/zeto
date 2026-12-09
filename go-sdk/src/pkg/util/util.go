package util

import (
	"math/big"

	"github.com/LFDT-Paladin/zeto/go-sdk/internal/util"
	"github.com/LFDT-Paladin/zeto/go-sdk/pkg/prover"
)

func EncodeToBytes_Anon(proof *prover.Proof) ([]byte, error) {
	return util.EncodeToBytes_Anon(proof)
}

func EncodeToBytes_Nullifier(root *big.Int, proof *prover.Proof) ([]byte, error) {
	return util.EncodeToBytes_Nullifier(root, proof)
}

func EncodeToBytes_Qurrency(root *big.Int, encryptionNonce *big.Int, encryptedValues []*big.Int, encapsulatedSharedSecret [25]*big.Int, proof *prover.Proof) ([]byte, error) {
	return util.EncodeToBytes_Qurrency(root, encryptionNonce, encryptedValues, encapsulatedSharedSecret, proof)
}
