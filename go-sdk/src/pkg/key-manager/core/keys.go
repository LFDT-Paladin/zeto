package core

import (
	"math/big"

	"github.com/LFDT-Paladin/zeto/go-sdk/pkg/crypto"
)

// encapsulates different forms of keys derived from the same
// private key
type KeyEntry struct {
	PrivateKey       *crypto.PrivateKey
	PublicKey        *crypto.PublicKey
	PrivateKeyForZkp *big.Int
}
