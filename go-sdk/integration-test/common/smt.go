package common

import (
	"context"
	"math/big"
	"testing"

	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/core"
	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/node"
	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/smt"
	utxocore "github.com/LFDT-Paladin/smt/pkg/utxo/core"
	"github.com/LFDT-Paladin/zeto/go-sdk/pkg/crypto"
	"github.com/stretchr/testify/assert"
)

const MAX_HEIGHT = 64

func BuildMerkleProofs(ctx context.Context, inputCommitments []*big.Int, db core.Storage, t *testing.T) ([][]*big.Int, []*big.Int, *big.Int) {
	mt, err := smt.NewMerkleTree(ctx, db, MAX_HEIGHT)
	assert.NoError(t, err)

	root := mt.Root().BigInt()

	proofs, _, err := mt.GenerateProofs(ctx, inputCommitments, nil)
	assert.NoError(t, err)

	smtProofs := make([][]*big.Int, len(proofs))
	enabled := make([]*big.Int, len(proofs))
	for i, proof := range proofs {
		circomProof, err := proof.ToCircomVerifierProof(inputCommitments[i], inputCommitments[i], mt.Root(), MAX_HEIGHT)
		assert.NoError(t, err)
		proofSiblings := make([]*big.Int, len(circomProof.Siblings)-1)
		for i, s := range circomProof.Siblings[0 : len(circomProof.Siblings)-1] {
			proofSiblings[i] = s.BigInt()
		}
		smtProofs[i] = proofSiblings
		enabled[i] = big.NewInt(1)
	}

	return smtProofs, enabled, root
}

func AddCommitmentToMerkleTree(ctx context.Context, mt core.SparseMerkleTree, commitment *big.Int, t *testing.T) {
	idx, _ := node.NewNodeIndexFromBigInt(commitment, NewPoseidonHasher())
	n, err := node.NewLeafNode(node.NewIndexOnly(idx), nil)
	assert.NoError(t, err)
	err = mt.AddLeaf(ctx, n)
	assert.NoError(t, err)
}

// NewPoseidonHasher returns the Poseidon hash of the Zeto circuits, for the
// sparse merkle tree to use as its hash function.
func NewPoseidonHasher() utxocore.FieldHasher {
	return crypto.NewPoseidonHasher()
}

// The leaves of the tree for the UTXOs of the Zeto tokens. The index of a leaf
// is the commitment of the UTXO, as the circuits calculate it.
func NewFungible(amount *big.Int, owner *crypto.PublicKey, salt *big.Int, hasher utxocore.Hasher) core.Indexable {
	return node.NewFungibleFromXY(amount, owner.X, owner.Y, salt, hasher)
}

func NewNonFungible(tokenId *big.Int, tokenUri string, owner *crypto.PublicKey, salt *big.Int, hasher utxocore.Hasher) core.Indexable {
	return node.NewNonFungibleFromXY(tokenId, tokenUri, owner.X, owner.Y, salt, hasher)
}
