package common

import (
	"context"
	"math/big"
	"testing"

	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/core"
	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/node"
	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/smt"
	"github.com/LFDT-Paladin/smt/pkg/utxo"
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

// poseidonHasher plugs the Poseidon hash of the Zeto circuits into the sparse
// merkle tree, which takes its hash function as a parameter.
type poseidonHasher struct{}

func NewPoseidonHasher() utxocore.Hasher {
	return &poseidonHasher{}
}

func (h *poseidonHasher) Hash(inputs []*big.Int) (*big.Int, error) {
	return crypto.Poseidon(inputs...)
}

func (h *poseidonHasher) CheckInRange(a *big.Int) bool {
	return crypto.IsFieldElement(a)
}

// The leaves of the tree for the UTXOs of the Zeto tokens. The index of a leaf
// is the commitment of the UTXO, as the circuits calculate it.
type fungible struct {
	amount *big.Int
	owner  *crypto.PublicKey
	salt   *big.Int
	hasher utxocore.Hasher
}

func NewFungible(amount *big.Int, owner *crypto.PublicKey, salt *big.Int, hasher utxocore.Hasher) core.Indexable {
	return &fungible{amount: amount, owner: owner, salt: salt, hasher: hasher}
}

func (f *fungible) CalculateIndex() (core.NodeIndex, error) {
	hash, err := f.hasher.Hash([]*big.Int{f.amount, f.salt, f.owner.X, f.owner.Y})
	if err != nil {
		return nil, err
	}
	return node.NewNodeIndexFromBigInt(hash, f.hasher)
}

func (f *fungible) GetHasher() utxocore.Hasher {
	return f.hasher
}

type nonFungible struct {
	tokenId  *big.Int
	tokenUri string
	owner    *crypto.PublicKey
	salt     *big.Int
	hasher   utxocore.Hasher
}

func NewNonFungible(tokenId *big.Int, tokenUri string, owner *crypto.PublicKey, salt *big.Int, hasher utxocore.Hasher) core.Indexable {
	return &nonFungible{tokenId: tokenId, tokenUri: tokenUri, owner: owner, salt: salt, hasher: hasher}
}

func (f *nonFungible) CalculateIndex() (core.NodeIndex, error) {
	tokenUriHash, err := utxo.HashTokenUri(f.tokenUri)
	if err != nil {
		return nil, err
	}
	hash, err := f.hasher.Hash([]*big.Int{f.tokenId, tokenUriHash, f.salt, f.owner.X, f.owner.Y})
	if err != nil {
		return nil, err
	}
	return node.NewNodeIndexFromBigInt(hash, f.hasher)
}

func (f *nonFungible) GetHasher() utxocore.Hasher {
	return f.hasher
}
