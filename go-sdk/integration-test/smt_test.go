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

package integration_test

import (
	"math/big"
	"math/rand"
	"os"
	"testing"

	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/node"
	"github.com/LFDT-Paladin/smt/pkg/sparse-merkle-tree/smt"
	"github.com/LFDT-Paladin/zeto/go-sdk/integration-test/common"
	"github.com/LFDT-Paladin/zeto/go-sdk/pkg/crypto"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
)

type SmtTestSuite struct {
	suite.Suite
}

func (s *SmtTestSuite) TestConcurrentLeafnodesInsertion() {
	logrus.SetLevel(logrus.DebugLevel)
	x, _ := new(big.Int).SetString("1151724846562297051619539512679005019661819613146918368410800527230930876224", 10)
	y, _ := new(big.Int).SetString("38625574957052422553826589569477523241410768015819437875439524847300686149628", 10)
	alice := &crypto.PublicKey{
		X: x,
		Y: y,
	}

	values := []int{10, 20, 30, 40}
	salts := []string{
		"43c49e8ba68a9b8a6bb5c230a734d8271a83d2f63722e7651272ebeef5446e",
		"19b965f7629e4f0c4bd0b8f9c87f17580f18a32a31b4641550071ee4916bbbfc",
		"9b0b93df975547e430eabff085a77831b8fcb6b5396e6bb815fda8d14125370",
		"194ec10ec96a507c7c9b60df133d13679b874b0bd6ab89920135508f55b3f064",
	}

	// run the test 10 times
	for i := 0; i < 100; i++ {
		// shuffle the utxos for this run
		for i := range values {
			j := rand.Intn(i + 1)
			values[i], values[j] = values[j], values[i]
			salts[i], salts[j] = salts[j], salts[i]
		}

		testConcurrentInsertion(s.T(), alice, values, salts)
	}
}

func testConcurrentInsertion(t *testing.T, alice *crypto.PublicKey, values []int, salts []string) {
	dbfile, db, _, _ := common.NewSqliteStorage(t)
	defer func() {
		err := os.Remove(dbfile.Name())
		assert.NoError(t, err)
	}()

	hasher := common.NewPoseidonHasher()
	ctx := t.Context()
	mt, err := smt.NewMerkleTree(ctx, db, common.MAX_HEIGHT)
	assert.NoError(t, err)
	done := make(chan bool, len(values))

	for i, v := range values {
		go func(i, v int) {
			salt, _ := new(big.Int).SetString(salts[i], 16)
			utxo := common.NewFungible(big.NewInt(int64(v)), alice, salt, hasher)
			n, err := node.NewLeafNode(utxo, nil)
			assert.NoError(t, err)
			err = mt.AddLeaf(ctx, n)
			assert.NoError(t, err)
			done <- true
		}(i, v)
	}

	for i := 0; i < len(values); i++ {
		<-done
	}

	// the root of the tree that the JS library, the js-merkletree fork that zeto-js uses with Poseidon over BLS12-381, builds from the same UTXOs
	assert.Equal(t, "296e56635b9d5f421af2f68457c70deac9f11fbfabff801e86327aa9259fc16f", mt.Root().Hex())
	assert.Equal(t, "50548826069280010039030693036956037107693520173273843101081437067488930459177", mt.Root().BigInt().Text(10))
}

func TestSmtTestSuite(t *testing.T) {
	suite.Run(t, new(SmtTestSuite))
}
