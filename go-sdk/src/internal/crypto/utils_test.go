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
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewSalt(t *testing.T) {
	salt := NewSalt()
	assert.NotNil(t, salt)
	max, _ := new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
	assert.Equal(t, max, FieldModulus())
	assert.GreaterOrEqual(t, salt.Sign(), 0)
	assert.Less(t, salt.Cmp(max), 0)
	assert.True(t, IsFieldElement(salt))
	assert.NotEqual(t, salt, NewSalt())
}
