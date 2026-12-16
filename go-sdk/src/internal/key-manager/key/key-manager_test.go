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

package key

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewPrivateKeyFromBytes(t *testing.T) {
	keyBytes := [32]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20}
	keyEntry := NewKeyEntryFromPrivateKeyBytes(keyBytes)
	assert.Equal(t, keyBytes[:], keyEntry.PrivateKey[:])
	// the expected values come from formatPrivKey() and genPubKey() of the JS library, in zkp/js/lib/keys.js
	assert.Equal(t, "455867356320691211509944977504407603390036387149619137164185182714736811809", keyEntry.PrivateKeyForZkp.Text(10))
	assert.Equal(t, "1151724846562297051619539512679005019661819613146918368410800527230930876224", keyEntry.PublicKey.X.Text(10))
	assert.Equal(t, "38625574957052422553826589569477523241410768015819437875439524847300686149628", keyEntry.PublicKey.Y.Text(10))
}
