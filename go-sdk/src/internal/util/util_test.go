package util

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/LFDT-Paladin/go-circom-prover/pkg/prover"
	"github.com/stretchr/testify/assert"
)

func TestEncodeToBytes_Anon(t *testing.T) {
	// A proof generated for the anon circuit. The expected bytes come from
	// encodeProof() of the JS library and the ABI coder of ethers
	proof := &prover.Proof{
		A: []string{
			"1887911887866656734602300477010439849549532298642123985936538062188820086408390784761905711148381096679233091336877",
			"2188504126840419177805437782517273481911149806009144369103744188984723947099898239514204252764250611443961338098315",
			"1",
		},
		B: [][]string{
			{
				"3431024857241990916355021673456273200164868203812941875969813905161459194063106167354896633980599488551199462448156",
				"654851450226433610176117590571112870630400630680071608475672434791477026152693122629961100452506084717753350901210",
			},
			{
				"332066355006298068209144471527676687985042480869652629295085257534364978066506024412622331452774343411557268445379",
				"2663037440147614127839595805285247664098862419873975943344222835469166937526987214399804863260048646885477706023089",
			},
			{"1", "0"},
		},
		C: []string{
			"380376740093085153692629110340757577961607541439281370925253899608784997104847112817546994280700898962071928059109",
			"2856832553481320014731196700781910081253811457994548413625805120026029540963354634509413926111181873016635013462025",
			"1",
		},
	}

	// Test encoding
	encodedBytes, err := EncodeToBytes_Anon(proof)

	// Assertions
	assert.NoError(t, err)
	assert.NotNil(t, encodedBytes)
	expected := "000000000000000000000000000000000c44194cccdde7bb008c2639d8e2890291a252c1d42af71b42b5e0e308f83b267a589a1fca5a45b7d7cbaaa774e4faad000000000000000000000000000000000e381044a74de6012cdcdc6aff824375dc85d3c44f35012f17e0509625a314627dfa5d5cf008642ec64f9dbeccc5728b00000000000000000000000000000000164ab49aefbce5038f3c4f3a6f986de6ea4945e187c6e7da3dd397391c5cd64511106a867f02e914094a22e0bb08dc1c000000000000000000000000000000000441311e1c93496db0811fdd1a08b0f94eec67874f9d1648977831f1d38d7c52143651eae9a7b35eca0589e804ce4dda000000000000000000000000000000000228508537d9e3e83ebd1be73e67a900ad096ff32cf94db683e73fcb7ec6979bfabe38f8860666a145887350f097d8c300000000000000000000000000000000114d56a5b2be6e5b4dfdd290b2caa9222af9a8a4514fc287f737ca2fdde751e0d8d5695f76202795afd3b20fc146c0b1000000000000000000000000000000000278aae36a2e92229cff0acce38d4f0558cffcfbafc142165c868517cc187549bb4d9d42a56e63483c45145f3a4234e500000000000000000000000000000000128fabd40737d6dcd0d90bec59e5bc613bf3c1af914afb6e910fb24a7023ca9f4c69f5ae89161e22771b28c5d40ff809"
	assert.Equal(t, expected, hex.EncodeToString(encodedBytes))
}

func TestEncodeToBytes_Nullifier(t *testing.T) {
	root, _ := new(big.Int).SetString("10759239749463985685121762721989308290835056358617431948062611695492264476410", 10)
	proof := &prover.Proof{
		A: []string{
			"1136022315202532464308822865590159761055416040383937673205839514507132308676147715319561786863294677027484671263305",
			"576038154726776504088808670585933865230924624096690790533568715531705272785454019746671515234420589912226040719950",
			"1",
		},
		B: [][]string{
			{
				"131486174205886321945181490866943389676463844850638546178789883090307061034857050615126511913520024007539087026699",
				"3485567306259694641327145686654004992086679202512572264053589529445099029564371500611983585445228718466957658570430",
			},
			{
				"2238623233711000963676516072095055485355887320057755955950591282343680671995508184505556971295190035111483617504467",
				"2066282535911018587077169180307817134555158442346542922102349676359674517438444154212755095146456586060582841588870",
			},
			{"1", "0"},
		},
		C: []string{
			"3763717937062334894675776373685110513440944520153243925906544103642853228708229106688761722999271131665868603467022",
			"1436197991117840266775326603032680163852296517997517700715537698619587925366907141146847006352926599124374328315769",
			"1",
		},
	}

	// Test encoding
	encodedBytes, err := EncodeToBytes_Nullifier(root, proof)
	assert.NoError(t, err)
	assert.NotNil(t, encodedBytes)
	expected := "17c9838e8de82e8e786853505d7e0fc9604cf2c10857c3775880e2e0d8d9befa00000000000000000000000000000000076181bd530db4a286d4fa9e708ab25c2714c5497135b969ec7b9a75d6fad150671366981ad4447014406c593b39c2490000000000000000000000000000000003be1abba03ed601b1074dae143434c568d3d2007cfc033f41e8ef1f155e3f6eb16e61324485a5ffa5540492e3212a4e0000000000000000000000000000000000dab248f112f46b16d74872ab49211ca304605379ef87b33bd0f1cf9d546a4de2604e0f2e7706e87082d5e811f6aa0b0000000000000000000000000000000016a56c8f9bb977ac6a1565cb2a2ec0476c3ba241c8f71cacace2d58890b27dc6b2ea10a99153f00ec5286f8bc4483ebe000000000000000000000000000000000e8b6cc858ce2c1de1db5723b2d250abb2f718f191df090a0db75c2aeab0071b4aefb0450444d58f4ef39930e626ecd3000000000000000000000000000000000d6cc6ce3bed9e18323e4497b8f2264869a87643910e3dfdc7a7db95407cb33ec2b946d1d89889b7c0fe4269d1819c860000000000000000000000000000000018740ffb85f8660c090dd901a6c35a8353b5a885b6248f5326eef3af44fe2c4c461e7989debf77551fc542fc9e63250e000000000000000000000000000000000954c7563babe6b1248afe9f532a305d53334432bd53600e9e4fdc8092af52a9d56eef233dce905260cf2a3b29d60f79"
	assert.Equal(t, expected, hex.EncodeToString(encodedBytes))
}

func TestEncodeToBytes_Anon_NilProof(t *testing.T) {
	encodedBytes, err := EncodeToBytes_Anon(nil)
	assert.Error(t, err)
	assert.Nil(t, encodedBytes)
	assert.Contains(t, err.Error(), "proof cannot be nil")
}

func TestEncodeToBytes_Nullifier_NilProof(t *testing.T) {
	root, _ := new(big.Int).SetString("10759239749463985685121762721989308290835056358617431948062611695492264476410", 10)
	encodedBytes, err := EncodeToBytes_Nullifier(root, nil)
	assert.Error(t, err)
	assert.Nil(t, encodedBytes)
	assert.Contains(t, err.Error(), "proof cannot be nil")
}

func TestEncodeToBytes_Anon_InvalidProofData(t *testing.T) {
	// Test with proof that has wrong array lengths
	proof := &prover.Proof{
		A: []string{"123"}, // Should have 2 elements
		B: [][]string{
			{"456", "789"},
			{"101", "112"},
		},
		C: []string{"131", "415"}, // Should have 2 elements
	}

	// This should panic due to array bounds error
	assert.Panics(t, func() {
		_, _ = EncodeToBytes_Anon(proof)
	}, "Expected panic due to array bounds error")
}

func TestEncodeToBytes_Anon_EmptyProofData(t *testing.T) {
	// Test with proof that has empty arrays
	proof := &prover.Proof{
		A: []string{},
		B: [][]string{},
		C: []string{},
	}

	// This should panic due to array bounds error
	assert.Panics(t, func() {
		_, _ = EncodeToBytes_Anon(proof)
	}, "Expected panic due to array bounds error with empty arrays")
}

func TestEncodeToBytes_Anon_MalformedProofData(t *testing.T) {
	// Test with proof that has malformed B array structure
	proof := &prover.Proof{
		A: []string{"123", "456"},
		B: [][]string{
			{"789"}, // Should have 2 elements
			{"101", "112"},
		},
		C: []string{"131", "415"},
	}

	// This should panic due to array bounds error
	assert.Panics(t, func() {
		_, _ = EncodeToBytes_Anon(proof)
	}, "Expected panic due to array bounds error with malformed B array")
}

func TestEncodeToBytes_Anon_InvalidStringValues(t *testing.T) {
	// Test with proof that has invalid string values (non-numeric)
	proof := &prover.Proof{
		A: []string{"invalid", "456"},
		B: [][]string{
			{"789", "101"},
			{"112", "131"},
		},
		C: []string{"415", "161"},
	}

	_, err := EncodeToBytes_Anon(proof)
	assert.EqualError(t, err, `invalid coordinate in the proof: "invalid"`)
}

func TestEncodeToBytes_Anon_EmptyStringValues(t *testing.T) {
	// Test with proof that has empty string values
	proof := &prover.Proof{
		A: []string{"", "456"},
		B: [][]string{
			{"789", "101"},
			{"112", "131"},
		},
		C: []string{"415", "161"},
	}

	_, err := EncodeToBytes_Anon(proof)
	assert.EqualError(t, err, `invalid coordinate in the proof: ""`)
}

// Edge case tests

func TestConvertProof_NilProof(t *testing.T) {
	proofStruct, err := convertProof(nil)
	assert.Error(t, err)
	assert.Nil(t, proofStruct)
	assert.Contains(t, err.Error(), "proof cannot be nil")
}

func TestConvertProof_ValidProof(t *testing.T) {
	proof := &prover.Proof{
		A: []string{"123", "456"},
		B: [][]string{
			{"789", "101"},
			{"112", "131"},
		},
		C: []string{"415", "161"},
	}

	proofStruct, err := convertProof(proof)
	assert.NoError(t, err)
	assert.NotNil(t, proofStruct)
	// every coordinate takes two words, the high one first
	assert.Equal(t, [4]string{"0x0", "0x7b", "0x0", "0x1c8"}, proofStruct.PA)
	assert.Equal(t, [8]string{"0x0", "0x315", "0x0", "0x65", "0x0", "0x70", "0x0", "0x83"}, proofStruct.PB)
	assert.Equal(t, [4]string{"0x0", "0x19f", "0x0", "0xa1"}, proofStruct.PC)
}

func TestConvertProof_ZeroValues(t *testing.T) {
	proof := &prover.Proof{
		A: []string{"0", "0"},
		B: [][]string{
			{"0", "0"},
			{"0", "0"},
		},
		C: []string{"0", "0"},
	}

	proofStruct, err := convertProof(proof)
	assert.NoError(t, err)
	assert.NotNil(t, proofStruct)
	// Should handle zero values correctly
	assert.Equal(t, "0x0", proofStruct.PA[0])
	assert.Equal(t, "0x0", proofStruct.PA[1])
}

func TestConvertProof_CoordinatesLargerThanAWord(t *testing.T) {
	// the proof of TestEncodeToBytes_Anon. The expected values come from encodeProof() of the JS library
	proof := &prover.Proof{
		A: []string{
			"1887911887866656734602300477010439849549532298642123985936538062188820086408390784761905711148381096679233091336877",
			"2188504126840419177805437782517273481911149806009144369103744188984723947099898239514204252764250611443961338098315",
			"1",
		},
		B: [][]string{
			{
				"3431024857241990916355021673456273200164868203812941875969813905161459194063106167354896633980599488551199462448156",
				"654851450226433610176117590571112870630400630680071608475672434791477026152693122629961100452506084717753350901210",
			},
			{
				"332066355006298068209144471527676687985042480869652629295085257534364978066506024412622331452774343411557268445379",
				"2663037440147614127839595805285247664098862419873975943344222835469166937526987214399804863260048646885477706023089",
			},
			{"1", "0"},
		},
		C: []string{
			"380376740093085153692629110340757577961607541439281370925253899608784997104847112817546994280700898962071928059109",
			"2856832553481320014731196700781910081253811457994548413625805120026029540963354634509413926111181873016635013462025",
			"1",
		},
	}

	proofStruct, err := convertProof(proof)
	assert.NoError(t, err)
	assert.Equal(t, [4]string{
		"0xc44194cccdde7bb008c2639d8e28902",
		"0x91a252c1d42af71b42b5e0e308f83b267a589a1fca5a45b7d7cbaaa774e4faad",
		"0xe381044a74de6012cdcdc6aff824375",
		"0xdc85d3c44f35012f17e0509625a314627dfa5d5cf008642ec64f9dbeccc5728b",
	}, proofStruct.PA)
	assert.Equal(t, [8]string{
		"0x164ab49aefbce5038f3c4f3a6f986de6",
		"0xea4945e187c6e7da3dd397391c5cd64511106a867f02e914094a22e0bb08dc1c",
		"0x441311e1c93496db0811fdd1a08b0f9",
		"0x4eec67874f9d1648977831f1d38d7c52143651eae9a7b35eca0589e804ce4dda",
		"0x228508537d9e3e83ebd1be73e67a900",
		"0xad096ff32cf94db683e73fcb7ec6979bfabe38f8860666a145887350f097d8c3",
		"0x114d56a5b2be6e5b4dfdd290b2caa922",
		"0x2af9a8a4514fc287f737ca2fdde751e0d8d5695f76202795afd3b20fc146c0b1",
	}, proofStruct.PB)
	assert.Equal(t, [4]string{
		"0x278aae36a2e92229cff0acce38d4f05",
		"0x58cffcfbafc142165c868517cc187549bb4d9d42a56e63483c45145f3a4234e5",
		"0x128fabd40737d6dcd0d90bec59e5bc61",
		"0x3bf3c1af914afb6e910fb24a7023ca9f4c69f5ae89161e22771b28c5d40ff809",
	}, proofStruct.PC)
}

func TestConvertProof_CoordinateOutOfRange(t *testing.T) {
	// the modulus of the base field of the curve is not a valid coordinate, the number below is
	modulus := "4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787"
	proof := &prover.Proof{
		A: []string{"4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559786", "456"},
		B: [][]string{
			{"789", "101"},
			{"112", "131"},
		},
		C: []string{"415", "161"},
	}
	proofStruct, err := convertProof(proof)
	assert.NoError(t, err)
	assert.Equal(t, "0x1a0111ea397fe69a4b1ba7b6434bacd7", proofStruct.PA[0])
	assert.Equal(t, "0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaa", proofStruct.PA[1])

	proof.A[0] = modulus
	_, err = convertProof(proof)
	assert.EqualError(t, err, "invalid coordinate in the proof: \""+modulus+"\"")

	proof.A[0] = "-1"
	_, err = convertProof(proof)
	assert.EqualError(t, err, `invalid coordinate in the proof: "-1"`)
}
