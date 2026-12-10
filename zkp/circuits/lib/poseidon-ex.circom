pragma circom 2.2.2;

include "../node_modules/circomlib/circuits/poseidon_bls12381.circom";

template TestPoseidonEx() {
  signal input inputs[4];
  signal output out[4];

  out <== PoseidonEx(4, 4)(initialState <== 0, inputs <== inputs);
}