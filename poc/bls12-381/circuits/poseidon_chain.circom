pragma circom 2.2.2;

include "poseidon.circom";

// Benchmark circuit for the BLS12-381 prover spike, sized like a Zeto transfer.
// The circomlib Poseidon constants are the BN254 ones, so the hash is NOT a
// secure Poseidon instance over this field; it only provides realistic R1CS shape.
template PoseidonChain(n) {
  signal input in[4];
  signal output out;
  component h[n];
  for (var i = 0; i < n; i++) {
    h[i] = Poseidon(4);
    h[i].inputs[0] <== i == 0 ? in[0] : h[i - 1].out;
    h[i].inputs[1] <== in[1];
    h[i].inputs[2] <== in[2];
    h[i].inputs[3] <== in[3];
  }
  out <== h[n - 1].out;
}

component main { public [in] } = PoseidonChain(60);
