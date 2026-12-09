pragma circom 2.2.2;

// Trivial circuit for the BLS12-381 prover spike: c = a * b, with b public.
template Multiplier() {
  signal input a;
  signal input b;
  signal output c;
  c <== a * b;
}

component main { public [b] } = Multiplier();
