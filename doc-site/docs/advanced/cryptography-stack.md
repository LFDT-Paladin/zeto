# Cryptography stack

Zeto proves transaction validity with Groth16 proofs over the **BLS12-381** pairing curve. This page describes the pieces of that stack, what they require from the target chain and from a deployment, and what they cost.

Earlier releases used the BN254 (alt_bn128) pairing curve. BN254 offers roughly 100 bits of security against classical attacks, below the 128-bit level, and BLS12-381 restores that margin. Neither curve resists a quantum computer: the move to BLS12-381 is a classical security upgrade, not a post-quantum one.

!!! warning "Not compatible with earlier releases"

    Keys, commitments, nullifiers, proofs and deployed contracts from the BN254 releases do not carry over. Everything described here is a new deployment.

## Components

| Component               | What is used                                                                                          |
| ----------------------- | ----------------------------------------------------------------------------------------------------- |
| Proof system            | Groth16, circuits written in circom and compiled with `--prime bls12381`                              |
| Pairing curve           | BLS12-381                                                                                             |
| Circuit field           | The scalar field of BLS12-381 (255 bits)                                                              |
| Account keys            | Jubjub, the twisted Edwards curve defined over that field                                             |
| Hash                    | Poseidon over that field: x^5 S-box, 8 full rounds, 56 partial rounds for up to 4 inputs and 57 for 5 |
| Sparse Merkle tree      | The iden3 tree structure, with the Poseidon above as its hash                                         |
| Post-quantum encryption | ML-KEM, in `Zeto_AnonNullifierQurrency` only, which is hosted in the [zeto-qurrency](https://github.com/LFDT-Paladin/zeto-qurrency) repository |
| On-chain proof verifier | Generated Solidity that calls the [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537) precompiles     |

The same primitives are implemented four times and held to the same test vectors (`zkp/js/test/data/primitives.json`):

- circuits: Poseidon, Jubjub and the sparse Merkle tree verifier in the `kaleido-io/circomlib` fork (`poseidon_bls12381.circom`, `jubjub.circom`, `smt/smtverifiergeneric.circom`)
- JavaScript: Poseidon and Jubjub in the `kaleido-io/circomlibjs` fork (`poseidonBls12381`, `jubjub`); the sparse Merkle tree in the `kaleido-io/js-merkletree` fork, which takes the hash function as a parameter and is given that Poseidon by `zeto-js`; key handling in `zkp/js/lib/keys.js`
- Go: Poseidon in the `LFDT-Paladin/smt` module (`pkg/crypto/bls12381`), which `go-sdk/src/pkg/crypto` wraps; keys in `go-sdk/src/pkg/crypto`; the prover in the `LFDT-Paladin/go-circom-prover` module, which `go-sdk/src/pkg/prover` wraps
- Solidity: Poseidon in the `kaleido-io/contracts` fork of `@iden3/contracts` (`contracts/lib/hash/PoseidonBLS12381*.sol`); the verifiers in `solidity/contracts/verifiers`

The Poseidon constants are generated with the Grain LFSR procedure of the Poseidon paper, and reproduce the paper's reference test vector. The generator is in the `kaleido-io/circomlib` fork (`scripts/poseidon_bls12381`), whose tests check both; each of the other implementations keeps a copy of the same constants.

## Requirements on the target chain

The verifier contracts call the EIP-2537 precompiles `G1MSM` (`0x0c`) and `PAIRING_CHECK` (`0x0f`). The chain must support them: on Ethereum that is the Prague/Pectra hardfork or later. There is no fallback for chains without the precompiles.

## Proofs on chain

A proof is passed to the contracts as

```solidity
struct Proof {
    uint256[4] pA;
    uint256[8] pB;
    uint256[4] pC;
}
```

in the encoding of the precompiles: every base field element of BLS12-381 is 64 bytes, big-endian, with the top 16 bytes zero, which takes two words. `pA` and `pC` are G1 points `(x, y)`, and `pB` is a G2 point `(x.c0, x.c1, y.c0, y.c1)`. `encodeProof` in `zeto-js` and the `EncodeToBytes_*` helpers in the Go SDK produce this from a snarkjs proof.

The verifier contracts are generated from the verification keys by `zkp/circuits/scripts/gen-verifier.js`, since snarkjs only has a Solidity template for BN254.

## Account keys

A private key is a scalar below the order of the prime subgroup of Jubjub (a 252-bit number), and the circuits enforce this range. The check matters for the tokens that use nullifiers: a nullifier hashes the private key itself, so if a key and that key plus the subgroup order were both accepted, the same commitment could produce more than one nullifier.

`formatPrivKey` in `zeto-js` and `PrivateKey.Scalar()` in the Go SDK map 32 random bytes to a valid scalar.

## Trusted setup

Groth16 needs a trusted setup, which starts from a powers-of-tau file. There is no public ceremony result for BLS12-381 in the snarkjs format.

- **For testing**, `npm run gen` in `zkp/circuits` generates the files with `scripts/testptau`. The secrets behind them are derived from a public seed, so **anyone can forge proofs for keys built from these files**. The verifier contracts checked into this repository are built this way and must not be deployed for real use.
- **For a deployment**, run a ceremony with snarkjs (`powersoftau new bls12381`, `contribute`, `beacon`, `prepare phase2`), then the per-circuit setup, and regenerate the verifier contracts from the resulting keys. The first phase is slow in snarkjs: preparing a 2^16 file took about 50 minutes on a laptop, and the largest circuit needs 2^19 (2^21 for the Qurrency circuits in the zeto-qurrency repository).

## Proving

- In JavaScript, snarkjs proves BLS12-381 circuits as it does BN254 ones.
- In Go, the `LFDT-Paladin/go-circom-prover` module, wrapped by `go-sdk/src/pkg/prover`, reads snarkjs proving keys and witnesses and produces proofs in the snarkjs format, using gnark-crypto. It replaces go-rapidsnark, which supports BN254 only. Witnesses are still calculated with the circuit's WASM.

The size of the circuits, in R1CS constraints, and the powers-of-tau size each needs:

| Circuit                            | Constraints (2 in / 2 out) | Size | Constraints (10 in / 10 out) | Size |
| ---------------------------------- | -------------------------- | ---- | ---------------------------- | ---- |
| `anon`                             | 3,555                      | 2^12 | 10,651                       | 2^14 |
| `anon_nullifier_transfer`          | 50,015                     | 2^16 | 242,951                      | 2^18 |
| `anon_nullifier_kyc_transfer`      | 64,852                     | 2^16 | 297,364                      | 2^19 |
| `nf_anon`                          | 2,630                      | 2^12 | -                            | -    |
| `nf_anon_nullifier_transfer`       | 25,892                     | 2^15 | -                            | -    |

The circuits of `Zeto_AnonNullifierQurrency`, in the [zeto-qurrency](https://github.com/LFDT-Paladin/zeto-qurrency) repository, are much larger: `anon_nullifier_qurrency_transfer` has 1,673,664 constraints for 2 inputs and outputs and 1,872,856 for 10, and both need a 2^21 file.

## Gas

Verifying a proof costs about 230,000 gas for a circuit with 2 public inputs, close to the cost on BN254, and grows with the number of public inputs.

For the tokens with history masking, most of the gas of a transaction is not the proof. Every new commitment is inserted in the on-chain sparse Merkle tree, which writes several storage slots per level of the path and computes one Poseidon hash per level:

| Operation                               | Gas (full call)                                                                                                        |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Poseidon, 2 inputs (`PoseidonBLS12381T3`)       | about 47,000                                                                                                           |
| Poseidon, 3 inputs (`PoseidonBLS12381T4`)       | about 61,000                                                                                                           |
| Insertion of one leaf in a 30-leaf tree | about 794,000, of which about 638,000 is storage writes (measured on the standalone tree harness, without the hashing) |

Poseidon over a 255-bit field is more expensive in the EVM than over the 254-bit BN254 field: two field elements can be added without overflowing a word, but not three, and the round constants and matrices are full-width. `PoseidonBLS12381T4` uses the sparse-matrix form of the partial rounds to reduce the number of multiplications; the generator explains the derivation.

## Known limitations

- The circuits take `circomlib` from the `bls12-381` branch of the `kaleido-io/circomlib` fork, for the Jubjub templates and a sparse Merkle tree verifier that works over the 255-bit field. The branch is not pinned to a commit, so a change to it changes the circuits.
- `zeto-js` takes `circomlibjs` from the `bls12-381` branch of the `kaleido-io/circomlibjs` fork in the same way, for the JavaScript counterparts of those primitives, and `@iden3/js-merkletree` from the `bls12-381` branch of the `kaleido-io/js-merkletree` fork for the sparse Merkle tree.
- `Zeto_AnonNullifierQurrency`, in the zeto-qurrency repository, exceeds the 24,576-byte contract size limit of EIP-170 and can only be deployed on chains that lift the limit.
- The proving keys and verifiers in the repository come from the insecure test setup described above.
