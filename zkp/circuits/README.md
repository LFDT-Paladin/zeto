# Circom based circuits library for Zeto

The following circuits are included:

## Circuits for fungible tokens

- `anon.circom`, `anon_batch.circom`: fungible tokens with anonymity, no encrypted secrets, no history masking
- `anon_nullifier.circom`, `anon_nullifier_batch.circom`: fungible tokens with anonymity, no encrypted secrets, with history masking using nullifiers
- `anon_nullifier_qurrency.circom`, `anon_nullifier_qurrency_batch.circom`: fungible tokens with anonymity, history masking using nullifiers, and post-quantum encryption using ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) derived from the CRYSTALS-KYBER algorithm.
- `check_hashes_value.circom`, `check_hashes_value_batch.circom`: used for verifying deposit calls in a fungible token implementation
- `check_inputs_outputs_value.circom`, `check_inputs_outputs_value_batch.circom`: used for verifying withdraw calls in a fungible token implementation

> the circuits with a `_batch` suffix in the name has the same computation logic as the circuit without the suffix. The only difference is the `_batch` circuit supports input and output array of size 10, rather than 2.

## Circuits for non-fungible tokens

- `nf_anon.circom`: non-fungible tokens with anonymity, no encrypted secrets, no history masking
- `nf_anon_nullifier.circom`: non-fungible tokens with anonymity, no encrypted secrets, with history masking using nullifiers

## Circuits for misc. usage

- `check_nullifiers`: demonstrates nullifiers are securely bound to target commitments. This can be useful for a notary to validate that a proposed list of nullifiers are legitimate for the input UTXOs, which are sent to the notary for verification but not included in the transaction payload, in order to sign off on the transaction proposal.

# Testing

## Install Dependencies

The circuits make use of the `circomlib` library. It is taken from the `bls12-381` branch of the [kaleido-io/circomlib](https://github.com/kaleido-io/circomlib/tree/bls12-381) fork, which adds the Jubjub curve templates (`JubjubPbk`) and a sparse Merkle tree verifier that is not tied to the BN254 scalar field (`SMTVerifierGeneric`). Install it with:

```console
npm i
```

## Run Circuit Tests

Tests for these circuits are provided in two programming languages:

- node.js: go to the [js](/zkp/js/) folder
- golang: go to the [golang](/zkp/golang/) folder

# Generating Runtime Artifacts

To use the circuits in a ZKP application, 3 types of artifacts are needed:

- Witness calculator: this step uses the circuit's computation logic to calculate the witness values, namely the intermediate states involved in the computation steps.
- Proving keys: a SNARK proof generator uses the witnesses and the proving keys to construct a SNARK proof. Depending on the specific proving system used by the ZKP application, a trusted setup may or may not be needed for each circuit, before the proving keys for the circuit can be generated. The default proving system used by Zeto is groth16, for its fast proof generation speed and compact SNARK proof size, which does require a per-circuit trusted setup.
- Solidity verifiers: for the SNARK proof to be verified by a smart contract, verification keys derived from the providing key are needed, along with verification logic specific to the proving system used.

Zeto provides an artifact generation program, `gen.js`, that can generate the above artifacts. Note that it does NOT perform a trusted setup, this step should be conducted as a coordinated ceremony by the deployer of the ZKP application if groth16 is used. It generates proving keys for **TESTING PURPOSES ONLY**.

```console
export CIRCUITS_ROOT="$HOME/circuits"
export PROVING_KEYS_ROOT="$HOME/proving-keys"
export PTAU_DOWNLOAD_PATH="$HOME/ptaus"
mkdir -p $PROVING_KEYS_ROOT $PTAU_DOWNLOAD_PATH $CIRCUITS_ROOT

npm i
npm run gen
```

**Run `npm run gen -- -c $circuit` to generate artifacts for a single circuit**

**Run `npm run gen -- -v` to show verbose outputs**

**Set the environment variable `GEN_CONCURRENCY` to control how many circuits to be processed in parallel within the `gen` script (defaults to 8)**

> Refer to [generation script explanation](#generation-script-explanation) for what the script does

## generation script explanation

The `CIRCUIT_FILE_NAME` and `PTAU_FILE_NAME` referenced below refer to the circuit name and their corresponding ptau in [../circuits/gen-config.json](../circuits/gen-config.json).

### Compile the circuit

You can then compile the circuits:

```console
circom circuits/CIRCUIT_FILE_NAME.circom --output ./js/lib --sym --wasm --prime bls12381
```

This generates the binary representations of the circuit, as a `.wasm` file. Only the top-level circuit, in our case `CIRCUIT_FILE_NAME.circom` needs to be compiled.

### Generate the proving key

The proving key is used by the prover code to generate the SNARK proof. This is accomplished with `snarkjs`. It supports 3 proving systems: `groth16`, `plonk` and `fflonk`. We use `groth16` as the default for its faster proof generation time and small proofs.

All circuits are compiled for the scalar field of the BLS12-381 pairing curve (`circom --prime bls12381`), and the proofs are verified on chain with the [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537) precompiles.

The setup starts from a powers-of-tau (`ptau`) file. There is no public ceremony result for BLS12-381 in the `snarkjs` format, so:

- for testing, `npm run gen` generates the files it needs with the tool in [scripts/testptau](./scripts/testptau), named `powersOfTau_bls12381_<power>.ptau`. **These are insecure by design**: the secrets are derived from a public seed, so anyone can forge proofs for keys built from them.
- for a deployment, run a ceremony with `snarkjs` (`powersoftau new bls12381`, `contribute`, `beacon`, `prepare phase2`) and use its result instead.

The different `ptau` files represent different levels of complexity with the circuits. In general, you want to use the smallest file that can accommodate the size of your circuit.

#### Generating the R1CS circuit format

The first step is compiling the `.circom` files into an R1CS format that will then be used as input to generate the proving keys.

```console
circom circuits/CIRCUIT_FILE_NAME.circom --output ~/proving-keys --r1cs --prime bls12381
```

#### Generating the proving keys for testing purposes

```console
snarkjs groth16 setup ~/proving-keys/CIRCUIT_FILE_NAME.r1cs ~/Downloads/PTAU_FILE_NAME.ptau ~/proving-keys/CIRCUIT_FILE_NAME.zkey
```

Note that the above setup command generates **UNSAFE** proving keys that should NOT be used in production. Doing the above skips the phase 2 of a groth16 set up ceremony to contribute more randomness to the proving keys, which is a required step to make the proof generation safe. Doing this is useful for testing purposes only. It also allows us to check in the verification logic in the verifier solidity libraries, which is derived from the proving key generated this way without any randomness.

#### Generating the proving keys for production usage

When using the groth16 proving system, per-circuit set up ceremony must be conducted to introduce the required randomness to make the proving keys secure. Follow the procedure described here https://github.com/iden3/snarkjs?tab=readme-ov-file#15-setup to conduct the ceremony. After obtaining the proving key, the verification key and the verifier Solidity libraries in the contracts folder must also be re-generated.

### Export the verification key

The verification key is used by verifier code (either offchain with a JS library or onchain with Solidity). This can be derived from the proving key above.

```console
snarkjs zkey export verificationkey ~/proving-keys/CIRCUIT_FILE_NAME.zkey ~/proving-keys/CIRCUIT_FILE_NAME-vkey.json
```

### Export the Solidity verifier library

You can skip this step for running tests. Solidity verifiers have already been generated from the UNSAFE test proving keys as described above.

However, if you have performed the per-circuit set up ceremonies to generate the proving keys, for instance in a production deployment, then you must re-generated the solidity verifiers.

The verifier library in Solidity are also derived from the proving key:

```console
node scripts/gen-verifier.js ~/proving-keys/CIRCUIT_FILE_NAME-vkey.json Groth16Verifier_CircuitName ../../solidity/contracts/verifiers/verifier_CIRCUIT_FILE_NAME.sol
```

The second argument is the contract name. It must match the name the token contracts reference, which is `Groth16Verifier_` followed by the circuit name in camel case: `Groth16Verifier_AnonNullifierTransfer` for `anon_nullifier_transfer`.
