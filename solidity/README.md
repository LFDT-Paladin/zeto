# Zeto Solidity contracts

Privacy-preserving token implementations for fungible and non-fungible assets, built with the Zeto ZK toolkit (Groth16 circuits, UTXO model, optional nullifiers and encryption).

## Prerequisites

- Node.js (see repo CI for supported versions).
- From this directory (`solidity/`), install dependencies:

  ```console
  npm install
  ```

  Hardhat and related tooling are pulled in via `@nomicfoundation/hardhat-toolbox`; you do not need to run `hardhat init` in this repository.

### Contract size (EIP-170)

Mainnet limits deployed bytecode to **24,576 bytes**. This repo enforces that on the Hardhat network and at compile time via `hardhat-contract-sizer`. Run `npm run size` to print sizes after compile.

### Circuits and proving keys

Hardhat tests load circuit WASM via **`zeto-js`** (`file:../zkp/js`). Before running tests:

1. Build **zkp/js** and produce **proving keys** and verification artifacts as described in [`../zkp/js/README.md`](../zkp/js/README.md) (build section).
2. Ensure **`zeto-js` unit tests pass** in `zkp/js` before relying on Solidity tests here.
3. Set environment variables so tests can find WASM and keys (same layout as CI):

   - **`CIRCUITS_ROOT`**: directory containing compiled circuit artifacts (e.g. `anon_js/`, `anon_nullifier_transfer_js/`, …).
   - **`PROVING_KEYS_ROOT`**: directory containing the proving key files referenced by the test harness.

Example:

```console
export CIRCUITS_ROOT=/path/to/zeto-artifacts
export PROVING_KEYS_ROOT=/path/to/zeto-artifacts
npm test
```

### `@iden3/contracts` (nullifier / SMT)

Tokens that use nullifiers depend on iden3’s Sparse Merkle Tree Solidity library. This workspace expects it at **`../../contracts`** relative to `solidity/` (see `package.json`: `"@iden3/contracts": "file:../../contracts"`).

Clone [kaleido-io/contracts](https://github.com/kaleido-io/contracts) (branch **`keccak256`**) next to the **zeto** repo root so the layout is:

```text
contracts/          # iden3 SMT package (branch keccak256)
  package.json
  ...
zeto/
  solidity/
  zkp/
  ...
```

Run **`npm install`** in the **`contracts`** checkout so the file dependency resolves.

## Deploying token contracts

Scripts deploy the token named by **`ZETO_NAME`** (see `scripts/tokens.json` / Ignition modules for valid names).

### Upgradeable (UUPS proxy)

Deploys the implementation plus an ERC1967 proxy and runs `initialize`. Suitable when you want upgradeability via OpenZeppelin’s UUPS pattern.

```console
export ZETO_NAME=Zeto_AnonEncNullifier
npx hardhat run scripts/deploy_upgradeable.ts
```

Background: [Transparent vs UUPS proxies](https://docs.openzeppelin.com/contracts/5.x/api/proxy#transparent-vs-uups), [Upgrades plugin](https://docs.openzeppelin.com/upgrades-plugins/proxies).

### Cloneable / factory workflow

```console
export ZETO_NAME=Zeto_AnonEncNullifier
npx hardhat run scripts/deploy_cloneable.ts
```

This deploys the **implementation only**. Leaf tokens lock the impl with `_disableInitializers()`; **`initialize` runs on proxies** created by **`ZetoTokenFactory`**. Tests use **`USE_FACTORY=true`** in `test/lib/deploy.ts` to register the impl and deploy initialized clones. Running the script **by itself** does not yield a ready-to-use initialized token unless you finish that factory flow.

Every token implementation links the external **`ZetoLockableLib`** library (deployed once per chain via Ignition). Tokens that use nullifiers also link **`NullifierStorageDeployer`**. Token deploy scripts in `scripts/tokens/` pass these in the `libraries` map alongside `SmtLib` / Poseidon where applicable.

For a single initialized deployment without the factory path, use **`deploy_upgradeable.ts`**.

Cheap repeat deployments: OpenZeppelin [minimal proxies / Clones](https://docs.openzeppelin.com/contracts/5.x/api/utils#Clones).

### Freeze-clawback token

`Zeto_AnonEncNullifierKycNonRepudiationFreezeClawback` combines KYC, non-repudiation, a compliance freeze, and clawback. Every note commitment binds the owner's public key and the clawback authority's public key. It has no batch circuits, so the factory deploys it with `deployZetoNonBatchFungibleToken`, and its implementation also links the **`KycNonRepudiationFreezeClawbackCodec`** library.

After deployment, the owner configures the token before it accepts proofs:

1. `setERC20`: the ERC-20 that backs deposits and withdrawals.
2. `setForcedTransferVerifier`: the verifier for `forcedTransfer`. It can be set only once.
3. `setArbiter`: the arbiter's Baby Jubjub public key. Every proof encrypts the transaction's note secrets to it.
4. `addClawbackAuthority`: the clawback authority's Baby Jubjub public key. Every proof also encrypts the note secrets to it, and its private key proves a `forcedTransfer`, which only the owner can submit. The key must lie in the prime-order subgroup; otherwise no transaction that creates a note can be proved. A later call rotates to a new key. New notes bind the new key, and a note bound to an earlier key stays spendable by its owner and seizable under that key's ID until the token owner retires the key with `retireClawbackAuthority`. Retirement is permanent: no key can seize a note bound to a retired key afterwards. A holder that the compliance status tree marks as frozen can spend such a note only after being unfrozen. `rotateAndRetireClawbackAuthority` adds a new key and retires the current one in a single call.
5. `register` and `setComplianceRoot`: the KYC identities and the root of the compliance status tree.

`deploy_upgradeable.ts` and `test/lib/deploy.ts` make the first two calls.

## Running tests

```console
npm install
npm test
```

`pretest` runs Prettier on `contracts`, `scripts`, `ignition`, and `test`; fix formatting or run `npm run prettier:fix` if the check fails.

Optional:

- **`USE_FACTORY=true`**: exercise the factory deployment path (cloneable impl + `ZetoTokenFactory`) in addition to the default upgradeable path when relevant tests support it.

Successful runs exercise mint/transfer/withdraw flows, nullifier trees, registry helpers, DvP samples, and gas-heavy suites depending on which circuits and keys are present.

## Further reading

- Token variants and feature matrix: [`doc-site/docs/implementations/`](../doc-site/docs/implementations/) (repository root).
- Circuit sources: [`../zkp/circuits/`](../zkp/circuits/).
