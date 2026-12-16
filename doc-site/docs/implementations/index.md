# Overview of Zeto Token Implementations

Zeto is not a single privacy-preserving token implementation. It's a collection of implementations that meet a wide range of requirements in different use cases. The collection will continue to grow as new patterns are implemented.

Below is a summary and comparison table among the current list of implementations.

| Fungible Token Implementation       | Anonymity          | History Masking    | Locking            | Encryption         | KYC                | Gas Cost (estimate) |
| ----------------------------------- | ------------------ | ------------------ | ------------------ | ------------------ | ------------------ | ------------------- |
| Zeto_Anon                           | :heavy_check_mark: | -                  | :heavy_check_mark: | -                  | -                  | 359,001             |
| Zeto_AnonNullifier                  | :heavy_check_mark: | :heavy_check_mark: | :heavy_check_mark: | -                  | -                  | 2,309,995           |
| Zeto_AnonNullifierKyc               | :heavy_check_mark: | :heavy_check_mark: | :soon:             | -                  | :heavy_check_mark: | 2,226,935           |

| Non-Fungible Token Implementation | Anonymity          | History Masking    | Locking            | Encryption | KYC | Gas Cost (estimate) |
| --------------------------------- | ------------------ | ------------------ | ------------------ | ---------- | --- | ------------------- |
| Zeto_NfAnon                       | :heavy_check_mark: | -                  | :heavy_check_mark: | -          | -   | 298,681             |
| Zeto_NfAnonNullifier              | :heavy_check_mark: | :heavy_check_mark: | :heavy_check_mark: | -          | -   | 793,669             |

The [Zeto_AnonNullifierQurrency](anon_nullifier_qurrency.md) token builds on `Zeto_AnonNullifier` to add post-quantum (ML-KEM) encryption of the transaction secrets for an audit authority. It is experimental and is **hosted in a separate repository**, [zeto-qurrency](https://github.com/LFDT-Paladin/zeto-qurrency), not in the Zeto repository or its releases:

| Fungible Token Implementation (separate repository) | Anonymity          | History Masking    | Locking            | Encryption         | KYC | Gas Cost (estimate) |
| --------------------------------------------------- | ------------------ | ------------------ | ------------------ | ------------------ | --- | ------------------- |
| Zeto_AnonNullifierQurrency                          | :heavy_check_mark: | :heavy_check_mark: | :heavy_check_mark: | :heavy_check_mark: | -   | 3,564,660           |

The gas costs are for a transfer with 2 inputs and 2 outputs, as measured by the test suites. For the implementations with history masking the cost grows with the number of commitments already in the Merkle tree, so treat the figures as indicative. See [Cryptography stack](../advanced/cryptography-stack.md) for where the gas goes.

The various patterns in this project use Zero Knowledge Proofs (ZKP) to demonstrate the validity of the proposed transaction. There is no centralized party to trust as in the Notary pattern, which is not implemented in this project but [in the Paladin project](https://lf-decentralized-trust-labs.github.io/paladin/head/concepts/tokens/).

Using ZKPs as validity proofs, each participant can independently submit transactions to the smart contract directly. As long as the participant is able to produce a valid proof, the transaction will be successfully verified and allowed to go through.

This project includes multiple ZKP circuits to support various privacy levels with Zeto.
