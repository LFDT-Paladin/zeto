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

import { configVariable, defineConfig } from "hardhat/config";
import hardhatToolboxMochaEthers from "@nomicfoundation/hardhat-toolbox-mocha-ethers";
import hardhatIgnitionEthers from "@nomicfoundation/hardhat-ignition-ethers";
import hardhatUpgrades from "@openzeppelin/hardhat-upgrades";
import hardhatContractSizer from "@solidstate/hardhat-contract-sizer";
import crypto from "crypto";
import { EIP170_EXEMPT_CONTRACTS } from "./config/eip170";

const keys = [
  process.env.ETH_PRIVATE_KEY_1 || crypto.randomBytes(32).toString("hex"),
  process.env.ETH_PRIVATE_KEY_2 || crypto.randomBytes(32).toString("hex"),
  crypto.randomBytes(32).toString("hex"),
  crypto.randomBytes(32).toString("hex"),
  crypto.randomBytes(32).toString("hex"),
];

// Add your Sepolia account private key to the configuration variables
// Beware: NEVER put real Ether into testing accounts
const SEPOLIA_PRIVATE_KEY_1 = process.env.SEPOLIA_PRIVATE_KEY_1 || crypto.randomBytes(32).toString("hex");
const SEPOLIA_PRIVATE_KEY_2 = process.env.SEPOLIA_PRIVATE_KEY_2 || crypto.randomBytes(32).toString("hex");

export default defineConfig({
  plugins: [
    hardhatToolboxMochaEthers,
    hardhatIgnitionEthers,
    hardhatUpgrades,
    hardhatContractSizer,
  ],
  solidity: {
    npmFilesToBuild: ["@iden3/contracts/contracts/lib/SmtLib.sol"],
    version: "0.8.27",
    settings: {
      optimizer: {
        enabled: true,
        runs: 25,
      },
      viaIR: true,
      evmVersion: "paris",
    },
  },
  paths: {
    sources: "contracts",
  },
  typechain: {
    outDir: "typechain-types",
  },
  test: {
    mocha: {
      rootHooks: {
        // snarkjs caches the bn128 curve with worker threads that keep the
        // process alive after the tests have finished
        async afterAll() {
          await (globalThis as any).curve_bn128?.terminate();
        },
      },
    },
  },
  contractSizer: {
    alphaSort: true,
    runOnCompile: true,
    strict: true,
    except: [...EIP170_EXEMPT_CONTRACTS],
  },
  networks: {
    default: {
      type: "edr-simulated",
      // EIP-170 runtime limit is enforced for non-exempt tokens in deployZeto().
      // Must be true here so exempt oversize implementations can deploy in tests.
      allowUnlimitedContractSize: true,
    },
    besu: {
      type: "http",
      url: "http://localhost:8545",
      accounts: keys,
      gasPrice: 0,
    },
    sepolia: {
      type: "http",
      // set your Sepolia JSON RPC URL in the environment variable SEPOLIA_JSON_RPC_URL
      url: configVariable("SEPOLIA_JSON_RPC_URL"),
      accounts: [SEPOLIA_PRIVATE_KEY_1, SEPOLIA_PRIVATE_KEY_2, ...keys],
    },
  },
});
