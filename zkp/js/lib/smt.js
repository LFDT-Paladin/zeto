// Copyright © 2025 Kaleido, Inc.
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

// A sparse Merkle tree with the structure used by the circuits
// (SMTVerifierGeneric of circomlib, with zkp/circuits/lib/primitives/smthash_poseidon.circom) and by the SmtLib contract:
//   leaf   = Poseidon(key, value, 1)
//   middle = Poseidon(left, right)
//   empty  = 0
// and the path of a key is its bits, least significant first.
//
// The API is the subset of @iden3/js-merkletree that Zeto uses. That package
// cannot be used because it hashes with Poseidon over the BN254 scalar field.

const { poseidon, R } = require("./poseidon");

class Hash {
  constructor(value = 0n) {
    this.value = BigInt(value);
    if (this.value < 0n || this.value >= R) {
      throw new Error("not an element of the scalar field");
    }
  }
  static fromBigInt(value) {
    return new Hash(value);
  }
  bigInt() {
    return this.value;
  }
  string() {
    return this.value.toString(10);
  }
  hex() {
    return this.value.toString(16).padStart(64, "0");
  }
}

const ZERO_HASH = new Hash(0n);

function str2Bytes(str) {
  return new TextEncoder().encode(str);
}

// node: { type: 'leaf', key, value } | { type: 'middle', left, right }
// keyed by the node hash. The empty node (hash 0) is never stored.
class InMemoryDB {
  constructor(prefix) {
    this.prefix = prefix;
    this.nodes = new Map();
    this.currentRoot = 0n;
  }
  get(hash) {
    return this.nodes.get(hash);
  }
  put(hash, node) {
    this.nodes.set(hash, node);
  }
  getRoot() {
    return this.currentRoot;
  }
  setRoot(root) {
    this.currentRoot = root;
  }
}

const bit = (key, i) => (key >> BigInt(i)) & 1n;

class Merkletree {
  constructor(db, writable, maxLevels) {
    this.db = db;
    this.writable = writable;
    this.maxLevels = maxLevels;
  }

  async root() {
    return new Hash(this.db.getRoot());
  }

  async add(k, v) {
    if (!this.writable) {
      throw new Error("the merkle tree is not writable");
    }
    const leaf = {
      type: "leaf",
      key: new Hash(k).value,
      value: new Hash(v).value,
    };
    this.db.setRoot(this._addLeaf(leaf, this.db.getRoot(), 0));
  }

  // changes the value of a key that is already in the tree
  async update(k, v) {
    if (!this.writable) {
      throw new Error("the merkle tree is not writable");
    }
    const key = new Hash(k).value;
    const value = new Hash(v).value;
    const replace = (hash, lvl) => {
      const node = this._get(hash);
      if (node.type === "leaf" && node.key === key) {
        return this._put({ type: "leaf", key, value });
      }
      if (node.type !== "middle" || lvl >= this.maxLevels) {
        throw new Error("key not found");
      }
      if (bit(key, lvl)) {
        return this._put({
          type: "middle",
          left: node.left,
          right: replace(node.right, lvl + 1),
        });
      }
      return this._put({
        type: "middle",
        left: replace(node.left, lvl + 1),
        right: node.right,
      });
    };
    this.db.setRoot(replace(this.db.getRoot(), 0));
  }

  _put(node) {
    const hash =
      node.type === "leaf"
        ? poseidon([node.key, node.value, 1n])
        : poseidon([node.left, node.right]);
    this.db.put(hash, node);
    return hash;
  }

  _get(hash) {
    if (hash === 0n) {
      return { type: "empty" };
    }
    const node = this.db.get(hash);
    if (!node) {
      throw new Error("key not found");
    }
    return node;
  }

  _addLeaf(leaf, hash, lvl) {
    if (lvl > this.maxLevels - 1) {
      throw new Error("reached maximum level of the merkle tree");
    }
    const node = this._get(hash);
    if (node.type === "empty") {
      return this._put(leaf);
    }
    if (node.type === "leaf") {
      if (node.key === leaf.key) {
        throw new Error("the entry index already exists in the tree");
      }
      return this._pushLeaf(leaf, node, lvl);
    }
    if (bit(leaf.key, lvl)) {
      return this._put({
        type: "middle",
        left: node.left,
        right: this._addLeaf(leaf, node.right, lvl + 1),
      });
    }
    return this._put({
      type: "middle",
      left: this._addLeaf(leaf, node.left, lvl + 1),
      right: node.right,
    });
  }

  // moves an existing leaf down until its path parts from the new leaf's
  _pushLeaf(newLeaf, oldLeaf, lvl) {
    if (lvl > this.maxLevels - 2) {
      throw new Error("reached maximum level of the merkle tree");
    }
    const newBit = bit(newLeaf.key, lvl);
    if (newBit === bit(oldLeaf.key, lvl)) {
      const next = this._pushLeaf(newLeaf, oldLeaf, lvl + 1);
      return this._put(
        newBit
          ? { type: "middle", left: 0n, right: next }
          : { type: "middle", left: next, right: 0n },
      );
    }
    const oldHash = this._put(oldLeaf);
    const newHash = this._put(newLeaf);
    return this._put(
      newBit
        ? { type: "middle", left: oldHash, right: newHash }
        : { type: "middle", left: newHash, right: oldHash },
    );
  }

  // Proof of inclusion, or of non-inclusion, of the key under the given root
  // (the current root if omitted). nodeAux is the other leaf found on the
  // key's path, if any, in a proof of non-inclusion.
  async generateProof(k, rootKey) {
    const key = new Hash(k).value;
    let next = rootKey ? rootKey.bigInt() : this.db.getRoot();
    const siblings = [];
    for (let depth = 0; depth < this.maxLevels; depth++) {
      const node = this._get(next);
      if (node.type === "empty") {
        return { proof: { existence: false, siblings }, value: 0n };
      }
      if (node.type === "leaf") {
        if (node.key === key) {
          return { proof: { existence: true, siblings }, value: node.value };
        }
        const nodeAux = {
          key: new Hash(node.key),
          value: new Hash(node.value),
        };
        return {
          proof: { existence: false, nodeAux, siblings },
          value: node.value,
        };
      }
      if (bit(key, depth)) {
        next = node.right;
        siblings.push(new Hash(node.left));
      } else {
        next = node.left;
        siblings.push(new Hash(node.right));
      }
    }
    throw new Error("key not found");
  }

  async generateSCVerifierProof(k, rootKey) {
    if (!rootKey || rootKey.bigInt() === 0n) {
      rootKey = await this.root();
    }
    const { proof, value } = await this.generateProof(k, rootKey);
    return {
      root: rootKey,
      siblings: proof.siblings,
      oldKey: proof.nodeAux ? proof.nodeAux.key : ZERO_HASH,
      oldValue: proof.nodeAux ? proof.nodeAux.value : ZERO_HASH,
      isOld0: !proof.nodeAux,
      key: new Hash(k),
      value: new Hash(value),
      fnc: proof.existence ? 0 : 1,
    };
  }

  // The proof in the shape the circuits take: siblings padded to the tree depth
  async generateCircomVerifierProof(k, rootKey) {
    const cp = await this.generateSCVerifierProof(k, rootKey);
    while (cp.siblings.length < this.maxLevels) {
      cp.siblings.push(ZERO_HASH);
    }
    return cp;
  }
}

module.exports = { Merkletree, InMemoryDB, Hash, ZERO_HASH, str2Bytes };
