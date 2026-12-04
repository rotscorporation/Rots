# ROTS Network: Post-Quantum Sovereign Layer-1 Blockchain Free of Elliptic Curves

**Version:** 2.0 (Zero-Elliptic-Curve Architecture)  
**Author:** ROTS Corporation / Allianz  
**Language:** English  

---

## 1. Executive Summary

**ROTS Network** is a sovereign Layer-1 blockchain implemented 100% in **Rust**, engineered from the ground up to resist large-scale quantum adversaries. Unlike legacy blockchains relying on ECDSA, Ed25519, or BLS —all vulnerable to Shor's algorithm—, ROTS eliminates 100% of elliptic curves across its entire cryptographic stack: digital signatures, key encapsulation, threshold-encrypted mempool, Zero-Knowledge proofs (STARK/FRI), BFT consensus, and P2P transport.

---

## 2. Post-Quantum Cryptographic Architecture (Zero Elliptic Curves)

### 2.1 NIST Level-5 Digital Signatures
ROTS polymorphically supports three lattice-based signature schemes:
1. **ML-DSA-87 (NIST FIPS 204):** `2,592-byte` public key, `4,627-byte` signature.
2. **Falcon-1024 (NIST FIPS 206):** `1,793-byte` public key, compact `~1,280–2,048-byte` signature.
3. **Dual Hybrid Scheme:** Simultaneously requires valid ML-DSA-87 and Falcon-1024 signatures, ensuring security even if one mathematical family is compromised.

### 2.2 Addresses, Hashing & Merkle Trees
* **Canonical Hash Function:** `BLAKE3-512` (XOF) with strict domain separation (`DOMAIN_TRANSACTION`, `DOMAIN_BLOCK_HEADER`, `DOMAIN_STATE_COMMITMENT`, etc.).
* **Addresses:** 512-bit hashes (128 hex characters or Bech32m `rots1...`).
* **MerkleTree512:** Binary tree with per-level domain separation (leaves vs. internal nodes vs. promoted nodes), immune to duplicate-node attacks (CVE-2012-2459).

### 2.3 Key Encapsulation & P2P Transport
* **ML-KEM-1024 (NIST FIPS 203):** Used for both confidential stealth outputs and ephemeral session key exchange on every direct P2P TCP connection, deriving directional keys for **BLAKE3-XOF AEAD** with monotonic nonces.

---

## 3. Post-Quantum Zero-Knowledge Privacy via STARK / FRI

To remove all reliance on elliptic-curve discrete logarithms (such as Pedersen/Bulletproofs over Ristretto255), ROTS implements a pure-Rust **STARK / FRI** engine:
* **Goldilocks Prime Field:** $p = 2^{64} - 2^{32} + 1$, featuring high-speed radix-2 Number Theoretic Transforms (NTT).
* **Hiding Commitments:** `64-byte` hash commitments `BLAKE3-512(DOMAIN || value_u128 || blinding_256)`.
* **FRI Protocol:** Layer commitments in `BLAKE3-512` Merkle trees, deterministic Fiat-Shamir transcripts, and full Merkle inclusion verification on every query step.
* **Native `u128` Support:** Range proofs (`RangeProof`) cover up to 128 bits, supporting the full 100,000,000 ROTS supply with 18 decimals ($10^{26}$ Allianz).
* **Nullifiers & Accumulator Tree:** Anonymous double-spend prevention using `PqcNullifier` and an append-only commitment accumulator.

---

## 4. 2-Chain HotStuff BFT Consensus & STARK Aggregation

* **Deterministic Finality:** **2-Chain HotStuff BFT** with $N = 3f + 1$ fault tolerance and $> 2/3$ supermajority quorum.
* **Block Cadence:** 4 seconds per block (`21,600` blocks/day).
* **Synchronized View-Change:** Signed `TimeoutVote` and `TimeoutCertificate` with $> 2/3$ quorum to advance views safely under leader failures or network partitions.
* **Parallel Verification & STARK Aggregation (`StarkQcProof`):**
  * `QuorumCertificate` signatures are verified in parallel across CPU threads.
  * For large committees ($> 32$ validators), `StarkQcProof` compresses the BFT quorum into a constant-time verifiable STARK/FRI proof.

---

## 5. Anti-MEV Threshold-Encrypted Mempool (ML-KEM-1024 + Shamir $\mathbb{F}_p$)

To eliminate front-running and transaction censorship:
1. The sender encrypts the transaction with **BLAKE3-XOF AEAD** under an ephemeral key $K \in \mathbb{F}_{2^{255}-19}$.
2. $K$ is split via **Shamir Secret Sharing** over $\mathbb{F}_{2^{255}-19}$ with threshold $t$ of $N$ validators, publishing `BLAKE3-512` share commitments.
3. Each share is encapsulated under the target validator's **ML-KEM-1024** public key.
4. Once transaction ordering is finalized in a BFT block, validators reveal their shares, verified in $O(1)$ against the hash commitments, and reconstruct $K$ via Lagrange interpolation.
5. **Forced Inclusion Lists (`crLists`):** Prevent block proposers from censoring valid aged mempool transactions.

---

## 6. Deterministic Monetary Policy (2026 – 2050)

* **Immutable Hard Cap:** `100,000,000` ROTS (`10^{26}` Allianz).
* **18-Decimal Denomination Hierarchy:**
  * `1 ROTS` = `1,000,000 Sudaka` = `10^{18} Allianz`
  * `1 Sudaka` = `1,000,000 Kelly` = `10^{12} Allianz`
  * `1 Kelly` = `1,000,000 Allianz` = `10^{6} Allianz`
* **Smooth Emission Curve (290 months / 8,700 days / 187,920,000 blocks):**
  $$S(t) = 100,000,000 \cdot \sqrt{1 - \left(1 - \frac{t}{290}\right)^2}$$
* **Recycling Pool:** Slashed validator bonds from equivocation are recycled into future block rewards without ever exceeding the 100M ROTS cap.

---

## 7. P2P Networking, Tor v3 Privacy, Storage & Staking

* **Native Tor v3 Support:** Autonomous `.onion` Hidden Service provisioning via `ControlPort` and strict `tor_only = true` anti-IP-leak mode.
* **Sharded Storage & Rolling Pruning:** Hierarchical sharded `BlockStore`, atomic UTXO snapshots with incremental WAL, and automatic 31-day (`669,600` blocks) body pruning while retaining headers permanently.
* **State Sync:** New nodes synchronize verified UTXO snapshots checked against `state_root` even after historical blocks are pruned.
* **Persistent Dynamic Staking:** Epoch-based weighted committee election (`A-Res`), on-chain stake deposits, unbonding signals, and automatic maturity release after `UNBONDING_PERIOD_BLOCKS`.
* **Sovereign Wallets:** Local `Argon2id` + `BLAKE3-XOF` keystores, 33-word recovery mnemonic phrases (256-bit entropy + checksum) for deterministic restoration across ML-DSA-87, Falcon-1024, and Hybrid schemes, plus browser WebAssembly (`rots-wasm`) support.
