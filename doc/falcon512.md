# WojakCoin Witness v2 Falcon-512 Post-Quantum Upgrade

This document specifies the **Witness v2 Falcon-512** post-quantum signature scheme implemented in WojakCoin Core.

## Overview

- **Algorithm:** Falcon-512 (NIST PQC Round 3 / FIPS 206 FN-DSA-512), vendored from MIT-licensed [PQClean `falcon-512/clean`](https://github.com/PQClean/PQClean) (Thomas Pornin's pure C99 reference implementation, zero external library dependencies).
- **Consensus Determinism:** Falcon-512 verification uses **100% integer arithmetic** (NTT modulo `q = 12289`), ensuring bit-identical consensus validation across Linux `x86_64`/`aarch64`, Windows `x86_64` (MinGW), and macOS `arm64`.
- **Randomness:** Key generation and signing use WojakCoin Core's CSPRNG (`GetStrongRandBytes`).
- **Key & Signature Sizes:**
  - Public key: **897 bytes** (header byte `0x09` + 896-byte mod-`q` polynomial)
  - Secret key: **1,281 bytes** (cleansed with `memory_cleanse` on destruction)
  - Signature: variable length, **42–752 bytes** (typically ~666 bytes), plus **1 trailing sighash byte** in the witness stack.

## Output Script & Bech32m Addresses

- **`scriptPubKey` (34 bytes):**
  ```
  OP_2 <32-byte SHA256(falcon512_pubkey)>
  ```
- **Address Encoding (BIP 350 Bech32m, witness version 2):**
  - Mainnet: `wj1z...`
  - Testnet: `twj1z...`
  - Regtest: `wjrt1z...`
  - Legacy BIP 173 Bech32 encoding is rejected for witness version 2.

## Witness Stack & Consensus Validation

Spending a non-P2SH Witness v2 32-byte program requires:
- Empty `scriptSig`
- Witness stack of **exactly 2 items**:
  1. `<falcon512_signature || sighash_type>` (43–753 bytes)
  2. `<897-byte falcon512_pubkey>`

When `SCRIPT_VERIFY_FALCON512` is active:
1. `pubkey.size() == 897` and `Falcon512ValidatePubKey(pubkey)` must pass.
2. `SHA256(pubkey)` must equal the 32-byte witness program.
3. `sighash_type` (final byte of stack item 0) must be one of:
   - `0x00` (`SIGHASH_DEFAULT`, equivalent to `SIGHASH_ALL`)
   - `0x01` (`SIGHASH_ALL`)
   - `0x02` (`SIGHASH_NONE`)
   - `0x03` (`SIGHASH_SINGLE`)
   - `0x81` (`SIGHASH_ALL | SIGHASH_ANYONECANPAY`)
   - `0x82` (`SIGHASH_NONE | SIGHASH_ANYONECANPAY`)
   - `0x83` (`SIGHASH_SINGLE | SIGHASH_ANYONECANPAY`)
   Any other byte is rejected (`SCRIPT_ERR_FALCON512_SIG_HASHTYPE`).
4. `Falcon512Verify(sig, sighash, pubkey)` must succeed.

### Soft-Fork Compatibility
- When `SCRIPT_VERIFY_FALCON512` is not active (e.g. mainnet prior to activation), Witness v2 outputs follow standard upgradable witness program rules: rejected by mempool standardness (`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM` and `AreInputsStandard`), while remaining soft-fork upgradable in block validation.

## Sighash Specification

`SignatureHashFalcon512` uses a BIP 341-style domain-separated tagged SHA-256 hash with tag `"WojakCoin/Falcon512Sighash"`:

```
TaggedHash("WojakCoin/Falcon512Sighash",
    epoch (0x00, 1 byte)
 || hash_type (1 byte)
 || nVersion (4 bytes LE)
 || nLockTime (4 bytes LE)
 || [if !ANYONECANPAY: sha256(prevouts) || sha256(spent_amounts) || sha256(spent_scripts) || sha256(sequences)]
 || [if output_type == ALL: sha256(outputs)]
 || spend_type (0x00, 1 byte)
 || [if ANYONECANPAY: prevout || spent_output || nSequence  else: in_pos (4 bytes LE)]
 || [if output_type == SINGLE: sha256(vout[in_pos])]
)
```

## Weight, Vsize & Sigops

- Typical 1-in 2-out Falcon-512 spend witness is ~1,565 bytes, discounted by `WITNESS_SCALE_FACTOR = 4` (~392 vbytes witness + ~41 vbytes input base ≈ **~435 vbytes per input**, worst-case ~454 vbytes used for wallet fee estimation).
- Sigop cost: **1 witness sigop** per Witness v2 Falcon-512 input (matching P2WPKH).

## Activation Schedule

| Network | `SegwitHeight` | `nFalcon512Height` | Estimated Activation (PST) | Notes |
|---|---|---|---|---|
| **Mainnet** | `288200` | `288200` | **~Thu Jan 21, 2027, ~12:55 PM PST** | Computed from tip `273,360` at post-273600 120 s/block target (+14,840 blocks ≈ 20.6 days). Activates SegWit (BIP 141/143/147) and Witness v2 Falcon-512 together. Taproot remains `NEVER_ACTIVE`. |
| **Testnet** | `0` | `5000` | **~Thu Jan 7, 2027** (~1 week from genesis at 120 s/block) | No live public WojakCoin testnet currently exists (`vSeeds`/`vFixedSeeds` empty); minimum-difficulty rules make testnet wall-clock timing approximate. |
| **Regtest** | `0` | `0` | Immediate (no real clock) | Default `0` keeps unit/functional tests working; override with `-segwitheight=<n>` and `-falcon512height=<n>`. |

### SegWit Activation on Mainnet (`288200`)
Because Witness v2 Falcon-512 requires SegWit witness serialization and coinbase witness commitments, mainnet activates **SegWit (BIP 141/143/147)** and **Falcon-512** simultaneously at height `288200`:
- **Pre-activation (`< 288200`):** `GetBlockScriptFlags` omits `SCRIPT_VERIFY_WITNESS`, `SCRIPT_VERIFY_NULLDUMMY`, and `SCRIPT_VERIFY_FALCON512`; mempool rejects witness transactions (`no-witness-yet`); `getblocktemplate` omits `!segwit` and `default_witness_commitment`; `CWallet::SanitizeOutputType` downgrades `bech32`, `p2sh-segwit`, and `falcon512` requests to legacy base58 addresses.
- **At & after `288200`:** `SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_VERIFY_FALCON512` are enforced; coinbase witness commitment (`OP_RETURN 0xaa21a9ed...`) is appended as `vout[3]` after the miner payout (`vout[0]`) and dev-fund outputs (`vout[1]` 8% LP, `vout[2]` 2% Dev Vault); `getblocktemplate` adds `"!segwit"` to `rules`, `weightlimit: 4000000`, and `default_witness_commitment` while `foundation` continues to list only `vout[1..2]`.

### Mainnet Rollout Checklist (Before Block `288200`)
1. **Mining pools (Mining-Dutch, heliospool, RT-POOL, zpool, etc.):** Upgrade to the Falcon-512 release AND ensure Stratum/coinbase builders pass `{"rules": ["segwit"]}` to `getblocktemplate` and include `default_witness_commitment` (plus the 32-byte coinbase witness nonce) whenever mining blocks with witness transactions at height `>= 288200`, while preserving `vout[1]` (LP) and `vout[2]` (Dev Vault).
2. **Exchanges (NonKYC, etc.):** Upgrade full nodes before `288200` so SegWit/Falcon-512 deposits are fully validated (un-upgraded nodes do not enforce SegWit or Falcon-512 rules).
3. **Block explorers & indexers (DedooExplorer, mempool.wojakcoin.cash, wojak-indexer):** Upgrade nodes and ensure witness serialization + Bech32m `wj1z...` address decoding are supported.
4. **Electrum servers:** Upgrade backing `wojakcoind` nodes before `288200`.

## Wallet & RPC Usage (Testnet / Regtest)

```bash
# Generate a new Falcon-512 Bech32m address
wojakcoin-cli -regtest getnewaddress "pq-vault" "falcon512"

# Inspect address details (witness_version: 2, 897-byte pubkey)
wojakcoin-cli -regtest validateaddress <wjrt1z...>
wojakcoin-cli -regtest getaddressinfo <wjrt1z...>

# Send to / spend from Falcon-512 addresses transparently
wojakcoin-cli -regtest sendtoaddress <wjrt1z...> 10.0
```

Encrypted wallets (`encryptwallet` / `walletpassphrase`) encrypt and store Falcon-512 secret keys in the wallet database under `falconckey` using AES-256-CBC (`EncryptSecret` / `DecryptSecret`), and plaintext wallets store them under `falconkey`.

### Canonical Signature Encoding
- Falcon-512 signatures must use the **canonical unpadded compressed encoding** (`header 0x39 || 40-byte nonce || compressed s2` with exact decoded length, no trailing zero padding, and zeroed unused trailing bits). Padded signatures are rejected in consensus to prevent witness (`wtxid`) malleability.

### Wallet Safety & Known Limitations
- **Pre-activation safety:** When Falcon-512 or SegWit is not yet active on the active chain (including mainnet today), `CWallet::SanitizeOutputType` automatically downgrades `"falcon512"` address/change requests to legacy base58 addresses so wallets cannot accidentally create anyone-can-spend Witness v2 outputs before activation.
- **Known limitations:**
  - **PSBT spending:** `walletprocesspsbt` does not yet sign Falcon-512 inputs (returns `complete: false`). Use standard wallet RPCs (`sendtoaddress`, `sendmany`, `signrawtransactionwithwallet`) to spend Falcon-512 UTXOs.
  - **Descriptor wallets:** Falcon-512 keys are managed by `LegacyScriptPubKeyMan` (`falconkey` / `falconckey` wallet DB records), not BIP32 descriptor wallets.
  - **Regtest testing:** `-falcon512height=<n>` (regtest-only) overrides `nFalcon512Height` for activation-boundary and reorg testing.
