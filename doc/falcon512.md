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

## Dust Threshold & Fee Estimation

- **Dummy signature size:** `DUMMY_SIGNATURE_CREATOR` produces a worst-case **753-byte** dummy signature (`752B max sig + 1B hashtype`) paired with the 897-byte public key, ensuring coin selection and fee estimation never underpay.
- **Dust threshold (`GetDustThreshold`):** A Witness v2 Falcon-512 input witness is ~1,560 bytes (`1B stack count + 3B len + ~656B sig||hashtype + 3B len + 897B pubkey`), giving `1560 / 4 = 390` witness vbytes + 41 input base bytes + 43 output bytes = **474 vbytes**. At the default `DUST_RELAY_TX_FEE` of `3,000 sat/kvB`, the dust threshold is **1,422 satoshis** (vs. 294 satoshis for P2WPKH).

## PSBT Support (BIP 174 Proprietary Fields)

Falcon-512 inputs are supported end-to-end across `createpsbt`, `utxoupdatepsbt`, `walletcreatefundedpsbt`, `walletprocesspsbt`, `combinepsbt`, `finalizepsbt`, `decodepsbt`, and `analyzepsbt`.

- **Proprietary input key format (`PSBT_IN_PROPRIETARY = 0xFC`):**
  `<0xFC> <0x05 "wojak"> <subtype>`
  - Subtype `0x01` (`PSBT_WOJAK_IN_FALCON512_PUBKEY`): value is the exact **897-byte** `CFalconPubKey`.
  - Subtype `0x02` (`PSBT_WOJAK_IN_FALCON512_SIG`): value is `<falcon512_sig || sighash_type>` (**43–753 bytes**).
- **Parsing & validation:** `PSBTInput::Unserialize` bounds-checks `CompactSize` lengths against `897` and `43..753` before allocating buffers (preventing oversized-field DoS) and rejects duplicate keys or invalid pubkeys. `ProduceSignature` verifies any pre-existing PSBT Falcon-512 signature against the full `PrecomputedTransactionData` (all spent UTXOs) before finalizing and rejects tampered signatures.
- **RPC visibility:** `decodepsbt` exposes `falcon512_pubkey` and `falcon512_sig` on inputs; `analyzepsbt` transitions unsigned Falcon-512 inputs to `next: "signer"`.

## Descriptor Wallets & Deterministic Key Derivation

SQLite descriptor wallets (`createwallet ... descriptors=true`) natively support Falcon-512 via the `falcon512(...)` top-level descriptor (nested `sh(falcon512(...))` and `wsh(falcon512(...))` are rejected).

- **Descriptor forms:**
  - Static watch-only public key: `falcon512(<897-byte hex pubkey>)`
  - Static secret key: `falcon512(<1281-byte hex secret key>)`
  - Ranged deterministic private backup descriptor (v2, all-hardened): `falcon512(<xprv>/512'/0'/0'/0'/*')` (mainnet external), `.../1'/*' ` (change), and `512'/1'/0'/...` on testnet/regtest. Non-hardened paths or wildcards (`/*`) are rejected by the parser.
- **Quantum-safe deterministic keygen (v2):**
  1. The wallet derives an **all-hardened** BIP32 account/chain node `(privkey_node, chaincode_node)` at `m/512'/coin'/0'/0'` (external) or `m/512'/coin'/0'/1'` (internal). No non-hardened BIP32 child key is ever derived for index `i`.
  2. For each index `i`, the 48-byte Falcon-512 keygen seed is computed directly from private material:
     `seed_i = HMAC-SHA512(key="WojakCoin/Falcon512KeyGen/v2", data=ser32_be(i) || privkey_node || chaincode_node)[0..48]`
     feeding PQClean's deterministic SHAKE256 Falcon-512 keygen.
- **No ECDSA pubkey / xpub exposure:**
  - The wallet **never** exports an `xpub`/`tpub` or any 33-byte ECDSA public key for Falcon-512 descriptors.
  - `listdescriptors false` exports each already-derived Falcon-512 address as a standalone watch-only `falcon512(<897-byte hex pubkey>)#<checksum>` descriptor (directly importable into watch-only wallets).
  - `getdescriptorinfo` canonicalizes ranged Falcon descriptors as `falcon512(id:<16-hex-sha256-tag>/512'/.../*')#<checksum>` (an opaque SHA-256 commitment, zero ECDSA pubkey material).
  - `PSBT_IN_BIP32_DERIVATION` and `PSBT_OUT_BIP32_DERIVATION` are never populated for Falcon-512 inputs or outputs.
  - **Master xpub quantum warning:** Exporting the **master `xpub`** (`m`) exposes the master ECDSA public key. Under a cryptographically relevant quantum adversary (Shor's algorithm), recovering the master ECDSA private key from the master `xpub` would compromise every derived branch in the wallet, including hardened `m/512'/...` Falcon-512 keys. Never export the master `xpub` (`m`) of a wallet that holds post-quantum Falcon-512 funds; export only per-purpose ECDSA account xpubs (e.g. `m/84'/0'/0'`) and standalone `falcon512(<897B pubkey>)` descriptors for watch-only tracking.
- **Lookahead & locked derivation:** Falcon-512 descriptors cap default keypool lookahead at **50** keys and persist derived public keys in SQLite under `walletdescriptorfalconcache`, allowing locked encrypted descriptor wallets to serve `getnewaddress` and `getrawchangeaddress` without unlocking. Static Falcon secret keys in descriptor wallets are stored under `walletdescriptorfalconkey` (plaintext) or `walletdescriptorfalconckey` (AES-256-CBC encrypted, with plaintext records erased on `encryptwallet`).
- **RPCs:** `listdescriptors [private]`, `importdescriptors`, `getdescriptorinfo`, `deriveaddresses`, and `scantxoutset` all support `falcon512(...)` descriptors, including watch-only descriptor wallets.

## Message Signing (`signmessage` / `verifymessage`)

Falcon-512 addresses (`wj1z...` / `twj1z...` / `wjrt1z...`) support `signmessage` (in both legacy and descriptor wallets) and `verifymessage`:
- **Format:** `Base64("WF2" || 897-byte pubkey || Falcon-512 signature over MessageHash(message))` (942–1,652 raw bytes).
- **Non-confusion:** `MessageVerify` dispatches strictly on destination type. Legacy ECDSA `PKHash` addresses require 65-byte compact recoverable signatures, while Falcon-512 addresses require the `"WF2"` header, matching `SHA256(pubkey)`, and a valid canonical Falcon-512 signature.

## Change Handling (`TransactionChangeType`)

Under `CHANGE_AUTO` (default):
- Sending to any Witness v2 Falcon-512 destination selects `OutputType::FALCON512` change whenever Falcon-512 is active on the chain and an internal Falcon-512 `ScriptPubKeyMan` exists (so quantum-resistant spends do not downgrade change to ECDSA).
- Specialized Falcon-only descriptor wallets (e.g., restored from `falcon512(...)` descriptors alone) automatically fall back to their active internal Falcon-512 descriptor even when sending to legacy or Bech32 recipients.
- All paths respect `CWallet::SanitizeOutputType`, preventing pre-activation Falcon-512 or SegWit change on mainnet prior to block `288200`.

## Wallet & RPC Usage (Testnet / Regtest)

```bash
# Generate a new Falcon-512 Bech32m address (legacy or descriptor wallet)
wojakcoin-cli -regtest getnewaddress "pq-vault" "falcon512"
wojakcoin-cli -regtest getrawchangeaddress "falcon512"

# Inspect address details (witness_version: 2, 897-byte pubkey, falcon512(...) descriptor)
wojakcoin-cli -regtest validateaddress <wjrt1z...>
wojakcoin-cli -regtest getaddressinfo <wjrt1z...>

# Send, sign messages, and export/import
wojakcoin-cli -regtest sendtoaddress <wjrt1z...> 10.0
wojakcoin-cli -regtest signmessage <wjrt1z...> "hello quantum world"
wojakcoin-cli -regtest verifymessage <wjrt1z...> "<base64_WF2_sig>" "hello quantum world"
wojakcoin-cli -regtest listdescriptors true
```

Legacy encrypted wallets store Falcon-512 secret keys under `falconckey` (plaintext: `falconkey`) and support `dumpwallet` / `importwallet` using `falcon512:<2562-hex-char-secret-key>` lines.

### Canonical Signature Encoding
- Falcon-512 signatures must use the **canonical unpadded compressed encoding** (`header 0x39 || 40-byte nonce || compressed s2` with exact decoded length, no trailing zero padding, and zeroed unused trailing bits). Padded signatures are rejected in consensus to prevent witness (`wtxid`) malleability.

### Wallet Safety & Remaining Limitations
- **Pre-activation safety:** When Falcon-512 or SegWit is not yet active on the active chain (including mainnet prior to `288200`), `CWallet::SanitizeOutputType` automatically downgrades `"falcon512"` address/change requests to legacy base58 addresses so wallets cannot accidentally create anyone-can-spend Witness v2 outputs before activation.
- **Remaining limitations:**
  - **No public-only (xpub) ranged derivation:** Because Falcon-512 lattice keygen requires the private seed and has no homomorphic public-key derivation analogous to ECDSA BIP32, an `xpub`-only `falcon512(xpub/.../*)` descriptor cannot derive new public keys without the private key or a pre-populated `walletdescriptorfalconcache`. Watch-only tracking uses either cached descriptor wallets or static `falcon512(<897B pubkey>)` descriptors.
  - **External hardware wallets / HWI:** Third-party hardware wallets do not yet implement Falcon-512 signing or WojakCoin's `0xFC "wojak"` PSBT proprietary subtypes.
  - **Regtest testing:** `-segwitheight=<n>` and `-falcon512height=<n>` (regtest-only) override activation heights for boundary and reorg testing.
