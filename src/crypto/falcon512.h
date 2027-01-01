// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_FALCON512_H
#define BITCOIN_CRYPTO_FALCON512_H

#include <serialize.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

static constexpr size_t FALCON512_PUBKEY_SIZE = 897;
static constexpr size_t FALCON512_PRIVKEY_SIZE = 1281;
static constexpr size_t FALCON512_MAX_SIG_SIZE = 752;
static constexpr size_t FALCON512_MIN_SIG_SIZE = 42; // 1 header byte + 40-byte nonce + >=1 compressed byte

/**
 * Consensus-safe Falcon-512 verification (100% integer arithmetic).
 */
bool Falcon512Verify(Span<const unsigned char> sig, Span<const unsigned char> msg, Span<const unsigned char> pubkey);

/**
 * Validate Falcon-512 public key encoding (header byte 0x09 and canonical mod-q coefficients).
 */
bool Falcon512ValidatePubKey(Span<const unsigned char> pubkey);

/**
 * Encapsulated Falcon-512 public key (897 bytes).
 */
class CFalconPubKey
{
private:
    std::array<unsigned char, FALCON512_PUBKEY_SIZE> vch{};
    bool fValid{false};

public:
    CFalconPubKey() = default;

    explicit CFalconPubKey(Span<const unsigned char> data)
    {
        Set(data);
    }

    void Set(Span<const unsigned char> data)
    {
        if (data.size() == FALCON512_PUBKEY_SIZE && Falcon512ValidatePubKey(data)) {
            std::memcpy(vch.data(), data.data(), FALCON512_PUBKEY_SIZE);
            fValid = true;
        } else {
            vch.fill(0);
            fValid = false;
        }
    }

    bool IsValid() const { return fValid; }
    size_t size() const { return fValid ? FALCON512_PUBKEY_SIZE : 0; }
    const unsigned char* data() const { return vch.data(); }
    const unsigned char* begin() const { return vch.data(); }
    const unsigned char* end() const { return vch.data() + size(); }

    /** SHA256(897-byte public key) — used as the 32-byte Witness v2 program. */
    uint256 GetHash() const;

    bool Verify(const uint256& hash, Span<const unsigned char> sig) const;
    bool VerifyMessage(Span<const unsigned char> msg, Span<const unsigned char> sig) const;

    friend bool operator==(const CFalconPubKey& a, const CFalconPubKey& b)
    {
        return a.fValid == b.fValid && (!a.fValid || a.vch == b.vch);
    }
    friend bool operator!=(const CFalconPubKey& a, const CFalconPubKey& b) { return !(a == b); }
    friend bool operator<(const CFalconPubKey& a, const CFalconPubKey& b)
    {
        if (a.fValid != b.fValid) return !a.fValid && b.fValid;
        return a.fValid && a.vch < b.vch;
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        unsigned int len = size();
        ::WriteCompactSize(s, len);
        if (len > 0) {
            s.write(reinterpret_cast<const char*>(vch.data()), len);
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        unsigned int len = ::ReadCompactSize(s);
        if (len == FALCON512_PUBKEY_SIZE) {
            std::array<unsigned char, FALCON512_PUBKEY_SIZE> tmp;
            s.read(reinterpret_cast<char*>(tmp.data()), len);
            Set(tmp);
        } else {
            if (len > 0) {
                // Skip invalid length safely up to reasonable bound
                std::vector<unsigned char> dummy(len);
                s.read(reinterpret_cast<char*>(dummy.data()), len);
            }
            vch.fill(0);
            fValid = false;
        }
    }
};

/**
 * Encapsulated Falcon-512 secret key (1281 bytes) with automatic memory cleansing.
 */
class CFalconKey
{
private:
    std::array<unsigned char, FALCON512_PRIVKEY_SIZE> keydata{};
    bool fValid{false};

public:
    CFalconKey() = default;

    ~CFalconKey()
    {
        memory_cleanse(keydata.data(), keydata.size());
        fValid = false;
    }

    CFalconKey(const CFalconKey& other)
        : keydata(other.keydata), fValid(other.fValid) {}

    CFalconKey& operator=(const CFalconKey& other)
    {
        if (this != &other) {
            memory_cleanse(keydata.data(), keydata.size());
            keydata = other.keydata;
            fValid = other.fValid;
        }
        return *this;
    }

    CFalconKey(CFalconKey&& other) noexcept
        : keydata(other.keydata), fValid(other.fValid)
    {
        memory_cleanse(other.keydata.data(), other.keydata.size());
        other.fValid = false;
    }

    CFalconKey& operator=(CFalconKey&& other) noexcept
    {
        if (this != &other) {
            memory_cleanse(keydata.data(), keydata.size());
            keydata = other.keydata;
            fValid = other.fValid;
            memory_cleanse(other.keydata.data(), other.keydata.size());
            other.fValid = false;
        }
        return *this;
    }

    /** Generate a fresh Falcon-512 keypair using WojakCoin Core's CSPRNG. */
    bool MakeNewKey();
    /** Deterministically generate a Falcon-512 keypair from a 48-byte seed via SHAKE256. */
    bool MakeDeterministicKey(Span<const unsigned char> seed48);
    /** Deterministically derive a Falcon-512 keypair (v2, quantum-safe):
     *  seed48 = HMAC-SHA512("WojakCoin/Falcon512KeyGen/v2", ser32_be(index) || privkey32 || chaincode32)[0..48]
     *  where (privkey32, chaincode32) come from an all-hardened BIP32 node and index is not derived via non-hardened BIP32.
     */
    bool DeriveFromExtendedKeyV2(Span<const unsigned char> privkey32, Span<const unsigned char> chaincode32, uint32_t index);

    /** Load and validate a 1281-byte encoded Falcon-512 private key. */
    bool Set(Span<const unsigned char> data);

    bool IsValid() const { return fValid; }
    size_t size() const { return fValid ? FALCON512_PRIVKEY_SIZE : 0; }
    const unsigned char* data() const { return keydata.data(); }
    const unsigned char* begin() const { return keydata.data(); }
    const unsigned char* end() const { return keydata.data() + size(); }

    /** Derive the corresponding 897-byte Falcon-512 public key. */
    CFalconPubKey GetPubKey() const;

    /** Sign a 32-byte digest (e.g. Witness v2 sighash). */
    bool Sign(const uint256& hash, std::vector<unsigned char>& vchSig) const;

    /** Sign an arbitrary message. */
    bool SignMessage(Span<const unsigned char> msg, std::vector<unsigned char>& vchSig) const;
};

#endif // BITCOIN_CRYPTO_FALCON512_H
