// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/falcon512.h>
#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <random.h>

#include <array>

extern "C" {
#include <crypto/falcon512/api.h>
#include <crypto/falcon512/randombytes.h>
int PQCLEAN_FALCON512_CLEAN_compute_public_from_sk(uint8_t *pk, const uint8_t *sk);
int PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair_from_seed(uint8_t *pk, uint8_t *sk, const uint8_t *seed, size_t seedlen);

int PQCLEAN_randombytes(uint8_t *output, size_t n)
{
    while (n > 0) {
        size_t chunk = n > 32 ? 32 : n;
        GetStrongRandBytes(output, static_cast<int>(chunk));
        output += chunk;
        n -= chunk;
    }
    return 0;
}
}

bool CFalconKey::MakeNewKey()
{
    std::array<unsigned char, FALCON512_PUBKEY_SIZE> pk{};
    std::array<unsigned char, FALCON512_PRIVKEY_SIZE> sk{};
    if (PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk.data(), sk.data()) != 0) {
        memory_cleanse(sk.data(), sk.size());
        memory_cleanse(keydata.data(), keydata.size());
        fValid = false;
        return false;
    }
    memory_cleanse(keydata.data(), keydata.size());
    keydata = sk;
    memory_cleanse(sk.data(), sk.size());
    fValid = true;
    return true;
}

bool CFalconKey::MakeDeterministicKey(Span<const unsigned char> seed48)
{
    memory_cleanse(keydata.data(), keydata.size());
    fValid = false;
    if (seed48.size() != 48) {
        return false;
    }
    std::array<unsigned char, FALCON512_PUBKEY_SIZE> pk{};
    std::array<unsigned char, FALCON512_PRIVKEY_SIZE> sk{};
    if (PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair_from_seed(pk.data(), sk.data(), seed48.data(), seed48.size()) != 0) {
        memory_cleanse(sk.data(), sk.size());
        return false;
    }
    keydata = sk;
    memory_cleanse(sk.data(), sk.size());
    fValid = true;
    return true;
}

bool CFalconKey::DeriveFromExtendedKeyV2(Span<const unsigned char> privkey32, Span<const unsigned char> chaincode32, uint32_t index)
{
    if (privkey32.size() != 32 || chaincode32.size() != 32) {
        return false;
    }
    static constexpr char DOMAIN_TAG[] = "WojakCoin/Falcon512KeyGen/v2";
    unsigned char ser_index[4];
    WriteBE32(ser_index, index);
    unsigned char hmac_out[CHMAC_SHA512::OUTPUT_SIZE];
    CHMAC_SHA512(reinterpret_cast<const unsigned char*>(DOMAIN_TAG), sizeof(DOMAIN_TAG) - 1)
        .Write(ser_index, sizeof(ser_index))
        .Write(privkey32.data(), privkey32.size())
        .Write(chaincode32.data(), chaincode32.size())
        .Finalize(hmac_out);
    bool ok = MakeDeterministicKey(Span<const unsigned char>(hmac_out, 48));
    memory_cleanse(hmac_out, sizeof(hmac_out));
    return ok;
}

bool CFalconKey::Set(Span<const unsigned char> data)
{
    memory_cleanse(keydata.data(), keydata.size());
    fValid = false;
    if (data.size() != FALCON512_PRIVKEY_SIZE) {
        return false;
    }
    // Validate by deriving public key
    std::array<unsigned char, FALCON512_PUBKEY_SIZE> pk{};
    if (PQCLEAN_FALCON512_CLEAN_compute_public_from_sk(pk.data(), data.data()) != 0) {
        return false;
    }
    std::memcpy(keydata.data(), data.data(), FALCON512_PRIVKEY_SIZE);
    fValid = true;
    return true;
}

CFalconPubKey CFalconKey::GetPubKey() const
{
    if (!fValid) return CFalconPubKey();
    std::array<unsigned char, FALCON512_PUBKEY_SIZE> pk{};
    if (PQCLEAN_FALCON512_CLEAN_compute_public_from_sk(pk.data(), keydata.data()) != 0) {
        return CFalconPubKey();
    }
    return CFalconPubKey(pk);
}

bool CFalconKey::Sign(const uint256& hash, std::vector<unsigned char>& vchSig) const
{
    return SignMessage(Span<const unsigned char>(hash.begin(), hash.size()), vchSig);
}

bool CFalconKey::SignMessage(Span<const unsigned char> msg, std::vector<unsigned char>& vchSig) const
{
    if (!fValid) return false;
    vchSig.resize(FALCON512_MAX_SIG_SIZE);
    size_t siglen = 0;
    if (PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(
            vchSig.data(), &siglen,
            msg.data(), msg.size(),
            keydata.data()) != 0) {
        vchSig.clear();
        return false;
    }
    if (siglen < FALCON512_MIN_SIG_SIZE || siglen > FALCON512_MAX_SIG_SIZE) {
        vchSig.clear();
        return false;
    }
    vchSig.resize(siglen);
    return true;
}
