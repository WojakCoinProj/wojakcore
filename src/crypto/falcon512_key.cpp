// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/falcon512.h>
#include <random.h>

#include <array>

extern "C" {
#include <crypto/falcon512/api.h>
#include <crypto/falcon512/randombytes.h>
int PQCLEAN_FALCON512_CLEAN_compute_public_from_sk(uint8_t *pk, const uint8_t *sk);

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
