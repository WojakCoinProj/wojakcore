// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/falcon512.h>
#include <crypto/sha256.h>

extern "C" {
#include <crypto/falcon512/api.h>
int PQCLEAN_FALCON512_CLEAN_validate_pubkey(const uint8_t *pk);
}

bool Falcon512ValidatePubKey(Span<const unsigned char> pubkey)
{
    if (pubkey.size() != FALCON512_PUBKEY_SIZE) {
        return false;
    }
    return PQCLEAN_FALCON512_CLEAN_validate_pubkey(pubkey.data()) == 0;
}

bool Falcon512Verify(Span<const unsigned char> sig, Span<const unsigned char> msg, Span<const unsigned char> pubkey)
{
    if (pubkey.size() != FALCON512_PUBKEY_SIZE) {
        return false;
    }
    if (sig.size() < FALCON512_MIN_SIG_SIZE || sig.size() > FALCON512_MAX_SIG_SIZE) {
        return false;
    }
    return PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(
        sig.data(), sig.size(),
        msg.data(), msg.size(),
        pubkey.data()) == 0;
}

uint256 CFalconPubKey::GetHash() const
{
    uint256 hash;
    if (!fValid) return hash;
    CSHA256().Write(vch.data(), vch.size()).Finalize(hash.begin());
    return hash;
}

bool CFalconPubKey::Verify(const uint256& hash, Span<const unsigned char> sig) const
{
    if (!fValid) return false;
    return Falcon512Verify(sig, Span<const unsigned char>(hash.begin(), hash.size()), MakeSpan(vch));
}

bool CFalconPubKey::VerifyMessage(Span<const unsigned char> msg, Span<const unsigned char> sig) const
{
    if (!fValid) return false;
    return Falcon512Verify(sig, msg, MakeSpan(vch));
}
