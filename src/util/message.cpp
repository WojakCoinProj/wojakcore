// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>            // For CHashWriter
#include <crypto/falcon512.h>
#include <key.h>             // For CKey
#include <key_io.h>          // For DecodeDestination()
#include <pubkey.h>          // For CPubKey
#include <script/standard.h> // For CTxDestination, IsValidDestination(), PKHash
#include <serialize.h>       // For SER_GETHASH
#include <util/message.h>
#include <util/strencodings.h> // For DecodeBase64()

#include <string>
#include <vector>

/**
 * Text used to signify that a signed message follows and to prevent
 * inadvertently signing a transaction.
 */
const std::string MESSAGE_MAGIC = "Bitcoin Signed Message:\n";

MessageVerificationResult MessageVerify(
    const std::string& address,
    const std::string& signature,
    const std::string& message)
{
    CTxDestination destination = DecodeDestination(address);
    if (!IsValidDestination(destination)) {
        return MessageVerificationResult::ERR_INVALID_ADDRESS;
    }

    if (const auto* falcon_dest = boost::get<WitnessV2Falcon512>(&destination)) {
        bool invalid = false;
        std::vector<unsigned char> payload = DecodeBase64(signature.c_str(), &invalid);
        if (invalid) {
            return MessageVerificationResult::ERR_MALFORMED_SIGNATURE;
        }
        // Format: "WF2" (3 bytes) || CFalconPubKey (897 bytes) || Falcon-512 signature (42..752 bytes)
        constexpr size_t HEADER_LEN = 3;
        if (payload.size() < HEADER_LEN + FALCON512_PUBKEY_SIZE + FALCON512_MIN_SIG_SIZE ||
            payload.size() > HEADER_LEN + FALCON512_PUBKEY_SIZE + FALCON512_MAX_SIG_SIZE ||
            payload[0] != 'W' || payload[1] != 'F' || payload[2] != '2') {
            return MessageVerificationResult::ERR_PUBKEY_NOT_RECOVERED;
        }
        CFalconPubKey pubkey(Span<const unsigned char>(payload.data() + HEADER_LEN, FALCON512_PUBKEY_SIZE));
        if (!pubkey.IsValid() || WitnessV2Falcon512(pubkey) != *falcon_dest) {
            return MessageVerificationResult::ERR_NOT_SIGNED;
        }
        Span<const unsigned char> sig(payload.data() + HEADER_LEN + FALCON512_PUBKEY_SIZE,
                                      payload.size() - HEADER_LEN - FALCON512_PUBKEY_SIZE);
        if (!pubkey.Verify(MessageHash(message), sig)) {
            return MessageVerificationResult::ERR_NOT_SIGNED;
        }
        return MessageVerificationResult::OK;
    }

    if (boost::get<PKHash>(&destination) == nullptr) {
        return MessageVerificationResult::ERR_ADDRESS_NO_KEY;
    }

    bool invalid = false;
    std::vector<unsigned char> signature_bytes = DecodeBase64(signature.c_str(), &invalid);
    if (invalid) {
        return MessageVerificationResult::ERR_MALFORMED_SIGNATURE;
    }

    CPubKey pubkey;
    if (!pubkey.RecoverCompact(MessageHash(message), signature_bytes)) {
        return MessageVerificationResult::ERR_PUBKEY_NOT_RECOVERED;
    }

    if (!(CTxDestination(PKHash(pubkey)) == destination)) {
        return MessageVerificationResult::ERR_NOT_SIGNED;
    }

    return MessageVerificationResult::OK;
}

bool MessageSign(
    const CKey& privkey,
    const std::string& message,
    std::string& signature)
{
    std::vector<unsigned char> signature_bytes;

    if (!privkey.SignCompact(MessageHash(message), signature_bytes)) {
        return false;
    }

    signature = EncodeBase64(signature_bytes);

    return true;
}

bool MessageSignFalcon(
    const CFalconKey& privkey,
    const std::string& message,
    std::string& signature)
{
    if (!privkey.IsValid()) {
        return false;
    }
    CFalconPubKey pubkey = privkey.GetPubKey();
    if (!pubkey.IsValid()) {
        return false;
    }
    std::vector<unsigned char> sig_bytes;
    if (!privkey.Sign(MessageHash(message), sig_bytes)) {
        return false;
    }
    std::vector<unsigned char> payload;
    payload.reserve(3 + FALCON512_PUBKEY_SIZE + sig_bytes.size());
    payload.push_back('W');
    payload.push_back('F');
    payload.push_back('2');
    payload.insert(payload.end(), pubkey.begin(), pubkey.end());
    payload.insert(payload.end(), sig_bytes.begin(), sig_bytes.end());
    signature = EncodeBase64(payload);
    return true;
}

uint256 MessageHash(const std::string& message)
{
    CHashWriter hasher(SER_GETHASH, 0);
    hasher << MESSAGE_MAGIC << message;

    return hasher.GetHash();
}

std::string SigningResultString(const SigningResult res)
{
    switch (res) {
        case SigningResult::OK:
            return "No error";
        case SigningResult::PRIVATE_KEY_NOT_AVAILABLE:
            return "Private key not available";
        case SigningResult::SIGNING_FAILED:
            return "Sign failed";
        // no default case, so the compiler can warn about missing cases
    }
    assert(false);
}
