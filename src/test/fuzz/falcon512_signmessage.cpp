// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <crypto/falcon512.h>
#include <key_io.h>
#include <pubkey.h>
#include <script/standard.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <util/message.h>
#include <util/strencodings.h>

#include <cstdint>
#include <string>
#include <vector>

void initialize()
{
    static const ECCVerifyHandle verify_handle;
    ECC_Start();
    SelectParams(CBaseChainParams::MAIN);
}

void test_one_input(const std::vector<uint8_t>& buffer)
{
    FuzzedDataProvider fdp(buffer.data(), buffer.size());
    const uint8_t mode = fdp.ConsumeIntegral<uint8_t>();

    if ((mode & 1) == 0) {
        // Arbitrary address, signature, message
        const std::string addr = fdp.ConsumeRandomLengthString(128);
        const std::string sig = fdp.ConsumeRandomLengthString(2400);
        const std::string msg = fdp.ConsumeRemainingBytesAsString();
        (void)MessageVerify(addr, sig, msg);
    } else {
        // Structured WF2 payload with valid wj1z... address derived from the fuzzed pubkey
        auto pk = fdp.ConsumeBytes<unsigned char>(FALCON512_PUBKEY_SIZE);
        if (pk.size() == FALCON512_PUBKEY_SIZE && (mode & 2) != 0) pk[0] = 0x09;
        auto sig = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, FALCON512_MAX_SIG_SIZE + 16));
        const std::string msg = fdp.ConsumeRemainingBytesAsString();

        std::vector<unsigned char> payload;
        payload.reserve(3 + pk.size() + sig.size());
        payload.push_back('W');
        payload.push_back('F');
        payload.push_back('2');
        payload.insert(payload.end(), pk.begin(), pk.end());
        payload.insert(payload.end(), sig.begin(), sig.end());
        const std::string sig_b64 = EncodeBase64(payload);

        WitnessV2Falcon512 dest;
        if (pk.size() == FALCON512_PUBKEY_SIZE) {
            CSHA256().Write(pk.data(), pk.size()).Finalize(dest.begin());
        }
        const std::string addr = EncodeDestination(dest);
        (void)MessageVerify(addr, sig_b64, msg);
    }
}
