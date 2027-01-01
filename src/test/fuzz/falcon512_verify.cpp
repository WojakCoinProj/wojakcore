// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/falcon512.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <cstdint>
#include <vector>

void test_one_input(const std::vector<uint8_t>& buffer)
{
    FuzzedDataProvider fdp(buffer.data(), buffer.size());
    const uint8_t mode = fdp.ConsumeIntegral<uint8_t>();

    if ((mode & 1) == 0) {
        // Arbitrary lengths for all three inputs
        const auto pk = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 1024));
        const auto sig = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 1024));
        const auto msg = fdp.ConsumeRemainingBytes<unsigned char>();

        (void)Falcon512ValidatePubKey(pk);
        CFalconPubKey fpk(pk);
        if (fpk.IsValid()) {
            (void)fpk.GetHash();
            (void)fpk.VerifyMessage(msg, sig);
        }
        (void)Falcon512Verify(sig, msg, pk);
    } else {
        // Structured: exact 897-byte pubkey (with valid header 0x09) + fuzzed sig & msg
        std::vector<unsigned char> pk = fdp.ConsumeBytes<unsigned char>(FALCON512_PUBKEY_SIZE);
        if (pk.size() == FALCON512_PUBKEY_SIZE) {
            if ((mode & 2) != 0) pk[0] = 0x09;
            const auto sig = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, FALCON512_MAX_SIG_SIZE + 8));
            const auto msg = fdp.ConsumeRemainingBytes<unsigned char>();
            (void)Falcon512ValidatePubKey(pk);
            (void)Falcon512Verify(sig, msg, pk);
        }
    }
}
