// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/falcon512.h>
#include <node/psbt.h>
#include <psbt.h>
#include <pubkey.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <version.h>

#include <cstdint>
#include <string>
#include <vector>

void initialize()
{
    static const ECCVerifyHandle verify_handle;
}

void test_one_input(const std::vector<uint8_t>& buffer)
{
    FuzzedDataProvider fdp(buffer.data(), buffer.size());
    const uint8_t mode = fdp.ConsumeIntegral<uint8_t>();

    if ((mode & 1) == 0) {
        // Direct raw PSBT deserialization + Falcon PSBT operations
        const std::string raw = fdp.ConsumeRemainingBytesAsString();
        PartiallySignedTransaction psbt;
        std::string err;
        if (!DecodeRawPSBT(psbt, raw, err)) return;

        (void)AnalyzePSBT(psbt);
        PartiallySignedTransaction copy = psbt;
        (void)FinalizePSBT(copy);
        copy = psbt;
        CMutableTransaction out_tx;
        (void)FinalizeAndExtractPSBT(copy, out_tx);
        copy = psbt;
        (void)copy.Merge(psbt);

        // Round-trip serialization
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << psbt;
        PartiallySignedTransaction psbt2;
        try {
            ss >> psbt2;
        } catch (const std::ios_base::failure&) {
        }
    } else {
        // Structured PSBTInput deserialization with WojakCoin Falcon proprietary keys
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        const size_t n_kv = fdp.ConsumeIntegralInRange<size_t>(1, 4);
        for (size_t i = 0; i < n_kv; ++i) {
            const uint8_t subtype = fdp.ConsumeBool() ? PSBT_WOJAK_IN_FALCON512_PUBKEY : PSBT_WOJAK_IN_FALCON512_SIG;
            ss << MakeWojakPSBTProprietaryKey(subtype);
            auto val = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 1024));
            ss << val;
        }
        ss << uint8_t{0x00}; // separator

        PSBTInput input;
        try {
            ss >> input;
        } catch (const std::ios_base::failure&) {
            return;
        }
        (void)input.IsNull();
        (void)PSBTInputSigned(input);
        PSBTInput other = input;
        (void)input.Merge(other);
        CDataStream out(SER_NETWORK, PROTOCOL_VERSION);
        out << input;
    }
}
