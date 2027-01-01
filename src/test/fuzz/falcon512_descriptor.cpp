// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/signingprovider.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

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
    const bool wrap = fdp.ConsumeBool();
    const std::string body = fdp.ConsumeRemainingBytesAsString();
    const std::string desc_str = wrap ? ("falcon512(" + body + ")") : body;

    FlatSigningProvider provider;
    std::string error;
    for (const bool require_checksum : {false, true}) {
        const auto desc = Parse(desc_str, provider, error, require_checksum);
        if (desc) {
            (void)desc->ToString();
            std::string priv;
            (void)desc->ToPrivateString(provider, priv);
            (void)desc->IsRange();
            (void)desc->IsSolvable();
            (void)desc->IsSingleType();
            std::vector<CScript> scripts;
            FlatSigningProvider out_provider;
            (void)desc->Expand(0, provider, scripts, out_provider);
        }
    }
}
