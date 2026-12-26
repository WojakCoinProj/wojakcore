// Copyright (c) 2026 WojakCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <miner.h>
#include <pow.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <timedata.h>
#include <util/system.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

namespace {

/**
 * Build a valid regtest block extending prev_index with the given height,
 * timestamp, and unique coinbase tag. Automatically includes valid dev fund
 * outputs when height > vDevelopmentFundStartHeight.
 */
CBlock MakeRegtestBlock(const CChainParams& params,
                        const CBlockIndex* prev_index,
                        int64_t nTime,
                        uint32_t unique_tag)
{
    const int nHeight = prev_index->nHeight + 1;
    const CAmount nSubsidy = GetBlockSubsidy(nHeight, params.GetConsensus());

    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout.SetNull();
    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << CScriptNum(unique_tag) << OP_0;

    CScript minerScript = CScript() << OP_TRUE;
    coinbaseTx.vout.resize(1);
    coinbaseTx.vout[0].scriptPubKey = minerScript;
    coinbaseTx.vout[0].nValue = nSubsidy;

    const bool isDevFundActive = (nHeight > params.GetDevelopmentFundStartHeight()) &&
                                 (nHeight <= params.GetLastDevelopmentFundBlockHeight());
    if (isDevFundActive) {
        const CAmount nLP = (nSubsidy * 8) / 100;
        const CAmount nDev = (nSubsidy * 2) / 100;
        coinbaseTx.vout[0].nValue -= (nLP + nDev);
        coinbaseTx.vout.emplace_back(nLP, params.GetLPIncentiveScriptAtHeight(nHeight));
        coinbaseTx.vout.emplace_back(nDev, params.GetDevVaultScriptAtHeight(nHeight));
    }

    CBlock block;
    block.nVersion = 0x20000000;
    block.hashPrevBlock = prev_index->GetBlockHash();
    block.nTime = static_cast<uint32_t>(nTime);
    block.nBits = prev_index->nBits;
    block.nNonce = 0;
    block.vtx.push_back(MakeTransactionRef(std::move(coinbaseTx)));
    block.hashMerkleRoot = BlockMerkleRoot(block);

    while (!CheckProofOfWork(block.GetHash(), block.nBits, params.GetConsensus())) {
        ++block.nNonce;
    }
    return block;
}

const CBlockIndex* FindBlockIndexLocked(const uint256& hash)
{
    LOCK(cs_main);
    return ::LookupBlockIndex(hash);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(wojak_consensus_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(reorg_limit_test)
{
    const CChainParams& params = Params();
    // Use a recent mocktime so IsInitialBlockDownload() becomes false once we mine blocks.
    const int64_t baseTime = 1798000000;
    SetMockTime(baseTime + 3600);

    // Enable 20-block reorg limit via -maxreorgdepth override (regtest default is 0).
    gArgs.ForceSetArg("-maxreorgdepth", "20");

    // 1. Mine 25 blocks on main chain A (heights 1..25).
    const CBlockIndex* tipA = nullptr;
    {
        LOCK(cs_main);
        tipA = ::ChainActive().Tip();
    }
    int64_t t = baseTime;
    for (int h = 1; h <= 25; ++h) {
        t += 10;
        auto pblock = std::make_shared<CBlock>(MakeRegtestBlock(params, tipA, t, 1000 + h));
        BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(params, pblock, /*fForceProcessing=*/true, nullptr));
        tipA = FindBlockIndexLocked(pblock->GetHash());
        BOOST_REQUIRE(tipA != nullptr);
    }

    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(::ChainActive().Height(), 25);
        BOOST_REQUIRE(!::ChainstateActive().IsInitialBlockDownload());
    }

    // 2. Build a 21-block reorg (fork from height 4 -> tipA is 25, depth = 21).
    //    Alternate chain B has 22 blocks (heights 5..26, strictly more work than A).
    const CBlockIndex* forkAt4 = nullptr;
    {
        LOCK(cs_main);
        forkAt4 = ::ChainActive()[4];
    }
    const CBlockIndex* curB = forkAt4;
    int64_t tB = forkAt4->nTime;
    for (int i = 1; i <= 22; ++i) {
        tB += 10;
        auto pblock = std::make_shared<CBlock>(MakeRegtestBlock(params, curB, tB, 2000 + i));
        BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(params, pblock, /*fForceProcessing=*/true, nullptr));
        curB = FindBlockIndexLocked(pblock->GetHash());
        BOOST_REQUIRE(curB != nullptr);
    }

    // 21-block reorg must be REFUSED, and chain B blocks must NOT be permanently marked invalid.
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 25);
        BOOST_CHECK_EQUAL(::ChainActive().Tip()->GetBlockHash(), tipA->GetBlockHash());
        BOOST_CHECK((curB->nStatus & BLOCK_FAILED_MASK) == 0);
    }

    // 3. Build a 20-block reorg (fork from height 5 -> tipA is 25, depth = 20).
    //    Alternate chain C has 21 blocks (heights 6..26, strictly more work than A).
    const CBlockIndex* forkAt5 = nullptr;
    {
        LOCK(cs_main);
        forkAt5 = ::ChainActive()[5];
    }
    const CBlockIndex* curC = forkAt5;
    int64_t tC = forkAt5->nTime;
    for (int i = 1; i <= 21; ++i) {
        tC += 10;
        auto pblock = std::make_shared<CBlock>(MakeRegtestBlock(params, curC, tC, 3000 + i));
        BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(params, pblock, /*fForceProcessing=*/true, nullptr));
        curC = FindBlockIndexLocked(pblock->GetHash());
        BOOST_REQUIRE(curC != nullptr);
    }

    // 20-block reorg must be ACCEPTED.
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 26);
        BOOST_CHECK_EQUAL(::ChainActive().Tip()->GetBlockHash(), curC->GetBlockHash());
    }

    // 4. Verify -maxreorgdepth=0 disables the limit and allows a 22-block reorg.
    gArgs.ForceSetArg("-maxreorgdepth", "0");
    const CBlockIndex* curD = forkAt4; // depth from height 26 to height 4 is 22
    int64_t tD = forkAt4->nTime;
    for (int i = 1; i <= 23; ++i) {
        tD += 10;
        auto pblock = std::make_shared<CBlock>(MakeRegtestBlock(params, curD, tD, 4000 + i));
        BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(params, pblock, /*fForceProcessing=*/true, nullptr));
        curD = FindBlockIndexLocked(pblock->GetHash());
        BOOST_REQUIRE(curD != nullptr);
    }

    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 27);
        BOOST_CHECK_EQUAL(::ChainActive().Tip()->GetBlockHash(), curD->GetBlockHash());
    }

    // Restore default arg and mocktime.
    gArgs.ForceSetArg("-maxreorgdepth", "-1");
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(dev_fund_enforcement_test)
{
    const CChainParams& params = Params();
    const int64_t baseTime = 1798000000;
    SetMockTime(baseTime + 3600);

    // Regtest dev fund starts after height 5 (active at height 6..5000).
    BOOST_REQUIRE_EQUAL(params.GetDevelopmentFundStartHeight(), 5);

    struct RejectReasonCapture final : public CValidationInterface {
        std::string last_reason;
        void BlockChecked(const CBlock&, const BlockValidationState& state) override {
            last_reason = state.IsValid() ? "" : state.GetRejectReason();
        }
    };
    auto capture = std::make_shared<RejectReasonCapture>();
    RegisterSharedValidationInterface(capture);

    // Mine 5 valid pre-dev-fund blocks (heights 1..5).
    const CBlockIndex* tip = nullptr;
    {
        LOCK(cs_main);
        tip = ::ChainActive().Tip();
    }
    int64_t t = baseTime;
    for (int h = 1; h <= 5; ++h) {
        t += 10;
        auto pblock = std::make_shared<CBlock>(MakeRegtestBlock(params, tip, t, 5000 + h));
        BOOST_REQUIRE(Assert(m_node.chainman)->ProcessNewBlock(params, pblock, /*fForceProcessing=*/true, nullptr));
        tip = FindBlockIndexLocked(pblock->GetHash());
    }
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(::ChainActive().Height(), 5);
    }

    const int nHeight = 6;
    const CAmount nSubsidy = GetBlockSubsidy(nHeight, params.GetConsensus());
    const CAmount nExpectedLP = (nSubsidy * 8) / 100;
    const CAmount nExpectedDev = (nSubsidy * 2) / 100;
    const CScript lpScript = params.GetLPIncentiveScriptAtHeight(nHeight);
    const CScript devScript = params.GetDevVaultScriptAtHeight(nHeight);
    const CScript wrongScript = CScript() << OP_1 << OP_TRUE;

    auto SubmitMutatedBlock = [&](const std::vector<CTxOut>& vouts, uint32_t tag) -> uint256 {
        capture->last_reason.clear();
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript() << nHeight << CScriptNum(tag) << OP_0;
        cb.vout = vouts;

        CBlock block;
        block.nVersion = 0x20000000;
        block.hashPrevBlock = tip->GetBlockHash();
        block.nTime = static_cast<uint32_t>(t + 10);
        block.nBits = tip->nBits;
        block.nNonce = 0;
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        while (!CheckProofOfWork(block.GetHash(), block.nBits, params.GetConsensus())) {
            ++block.nNonce;
        }
        auto pblock = std::make_shared<CBlock>(block);
        Assert(m_node.chainman)->ProcessNewBlock(params, pblock, /*fForceProcessing=*/true, nullptr);
        SyncWithValidationInterfaceQueue();
        return block.GetHash();
    };

    const CScript minerScript = CScript() << OP_TRUE;
    const CAmount minerReward = nSubsidy - nExpectedLP - nExpectedDev;

    // 1. Missing dev fund outputs (only 1 output) -> refused with bad-cb-devfund
    {
        uint256 h = SubmitMutatedBlock({CTxOut(nSubsidy, minerScript)}, 6001);
        BOOST_CHECK_EQUAL(capture->last_reason, "bad-cb-devfund");
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 5);
        BOOST_CHECK((::LookupBlockIndex(h)->nStatus & BLOCK_FAILED_VALID) != 0);
    }

    // 2. Missing dev vault output (only 2 outputs) -> refused with bad-cb-devfund
    {
        uint256 h = SubmitMutatedBlock({
            CTxOut(nSubsidy - nExpectedLP, minerScript),
            CTxOut(nExpectedLP, lpScript),
        }, 6002);
        BOOST_CHECK_EQUAL(capture->last_reason, "bad-cb-devfund");
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 5);
        BOOST_CHECK((::LookupBlockIndex(h)->nStatus & BLOCK_FAILED_VALID) != 0);
    }

    // 3. Wrong LP incentive address -> refused with bad-cb-lppool-script
    {
        uint256 h = SubmitMutatedBlock({
            CTxOut(minerReward, minerScript),
            CTxOut(nExpectedLP, wrongScript),
            CTxOut(nExpectedDev, devScript),
        }, 6003);
        BOOST_CHECK_EQUAL(capture->last_reason, "bad-cb-lppool-script");
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 5);
        BOOST_CHECK((::LookupBlockIndex(h)->nStatus & BLOCK_FAILED_VALID) != 0);
    }

    // 4. LP incentive amount too small (1 satoshi short) -> refused with bad-cb-lppool
    {
        uint256 h = SubmitMutatedBlock({
            CTxOut(minerReward + 1, minerScript),
            CTxOut(nExpectedLP - 1, lpScript),
            CTxOut(nExpectedDev, devScript),
        }, 6004);
        BOOST_CHECK_EQUAL(capture->last_reason, "bad-cb-lppool");
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 5);
        BOOST_CHECK((::LookupBlockIndex(h)->nStatus & BLOCK_FAILED_VALID) != 0);
    }

    // 5. Wrong Dev Vault address -> refused with bad-cb-devvault-script
    {
        uint256 h = SubmitMutatedBlock({
            CTxOut(minerReward, minerScript),
            CTxOut(nExpectedLP, lpScript),
            CTxOut(nExpectedDev, wrongScript),
        }, 6005);
        BOOST_CHECK_EQUAL(capture->last_reason, "bad-cb-devvault-script");
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 5);
        BOOST_CHECK((::LookupBlockIndex(h)->nStatus & BLOCK_FAILED_VALID) != 0);
    }

    // 6. Dev Vault amount too small (1 satoshi short) -> refused with bad-cb-devvault
    {
        uint256 h = SubmitMutatedBlock({
            CTxOut(minerReward + 1, minerScript),
            CTxOut(nExpectedLP, lpScript),
            CTxOut(nExpectedDev - 1, devScript),
        }, 6006);
        BOOST_CHECK_EQUAL(capture->last_reason, "bad-cb-devvault");
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 5);
        BOOST_CHECK((::LookupBlockIndex(h)->nStatus & BLOCK_FAILED_VALID) != 0);
    }

    // 7. Valid dev fund outputs -> accepted, height advances to 6
    {
        uint256 h = SubmitMutatedBlock({
            CTxOut(minerReward, minerScript),
            CTxOut(nExpectedLP, lpScript),
            CTxOut(nExpectedDev, devScript),
        }, 6007);
        BOOST_CHECK_EQUAL(capture->last_reason, "");
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(::ChainActive().Height(), 6);
        BOOST_CHECK_EQUAL(::ChainActive().Tip()->GetBlockHash(), h);
    }

    UnregisterSharedValidationInterface(capture);
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(default_max_time_adjustment_test)
{
    BOOST_CHECK_EQUAL(DEFAULT_MAX_TIME_ADJUSTMENT, 5 * 60);
}

BOOST_AUTO_TEST_SUITE_END()
