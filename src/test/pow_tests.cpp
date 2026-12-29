// Copyright (c) 2015-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <miner.h>
#include <pow.h>
#include <timedata.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

/* Test calculation of next difficulty target with no constraints applying */
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1261130161; // Block #30240
    CBlockIndex pindexLast;
    pindexLast.nHeight = 32255;
    pindexLast.nTime = 1262152739;  // Block #32255
    pindexLast.nBits = 0x1d00ffff;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1d00ffffU);
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1231006505; // Block #0
    CBlockIndex pindexLast;
    pindexLast.nHeight = 2015;
    pindexLast.nTime = 1233061996;  // Block #2015
    pindexLast.nBits = 0x1d00ffff;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1d00ffffU);
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1279008237; // Block #66528
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279297671;  // Block #68543
    pindexLast.nBits = 0x1c05a3f4;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1c168fd0U);
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1263163443; // NOTE: Not an actual block time
    CBlockIndex pindexLast;
    pindexLast.nHeight = 46367;
    pindexLast.nTime = 1269211443;  // Block #46367
    pindexLast.nBits = 0x1c387f6f;
    BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1d00e1fdU);
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = CreateChainParams(*m_node.args, CBaseChainParams::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash.SetHex("0x1");
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = CreateChainParams(*m_node.args, CBaseChainParams::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits = ~0x00800000;
    hash.SetHex("0x1");
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = CreateChainParams(*m_node.args, CBaseChainParams::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash.SetHex("0x1");
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = CreateChainParams(*m_node.args, CBaseChainParams::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = CreateChainParams(*m_node.args, CBaseChainParams::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p2 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p3 = &blocks[InsecureRandRange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

void sanity_check_chainparams(const ArgsManager& args, std::string chainName)
{
    const auto chainParams = CreateChainParams(args, chainName);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg && pow_compact != 0);
    BOOST_CHECK(!over);
    BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);

    // check max target * 4*nPowTargetTimespan doesn't overflow -- see pow.cpp:CalculateNextWorkRequired()
    if (!consensus.fPowNoRetargeting) {
        arith_uint256 targ_max("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
        targ_max /= consensus.nPowTargetTimespan*4;
        BOOST_CHECK(UintToArith256(consensus.powLimit) < targ_max);
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, CBaseChainParams::TESTNET);
}

BOOST_AUTO_TEST_CASE(ChainParams_SIGNET_sanity)
{
    sanity_check_chainparams(*m_node.args, CBaseChainParams::SIGNET);
}

/* ---- DAA V3: calm ASERT + delayed RTT unit tests ---- */

static Consensus::Params MakeV3Params(const Consensus::Params& base)
{
    Consensus::Params p = base;
    p.nAsertActivationHeight = 5;
    p.nAsertHalfLife = 3 * 60 * 60;
    p.nAsertRttStartDelay = 15 * 60 + 2 * 60; // FTL + T
    p.nAsertRttHalfLife = 15 * 60;
    p.nAsertV2ActivationHeight = -1;
    p.nAsertV2HalfLife = 45 * 60;
    p.nDifficultyV2ForkHeight = 0;
    p.fPowAllowMinDifficultyBlocks = false;
    p.fPowNoRetargeting = false;
    return p;
}

BOOST_AUTO_TEST_CASE(asert_on_schedule_unchanged)
{
    const arith_uint256 powLimit = UintToArith256(uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    arith_uint256 ref;
    ref.SetCompact(0x1d00ffff);
    const int64_t T = 120;
    const int64_t halfLife = 3 * 60 * 60;

    arith_uint256 next = CalculateASERT(ref, T, /*nTimeDiff=*/T, /*nHeightDiff=*/0, powLimit, halfLife);
    BOOST_CHECK_EQUAL(next.GetCompact(), ref.GetCompact());
}

BOOST_AUTO_TEST_CASE(asert_behind_schedule_eases)
{
    const arith_uint256 powLimit = UintToArith256(uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    arith_uint256 ref;
    ref.SetCompact(0x1c0fffff);
    const int64_t T = 120;
    const int64_t halfLife = 3 * 60 * 60;

    const int64_t nTimeDiff = T + halfLife;
    arith_uint256 next = CalculateASERT(ref, T, nTimeDiff, 0, powLimit, halfLife);

    arith_uint256 twice = ref << 1;
    BOOST_CHECK(next > ref);
    arith_uint256 lo = (twice * 999) / 1000;
    arith_uint256 hi = (twice * 1001) / 1000;
    BOOST_CHECK(next >= lo && next <= hi);
}

BOOST_AUTO_TEST_CASE(asert_ahead_schedule_hardens)
{
    const arith_uint256 powLimit = UintToArith256(uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    arith_uint256 ref;
    ref.SetCompact(0x1c0fffff);
    const int64_t T = 120;
    const int64_t halfLife = 3 * 60 * 60;

    const int64_t nHeightDiff = halfLife / T;
    const int64_t nTimeDiff = T;
    arith_uint256 next = CalculateASERT(ref, T, nTimeDiff, nHeightDiff, powLimit, halfLife);

    arith_uint256 half = ref >> 1;
    BOOST_CHECK(next < ref);
    arith_uint256 lo = (half * 999) / 1000;
    arith_uint256 hi = (half * 1001) / 1000;
    BOOST_CHECK(next >= lo && next <= hi);
}

BOOST_AUTO_TEST_CASE(asert_clamps_to_pow_limit)
{
    const arith_uint256 powLimit = UintToArith256(uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    arith_uint256 ref = powLimit >> 1;
    const int64_t T = 120;
    const int64_t halfLife = 3 * 60 * 60;
    const int64_t nTimeDiff = T + halfLife * 40;
    arith_uint256 next = CalculateASERT(ref, T, nTimeDiff, 0, powLimit, halfLife);
    BOOST_CHECK(next <= powLimit);
    BOOST_CHECK_EQUAL(next.GetCompact(), powLimit.GetCompact());
}

BOOST_AUTO_TEST_CASE(asert_mainnet_params)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    const auto& c = chainParams->GetConsensus();
    BOOST_CHECK(c.nAsertActivationHeight >= c.nMaxFutureBlockTimeActivationHeight);
    BOOST_CHECK_EQUAL(c.nAsertActivationHeight, 271000);
    BOOST_CHECK_EQUAL(c.nAsertHalfLife, 3 * 60 * 60);
    BOOST_CHECK_EQUAL(c.nAsertRttHalfLife, 0);
    BOOST_CHECK_EQUAL(c.nAsertV2ActivationHeight, 273600);
    BOOST_CHECK_EQUAL(c.nAsertV2HalfLife, 45 * 60);
    BOOST_CHECK(c.nAsertV2ActivationHeight > c.nAsertActivationHeight);
}

BOOST_AUTO_TEST_CASE(asert_rtt_disabled_ignores_candidate_time)
{
    // Mainnet runs with nAsertRttHalfLife == 0: candidate block nTime must not
    // alter nBits even during a long stall (prevents bad-diffbits with getblocktemplate).
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    Consensus::Params params = MakeV3Params(chainParams->GetConsensus());
    params.nAsertRttHalfLife = 0;

    const int N = 20;
    std::vector<CBlockIndex> blocks(N);
    const int64_t t0 = 1700000000;
    const unsigned int nBits = 0x1c0fffff;
    for (int i = 0; i < N; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = t0 + i * params.nPowTargetSpacing;
        blocks[i].nBits = nBits;
        blocks[i].nStatus = BLOCK_VALID_TREE;
        blocks[i].phashBlock = nullptr;
    }

    CBlockHeader normalHdr;
    normalHdr.nTime = blocks[N - 1].nTime + params.nPowTargetSpacing;
    CBlockHeader stallHdr;
    stallHdr.nTime = blocks[N - 1].nTime + 2 * 60 * 60; // +2h stall

    unsigned int bitsNull = GetNextWorkRequired(&blocks[N - 1], nullptr, params);
    unsigned int bitsNormal = GetNextWorkRequired(&blocks[N - 1], &normalHdr, params);
    unsigned int bitsStall = GetNextWorkRequired(&blocks[N - 1], &stallHdr, params);
    BOOST_CHECK_EQUAL(bitsNull, bitsNormal);
    BOOST_CHECK_EQUAL(bitsNormal, bitsStall);
}

BOOST_AUTO_TEST_CASE(asert_pre_activation_uses_v2)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    Consensus::Params params = chainParams->GetConsensus();
    params.nDifficultyV2ForkHeight = 10;
    params.nAsertActivationHeight = 40;
    params.nAsertHalfLife = 3 * 60 * 60;
    params.nAsertRttHalfLife = 0;

    const int N = 40; // heights 0..39
    std::vector<CBlockIndex> blocks(N);
    const int64_t t0 = 1700000000;
    const unsigned int nBits = 0x1c0fffff;
    for (int i = 0; i < N; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = t0 + i * params.nPowTargetSpacing;
        blocks[i].nBits = nBits;
        blocks[i].nStatus = BLOCK_VALID_TREE;
        blocks[i].phashBlock = nullptr;
    }

    CBlockHeader hdr;
    hdr.nTime = blocks[38].nTime + params.nPowTargetSpacing;
    // Next height 39 (< 40) must use V2 identically
    BOOST_CHECK_EQUAL(
        GetNextWorkRequired(&blocks[38], &hdr, params),
        GetNextWorkRequiredV2(&blocks[38], &hdr, params));

    // Next height 40 (== 40) must use ASERT anchored at block 39
    hdr.nTime = blocks[39].nTime + params.nPowTargetSpacing;
    BOOST_CHECK_EQUAL(
        GetNextWorkRequired(&blocks[39], &hdr, params),
        GetNextWorkRequiredASERT(&blocks[39], &hdr, params));
}

BOOST_AUTO_TEST_CASE(asert_chain_stall_recovers)
{
    // Prior tip gap of 3h: baseline ASERT alone must ease next target.
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    Consensus::Params params = MakeV3Params(chainParams->GetConsensus());

    const int N = 40;
    std::vector<CBlockIndex> blocks(N);
    const int64_t t0 = 1700000000;
    const unsigned int nBits = 0x1c0fffff;

    for (int i = 0; i < N; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        if (i == 0) {
            blocks[i].nTime = t0;
        } else if (i < N - 1) {
            blocks[i].nTime = blocks[i - 1].nTime + params.nPowTargetSpacing;
        } else {
            blocks[i].nTime = blocks[i - 1].nTime + 3 * 60 * 60; // 3h gap on tip
        }
        blocks[i].nBits = nBits;
        blocks[i].nStatus = BLOCK_VALID_TREE;
        blocks[i].phashBlock = nullptr;
    }

    // On-time candidate: RTT silent (st = T << rtt_start); only baseline acts
    CBlockHeader hdr;
    hdr.nTime = blocks[N - 1].nTime + params.nPowTargetSpacing;

    unsigned int nextBits = GetNextWorkRequired(&blocks[N - 1], &hdr, params);

    arith_uint256 tipTarget, nextTarget;
    tipTarget.SetCompact(nBits);
    nextTarget.SetCompact(nextBits);
    BOOST_CHECK(nextTarget > tipTarget);
}

BOOST_AUTO_TEST_CASE(asert_rtt_silent_before_delay)
{
    // Normal / FTL-window solvetimes: RTT must not change nBits vs pure baseline.
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    Consensus::Params params = MakeV3Params(chainParams->GetConsensus());
    Consensus::Params noRtt = params;
    noRtt.nAsertRttHalfLife = 0;

    const int N = 20;
    std::vector<CBlockIndex> blocks(N);
    const int64_t t0 = 1700000000;
    const unsigned int nBits = 0x1c0fffff;
    for (int i = 0; i < N; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = t0 + i * params.nPowTargetSpacing;
        blocks[i].nBits = nBits;
        blocks[i].nStatus = BLOCK_VALID_TREE;
        blocks[i].phashBlock = nullptr;
    }

    // st = rtt_start exactly → still silent (only st > delay engages)
    CBlockHeader atDelay;
    atDelay.nTime = blocks[N - 1].nTime + params.nAsertRttStartDelay;
    // st just under delay
    CBlockHeader under;
    under.nTime = blocks[N - 1].nTime + params.nAsertRttStartDelay - 1;

    BOOST_CHECK_EQUAL(
        GetNextWorkRequired(&blocks[N - 1], &atDelay, params),
        GetNextWorkRequired(&blocks[N - 1], &atDelay, noRtt));
    BOOST_CHECK_EQUAL(
        GetNextWorkRequired(&blocks[N - 1], &under, params),
        GetNextWorkRequired(&blocks[N - 1], &under, noRtt));
}

BOOST_AUTO_TEST_CASE(asert_rtt_eases_only_after_delay)
{
    // Past FTL+T: RTT engages; further excess → easier than at the threshold.
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    Consensus::Params params = MakeV3Params(chainParams->GetConsensus());

    const int N = 20;
    std::vector<CBlockIndex> blocks(N);
    const int64_t t0 = 1700000000;
    const unsigned int nBits = 0x1c0fffff;
    for (int i = 0; i < N; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = t0 + i * params.nPowTargetSpacing;
        blocks[i].nBits = nBits;
        blocks[i].nStatus = BLOCK_VALID_TREE;
        blocks[i].phashBlock = nullptr;
    }

    CBlockHeader atStart;
    atStart.nTime = blocks[N - 1].nTime + params.nAsertRttStartDelay; // no RTT yet
    CBlockHeader deepStall;
    deepStall.nTime = blocks[N - 1].nTime + params.nAsertRttStartDelay + 15 * 60; // +1 RTT half-life excess

    unsigned int bitsStart = GetNextWorkRequired(&blocks[N - 1], &atStart, params);
    unsigned int bitsDeep = GetNextWorkRequired(&blocks[N - 1], &deepStall, params);

    arith_uint256 tStart, tDeep;
    tStart.SetCompact(bitsStart);
    tDeep.SetCompact(bitsDeep);
    BOOST_CHECK(tDeep > tStart);
}

BOOST_AUTO_TEST_CASE(asert_v2_mainnet_replay_unchanged)
{
    // Replay real mainnet blocks 270998..271171 to confirm V3 (3h ASERT)
    // validation is bit-for-bit unchanged before nAsertV2ActivationHeight.
    struct MainnetBlock { int height; int64_t time; unsigned int bits; };
    static const MainnetBlock kChain[] = {
        {270998, 1798504524, 0x1a0091a0u},
        {270999, 1798504545, 0x1a009da6u},
        {271000, 1798504593, 0x1a009ca7u},
        {271001, 1798504850, 0x1a009beeu},
        {271002, 1798506353, 0x1a009d4eu},
        {271003, 1798506681, 0x1a00abecu},
        {271004, 1798506939, 0x1a00ae3cu},
        {271005, 1798507054, 0x1a00afc8u},
        {271006, 1798507469, 0x1a00afb9u},
        {271007, 1798508012, 0x1a00b314u},
        {271008, 1798509180, 0x1a00b801u},
        {271009, 1798509326, 0x1a00c4cau},
        {271010, 1798510349, 0x1a00c51eu},
        {271011, 1798510363, 0x1a00d0deu},
        {271012, 1798510633, 0x1a00cf74u},
        {271013, 1798511023, 0x1a00d176u},
        {271014, 1798511499, 0x1a00d51fu},
        {271015, 1798512018, 0x1a00da0bu},
        {271016, 1798512628, 0x1a00dfb3u},
        {271017, 1798512646, 0x1a00e6dbu},
        {271018, 1798512745, 0x1a00e558u},
        {271019, 1798512868, 0x1a00e509u},
        {271020, 1798513496, 0x1a00e514u},
        {271021, 1798513634, 0x1a00ecadu},
        {271022, 1798513697, 0x1a00ecf3u},
        {271023, 1798513726, 0x1a00ec15u},
        {271024, 1798513924, 0x1a00eab5u},
        {271025, 1798513934, 0x1a00ebe3u},
        {271026, 1798514355, 0x1a00ea3au},
        {271027, 1798514388, 0x1a00eecdu},
        {271028, 1798514557, 0x1a00ed78u},
        {271029, 1798514620, 0x1a00ee38u},
        {271030, 1798515451, 0x1a00ed59u},
        {271031, 1798515801, 0x1a00f870u},
        {271032, 1798515947, 0x1a00fc23u},
        {271033, 1798516006, 0x1a00fc8fu},
        {271034, 1798516290, 0x1a00fb93u},
        {271035, 1798516499, 0x1a00fe3du},
        {271036, 1798516658, 0x1a00ffb2u},
        {271037, 1798517127, 0x1a010057u},
        {271038, 1798517280, 0x1a010626u},
        {271039, 1798517601, 0x1a0106b5u},
        {271040, 1798517663, 0x1a010a1eu},
        {271041, 1798517745, 0x1a010921u},
        {271042, 1798517776, 0x1a01087cu},
        {271043, 1798517793, 0x1a0106fau},
        {271044, 1798517863, 0x1a01053eu},
        {271045, 1798517953, 0x1a010467u},
        {271046, 1798517965, 0x1a0103e7u},
        {271047, 1798517994, 0x1a01021bu},
        {271048, 1798518258, 0x1a01009au},
        {271049, 1798518338, 0x1a0102fdu},
        {271050, 1798518379, 0x1a010252u},
        {271051, 1798518633, 0x1a010103u},
        {271052, 1798518640, 0x1a01033du},
        {271053, 1798518880, 0x1a01015cu},
        {271054, 1798519369, 0x1a01035au},
        {271055, 1798519602, 0x1a010993u},
        {271056, 1798519933, 0x1a010b82u},
        {271057, 1798520965, 0x1a010f29u},
        {271058, 1798521101, 0x1a011f82u},
        {271059, 1798521606, 0x1a011fcfu},
        {271060, 1798521781, 0x1a012701u},
        {271061, 1798522215, 0x1a01280cu},
        {271062, 1798523651, 0x1a012e11u},
        {271063, 1798523774, 0x1a0148b2u},
        {271064, 1798523875, 0x1a0148c2u},
        {271065, 1798524269, 0x1a01485bu},
        {271066, 1798524486, 0x1a014e2fu},
        {271067, 1798524519, 0x1a015045u},
        {271068, 1798524821, 0x1a014e66u},
        {271069, 1798524853, 0x1a015255u},
        {271070, 1798525544, 0x1a01506cu},
        {271071, 1798525609, 0x1a015cfau},
        {271072, 1798525928, 0x1a015bc0u},
        {271073, 1798525964, 0x1a016037u},
        {271074, 1798526053, 0x1a015e53u},
        {271075, 1798526114, 0x1a015da0u},
        {271076, 1798526260, 0x1a015c4fu},
        {271077, 1798526316, 0x1a015ce4u},
        {271078, 1798526447, 0x1a015b76u},
        {271079, 1798526638, 0x1a015bb4u},
        {271080, 1798527007, 0x1a015d4au},
        {271081, 1798527091, 0x1a0162eau},
        {271082, 1798527199, 0x1a016219u},
        {271083, 1798527407, 0x1a0161d4u},
        {271084, 1798527411, 0x1a0163d4u},
        {271085, 1798527443, 0x1a016131u},
        {271086, 1798527463, 0x1a015f33u},
        {271087, 1798527507, 0x1a015cf5u},
        {271088, 1798527571, 0x1a015b42u},
        {271089, 1798527594, 0x1a015a03u},
        {271090, 1798527637, 0x1a0157deu},
        {271091, 1798527634, 0x1a01562bu},
        {271092, 1798527672, 0x1a01537cu},
        {271093, 1798527740, 0x1a0151b3u},
        {271094, 1798527952, 0x1a015093u},
        {271095, 1798527979, 0x1a015291u},
        {271096, 1798528120, 0x1a01508eu},
        {271097, 1798528369, 0x1a015102u},
        {271098, 1798528475, 0x1a0153cfu},
        {271099, 1798528799, 0x1a015381u},
        {271100, 1798529019, 0x1a0157fau},
        {271101, 1798529441, 0x1a015a31u},
        {271102, 1798529577, 0x1a0160f6u},
        {271103, 1798529748, 0x1a016152u},
        {271104, 1798529772, 0x1a01627bu},
        {271105, 1798529978, 0x1a01604eu},
        {271106, 1798530036, 0x1a016241u},
        {271107, 1798530278, 0x1a0160dau},
        {271108, 1798530299, 0x1a01639fu},
        {271109, 1798530328, 0x1a01615fu},
        {271110, 1798530478, 0x1a015f51u},
        {271111, 1798530698, 0x1a015ffdu},
        {271112, 1798530811, 0x1a016241u},
        {271113, 1798531121, 0x1a016219u},
        {271114, 1798531570, 0x1a016671u},
        {271115, 1798532161, 0x1a016e13u},
        {271116, 1798532192, 0x1a01794du},
        {271117, 1798532184, 0x1a017727u},
        {271118, 1798532199, 0x1a017416u},
        {271119, 1798532217, 0x1a017196u},
        {271120, 1798532219, 0x1a016f2fu},
        {271121, 1798532434, 0x1a016c6au},
        {271122, 1798532974, 0x1a016ea5u},
        {271123, 1798532988, 0x1a0178a5u},
        {271124, 1798533022, 0x1a017618u},
        {271125, 1798533027, 0x1a017409u},
        {271126, 1798533040, 0x1a01714eu},
        {271127, 1798533053, 0x1a016ec8u},
        {271128, 1798533104, 0x1a016c47u},
        {271129, 1798533342, 0x1a016aaau},
        {271130, 1798533604, 0x1a016d6cu},
        {271131, 1798533617, 0x1a0170c4u},
        {271132, 1798533620, 0x1a016e3du},
        {271133, 1798533634, 0x1a016b82u},
        {271134, 1798533653, 0x1a01690bu},
        {271135, 1798533702, 0x1a0166b6u},
        {271136, 1798533759, 0x1a016515u},
        {271137, 1798533963, 0x1a0163a4u},
        {271138, 1798534213, 0x1a016591u},
        {271139, 1798534266, 0x1a01688fu},
        {271140, 1798534366, 0x1a016702u},
        {271141, 1798534387, 0x1a01668du},
        {271142, 1798534580, 0x1a016448u},
        {271143, 1798534750, 0x1a0165f4u},
        {271144, 1798534812, 0x1a01671bu},
        {271145, 1798535375, 0x1a0165c6u},
        {271146, 1798535378, 0x1a017014u},
        {271147, 1798535390, 0x1a016d54u},
        {271148, 1798535414, 0x1a016aceu},
        {271149, 1798535436, 0x1a016895u},
        {271150, 1798535457, 0x1a016652u},
        {271151, 1798535538, 0x1a01640eu},
        {271152, 1798535602, 0x1a01632au},
        {271153, 1798535607, 0x1a0161e5u},
        {271154, 1798535725, 0x1a015f4bu},
        {271155, 1798535756, 0x1a015f3fu},
        {271156, 1798536174, 0x1a015d3fu},
        {271157, 1798536784, 0x1a0163fdu},
        {271158, 1798536787, 0x1a016f58u},
        {271159, 1798536792, 0x1a016c9au},
        {271160, 1798536860, 0x1a0169ecu},
        {271161, 1798536870, 0x1a0168b7u},
        {271162, 1798537158, 0x1a01662fu},
        {271163, 1798537168, 0x1a016a10u},
        {271164, 1798537190, 0x1a016785u},
        {271165, 1798537559, 0x1a016544u},
        {271166, 1798537584, 0x1a016b04u},
        {271167, 1798537623, 0x1a0168d0u},
        {271168, 1798537769, 0x1a0166f1u},
        {271169, 1798537793, 0x1a01678bu},
        {271170, 1798537828, 0x1a016555u},
        {271171, 1798537850, 0x1a016365u},
    };

    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    const auto& params = chainParams->GetConsensus();

    const size_t n = sizeof(kChain) / sizeof(kChain[0]);
    std::vector<CBlockIndex> idx(n);
    for (size_t i = 0; i < n; ++i) {
        idx[i].pprev = i ? &idx[i - 1] : nullptr;
        idx[i].nHeight = kChain[i].height;
        idx[i].nTime = kChain[i].time;
        idx[i].nBits = kChain[i].bits;
        idx[i].nStatus = BLOCK_VALID_TREE;
        idx[i].phashBlock = nullptr;
    }

    // Blocks 271000..271171 (index 2..n-1) must match on-chain nBits exactly
    for (size_t i = 2; i < n; ++i) {
        CBlockHeader hdr;
        hdr.nTime = kChain[i].time;
        unsigned int got = GetNextWorkRequired(&idx[i - 1], &hdr, params);
        BOOST_CHECK_EQUAL(got, kChain[i].bits);
    }
}

BOOST_AUTO_TEST_CASE(asert_v2_activation_boundary)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    Consensus::Params params = chainParams->GetConsensus();
    params.nDifficultyV2ForkHeight = 5;
    params.nAsertActivationHeight = 20;
    params.nAsertHalfLife = 3 * 60 * 60;
    params.nAsertRttHalfLife = 0;
    params.nAsertV2ActivationHeight = 40;
    params.nAsertV2HalfLife = 45 * 60;

    // Build blocks 0..41 with a 45-minute lag at block 38 (so block 39 uses 3h)
    // and on-schedule block 39 (so block 40 starts V2 seamlessly), then a 45-minute
    // lag at block 40 (so block 41 eases by ~2x under 45m half-life).
    const int N = 41;
    std::vector<CBlockIndex> blocks(N);
    const int64_t t0 = 1700000000;
    const unsigned int nBits = 0x1c0fffff;
    for (int i = 0; i < N; ++i) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = t0 + i * params.nPowTargetSpacing;
        blocks[i].nBits = nBits;
        blocks[i].nStatus = BLOCK_VALID_TREE;
        blocks[i].phashBlock = nullptr;
        blocks[i].BuildSkip();
    }

    // Add 45m lag on block 38 -> next height 39 (< 40) must still use 3h half-life (2^(1/4) ≈ 1.189x)
    blocks[38].nTime += 45 * 60;
    blocks[39].nTime = blocks[38].nTime + params.nPowTargetSpacing;
    CBlockHeader hdr39;
    hdr39.nTime = blocks[38].nTime + params.nPowTargetSpacing;
    unsigned int bits39 = GetNextWorkRequired(&blocks[38], &hdr39, params);
    arith_uint256 refT, t39;
    refT.SetCompact(nBits);
    t39.SetCompact(bits39);
    // Under 3h half-life, 45m lag = 2^0.25 ≈ 1.189x (strictly < 1.25x)
    BOOST_CHECK(t39 > refT);
    BOOST_CHECK(t39 < (refT * 125) / 100);

    // Block 39 is the V2 anchor; its solvetime was exactly T=120s, so height 40 (== V2 activation)
    // must keep block 39's target unchanged (seamless activation, zero jump).
    blocks[39].nBits = bits39;
    CBlockHeader hdr40;
    hdr40.nTime = blocks[39].nTime + params.nPowTargetSpacing;
    unsigned int bits40 = GetNextWorkRequired(&blocks[39], &hdr40, params);
    BOOST_CHECK_EQUAL(bits40, bits39);

    // Now block 40 takes T + 45m -> height 41 uses 45m half-life anchored at 39 -> target ~2x!
    blocks[40].nBits = bits40;
    blocks[40].nTime = blocks[39].nTime + params.nPowTargetSpacing + 45 * 60;
    CBlockHeader hdr41;
    hdr41.nTime = blocks[40].nTime + params.nPowTargetSpacing;
    unsigned int bits41 = GetNextWorkRequired(&blocks[40], &hdr41, params);
    arith_uint256 t40, t41;
    t40.SetCompact(bits40);
    t41.SetCompact(bits41);
    arith_uint256 twice = t40 << 1;
    BOOST_CHECK(t41 >= (twice * 99) / 100 && t41 <= (twice * 101) / 100);

    // Candidate nTime must still be ignored on mainnet (nAsertRttHalfLife == 0)
    CBlockHeader stallHdr;
    stallHdr.nTime = blocks[40].nTime + 3 * 60 * 60;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[40], &stallHdr, params), bits41);
}

BOOST_AUTO_TEST_CASE(asert_v2_clamp_and_hardening)
{
    const arith_uint256 powLimit = UintToArith256(uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    arith_uint256 ref;
    ref.SetCompact(0x1c0fffff);
    const int64_t T = 120;
    const int64_t halfLife = 45 * 60;

    // Exactly 45m (2700s) ahead of schedule: (T + 60) - T*(23 + 1) = -2700 -> target halves
    arith_uint256 faster = CalculateASERT(ref, T, T + 60, /*nHeightDiff=*/23, powLimit, halfLife);
    arith_uint256 half = ref >> 1;
    BOOST_CHECK(faster >= (half * 999) / 1000 && faster <= (half * 1001) / 1000);

    // Huge lag -> clamps cleanly to powLimit without overflow
    arith_uint256 hugeLag = CalculateASERT(ref, T, T + halfLife * 100, 0, powLimit, halfLife);
    BOOST_CHECK_EQUAL(hugeLag.GetCompact(), powLimit.GetCompact());

    // Huge burst ahead -> clamps cleanly to 1 (never 0)
    arith_uint256 hugeBurst = CalculateASERT(ref, T, 0, 10000, powLimit, halfLife);
    BOOST_CHECK(hugeBurst >= arith_uint256(1));
}

BOOST_AUTO_TEST_CASE(update_time_refreshes_nbits_when_rtt_enabled)
{
    const auto chainParams = CreateChainParams(*m_node.args, CBaseChainParams::MAIN);
    Consensus::Params params = MakeV3Params(chainParams->GetConsensus());
    params.fPowAllowMinDifficultyBlocks = false;
    params.nAsertRttHalfLife = 15 * 60;

    const int N = 15;
    std::vector<CBlockIndex> blocks(N);
    const int64_t now = GetAdjustedTime();
    // Place tip 40 minutes in the past so UpdateTime() advances nTime past rttStart (17m)
    const int64_t tipTime = now - 40 * 60;
    const unsigned int nBits = 0x1c0fffff;
    for (int i = 0; i < N; ++i) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = tipTime - (N - 1 - i) * params.nPowTargetSpacing;
        blocks[i].nBits = nBits;
        blocks[i].nStatus = BLOCK_VALID_TREE;
        blocks[i].phashBlock = nullptr;
        blocks[i].BuildSkip();
    }

    CBlockHeader hdr;
    hdr.nTime = tipTime + params.nPowTargetSpacing;
    hdr.nBits = GetNextWorkRequired(&blocks[N - 1], &hdr, params);
    unsigned int oldBits = hdr.nBits;

    UpdateTime(&hdr, params, &blocks[N - 1]);
    BOOST_CHECK(hdr.nTime >= now - 5);
    BOOST_CHECK_EQUAL(hdr.nBits, GetNextWorkRequired(&blocks[N - 1], &hdr, params));
    arith_uint256 tOld, tNew;
    tOld.SetCompact(oldBits);
    tNew.SetCompact(hdr.nBits);
    BOOST_CHECK(tNew > tOld);
}

BOOST_AUTO_TEST_SUITE_END()
