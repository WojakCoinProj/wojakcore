// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bech32.h>
#include <chainparams.h>
#include <chain.h>
#include <consensus/validation.h>
#include <validation.h>
#include <coins.h>
#include <crypto/falcon512.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/sigcache.h>
#include <key.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <key.h>
#include <policy/policy.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/standard.h>
#include <streams.h>
#include <util/message.h>
#include <util/strencodings.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/system.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(falcon512_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(falcon512_keygen_sign_verify)
{
    CFalconKey key1;
    BOOST_CHECK(!key1.IsValid());
    BOOST_REQUIRE(key1.MakeNewKey());
    BOOST_CHECK(key1.IsValid());
    BOOST_CHECK_EQUAL(key1.size(), FALCON512_PRIVKEY_SIZE);

    CFalconPubKey pk1 = key1.GetPubKey();
    BOOST_REQUIRE(pk1.IsValid());
    BOOST_CHECK_EQUAL(pk1.size(), FALCON512_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(pk1.data()[0], 0x09);

    // Reload secret key from raw bytes and confirm identical pubkey derivation
    CFalconKey key1_copy;
    BOOST_REQUIRE(key1_copy.Set(Span<const unsigned char>(key1.data(), key1.size())));
    BOOST_CHECK(key1_copy.GetPubKey() == pk1);

    // Invalid key sizes / corrupted header rejected
    std::vector<unsigned char> bad_sk(FALCON512_PRIVKEY_SIZE, 0x00);
    CFalconKey bad_key;
    BOOST_CHECK(!bad_key.Set(bad_sk));
    BOOST_CHECK(!bad_key.Set(Span<const unsigned char>(bad_sk.data(), 100)));

    // Sign and verify a 32-byte digest
    uint256 msg_hash = uint256S("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key1.Sign(msg_hash, sig));
    BOOST_CHECK_GE(sig.size(), FALCON512_MIN_SIG_SIZE);
    BOOST_CHECK_LE(sig.size(), FALCON512_MAX_SIG_SIZE);
    BOOST_CHECK(pk1.Verify(msg_hash, sig));

    // Flip a bit in message -> must fail
    uint256 msg_hash_flipped = msg_hash;
    msg_hash_flipped.begin()[0] ^= 0x01;
    BOOST_CHECK(!pk1.Verify(msg_hash_flipped, sig));

    // Flip a bit in signature -> must fail
    std::vector<unsigned char> sig_flipped = sig;
    sig_flipped[sig_flipped.size() / 2] ^= 0x80;
    BOOST_CHECK(!pk1.Verify(msg_hash, sig_flipped));

    // Truncated signature -> must fail
    std::vector<unsigned char> sig_trunc(sig.begin(), sig.end() - 1);
    BOOST_CHECK(!pk1.Verify(msg_hash, sig_trunc));

    // Trailing garbage byte -> must fail
    std::vector<unsigned char> sig_extra = sig;
    sig_extra.push_back(0x00);
    BOOST_CHECK(!pk1.Verify(msg_hash, sig_extra));

    // Wrong public key -> must fail
    CFalconKey key2;
    BOOST_REQUIRE(key2.MakeNewKey());
    CFalconPubKey pk2 = key2.GetPubKey();
    BOOST_CHECK(pk1 != pk2);
    BOOST_CHECK(!pk2.Verify(msg_hash, sig));
}

BOOST_AUTO_TEST_CASE(falcon512_bech32m_addresses)
{
    CFalconKey key;
    BOOST_REQUIRE(key.MakeNewKey());
    CFalconPubKey pk = key.GetPubKey();
    WitnessV2Falcon512 dest(pk);

    // OutputType parsing/formatting
    OutputType parsed;
    BOOST_CHECK(ParseOutputType("falcon512", parsed));
    BOOST_CHECK(parsed == OutputType::FALCON512);
    BOOST_CHECK_EQUAL(FormatOutputType(OutputType::FALCON512), "falcon512");

    // Check mainnet (wj1z...), testnet (twj1z...), regtest (wjrt1z...)
    const std::vector<std::pair<std::string, std::string>> chains = {
        {CBaseChainParams::MAIN, "wj1z"},
        {CBaseChainParams::TESTNET, "twj1z"},
        {CBaseChainParams::REGTEST, "wjrt1z"},
    };
    for (const auto& entry : chains) {
        const std::string& chain = entry.first;
        const std::string& prefix = entry.second;
        SelectParams(chain);
        std::string addr = EncodeDestination(dest);
        BOOST_CHECK_MESSAGE(addr.rfind(prefix, 0) == 0, "Expected prefix " + prefix + ", got " + addr);

        // Must decode as Bech32m
        auto dec = bech32::Decode(addr);
        BOOST_CHECK(dec.encoding == bech32::Encoding::BECH32M);
        BOOST_CHECK_EQUAL(dec.data[0], 2);

        // Round-trip DecodeDestination
        CTxDestination decoded = DecodeDestination(addr);
        BOOST_CHECK(decoded == CTxDestination(dest));

        // Reject Bech32 (BIP173) encoding for Witness v2
        std::string bad_bech32 = bech32::Encode(bech32::Encoding::BECH32, dec.hrp, dec.data);
        BOOST_CHECK(!IsValidDestination(DecodeDestination(bad_bech32)));

        // Script round-trip
        CScript spk = GetScriptForDestination(dest);
        BOOST_CHECK_EQUAL(spk.size(), 34U);
        BOOST_CHECK_EQUAL(spk[0], OP_2);
        BOOST_CHECK_EQUAL(spk[1], 32);

        std::vector<std::vector<unsigned char>> solutions;
        BOOST_CHECK(Solver(spk, solutions) == TxoutType::WITNESS_V2_FALCON512);
        CTxDestination extracted;
        BOOST_CHECK(ExtractDestination(spk, extracted));
        BOOST_CHECK(extracted == CTxDestination(dest));

        TxoutType stdType;
        BOOST_CHECK(IsStandard(spk, stdType));
        BOOST_CHECK(stdType == TxoutType::WITNESS_V2_FALCON512);
    }

    SelectParams(CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_CASE(falcon512_chainparams_activation)
{
    const auto main_params = CreateChainParams(gArgs, CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(main_params->GetConsensus().SegwitHeight, 288200);
    BOOST_CHECK_EQUAL(main_params->GetConsensus().nFalcon512Height, 288200);
    BOOST_CHECK(main_params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime == Consensus::BIP9Deployment::NEVER_ACTIVE);

    const auto test_params = CreateChainParams(gArgs, CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(test_params->GetConsensus().SegwitHeight, 0);
    BOOST_CHECK_EQUAL(test_params->GetConsensus().nFalcon512Height, 5000);

    const auto reg_params = CreateChainParams(gArgs, CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(reg_params->GetConsensus().SegwitHeight, 0);
    BOOST_CHECK_EQUAL(reg_params->GetConsensus().nFalcon512Height, 0);
}

BOOST_AUTO_TEST_CASE(falcon512_mainnet_activation_flags_and_coinbase)
{
    const auto main_params = CreateChainParams(gArgs, CBaseChainParams::MAIN);
    const Consensus::Params& cp = main_params->GetConsensus();
    const int act_height = cp.nFalcon512Height;
    BOOST_REQUIRE_EQUAL(act_height, 288200);
    BOOST_REQUIRE_EQUAL(cp.SegwitHeight, 288200);

    // Build synthetic block index chain around activation height: 288198 -> 288199 -> 288200 -> 288201
    CBlockIndex idx_prev2, idx_prev1, idx_act, idx_post;
    uint256 h288198 = uint256S("0000000000000000000000000000000000000000000000000000000000288198");
    uint256 h288199 = uint256S("0000000000000000000000000000000000000000000000000000000000288199");
    uint256 h288200 = uint256S("0000000000000000000000000000000000000000000000000000000000288200");
    uint256 h288201 = uint256S("0000000000000000000000000000000000000000000000000000000000288201");
    idx_prev2.nHeight = act_height - 2; idx_prev2.phashBlock = &h288198; idx_prev2.pprev = nullptr;
    idx_prev1.nHeight = act_height - 1; idx_prev1.phashBlock = &h288199; idx_prev1.pprev = &idx_prev2;
    idx_act.nHeight   = act_height;     idx_act.phashBlock   = &h288200; idx_act.pprev   = &idx_prev1;
    idx_post.nHeight  = act_height + 1; idx_post.phashBlock  = &h288201; idx_post.pprev  = &idx_act;

    // Below activation (height 288199): no WITNESS, no NULLDUMMY, no FALCON512, no TAPROOT
    BOOST_CHECK(!IsWitnessEnabled(&idx_prev2, cp));
    {
        LOCK(cs_main);
        const unsigned int flags_pre = GetBlockScriptFlags(&idx_prev1, cp);
        BOOST_CHECK((flags_pre & SCRIPT_VERIFY_P2SH) != 0);
        BOOST_CHECK((flags_pre & SCRIPT_VERIFY_WITNESS) == 0);
        BOOST_CHECK((flags_pre & SCRIPT_VERIFY_NULLDUMMY) == 0);
        BOOST_CHECK((flags_pre & SCRIPT_VERIFY_FALCON512) == 0);
        BOOST_CHECK((flags_pre & SCRIPT_VERIFY_TAPROOT) == 0);
    }

    // At and above activation (height 288200 & 288201): WITNESS, NULLDUMMY, FALCON512 active; TAPROOT still inactive
    BOOST_CHECK(IsWitnessEnabled(&idx_prev1, cp));
    BOOST_CHECK(IsWitnessEnabled(&idx_act, cp));
    {
        LOCK(cs_main);
        for (const CBlockIndex* p : {&idx_act, &idx_post}) {
            const unsigned int flags_act = GetBlockScriptFlags(p, cp);
            BOOST_CHECK((flags_act & SCRIPT_VERIFY_P2SH) != 0);
            BOOST_CHECK((flags_act & SCRIPT_VERIFY_WITNESS) != 0);
            BOOST_CHECK((flags_act & SCRIPT_VERIFY_NULLDUMMY) != 0);
            BOOST_CHECK((flags_act & SCRIPT_VERIFY_FALCON512) != 0);
            BOOST_CHECK((flags_act & SCRIPT_VERIFY_TAPROOT) == 0);
        }
    }

    // Coinbase commitment + mainnet dev-fund outputs (vout[1]=LP, vout[2]=DevVault)
    auto make_devfund_block = [&](int height) {
        CBlock blk;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript() << height << OP_0;
        const CAmount subsidy = 50 * COIN;
        const CAmount lp = (subsidy * 8) / 100;
        const CAmount dev = (subsidy * 2) / 100;
        cb.vout.emplace_back(subsidy - lp - dev, CScript() << OP_TRUE);
        cb.vout.emplace_back(lp, main_params->GetLPIncentiveScriptAtHeight(height));
        cb.vout.emplace_back(dev, main_params->GetDevVaultScriptAtHeight(height));
        blk.vtx.push_back(MakeTransactionRef(std::move(cb)));
        return blk;
    };

    // Pre-activation block 288199: GenerateCoinbaseCommitment must NOT add witness commitment
    CBlock blk_pre = make_devfund_block(act_height - 1);
    const auto commit_pre = GenerateCoinbaseCommitment(blk_pre, &idx_prev2, cp);
    BOOST_CHECK(commit_pre.empty());
    BOOST_CHECK_EQUAL(blk_pre.vtx[0]->vout.size(), 3U);
    BOOST_CHECK_EQUAL(GetWitnessCommitmentIndex(blk_pre), NO_WITNESS_COMMITMENT);

    // Activation block 288200: GenerateCoinbaseCommitment appends vout[3] while keeping vout[1..2] intact
    CBlock blk_act = make_devfund_block(act_height);
    const auto commit_act = GenerateCoinbaseCommitment(blk_act, &idx_prev1, cp);
    BOOST_CHECK(!commit_act.empty());
    BOOST_CHECK_EQUAL(blk_act.vtx[0]->vout.size(), 4U);
    BOOST_CHECK_EQUAL(GetWitnessCommitmentIndex(blk_act), 3);
    BOOST_CHECK(blk_act.vtx[0]->vout[1].scriptPubKey == main_params->GetLPIncentiveScriptAtHeight(act_height));
    BOOST_CHECK(blk_act.vtx[0]->vout[2].scriptPubKey == main_params->GetDevVaultScriptAtHeight(act_height));
    BOOST_CHECK(blk_act.vtx[0]->HasWitness());
}

BOOST_AUTO_TEST_CASE(falcon512_consensus_and_policy)
{
    CFalconKey key;
    BOOST_REQUIRE(key.MakeNewKey());
    CFalconPubKey pk = key.GetPubKey();
    WitnessV2Falcon512 dest(pk);
    CScript spk = GetScriptForDestination(dest);

    // Build a funding output and spending transaction
    CTxOut prevout(10 * COIN, spk);
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("1111111111111111111111111111111111111111111111111111111111111111"), 0);
    mtx.vout.resize(1);
    mtx.vout[0] = CTxOut(9 * COIN, spk);

    std::vector<CTxOut> spent_outputs{prevout};
    PrecomputedTransactionData txdata;
    txdata.Init(mtx, std::vector<CTxOut>(spent_outputs));

    // Verify all 7 valid sighash types pass
    const std::vector<uint8_t> valid_hashtypes = {
        SIGHASH_DEFAULT,
        SIGHASH_ALL,
        SIGHASH_NONE,
        SIGHASH_SINGLE,
        SIGHASH_ALL | SIGHASH_ANYONECANPAY,
        SIGHASH_NONE | SIGHASH_ANYONECANPAY,
        SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
    };

    const unsigned int active_flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_FALCON512;

    for (uint8_t ht : valid_hashtypes) {
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashFalcon512(sighash, mtx, 0, ht, txdata));
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(sighash, sig));
        sig.push_back(ht);

        CScriptWitness wit;
        wit.stack = {sig, std::vector<unsigned char>(pk.begin(), pk.end())};
        mtx.vin[0].scriptWitness = wit;

        CTransaction txConst(mtx);
        PrecomputedTransactionData txdataConst;
        txdataConst.Init(txConst, std::vector<CTxOut>(spent_outputs));

        ScriptError serror = SCRIPT_ERR_OK;
        BOOST_CHECK(VerifyScript(CScript(), spk, &wit, active_flags, TransactionSignatureChecker(&txConst, 0, prevout.nValue, txdataConst), &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

        // Policy & sigops checks
        CCoinsView dummy_view;
        CCoinsViewCache coins(&dummy_view);
        coins.AddCoin(mtx.vin[0].prevout, Coin(prevout, 1, false), false);
        BOOST_CHECK(!AreInputsStandard(txConst, coins, false, /* falcon512_active= */ false));
        BOOST_CHECK(AreInputsStandard(txConst, coins, false, /* falcon512_active= */ true));
        BOOST_CHECK(IsWitnessStandard(txConst, coins));
        BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), spk, &wit, active_flags), 1U);
    }

    // Invalid sighash types must fail with SCRIPT_ERR_FALCON512_SIG_HASHTYPE
    for (uint8_t bad_ht : std::vector<uint8_t>{0x04, 0x80, 0x84, 0xff}) {
        uint256 dummy_hash;
        BOOST_CHECK(!SignatureHashFalcon512(dummy_hash, mtx, 0, bad_ht, txdata));

        std::vector<unsigned char> fake_sig(FALCON512_MIN_SIG_SIZE + 10, 0x39);
        fake_sig.push_back(bad_ht);
        CScriptWitness wit;
        wit.stack = {fake_sig, std::vector<unsigned char>(pk.begin(), pk.end())};
        CTransaction txConst(mtx);
        PrecomputedTransactionData txdataConst;
        txdataConst.Init(txConst, std::vector<CTxOut>(spent_outputs));
        ScriptError serror = SCRIPT_ERR_OK;
        BOOST_CHECK(!VerifyScript(CScript(), spk, &wit, active_flags, TransactionSignatureChecker(&txConst, 0, prevout.nValue, txdataConst), &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_SIG_HASHTYPE);
    }

    // SIGHASH_SINGLE with in_pos >= vout.size() must fail
    {
        CMutableTransaction mtx_no_out = mtx;
        mtx_no_out.vout.clear();
        PrecomputedTransactionData td;
        td.Init(mtx_no_out, std::vector<CTxOut>(spent_outputs));
        uint256 sh;
        BOOST_CHECK(!SignatureHashFalcon512(sh, mtx_no_out, 0, SIGHASH_SINGLE, td));
    }

    // Soft-fork behavior before activation (SCRIPT_VERIFY_FALCON512 unset)
    {
        CScriptWitness empty_wit;
        CTransaction txConst(mtx);
        PrecomputedTransactionData txdataConst;
        txdataConst.Init(txConst, std::vector<CTxOut>(spent_outputs));
        ScriptError serror = SCRIPT_ERR_OK;
        // Without DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM -> soft-fork anyone-can-spend (passes)
        BOOST_CHECK(VerifyScript(CScript(), spk, &empty_wit, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, TransactionSignatureChecker(&txConst, 0, prevout.nValue, txdataConst), &serror));
        // With DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM -> rejected in standardness
        BOOST_CHECK(!VerifyScript(CScript(), spk, &empty_wit, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, TransactionSignatureChecker(&txConst, 0, prevout.nValue, txdataConst), &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }

    // Negative consensus cases when active
    {
        CTransaction txConst(mtx);
        PrecomputedTransactionData txdataConst;
        txdataConst.Init(txConst, std::vector<CTxOut>(spent_outputs));
        TransactionSignatureChecker checker(&txConst, 0, prevout.nValue, txdataConst);
        ScriptError serror = SCRIPT_ERR_OK;

        // Empty witness
        CScriptWitness w_empty;
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w_empty, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY);

        // Wrong stack size (1 item)
        CScriptWitness w_one;
        w_one.stack = {std::vector<unsigned char>(pk.begin(), pk.end())};
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w_one, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

        // Wrong pubkey (valid key, wrong hash)
        CFalconKey other_key;
        BOOST_REQUIRE(other_key.MakeNewKey());
        CFalconPubKey other_pk = other_key.GetPubKey();
        CScriptWitness w_wrong_pk;
        w_wrong_pk.stack = {mtx.vin[0].scriptWitness.stack[0], std::vector<unsigned char>(other_pk.begin(), other_pk.end())};
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w_wrong_pk, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

        // Corrupted signature
        CScriptWitness w_bad_sig = mtx.vin[0].scriptWitness;
        w_bad_sig.stack[0][20] ^= 0xff;
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w_bad_sig, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_SIG);

        // Non-empty scriptSig (malleated witness)
        CScript non_empty_sig;
        non_empty_sig << OP_1;
        BOOST_CHECK(!VerifyScript(non_empty_sig, spk, &mtx.vin[0].scriptWitness, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_MALLEATED);
    }

    // End-to-end SignTransaction with FillableSigningProvider
    {
        FillableSigningProvider keystore;
        BOOST_REQUIRE(keystore.AddFalconKeyPubKey(key, pk));

        CMutableTransaction unsigned_tx = mtx;
        unsigned_tx.vin[0].scriptWitness.stack.clear();

        std::map<COutPoint, Coin> coin_map;
        coin_map[unsigned_tx.vin[0].prevout] = Coin(prevout, 1, false);

        std::map<int, std::string> input_errors;
        BOOST_CHECK(SignTransaction(unsigned_tx, &keystore, coin_map, SIGHASH_ALL, input_errors));
        BOOST_CHECK(input_errors.empty());
        BOOST_CHECK_EQUAL(unsigned_tx.vin[0].scriptWitness.stack.size(), 2U);
    }
}


BOOST_AUTO_TEST_CASE(falcon512_pqclean_kat)
{
    // Official PQClean falcon-512/clean test vector (i=0, empty message,
    // testvectors-sha256: e6d6d5b0ee34ccdeabfc9d7e5487adafedec13b425f2fe991a1fa6efff3be68a)
    const std::vector<unsigned char> kat_pk_bytes = ParseHex("09026e8359bc50f0480943a8eb1503485e07a81915ce50b0ecd7481f974abd2ef79f25bda621f5a33348077daa93a4c7c40228260f6628ea8f29f6ffb8484c260fb6dc437e960b9ba03901c127a5392c3b23daa6bb1626c3a171e2563fd2a320e485b055cd96a383227142411d94b9d8ed023ecda8ffa1e809195bc3ca6000b5fe3c841d89c46b3e9320b5ca633c60abe1cfed8f8ba6e09a786594b3d681433f2cbfb9cecbabbf0f246eda0236e90e54aec2aa61802b238b6540ab888780927e6863fa839a056ccec0fee8852784540486e5be868de304b142a5af9a4454f319187ab551242f84488109ec7b4bde7c77d8a3c1a725ca8466f5f8e4df6d00302595e1af5319d2b1c60287c2a6e95d973e901641657caa67e90f5336ba80312ac2865c3cf408898296f0b9ebde2f1445fe42d5b59b450119e0118191257e7c676794a61b71247de441ee02232dcaf10562bc2862b6e5242419abe29463294a5e4ee9ae7289aff288e922ba2481e297d82ec40317df50d667a70ba6307429ae2345886f0a65fd77a9846f8e9e05960194365a454912570058430e39d6b42eff92be50db049b08830d756a455723025c8aa0e021b60a261242eea50d39295cd95eedb0b694ecc179accb4d151b0883a6e273657d79452cb29d8e930a6683c04a813ce536d584246961c06993cdb9b25bd47a5671469d3cc692c27a742275a5515da729f9d451ab07e71fe612f5b61244495136c2b84f1a7259445a990347585987043c65be281ed4b8b7d6ea0815ed25960b8275282e98bedeab75c8c5fa24a1ef3bcebb731c2e9801dd553a0dcc857eda9a7a19953a9ebe7443c529737d2a0f211486001d4cbad7848b3c0190a0b88b0b897d52b5b2b6e706afce695abbca9c46c152cb68c9c0bbbed083d3e9718c4d8d139e6b23b2c4a408b89fc026160a71e4e18a579c41a7069640bdd2e540dda1b08cb4196364db97bd76feb6caa00419698b520a07ed4f1daa16e75e74b7506d867e57ed6a1d71d7a4a47b944debb2898cba2d9862001363037d51611058507d82d6858537d0543698316bfe20b4b2687339d81fbba3a458469d80c997b97872cd4856671ed000098dc12fe88fa13e563d44ad66b4ad9e2069b17eb1eb6929034268d36747793a0400e4e868a83781b6455b8c8ca289d933b4a895b6ac44e2aac81f84ae7547c21a9203093cfb0b4de7120c833360013dae2ce841ad89ec1dda8bba0f2cd9095c9dc9f46ce06ec522bac911c7");
    const std::vector<unsigned char> kat_sk_bytes = ParseHex("59ff4001f7effd07e040ffb0822bf08213cffff3913b1440bfe80042ec4f81080ffb002fc4041041f4bf43f81f01f860c1e3a17c0fd186f8407e07dec0f7d084fc603b040f80f40e392010fd0fd084f3a081f02005141ec30bee80f02fbc185fc3fc0141f832be0bf041281ec41bc13d043f7ff821c3f03d45f80207e41f83fbff3a07f20613f104105f030c7f04efdf0123a1010fb03af81fbbe02f7defd0fdec417d103fff07ef03f7c2071c3040f40ffcf471c313ef79002d7bffad83101f3c07f27fd400440831bff3ce4414317b0820760c3efd043fbe0ffffe1beef914107807ffc6fff102fb81030401bff3e081ec3fc01360b937dfc2f3efc207d186ffff7d0c4080f832c3f7e13bffcfc40c303debc137085f4317f07d005fbce7c03f181f7ff80f80e80ff81810c2f3a085f4114507f088001f3f089ec5f38ffe0030bd03e0800c9079002f7debee73085045f830ba0fbfbe03cfc2dbcfbaeba07d100078ec8ec0e4313f0021380411fc0051430c4fb8f81041f8613b0000850fd03d0bef400400822bce4023dec1038f7bf07efb0420bffc317b141e3cf4333c0fb1c2041fc2fffff808503bf05207f02f06101003003fc1f3f0c2ec3f3e0040c31fc283188f0607df8507f13a086fbe17e082f87fc6f48fc1dc7042102001141efb0bff3a0bbffdf030fffbe07de87e41fc5ec30c2f820bdefe0fb0fb2c2fc2e82ffb180efe0bcff8dc4ebcfc1041101fc4ffce7efff2421fe10104413df01f82242101efe001f80082e3cfc00fd17fffcfc5ffd0020420c3ec2100ebef3f2431380c4007ff9004f0408123d0ba0c2e44f7c043178fff002f011ba002000f80003e7efc30c307d03a13b2bbf84144f7afc0f7a0fb042fbffc40411ffcc1f3d0fff83106ffe0fdfffeff23bef90040bef8107bf3ff3c0bc0befbbec0146044fc5ec6e82fc80060420c70001840c51010fcdc3f00f85041f84081ec023c0ff0ff0fcfff001042cbd0c1efd1401c40be0bcf01f410bff06f4303d03f10103dffde8213b07fe80f7dec0fbf0fe0430fb1fc102fbf03ff40f44efdf3bebefc10c70c0085e50ad5e14bebdc20ff14ff08bddcf22af20b1c36f8170cfafcd304f1063b1d070400fc09de0adc09fc17fb461defef20ff120b0114df2902e2ed130aff3d311ce715180bbef700080cea20f013111fffd3d6f8f20de0e6fdf404181c14fefdefddf203122df609f2071b0de5d01ee7f3171aec08d912150ce805dc170c14ed1116fceae6040ae51601f6f7172206030a05fb1e012212f5ec12ef13fb1aef0c0d12163c39cc0e1be008ebfffc0502eafce7d7e0f4ec3efaf71c03fb0ff4090d0d2f24023503f1f5f9dd19f5d80ef80bda0ddacce9f61f27ebf2d910092411fde2faf32d1b1314ef0a26fbfc093009f926290deae400300b0bf1000e0538e9eaf8c8fd073f180f0ce419261df3f21617071c0efaf717ccdcff09e4cef614eb16ebf2bacbe80122fbecea1ce70403e5eef7dce5fa32110817f5dfe010fafdf80715dce30afb0ff2f720e0f4ff0c24fce3081ef31b020f03eaf50ddc25e405f809c81e23dd0c1325013f03cfdc04f6f0090ee6f5040929ed03f8cff9ffdc03f4cb0e09ffdd21efdafaf8fb110ff82f2103e5f020eff4fbfe36f4f301f30ee20ff9fb1dee14091bfcd60e25ff28be1631e9ddfddbf801f2fe172d2417dae70dc300f10022ef112d392d26f9f4f50ce40e221812ec141ff7080b0ae7bc55e3ebf6c8e42a01fd0aea0cf3facff6e6f921e415ed0af208d00dee30ce220b0a04fd0cf51a");
    const std::vector<unsigned char> kat_sig_bytes = ParseHex("3940a6ab254506d8c1176a33c4a1b2879604b1b80df48d31dd0d399dc91d8530b72c5d9a9920f33b43c4c838f79a940cfa3113db959f608516aebad10cc3a269db613ec2bd68f483e1866a28d84d231b1330eb74fa7146a350b5d3850e4d3a74a927699082c52828975628848f6efd62a5d7186b3998b6afce9a6b7fd3b8c85e47b2977453c68f439a8f79b3c92e1e8f8aec78aa75f8b3642c4a24fe4cb24ba7ce2743cfd2f2d0cc9ca550a544d84503704a052a6707bbbb15ae5ade9cf55df5222b9b5f3b32989963570ad9c8c18b12ef27d67639d5a745298a498eeeb18cf5bf2a1672aafb293718fe5a66ffd9a264821b03d1dd7ed1646cd2afb64e13fac4b3ab25654142a449c24147c1a2b053b78c620489f547b70924c1a444959d242d7e65f9e9a2e89321277ca944d072b6c7c31ebae23aab5af844ad6f406daccc3212f0a4e55cf05ef2d0e1356d8c24449ac0da1589ecf1543709ecf35ac5334bb9d885f29ecc0fc310d6ca9d249bfb587fe8b72f337f0fb5685d3a348517c3673e928d1a210f809fc9aa8308274d0b1094ce98baa79b14c1a155739bf6c61776458a1a0c23516d53e5efe3775fedea28a422aac51a2c52b0a5b14765d46775fb1b9dfb5d18c2e994fa9cc889401ededb04d25f3cb8051ee90718f9860511de44dc8cf6237eb94935522e454aa93f8d59a77f0ff289a75c79b889db53dd7f6769b20a88c35f490b2fe4d60e357a9d0b159f4bd9ccc7997409968f93ea9ce0a563a9f3dada0c6cc890c8f362094ce2fe6176292f52dc537d15f455196d48d4629991ce152a836b3483ab5b23624bc8fc79abf3e66366c4ceaf09e1de4c70798e6b251478bed6d6812a45658d4ae72b308e152fb1cde0a93924514c48d9d94204807fd8678d2e72a846d936ccb9574d2685");

    BOOST_REQUIRE_EQUAL(kat_pk_bytes.size(), FALCON512_PUBKEY_SIZE);
    BOOST_REQUIRE_EQUAL(kat_sk_bytes.size(), FALCON512_PRIVKEY_SIZE);
    BOOST_REQUIRE(kat_sig_bytes.size() >= FALCON512_MIN_SIG_SIZE);
    BOOST_REQUIRE(kat_sig_bytes.size() <= FALCON512_MAX_SIG_SIZE);

    CFalconPubKey pk;
    pk.Set(kat_pk_bytes);
    BOOST_CHECK(pk.IsValid());

    CFalconKey sk;
    BOOST_REQUIRE(sk.Set(kat_sk_bytes));
    BOOST_CHECK(sk.IsValid());
    BOOST_CHECK(sk.GetPubKey() == pk);

    const std::vector<unsigned char> empty_msg;
    BOOST_CHECK(Falcon512Verify(kat_sig_bytes, empty_msg, kat_pk_bytes));

    // Single-bit mutation must fail
    std::vector<unsigned char> bad_sig = kat_sig_bytes;
    bad_sig[bad_sig.size() / 2] ^= 0x01;
    BOOST_CHECK(!Falcon512Verify(bad_sig, empty_msg, kat_pk_bytes));

    // Zero-padding to PQClean padded length (666 bytes) must be rejected (no witness malleability)
    BOOST_REQUIRE(kat_sig_bytes.size() < 666);
    std::vector<unsigned char> padded_sig = kat_sig_bytes;
    padded_sig.resize(666, 0x00);
    BOOST_CHECK(!Falcon512Verify(padded_sig, empty_msg, kat_pk_bytes));
}

BOOST_AUTO_TEST_CASE(falcon512_canonical_sig_and_all_hashtypes_and_malformed_witness)
{
    CFalconKey key;
    BOOST_REQUIRE(key.MakeNewKey());
    CFalconPubKey pk = key.GetPubKey();
    const CScript spk = GetScriptForDestination(WitnessV2Falcon512(pk));

    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("2222222222222222222222222222222222222222222222222222222222222222"), 0);
    mtx.vin[0].nSequence = CTxIn::SEQUENCE_FINAL;
    mtx.vout.resize(2);
    mtx.vout[0].nValue = 25 * COIN;
    mtx.vout[0].scriptPubKey = spk;
    mtx.vout[1].nValue = 24 * COIN;
    mtx.vout[1].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>{0x01, 0x02};

    CTxOut prevout(50 * COIN, spk);
    std::vector<CTxOut> spent_outputs{prevout};
    CTransaction txConst(mtx);
    PrecomputedTransactionData txdata;
    txdata.Init(txConst, std::vector<CTxOut>(spent_outputs));
    TransactionSignatureChecker checker(&txConst, 0, prevout.nValue, txdata);
    const unsigned int active_flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_FALCON512;

    // 1. Test all 256 hashtype bytes: 7 valid succeed, 249 invalid fail with SCRIPT_ERR_FALCON512_SIG_HASHTYPE
    std::vector<unsigned char> sample_sig;
    for (int ht = 0; ht <= 0xff; ++ht) {
        const uint8_t hashtype = static_cast<uint8_t>(ht);
        const bool is_valid_ht = (hashtype <= 0x03) || (hashtype >= 0x81 && hashtype <= 0x83);
        uint256 sighash;
        if (is_valid_ht) {
            BOOST_REQUIRE(SignatureHashFalcon512(sighash, txConst, 0, hashtype, txdata));
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(key.Sign(sighash, sig));
            if (sample_sig.empty() && sig.size() < 666) sample_sig = sig;
            sig.push_back(hashtype);
            CScriptWitness wit;
            wit.stack = {sig, std::vector<unsigned char>(pk.begin(), pk.end())};
            ScriptError serror = SCRIPT_ERR_OK;
            BOOST_CHECK(VerifyScript(CScript(), spk, &wit, active_flags, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
        } else {
            BOOST_CHECK(!SignatureHashFalcon512(sighash, txConst, 0, hashtype, txdata));
            std::vector<unsigned char> fake_sig(FALCON512_MIN_SIG_SIZE, 0x39);
            fake_sig.push_back(hashtype);
            CScriptWitness wit;
            wit.stack = {fake_sig, std::vector<unsigned char>(pk.begin(), pk.end())};
            ScriptError serror = SCRIPT_ERR_OK;
            BOOST_CHECK(!VerifyScript(CScript(), spk, &wit, active_flags, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_SIG_HASHTYPE);
        }
    }

    // 2. SIGHASH_DEFAULT (0x00) vs SIGHASH_ALL (0x01) must NOT be interchangeable
    {
        uint256 sh0, sh1;
        BOOST_REQUIRE(SignatureHashFalcon512(sh0, txConst, 0, SIGHASH_DEFAULT, txdata));
        BOOST_REQUIRE(SignatureHashFalcon512(sh1, txConst, 0, SIGHASH_ALL, txdata));
        BOOST_CHECK(sh0 != sh1);
        std::vector<unsigned char> sig0;
        BOOST_REQUIRE(key.Sign(sh0, sig0));
        sig0.push_back(SIGHASH_ALL); // wrong trailing byte
        CScriptWitness wit;
        wit.stack = {sig0, std::vector<unsigned char>(pk.begin(), pk.end())};
        ScriptError serror = SCRIPT_ERR_OK;
        BOOST_CHECK(!VerifyScript(CScript(), spk, &wit, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_SIG);
    }

    // 3. Zero-padding malleability rejected in consensus VerifyScript
    {
        uint256 sh;
        BOOST_REQUIRE(SignatureHashFalcon512(sh, txConst, 0, SIGHASH_ALL, txdata));
        std::vector<unsigned char> sig;
        for (int tries = 0; tries < 32; ++tries) {
            BOOST_REQUIRE(key.Sign(sh, sig));
            if (sig.size() < 666) break;
        }
        BOOST_REQUIRE(sig.size() < 666);
        std::vector<unsigned char> padded = sig;
        padded.resize(666, 0x00);
        padded.push_back(SIGHASH_ALL);
        CScriptWitness wit;
        wit.stack = {padded, std::vector<unsigned char>(pk.begin(), pk.end())};
        ScriptError serror = SCRIPT_ERR_OK;
        BOOST_CHECK(!VerifyScript(CScript(), spk, &wit, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_SIG);

        // Appending 1 trailing byte also rejected
        std::vector<unsigned char> extra = sig;
        extra.push_back(0x00);
        extra.push_back(SIGHASH_ALL);
        wit.stack[0] = extra;
        BOOST_CHECK(!VerifyScript(CScript(), spk, &wit, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_SIG);
    }

    // 4. Exhaustive malformed witness shapes
    {
        uint256 sh;
        BOOST_REQUIRE(SignatureHashFalcon512(sh, txConst, 0, SIGHASH_ALL, txdata));
        std::vector<unsigned char> valid_sig;
        BOOST_REQUIRE(key.Sign(sh, valid_sig));
        valid_sig.push_back(SIGHASH_ALL);
        std::vector<unsigned char> pk_vec(pk.begin(), pk.end());
        ScriptError serror = SCRIPT_ERR_OK;

        // 3 stack items
        CScriptWitness w3;
        w3.stack = {valid_sig, pk_vec, {0x00}};
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w3, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

        // Oversize pubkey (898 bytes)
        std::vector<unsigned char> pk_over = pk_vec;
        pk_over.push_back(0x00);
        CScriptWitness w_pk_over;
        w_pk_over.stack = {valid_sig, pk_over};
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w_pk_over, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_PUBKEY);

        // Undersize pubkey (896 bytes)
        std::vector<unsigned char> pk_under(pk_vec.begin(), pk_vec.end() - 1);
        CScriptWitness w_pk_under;
        w_pk_under.stack = {valid_sig, pk_under};
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w_pk_under, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_PUBKEY);

        // Invalid mod-q coefficient >= 12289 (all 0xff after 0x09 header)
        std::vector<unsigned char> pk_badq(FALCON512_PUBKEY_SIZE, 0xff);
        pk_badq[0] = 0x09;
        BOOST_CHECK(!Falcon512ValidatePubKey(pk_badq));
        CScriptWitness w_badq;
        w_badq.stack = {valid_sig, pk_badq};
        BOOST_CHECK(!VerifyScript(CScript(), spk, &w_badq, active_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_PUBKEY);

        // Zero-length sig, 42-byte sig, 754-byte sig
        for (size_t bad_len : std::vector<size_t>{0, FALCON512_MIN_SIG_SIZE, FALCON512_MAX_SIG_SIZE + 2}) {
            CScriptWitness w_sz;
            w_sz.stack = {std::vector<unsigned char>(bad_len, 0x39), pk_vec};
            BOOST_CHECK(!VerifyScript(CScript(), spk, &w_sz, active_flags, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_FALCON512_SIG_SIZE);
        }

        // Non-32-byte Witness v2 program (20 bytes) remains upgradable (not treated as Falcon-512)
        CScript spk_v2_20 = CScript() << OP_2 << std::vector<unsigned char>(20, 0xab);
        CScriptWitness w_empty;
        BOOST_CHECK(VerifyScript(CScript(), spk_v2_20, &w_empty, active_flags, checker, &serror));
        BOOST_CHECK(!VerifyScript(CScript(), spk_v2_20, &w_empty, active_flags | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
}

BOOST_AUTO_TEST_CASE(falcon512_mixed_ecdsa_sigops_sigcache_descriptors)
{
    // 1. Mixed 3-input transaction: P2PKH (ECDSA) + P2WPKH (ECDSA) + Witness v2 Falcon-512
    CKey ecdsa_legacy, ecdsa_segwit;
    ecdsa_legacy.MakeNewKey(true);
    ecdsa_segwit.MakeNewKey(true);
    CFalconKey falcon_key;
    BOOST_REQUIRE(falcon_key.MakeNewKey());
    CFalconPubKey falcon_pk = falcon_key.GetPubKey();

    const CScript spk0 = GetScriptForDestination(PKHash(ecdsa_legacy.GetPubKey()));
    const CScript spk1 = GetScriptForDestination(WitnessV0KeyHash(ecdsa_segwit.GetPubKey()));
    const CScript spk2 = GetScriptForDestination(WitnessV2Falcon512(falcon_pk));

    FillableSigningProvider keystore;
    BOOST_REQUIRE(keystore.AddKey(ecdsa_legacy));
    BOOST_REQUIRE(keystore.AddKey(ecdsa_segwit));
    BOOST_REQUIRE(keystore.AddFalconKeyPubKey(falcon_key, falcon_pk));

    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(3);
    mtx.vin[0].prevout = COutPoint(uint256S("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 0);
    mtx.vin[1].prevout = COutPoint(uint256S("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), 1);
    mtx.vin[2].prevout = COutPoint(uint256S("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"), 2);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 29 * COIN;
    mtx.vout[0].scriptPubKey = spk2;

    std::vector<CTxOut> spent{CTxOut(10 * COIN, spk0), CTxOut(10 * COIN, spk1), CTxOut(10 * COIN, spk2)};
    std::map<COutPoint, Coin> coin_map;
    for (size_t i = 0; i < 3; ++i) coin_map[mtx.vin[i].prevout] = Coin(spent[i], 1, false);

    std::map<int, std::string> input_errors;
    BOOST_REQUIRE(SignTransaction(mtx, &keystore, coin_map, SIGHASH_ALL, input_errors));
    BOOST_CHECK(input_errors.empty());

    const CTransaction txConst(mtx);
    PrecomputedTransactionData txdata;
    txdata.Init(txConst, std::vector<CTxOut>(spent));
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS;

    // Verify with CachingTransactionSignatureChecker twice (second hits Falcon-512 sigcache)
    for (int pass = 0; pass < 2; ++pass) {
        const bool store = (pass == 0);
        for (size_t i = 0; i < 3; ++i) {
            ScriptError serror = SCRIPT_ERR_OK;
            CachingTransactionSignatureChecker checker(&txConst, i, spent[i].nValue, store, txdata);
            BOOST_CHECK(VerifyScript(txConst.vin[i].scriptSig, spent[i].scriptPubKey, &txConst.vin[i].scriptWitness, flags, checker, &serror));
            BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
        }
    }

    // 2. CountWitnessSigOps soft-fork gating & P2SH exclusion regression test
    const unsigned int pre_flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    const unsigned int post_flags = pre_flags | SCRIPT_VERIFY_FALCON512;
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), spk2, &txConst.vin[2].scriptWitness, pre_flags), 0U);
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), spk2, &txConst.vin[2].scriptWitness, post_flags), 1U);
    // P2SH-wrapped Witness v2 must count 0 sigops (not Falcon-512)
    const CScript p2sh_spk = GetScriptForDestination(ScriptHash(spk2));
    const CScript p2sh_sig = CScript() << ToByteVector(spk2);
    BOOST_CHECK_EQUAL(CountWitnessSigOps(p2sh_sig, p2sh_spk, &txConst.vin[2].scriptWitness, post_flags), 0U);

    // 3. Descriptor GetOutputType regression test (WitnessV0KeyHash/ScriptHash -> BECH32, WitnessV2Falcon512 -> FALCON512)
    SelectParams(CBaseChainParams::REGTEST);
    FlatSigningProvider dummy_provider;
    std::string desc_err;
    auto d_wpkh = Parse("addr(" + EncodeDestination(WitnessV0KeyHash(ecdsa_segwit.GetPubKey())) + ")", dummy_provider, desc_err);
    BOOST_REQUIRE(d_wpkh);
    BOOST_CHECK(d_wpkh->GetOutputType() == OutputType::BECH32);

    auto d_wsh = Parse("addr(" + EncodeDestination(WitnessV0ScriptHash(spk0)) + ")", dummy_provider, desc_err);
    BOOST_REQUIRE(d_wsh);
    BOOST_CHECK(d_wsh->GetOutputType() == OutputType::BECH32);

    auto d_falcon = Parse("addr(" + EncodeDestination(WitnessV2Falcon512(falcon_pk)) + ")", dummy_provider, desc_err);
    BOOST_REQUIRE(d_falcon);
    BOOST_CHECK(d_falcon->GetOutputType() == OutputType::FALCON512);

    auto d_raw_wpkh = Parse("raw(" + HexStr(spk1) + ")", dummy_provider, desc_err);
    BOOST_REQUIRE(d_raw_wpkh);
    BOOST_CHECK(d_raw_wpkh->GetOutputType() == OutputType::BECH32);

    auto d_raw_falcon = Parse("raw(" + HexStr(spk2) + ")", dummy_provider, desc_err);
    BOOST_REQUIRE(d_raw_falcon);
    BOOST_CHECK(d_raw_falcon->GetOutputType() == OutputType::FALCON512);
}

BOOST_AUTO_TEST_CASE(falcon512_deterministic_keygen)
{
    std::array<unsigned char, 32> priv1{}, priv2{}, cc1{}, cc2{};
    priv1.fill(0x42);
    priv2.fill(0x43);
    cc1.fill(0x99);
    cc2.fill(0x9A);

    CFalconKey k1a, k1b, k2, k3, k4;
    BOOST_REQUIRE(k1a.DeriveFromExtendedKeyV2(priv1, cc1, 0));
    BOOST_REQUIRE(k1b.DeriveFromExtendedKeyV2(priv1, cc1, 0));
    BOOST_REQUIRE(k2.DeriveFromExtendedKeyV2(priv2, cc1, 0));
    BOOST_REQUIRE(k3.DeriveFromExtendedKeyV2(priv1, cc2, 0));
    BOOST_REQUIRE(k4.DeriveFromExtendedKeyV2(priv1, cc1, 1));

    BOOST_CHECK(k1a.GetPubKey() == k1b.GetPubKey());
    BOOST_CHECK(std::equal(k1a.begin(), k1a.end(), k1b.begin()));
    BOOST_CHECK(k1a.GetPubKey() != k2.GetPubKey());
    BOOST_CHECK(k1a.GetPubKey() != k3.GetPubKey());
    BOOST_CHECK(k1a.GetPubKey() != k4.GetPubKey());

    // Wrong lengths rejected
    std::array<unsigned char, 16> short_seed{};
    CFalconKey bad;
    BOOST_CHECK(!bad.DeriveFromExtendedKeyV2(short_seed, cc1, 0));
    BOOST_CHECK(!bad.DeriveFromExtendedKeyV2(priv1, short_seed, 0));
    BOOST_CHECK(!bad.MakeDeterministicKey(short_seed));

    // Deterministic key signs and verifies normally
    uint256 msg = uint256S("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(k1a.Sign(msg, sig));
    BOOST_CHECK(k1b.GetPubKey().Verify(msg, sig));
}

BOOST_AUTO_TEST_CASE(falcon512_fee_size_estimation)
{
    CFalconKey key;
    BOOST_REQUIRE(key.MakeNewKey());
    CFalconPubKey pk = key.GetPubKey();
    WitnessV2Falcon512 dest(pk);

    // Measure 200 real Falcon-512 signatures vs dummy size (FALCON512_MAX_SIG_SIZE + 1 = 753)
    size_t min_sig = 99999, max_sig = 0, total_sig = 0;
    constexpr int N = 200;
    for (int i = 0; i < N; ++i) {
        uint256 h = Hash(Span<const unsigned char>(reinterpret_cast<const unsigned char*>(&i), sizeof(i)));
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(h, sig));
        min_sig = std::min(min_sig, sig.size());
        max_sig = std::max(max_sig, sig.size());
        total_sig += sig.size();
    }
    const double avg_sig = static_cast<double>(total_sig) / N;
    BOOST_CHECK_LE(max_sig, FALCON512_MAX_SIG_SIZE);
    BOOST_CHECK_GE(min_sig, FALCON512_MIN_SIG_SIZE);

    // DummySignatureCreator must never underpay (dummy sig == FALCON512_MAX_SIG_SIZE + 1)
    FlatSigningProvider empty_provider;
    std::vector<unsigned char> dummy_sig;
    CFalconPubKey dummy_pk;
    BOOST_REQUIRE(DUMMY_SIGNATURE_CREATOR.CreateFalconSig(empty_provider, dummy_sig, dest, dummy_pk));
    BOOST_CHECK_EQUAL(dummy_sig.size(), FALCON512_MAX_SIG_SIZE + 1);
    BOOST_CHECK_EQUAL(dummy_pk.size(), FALCON512_PUBKEY_SIZE);

    // Over-estimation on a full Falcon-512 input (~430 vbytes actual vs ~454 vbytes dummy) is tight (< 7%)
    const double actual_vbytes = 41.0 + (avg_sig + 1.0 + FALCON512_PUBKEY_SIZE + 6.0) / 4.0;
    const double dummy_vbytes = 41.0 + (dummy_sig.size() + dummy_pk.size() + 6.0) / 4.0;
    const double overestimate_pct = (dummy_vbytes - actual_vbytes) / actual_vbytes * 100.0;
    BOOST_CHECK_GT(overestimate_pct, 0.0);
    BOOST_CHECK_LT(overestimate_pct, 7.0);
}

BOOST_AUTO_TEST_CASE(falcon512_psbt_roundtrip_and_tamper)
{
    CFalconKey key;
    BOOST_REQUIRE(key.MakeNewKey());
    CFalconPubKey pk = key.GetPubKey();
    WitnessV2Falcon512 dest(pk);
    CScript spk = GetScriptForDestination(dest);

    CTxOut prevout(10 * COIN, spk);
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("2222222222222222222222222222222222222222222222222222222222222222"), 0);
    mtx.vout.resize(1);
    mtx.vout[0] = CTxOut(9 * COIN, spk);

    // Build real signature
    PrecomputedTransactionData txdata;
    txdata.Init(mtx, {prevout});
    uint256 sighash;
    BOOST_REQUIRE(SignatureHashFalcon512(sighash, mtx, 0, SIGHASH_ALL, txdata));
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key.Sign(sighash, sig));
    sig.push_back(SIGHASH_ALL);

    // 1. Serialize & unserialize PSBT with WojakCoin proprietary fields + unrelated 0xFC unknown key
    PartiallySignedTransaction psbt_pk(mtx);
    psbt_pk.inputs[0].witness_utxo = prevout;
    psbt_pk.inputs[0].falcon_pubkey = pk;
    std::vector<unsigned char> other_prop_key = {0xFC, 0x04, 't', 'e', 's', 't', 0x01};
    std::vector<unsigned char> other_prop_val = {0xDE, 0xAD, 0xBE, 0xEF};
    psbt_pk.inputs[0].unknown[other_prop_key] = other_prop_val;

    PartiallySignedTransaction psbt_sig(mtx);
    psbt_sig.inputs[0].witness_utxo = prevout;
    psbt_sig.inputs[0].falcon_sig = sig;

    // Round-trip both through binary serialization
    CDataStream ss1(SER_NETWORK, PROTOCOL_VERSION);
    ss1 << psbt_pk;
    PartiallySignedTransaction psbt_pk2;
    ss1 >> psbt_pk2;
    BOOST_CHECK(psbt_pk2.inputs[0].falcon_pubkey == pk);
    BOOST_CHECK(psbt_pk2.inputs[0].falcon_sig.empty());
    BOOST_CHECK(psbt_pk2.inputs[0].unknown.at(other_prop_key) == other_prop_val);

    CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
    ss2 << psbt_sig;
    PartiallySignedTransaction psbt_sig2;
    ss2 >> psbt_sig2;
    BOOST_CHECK(!psbt_sig2.inputs[0].falcon_pubkey.IsValid());
    BOOST_CHECK(psbt_sig2.inputs[0].falcon_sig == sig);

    // 2. Merge (combinepsbt) and finalize valid PSBT with DUMMY_SIGNING_PROVIDER
    BOOST_REQUIRE(psbt_pk2.Merge(psbt_sig2));
    BOOST_CHECK(psbt_pk2.inputs[0].falcon_pubkey == pk);
    BOOST_CHECK(psbt_pk2.inputs[0].falcon_sig == sig);

    PartiallySignedTransaction psbt_tampered = psbt_pk2;
    BOOST_CHECK(FinalizePSBT(psbt_pk2));
    BOOST_CHECK(PSBTInputSigned(psbt_pk2.inputs[0]));
    BOOST_CHECK_EQUAL(psbt_pk2.inputs[0].final_script_witness.stack.size(), 2U);
    BOOST_CHECK(!psbt_pk2.inputs[0].falcon_pubkey.IsValid());
    BOOST_CHECK(psbt_pk2.inputs[0].falcon_sig.empty());

    // 3. Tampered signature (1-bit flip) MUST be rejected at FinalizePSBT
    psbt_tampered.inputs[0].falcon_sig[25] ^= 0x01;
    BOOST_CHECK(!FinalizePSBT(psbt_tampered));
    BOOST_CHECK(!PSBTInputSigned(psbt_tampered.inputs[0]));
}

BOOST_AUTO_TEST_CASE(falcon512_descriptors)
{
    CFalconKey fkey;
    BOOST_REQUIRE(fkey.MakeNewKey());
    CFalconPubKey fpk = fkey.GetPubKey();
    WitnessV2Falcon512 dest(fpk);
    CScript expected_spk = GetScriptForDestination(dest);

    // 1. Static pubkey descriptor
    {
        std::string raw = "falcon512(" + HexStr(fpk) + ")";
        FlatSigningProvider prov;
        std::string err;
        auto desc = Parse(raw, prov, err, false);
        BOOST_REQUIRE(desc != nullptr);
        BOOST_CHECK(!desc->IsRange());
        BOOST_CHECK(desc->IsSolvable());
        BOOST_CHECK(desc->IsSingleType());
        BOOST_CHECK(desc->GetOutputType() == OutputType::FALCON512);
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(desc->Expand(0, prov, scripts, out));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        BOOST_CHECK(scripts[0] == expected_spk);
        CFalconPubKey got_pk;
        BOOST_CHECK(out.GetFalconPubKey(dest, got_pk) && got_pk == fpk);

        // InferDescriptor returns falcon512(<hex pk>)#checksum
        auto inferred = InferDescriptor(expected_spk, out);
        BOOST_REQUIRE(inferred != nullptr);
        BOOST_CHECK_EQUAL(inferred->ToString(), desc->ToString());
    }

    // 2. Static secret key descriptor
    {
        std::string raw = "falcon512(" + HexStr(fkey) + ")";
        FlatSigningProvider prov;
        std::string err;
        auto desc = Parse(raw, prov, err, false);
        BOOST_REQUIRE(desc != nullptr);
        BOOST_CHECK(prov.HaveFalconKey(dest));
        std::string priv_str;
        BOOST_REQUIRE(desc->ToPrivateString(prov, priv_str));
        BOOST_CHECK(priv_str.rfind("falcon512(" + HexStr(fkey) + ")#", 0) == 0);
        // Public ToString must NOT leak secret key
        BOOST_CHECK(desc->ToString().rfind("falcon512(" + HexStr(fpk) + ")#", 0) == 0);
    }

    // 3. Ranged quantum-safe v2 all-hardened deterministic Falcon-512 descriptor + DescriptorCache round-trip
    {
        // Fixed seed for deterministic vector verification
        std::array<unsigned char, 32> fixed_seed{};
        for (size_t i = 0; i < fixed_seed.size(); ++i) fixed_seed[i] = static_cast<unsigned char>(i + 1);
        CExtKey master;
        master.SetSeed(fixed_seed.data(), fixed_seed.size());

        // Non-hardened paths or non-hardened wildcards MUST be rejected
        {
            FlatSigningProvider bad_prov;
            std::string bad_err;
            BOOST_CHECK(Parse("falcon512(" + EncodeExtKey(master) + "/512'/0'/0'/0/*)", bad_prov, bad_err, false) == nullptr);
            BOOST_CHECK(Parse("falcon512(" + EncodeExtKey(master) + "/512'/0'/0'/0'/*)", bad_prov, bad_err, false) == nullptr);
            BOOST_CHECK(Parse("falcon512(" + EncodeExtKey(master) + "/512'/0'/0'/0/*')", bad_prov, bad_err, false) == nullptr);
        }

        std::string raw = "falcon512(" + EncodeExtKey(master) + "/512'/0'/0'/0'/*')";
        FlatSigningProvider prov;
        std::string err;
        auto desc = Parse(raw, prov, err, false);
        BOOST_REQUIRE(desc != nullptr);
        BOOST_CHECK(desc->IsRange());
        BOOST_CHECK(desc->GetOutputType() == OutputType::FALCON512);

        // Public ToString() MUST NOT contain xpub, tpub, or any 33-byte ECDSA pubkey
        std::string pub_str = desc->ToString();
        BOOST_CHECK(pub_str.find("xpub") == std::string::npos);
        BOOST_CHECK(pub_str.find("tpub") == std::string::npos);
        BOOST_CHECK(pub_str.find(HexStr(master.Neuter().pubkey)) == std::string::npos);
        BOOST_CHECK(pub_str.rfind("falcon512(id:", 0) == 0);

        // Private ToPrivateString() preserves xprv backup/restore form
        std::string priv_str;
        BOOST_REQUIRE(desc->ToPrivateString(prov, priv_str));
        BOOST_CHECK(priv_str.rfind("falcon512(" + EncodeExtKey(master) + "/512'/0'/0'/0'/*')#", 0) == 0);

        DescriptorCache cache;
        std::vector<CScript> s0, s1, s0_cached;
        FlatSigningProvider out0, out1, out0_cached, out0_priv;
        BOOST_REQUIRE(desc->Expand(0, prov, s0, out0, &cache));
        BOOST_REQUIRE(desc->Expand(1, prov, s1, out1, &cache));
        BOOST_CHECK(s0[0] != s1[0]);
        // Fixed deterministic v2 test vectors for seed 0x01..0x20 at m/512'/0'/0'/0'/*'
        BOOST_CHECK_EQUAL(HexStr(s0[0]), "5220b681fae7ea24e4e88bc1a9248117cad3f2d3b00b9e0c3dab032d42bb402926b1");
        BOOST_CHECK_EQUAL(HexStr(s1[0]), "52209f13461e7e21bf0f92c92a4f117687823011179777dbd3f741dd6709899737b1");

        // ExpandFromCache works with empty provider (simulating locked wallet)
        BOOST_REQUIRE(desc->ExpandFromCache(0, cache, s0_cached, out0_cached));
        BOOST_CHECK(s0_cached[0] == s0[0]);

        // ExpandPrivate derives the matching CFalconKey
        desc->ExpandPrivate(0, prov, out0_priv);
        CTxDestination d0;
        BOOST_REQUIRE(ExtractDestination(s0[0], d0));
        const auto* fdest0 = boost::get<WitnessV2Falcon512>(&d0);
        BOOST_REQUIRE(fdest0 != nullptr);
        CFalconKey derived_sk;
        BOOST_REQUIRE(out0_priv.GetFalconKey(*fdest0, derived_sk));
        BOOST_CHECK(WitnessV2Falcon512(derived_sk.GetPubKey()) == *fdest0);
    }

    // 4. Nested sh(falcon512(...)) and wsh(falcon512(...)) must be rejected
    {
        FlatSigningProvider prov;
        std::string err;
        BOOST_CHECK(Parse("sh(falcon512(" + HexStr(fpk) + "))", prov, err, false) == nullptr);
        BOOST_CHECK(Parse("wsh(falcon512(" + HexStr(fpk) + "))", prov, err, false) == nullptr);
    }
}

BOOST_AUTO_TEST_CASE(falcon512_dust_and_signmessage)
{
    CFalconKey key, other_key;
    BOOST_REQUIRE(key.MakeNewKey());
    BOOST_REQUIRE(other_key.MakeNewKey());
    CFalconPubKey pk = key.GetPubKey();
    WitnessV2Falcon512 dest(pk);
    CScript spk = GetScriptForDestination(dest);

    // Dust threshold for Falcon-512 output at default 3000 sat/kvB:
    // 43B output + 41B input non-witness + 1560/4 (390) witness vbytes = 474 vB -> 1422 satoshis
    CTxOut falcon_out(1000, spk);
    CAmount falcon_dust = GetDustThreshold(falcon_out, CFeeRate(DUST_RELAY_TX_FEE));
    BOOST_CHECK_EQUAL(falcon_dust, 1422);

    // MessageSignFalcon & MessageVerify round-trip
    std::string addr = EncodeDestination(dest);
    std::string other_addr = EncodeDestination(WitnessV2Falcon512(other_key.GetPubKey()));
    std::string sig;
    BOOST_REQUIRE(MessageSignFalcon(key, "WojakCoin Quantum Safe!", sig));
    BOOST_CHECK(MessageVerify(addr, sig, "WojakCoin Quantum Safe!") == MessageVerificationResult::OK);
    BOOST_CHECK(MessageVerify(addr, sig, "Wrong message") == MessageVerificationResult::ERR_NOT_SIGNED);
    BOOST_CHECK(MessageVerify(other_addr, sig, "WojakCoin Quantum Safe!") == MessageVerificationResult::ERR_NOT_SIGNED);

    // Cross-format non-confusion: Falcon WF2 signature must fail for legacy ECDSA address,
    // and ECDSA 65-byte compact signature must fail for Falcon-512 address.
    CKey ecdsa_key;
    ecdsa_key.MakeNewKey(true);
    std::string ecdsa_addr = EncodeDestination(PKHash(ecdsa_key.GetPubKey()));
    std::string ecdsa_sig;
    BOOST_REQUIRE(MessageSign(ecdsa_key, "WojakCoin Quantum Safe!", ecdsa_sig));
    BOOST_CHECK(MessageVerify(ecdsa_addr, ecdsa_sig, "WojakCoin Quantum Safe!") == MessageVerificationResult::OK);
    BOOST_CHECK(MessageVerify(ecdsa_addr, sig, "WojakCoin Quantum Safe!") != MessageVerificationResult::OK);
    BOOST_CHECK(MessageVerify(addr, ecdsa_sig, "WojakCoin Quantum Safe!") != MessageVerificationResult::OK);
}

BOOST_AUTO_TEST_CASE(falcon512_psbt_bounds_dos)
{
    // Verify PSBTInput::Unserialize rejects oversized/invalid CompactSize lengths for
    // proprietary Falcon-512 pubkey and signature fields without allocating huge buffers.
    auto make_bad_input = [](uint8_t subtype, uint64_t claimed_len) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << MakeWojakPSBTProprietaryKey(subtype);
        WriteCompactSize(ss, claimed_len);
        // Only write 4 dummy bytes (stream doesn't even contain claimed_len bytes)
        unsigned char dummy[4] = {0, 0, 0, 0};
        ss.write(reinterpret_cast<const char*>(dummy), sizeof(dummy));
        ss << uint8_t{0x00}; // separator
        return ss;
    };

    // Huge pubkey length (10 MB) -> immediate size error, no allocation
    {
        CDataStream ss = make_bad_input(PSBT_WOJAK_IN_FALCON512_PUBKEY, 10000000);
        PSBTInput in;
        BOOST_CHECK_THROW(ss >> in, std::ios_base::failure);
    }
    // Wrong pubkey length (896 bytes)
    {
        CDataStream ss = make_bad_input(PSBT_WOJAK_IN_FALCON512_PUBKEY, FALCON512_PUBKEY_SIZE - 1);
        PSBTInput in;
        BOOST_CHECK_THROW(ss >> in, std::ios_base::failure);
    }
    // Huge signature length (10 MB) -> immediate size error, no allocation
    {
        CDataStream ss = make_bad_input(PSBT_WOJAK_IN_FALCON512_SIG, 10000000);
        PSBTInput in;
        BOOST_CHECK_THROW(ss >> in, std::ios_base::failure);
    }
    // Too-short signature length (10 bytes)
    {
        CDataStream ss = make_bad_input(PSBT_WOJAK_IN_FALCON512_SIG, 10);
        PSBTInput in;
        BOOST_CHECK_THROW(ss >> in, std::ios_base::failure);
    }
    // Too-long signature length (FALCON512_MAX_SIG_SIZE + 2)
    {
        CDataStream ss = make_bad_input(PSBT_WOJAK_IN_FALCON512_SIG, FALCON512_MAX_SIG_SIZE + 2);
        PSBTInput in;
        BOOST_CHECK_THROW(ss >> in, std::ios_base::failure);
    }
}

BOOST_AUTO_TEST_SUITE_END()

