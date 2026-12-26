// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bech32.h>
#include <chainparams.h>
#include <coins.h>
#include <crypto/falcon512.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/standard.h>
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
    BOOST_CHECK_EQUAL(main_params->GetConsensus().SegwitHeight, std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(main_params->GetConsensus().nFalcon512Height, std::numeric_limits<int>::max());

    const auto test_params = CreateChainParams(gArgs, CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(test_params->GetConsensus().SegwitHeight, 0);
    BOOST_CHECK_EQUAL(test_params->GetConsensus().nFalcon512Height, 0);

    const auto reg_params = CreateChainParams(gArgs, CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(reg_params->GetConsensus().SegwitHeight, 0);
    BOOST_CHECK_EQUAL(reg_params->GetConsensus().nFalcon512Height, 0);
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

BOOST_AUTO_TEST_SUITE_END()
