// Copyright (c) 2026 The WojakCoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/falcon512.h>
#include <pubkey.h>
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <cstdint>
#include <vector>

void initialize()
{
    static const ECCVerifyHandle verify_handle;
}

void test_one_input(const std::vector<uint8_t>& buffer)
{
    FuzzedDataProvider fdp(buffer.data(), buffer.size());
    const uint8_t mode = fdp.ConsumeIntegral<uint8_t>();
    const CAmount amount = fdp.ConsumeIntegralInRange<CAmount>(0, 21000000LL * 100000000LL);
    unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_FALCON512;
    if (fdp.ConsumeBool()) flags |= SCRIPT_VERIFY_STRICTENC | SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_NULLDUMMY;
    if (fdp.ConsumeBool()) flags |= SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM;

    CScriptWitness witness;
    std::vector<unsigned char> prog(32, 0);
    if ((mode & 1) == 0) {
        // Witness v2 with matching SHA256(pk) so execution reaches Falcon512Verify
        auto pk = fdp.ConsumeBytes<unsigned char>(FALCON512_PUBKEY_SIZE);
        if (pk.size() == FALCON512_PUBKEY_SIZE && (mode & 2) != 0) pk[0] = 0x09;
        auto sig = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, FALCON512_MAX_SIG_SIZE + 16));
        CSHA256().Write(pk.data(), pk.size()).Finalize(prog.data());
        witness.stack.push_back(std::move(sig));
        witness.stack.push_back(std::move(pk));
        if (fdp.ConsumeBool()) {
            witness.stack.push_back(fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 64)));
        }
    } else {
        // Arbitrary witness stack and program
        prog = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 40));
        const size_t n_items = fdp.ConsumeIntegralInRange<size_t>(0, 4);
        for (size_t i = 0; i < n_items; ++i) {
            witness.stack.push_back(fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 1024)));
        }
    }

    CScript scriptPubKey;
    scriptPubKey << OP_2 << prog;
    const auto sig_bytes = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 64));
    const CScript scriptSig(sig_bytes.begin(), sig_bytes.end());

    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256::ONE, 0);
    mtx.vin[0].scriptSig = scriptSig;
    mtx.vin[0].scriptWitness = witness;
    mtx.vout.resize(1);
    mtx.vout[0].nValue = amount;
    mtx.vout[0].scriptPubKey = scriptPubKey;

    const CTransaction tx(mtx);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut(amount, scriptPubKey)});
    TransactionSignatureChecker checker(&tx, 0, amount, txdata);
    ScriptError serror = SCRIPT_ERR_OK;
    (void)VerifyScript(scriptSig, scriptPubKey, &witness, flags, checker, &serror);
}
