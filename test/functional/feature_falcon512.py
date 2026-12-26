#!/usr/bin/env python3
# Copyright (c) 2026 The WojakCoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Witness v2 Falcon-512 post-quantum addresses, transactions, encrypted wallet, persistence, and invalid witness rejection in mempool and blocks."""

from decimal import Decimal
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import CBlock, CTransaction, FromHex, ToHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class Falcon512Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-conf=bitcoin.conf"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Generate blocks and verify coinbase maturity")
        node.generatetoaddress(105, node.getnewaddress("", "legacy"))

        self.log.info("Generate Falcon-512 Bech32m address (wjrt1z...)")
        addr1 = node.getnewaddress("pq1", "falcon512")
        assert addr1.startswith("wjrt1z"), f"Expected wjrt1z... address, got {addr1}"

        val = node.validateaddress(addr1)
        assert_equal(val["isvalid"], True)
        assert_equal(val["iswitness"], True)
        assert_equal(val["witness_version"], 2)
        assert_equal(len(val["witness_program"]), 64)

        info = node.getaddressinfo(addr1)
        assert_equal(info["ismine"], True)
        assert_equal(info["solvable"], True)
        assert_equal(info["iswitness"], True)
        assert_equal(info["witness_version"], 2)
        assert_equal(len(info["pubkey"]), 897 * 2)

        self.log.info("Fund Falcon-512 address and confirm in block")
        fund_txid = node.sendtoaddress(addr1, Decimal("25.0"))
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))
        fund_tx = node.gettransaction(fund_txid)
        assert_equal(fund_tx["confirmations"], 1)

        self.log.info("Spend from Falcon-512 UTXO to a second Falcon-512 address and a legacy address")
        addr2 = node.getnewaddress("pq2", "falcon512")
        assert addr2.startswith("wjrt1z")
        legacy_addr = node.getnewaddress("leg", "legacy")

        unspent = [u for u in node.listunspent() if u["address"] == addr1]
        assert_equal(len(unspent), 1)
        utxo = unspent[0]

        raw = node.createrawtransaction(
            [{"txid": utxo["txid"], "vout": utxo["vout"]}],
            {addr2: Decimal("15.0"), legacy_addr: Decimal("9.99")},
        )
        signed = node.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)

        self.log.info("Verify corrupted Falcon-512 witness is rejected by mempool")
        bad_tx = FromHex(CTransaction(), signed["hex"])
        bad_sig = bytearray(bad_tx.wit.vtxinwit[0].scriptWitness.stack[0])
        bad_sig[len(bad_sig) // 2] ^= 0xFF
        bad_tx.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(bad_sig)
        bad_tx.rehash()
        assert_raises_rpc_error(-26, "Invalid Falcon-512 signature", node.sendrawtransaction, ToHex(bad_tx))

        self.log.info("Verify corrupted Falcon-512 witness is rejected in block validation (submitblock)")
        tip_height = node.getblockcount()
        tip_hash = node.getbestblockhash()
        tip_hdr = node.getblockheader(tip_hash)
        prev_block = FromHex(CBlock(), node.getblock(tip_hash, 0))
        cb = create_coinbase(tip_height + 1)
        # Copy valid coinbase outputs (including dev-fund) from previous mined block, excluding its witness commitment
        cb.vout = [out for out in prev_block.vtx[0].vout if not out.scriptPubKey.startswith(b"\x6a")]
        cb.rehash()
        bad_block = create_block(int(tip_hash, 16), cb, tip_hdr["time"] + 1, version=0x20000000, txlist=[bad_tx])
        add_witness_commitment(bad_block)
        bad_block.solve()
        submit_res = node.submitblock(ToHex(bad_block))
        self.log.info(f"submitblock with corrupted Falcon-512 witness returned: {submit_res}")
        assert_equal(submit_res, "block-validation-failed")
        assert_equal(node.getblockcount(), tip_height)
        assert_equal(node.getbestblockhash(), tip_hash)

        self.log.info("Broadcast valid Falcon-512 spend and confirm in block")
        spend_txid = node.sendrawtransaction(signed["hex"])
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))
        assert_equal(node.gettransaction(spend_txid)["confirmations"], 1)

        self.log.info("Restart node and verify wallet persistence of Falcon-512 keys")
        self.restart_node(0, extra_args=["-conf=bitcoin.conf"])
        info2 = node.getaddressinfo(addr2)
        assert_equal(info2["ismine"], True)
        assert_equal(info2["solvable"], True)

        # Spend addr2 UTXO after restart
        unspent2 = [u for u in node.listunspent() if u["address"] == addr2]
        assert_equal(len(unspent2), 1)
        raw2 = node.createrawtransaction(
            [{"txid": unspent2[0]["txid"], "vout": unspent2[0]["vout"]}],
            {legacy_addr: Decimal("14.99")},
        )
        signed2 = node.signrawtransactionwithwallet(raw2)
        assert_equal(signed2["complete"], True)
        txid2 = node.sendrawtransaction(signed2["hex"])
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))
        assert_equal(node.gettransaction(txid2)["confirmations"], 1)

        self.log.info("Test encrypted wallet: encryptwallet, locked failure, unlock, new Falcon-512 key, spend, restart")
        node.encryptwallet("falcon-test-passphrase")

        # Unlock and create a fresh Falcon-512 address under encryption
        node.walletpassphrase("falcon-test-passphrase", 120)
        addr3 = node.getnewaddress("pq_enc", "falcon512")
        assert addr3.startswith("wjrt1z"), f"Expected wjrt1z... address, got {addr3}"
        enc_fund_txid = node.sendtoaddress(addr3, Decimal("20.0"))
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))
        assert_equal(node.gettransaction(enc_fund_txid)["confirmations"], 1)

        unspent3 = [u for u in node.listunspent() if u["address"] == addr3]
        assert_equal(len(unspent3), 1)
        raw3 = node.createrawtransaction(
            [{"txid": unspent3[0]["txid"], "vout": unspent3[0]["vout"]}],
            {addr2: Decimal("10.0"), legacy_addr: Decimal("9.99")},
        )

        # Lock wallet and verify signing fails while locked
        node.walletlock()
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", node.signrawtransactionwithwallet, raw3)

        # Restart node with encrypted wallet, unlock, and spend both encrypted Falcon-512 UTXOs
        self.restart_node(0, extra_args=["-conf=bitcoin.conf"])
        info3 = node.getaddressinfo(addr3)
        assert_equal(info3["ismine"], True)
        assert_equal(info3["solvable"], True)

        node.walletpassphrase("falcon-test-passphrase", 120)
        signed3 = node.signrawtransactionwithwallet(raw3)
        assert_equal(signed3["complete"], True)
        txid3 = node.sendrawtransaction(signed3["hex"])
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))
        assert_equal(node.gettransaction(txid3)["confirmations"], 1)

        # Also verify the newly received addr2 UTXO (from pre-encryption key migrated to ckey) can be spent
        unspent_migrated = [u for u in node.listunspent() if u["address"] == addr2]
        assert_equal(len(unspent_migrated), 1)
        raw4 = node.createrawtransaction(
            [{"txid": unspent_migrated[0]["txid"], "vout": unspent_migrated[0]["vout"]}],
            {legacy_addr: Decimal("9.99")},
        )
        signed4 = node.signrawtransactionwithwallet(raw4)
        assert_equal(signed4["complete"], True)
        txid4 = node.sendrawtransaction(signed4["hex"])
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))
        assert_equal(node.gettransaction(txid4)["confirmations"], 1)


if __name__ == "__main__":
    Falcon512Test().main()
