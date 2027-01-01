#!/usr/bin/env python3
# Copyright (c) 2026 The WojakCoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Witness v2 Falcon-512 post-quantum addresses, transactions, encrypted wallet, persistence,
malleability rejection, mixed ECDSA+Falcon inputs, RBF, activation boundary, and reorg across activation."""

from decimal import Decimal
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import CBlock, CTransaction, CTxInWitness, FromHex, ToHex
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class Falcon512Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [
            ["-conf=bitcoin.conf"],
            ["-conf=bitcoin.conf", "-segwitheight=120", "-falcon512height=120"],
            ["-conf=bitcoin.conf", "-segwitheight=120", "-falcon512height=120"],
        ]

    def setup_network(self):
        # Keep node 0 (height-0 activation) isolated; connect node 1 and node 2 (height-120 activation)
        self.setup_nodes()
        self.connect_nodes(1, 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        self.log.info("Generate blocks and verify coinbase maturity")
        node.generatetoaddress(105, node.getnewaddress("", "legacy"))

        self.log.info("Generate Falcon-512 Bech32m address (wjrt1z...) and check RPCs")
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

        decoded = node.decodescript(info["scriptPubKey"])
        assert_equal(decoded["type"], "witness_v2_falcon512")
        assert_equal(decoded["addresses"], [addr1])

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

        self.log.info("Verify zero-padded malleated Falcon-512 signature is rejected by mempool")
        orig_tx = FromHex(CTransaction(), signed["hex"])
        orig_sig_with_ht = orig_tx.wit.vtxinwit[0].scriptWitness.stack[0]
        raw_sig, ht_byte = orig_sig_with_ht[:-1], orig_sig_with_ht[-1:]
        if len(raw_sig) < 666:
            pad_tx = FromHex(CTransaction(), signed["hex"])
            pad_tx.wit.vtxinwit[0].scriptWitness.stack[0] = raw_sig + b"\x00" * (666 - len(raw_sig)) + ht_byte
            pad_tx.rehash()
            assert_raises_rpc_error(-26, "Invalid Falcon-512 signature", node.sendrawtransaction, ToHex(pad_tx))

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

        self.log.info("Test mixed ECDSA (legacy + bech32) + Falcon-512 multi-input spend and RBF")
        bech32_addr = node.getnewaddress("b32", "bech32")
        mix_leg = node.getnewaddress("mix_leg", "legacy")
        mix_pq = node.getnewaddress("mix_pq", "falcon512")
        node.sendtoaddress(bech32_addr, Decimal("5.0"))
        node.sendtoaddress(mix_leg, Decimal("5.0"))
        node.sendtoaddress(mix_pq, Decimal("5.0"))
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))

        u_b32 = [u for u in node.listunspent() if u["address"] == bech32_addr][0]
        u_leg = [u for u in node.listunspent() if u["address"] == mix_leg][0]
        u_pq = [u for u in node.listunspent() if u["address"] == mix_pq][0]

        # Create RBF-signaling mixed tx (sequence 0xfffffffd) with lower fee, then replace with higher fee
        rbf_inputs = [
            {"txid": u_leg["txid"], "vout": u_leg["vout"], "sequence": 0xFFFFFFFD},
            {"txid": u_b32["txid"], "vout": u_b32["vout"], "sequence": 0xFFFFFFFD},
            {"txid": u_pq["txid"], "vout": u_pq["vout"], "sequence": 0xFFFFFFFD},
        ]
        raw_rbf1 = node.createrawtransaction(rbf_inputs, {legacy_addr: Decimal("14.99")})
        signed_rbf1 = node.signrawtransactionwithwallet(raw_rbf1)
        assert_equal(signed_rbf1["complete"], True)
        rbf1_txid = node.sendrawtransaction(signed_rbf1["hex"])
        assert rbf1_txid in node.getrawmempool()

        raw_rbf2 = node.createrawtransaction(rbf_inputs, {legacy_addr: Decimal("14.95")})
        signed_rbf2 = node.signrawtransactionwithwallet(raw_rbf2)
        assert_equal(signed_rbf2["complete"], True)
        rbf2_txid = node.sendrawtransaction(signed_rbf2["hex"])
        mempool = node.getrawmempool()
        assert rbf2_txid in mempool and rbf1_txid not in mempool
        node.generatetoaddress(1, node.getnewaddress("", "legacy"))
        assert_equal(node.gettransaction(rbf2_txid)["confirmations"], 1)

        self.log.info("Test encrypted wallet: encryptwallet, wrong passphrase, locked failure, unlock, new Falcon-512 key, spend, restart")
        node.encryptwallet("falcon-test-passphrase")

        # Wrong passphrase must be rejected
        assert_raises_rpc_error(-14, "The wallet passphrase entered was incorrect", node.walletpassphrase, "wrong-passphrase", 60)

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

        # ------------------------------------------------------------------
        # Node 1: Activation height boundary (-falcon512height=120) & Reorg
        # ------------------------------------------------------------------
        self.log.info("Test activation boundary (-falcon512height=120) and reorg across activation on node 1")
        n1 = self.nodes[1]
        n1_leg = n1.getnewaddress("n1_leg", "legacy")
        n1.generatetoaddress(105, n1_leg)

        # Pre-activation (< 120): both "falcon512" and "bech32" must downgrade to legacy (SanitizeOutputType)
        pre_addr = n1.getnewaddress("pre", "falcon512")
        assert not pre_addr.startswith("wjrt1z"), f"Expected legacy fallback before activation, got {pre_addr}"
        pre_b32 = n1.getnewaddress("pre_b32", "bech32")
        assert not pre_b32.startswith("wjrt1q"), f"Expected legacy fallback for bech32 before SegWit, got {pre_b32}"

        # Pre-activation getblocktemplate must NOT advertise !segwit or default_witness_commitment
        gbt_pre = n1.getblocktemplate({"rules": ["segwit"]})
        assert "!segwit" not in gbt_pre["rules"], f"Unexpected !segwit rule before activation: {gbt_pre['rules']}"
        assert "default_witness_commitment" not in gbt_pre, "Unexpected default_witness_commitment before activation"
        assert len(gbt_pre["foundation"]) == 2, f"Expected 2 dev-fund foundation entries, got {gbt_pre['foundation']}"

        # Pre-activation mempool must reject any transaction carrying witness data ("no-witness-yet")
        # Construct a dummy witness tx spending a confirmed legacy UTXO on node 1
        u_leg_n1 = n1.listunspent()[0]
        raw_wit_pre = n1.createrawtransaction(
            [{"txid": u_leg_n1["txid"], "vout": u_leg_n1["vout"]}],
            {n1_leg: Decimal(str(u_leg_n1["amount"])) - Decimal("0.01")},
        )
        signed_wit_pre = n1.signrawtransactionwithwallet(raw_wit_pre)
        tx_wit_pre = FromHex(CTransaction(), signed_wit_pre["hex"])
        tx_wit_pre.wit.vtxinwit.append(tx_wit_pre.wit.vtxinwit[0] if tx_wit_pre.wit.vtxinwit else None)
        tx_wit_pre.wit.vtxinwit = [CTxInWitness()]
        tx_wit_pre.wit.vtxinwit[0].scriptWitness.stack = [b"\x01"]
        tx_wit_pre.rehash()
        assert_raises_rpc_error(-26, "no-witness-yet", n1.sendrawtransaction, ToHex(tx_wit_pre))

        # Advance to height 120 (activation height)
        n1.generatetoaddress(120 - n1.getblockcount(), n1_leg)
        assert_equal(n1.getblockcount(), 120)

        # At height 120: SegWit + Falcon-512 active; GBT advertises !segwit, default_witness_commitment, and foundation
        gbt_act = n1.getblocktemplate({"rules": ["segwit"]})
        assert "!segwit" in gbt_act["rules"], f"Expected !segwit rule at height 120: {gbt_act['rules']}"
        assert "default_witness_commitment" in gbt_act, "Expected default_witness_commitment at height 120"
        assert len(gbt_act["foundation"]) == 2, f"Expected 2 dev-fund foundation entries alongside witness commitment, got {gbt_act['foundation']}"

        act_addr = n1.getnewaddress("act", "falcon512")
        assert act_addr.startswith("wjrt1z"), f"Expected wjrt1z... at height 120, got {act_addr}"

        # Fund act_addr in block 121 and spend in block 122
        n1.sendtoaddress(act_addr, Decimal("10.0"))
        n1.generatetoaddress(1, n1_leg)  # height 121
        u_act = [u for u in n1.listunspent() if u["address"] == act_addr][0]
        raw_act = n1.createrawtransaction(
            [{"txid": u_act["txid"], "vout": u_act["vout"]}],
            {n1_leg: Decimal("9.99")},
        )
        signed_act = n1.signrawtransactionwithwallet(raw_act)
        assert_equal(signed_act["complete"], True)

        # Corrupted witness must be rejected by submitblock at height 122
        bad_act = FromHex(CTransaction(), signed_act["hex"])
        bs = bytearray(bad_act.wit.vtxinwit[0].scriptWitness.stack[0])
        bs[len(bs) // 2] ^= 0xFF
        bad_act.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(bs)
        bad_act.rehash()
        t_hash = n1.getbestblockhash()
        t_hdr = n1.getblockheader(t_hash)
        p_blk = FromHex(CBlock(), n1.getblock(t_hash, 0))
        cb2 = create_coinbase(122)
        cb2.vout = [out for out in p_blk.vtx[0].vout if not out.scriptPubKey.startswith(b"\x6a")]
        cb2.rehash()
        bad_blk2 = create_block(int(t_hash, 16), cb2, t_hdr["time"] + 1, version=0x20000000, txlist=[bad_act])
        add_witness_commitment(bad_blk2)
        bad_blk2.solve()
        assert_equal(n1.submitblock(ToHex(bad_blk2)), "block-validation-failed")

        # Valid spend confirms in block 122
        act_spend_txid = n1.sendrawtransaction(signed_act["hex"])
        n1.generatetoaddress(1, n1_leg)  # height 122
        assert_equal(n1.gettransaction(act_spend_txid)["confirmations"], 1)

        # Reorg across activation: invalidate block 119 -> tip rolls back to 118 (pre-activation)
        self.log.info("Reorg node 1 across activation height 120 (122 -> 118 -> 124)")
        hash_119 = n1.getblockhash(119)
        n1.invalidateblock(hash_119)
        assert_equal(n1.getblockcount(), 118)

        # Back below activation: getnewaddress "falcon512" must downgrade to legacy again
        reorg_pre_addr = n1.getnewaddress("reorg_pre", "falcon512")
        assert not reorg_pre_addr.startswith("wjrt1z"), f"Expected legacy fallback after reorg to 118, got {reorg_pre_addr}"

        # Mine competing chain past activation height 120 (to 123)
        n1.generatetoaddress(5, reorg_pre_addr)
        assert_equal(n1.getblockcount(), 123)

        # Post-reorg activation: getnewaddress returns wjrt1z... and spend confirms
        post_reorg_addr = n1.getnewaddress("post_reorg", "falcon512")
        assert post_reorg_addr.startswith("wjrt1z"), f"Expected wjrt1z... after re-crossing 120, got {post_reorg_addr}"
        n1.sendtoaddress(post_reorg_addr, Decimal("8.0"))
        n1.generatetoaddress(1, n1_leg)  # height 124
        u_pr = [u for u in n1.listunspent() if u["address"] == post_reorg_addr][0]
        raw_pr = n1.createrawtransaction(
            [{"txid": u_pr["txid"], "vout": u_pr["vout"]}],
            {n1_leg: Decimal("7.99")},
        )
        signed_pr = n1.signrawtransactionwithwallet(raw_pr)
        assert_equal(signed_pr["complete"], True)
        pr_txid = n1.sendrawtransaction(signed_pr["hex"])
        n1.generatetoaddress(1, n1_leg)  # height 125
        assert_equal(n1.gettransaction(pr_txid)["confirmations"], 1)


if __name__ == "__main__":
    Falcon512Test().main()
