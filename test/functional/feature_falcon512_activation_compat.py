#!/usr/bin/env python3
# Copyright (c) 2026-2027 The WojakCoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Falcon-512 mainnet-like activation compatibility, reorg-limit interplay,
RegenerateCommitments on pre-SegWit chains, and SQLite descriptor upgradewallet.

Simulates mainnet upgrade rules without requiring an external 1.21.5.0 binary:
  - node0 ("old_emu"): -segwitheight=-1 -falcon512height=-1 -maxreorgdepth=20
  - node1 ("new_emu"): -segwitheight=50 -falcon512height=50 -maxreorgdepth=20
"""

from decimal import Decimal
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class Falcon512ActivationCompatTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-segwitheight=-1", "-falcon512height=-1", "-maxreorgdepth=20", "-fallbackfee=0.0002"],
            ["-segwitheight=50", "-falcon512height=50", "-maxreorgdepth=20", "-fallbackfee=0.0002"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        old_emu = self.nodes[0]
        new_emu = self.nodes[1]

        old_addr = old_emu.getnewaddress("", "legacy")
        new_addr = new_emu.getnewaddress("", "legacy")

        # 1. Pre-activation consensus before height 50
        old_emu.generatetoaddress(25, old_addr)
        self.sync_blocks()
        new_emu.generatetoaddress(24, new_addr)
        self.sync_blocks()
        assert_equal(old_emu.getblockcount(), 49)
        assert_equal(new_emu.getblockcount(), 49)
        assert_equal(old_emu.getbestblockhash(), new_emu.getbestblockhash())

        # 2. Cross activation height 50 & mature coinbases (to height 105)
        new_emu.generatetoaddress(56, new_addr)
        self.sync_blocks()
        assert_equal(old_emu.getblockcount(), 105)
        assert_equal(new_emu.getblockcount(), 105)

        # 3. Fund and spend Falcon-512 on new_emu.
        # Because old_emu has SegwitHeight=INT_MAX it does not advertise NODE_WITNESS,
        # so new_emu relays witness-stripped blocks and old_emu follows as a soft fork.
        f_addr1 = new_emu.getnewaddress("", "falcon512")
        assert f_addr1.startswith("wjrt1z")
        new_emu.sendtoaddress(f_addr1, Decimal("10.0"))
        new_emu.generatetoaddress(1, new_addr)
        self.sync_blocks()
        assert_equal(old_emu.getblockcount(), 106)

        u1 = new_emu.listunspent(1, 9999, [f_addr1])[0]
        raw_spend = new_emu.createrawtransaction(
            [{"txid": u1["txid"], "vout": u1["vout"]}],
            {new_addr: round(u1["amount"] - Decimal("0.001"), 8)},
        )
        signed_spend = new_emu.signrawtransactionwithwallet(raw_spend)
        assert signed_spend["complete"]
        new_emu.sendrawtransaction(signed_spend["hex"])
        new_emu.generatetoaddress(1, new_addr)
        self.sync_blocks()
        assert_equal(old_emu.getblockcount(), 107)
        assert_equal(old_emu.getbestblockhash(), new_emu.getbestblockhash())

        # 4. Fund a second Falcon-512 UTXO; old_emu mines an anyone-can-spend
        #    (empty scriptSig, no witness) theft block using generateblock.
        #    Regression check: RegenerateCommitments() must not segfault when SegWit is inactive.
        f_addr2 = new_emu.getnewaddress("", "falcon512")
        new_emu.sendtoaddress(f_addr2, Decimal("10.0"))
        new_emu.generatetoaddress(1, new_addr)
        self.sync_blocks()
        assert_equal(old_emu.getblockcount(), 108)

        u2 = new_emu.listunspent(1, 9999, [f_addr2])[0]
        raw_acs = old_emu.createrawtransaction(
            [{"txid": u2["txid"], "vout": u2["vout"]}],
            {old_addr: round(u2["amount"] - Decimal("0.001"), 8)},
        )
        bad_blk_hash = old_emu.generateblock(old_addr, [raw_acs])["hash"]
        bad_blk_hex = old_emu.getblock(bad_blk_hash, 0)

        # new_emu must reject the empty-witness Falcon spend block
        sub_res = new_emu.submitblock(bad_blk_hex)
        assert sub_res is not None, "Upgraded node accepted empty-witness Falcon spend!"
        assert_equal(new_emu.getblockcount(), 108)
        assert_equal(old_emu.getblockcount(), 109)

        # 5. Reorg-limit & RewindBlockIndex interplay:
        #    old_emu mines 24 more blocks on its non-witness fork (height 133),
        #    new_emu mines 35 valid blocks (height 143).
        old_emu.generatetoaddress(24, old_addr)
        assert_equal(old_emu.getblockcount(), 133)
        new_emu.generatetoaddress(35, new_addr)
        assert_equal(new_emu.getblockcount(), 143)

        # Restart old_emu upgraded to new rules: RewindBlockIndex automatically rewinds
        # blocks >= 50 that lack BLOCK_OPT_WITNESS, so it cleanly syncs to new_emu (143).
        self.restart_node(0, extra_args=["-segwitheight=50", "-falcon512height=50", "-maxreorgdepth=20", "-fallbackfee=0.0002"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(old_emu.getblockcount(), 143)
        assert_equal(old_emu.getbestblockhash(), new_emu.getbestblockhash())

        # 6. Verify -maxreorgdepth=20 blocks >20-block reorg between two upgraded nodes,
        #    and -maxreorgdepth=0 lifts the limit cleanly.
        self.disconnect_nodes(0, 1)
        old_emu.generatetoaddress(22, old_addr)
        old_fork_tip = old_emu.getbestblockhash()
        new_emu.generatetoaddress(25, new_addr)
        new_fork_tip = new_emu.getbestblockhash()

        self.connect_nodes(0, 1)
        time.sleep(1.5)
        # node0 refuses >20-block reorg
        assert_equal(old_emu.getbestblockhash(), old_fork_tip)

        # Restart node0 with -maxreorgdepth=0 -> reorgs cleanly to node1
        self.restart_node(0, extra_args=["-segwitheight=50", "-falcon512height=50", "-maxreorgdepth=0", "-fallbackfee=0.0002"])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(old_emu.getbestblockhash(), new_fork_tip)

        # 7. Regression test: upgradewallet on a SQLite descriptor wallet must succeed
        #    (previously hit CHECK_NONFATAL(!error.empty()) in rpcwallet.cpp).
        if self.is_sqlite_compiled():
            new_emu.createwallet("desc_up", False, False, "", False, True)
            w_desc = new_emu.get_wallet_rpc("desc_up")
            up_res = w_desc.upgradewallet()
            assert "error" not in up_res
            descs = w_desc.listdescriptors(True)
            assert any("falcon512(" in d["desc"] for d in descs["descriptors"])


if __name__ == "__main__":
    Falcon512ActivationCompatTest().main()
