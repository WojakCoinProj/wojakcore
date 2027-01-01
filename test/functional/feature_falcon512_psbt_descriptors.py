#!/usr/bin/env python3
# Copyright (c) 2026 The WojakCoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end functional test for Falcon-512 PSBT, Descriptor Wallets, signmessage, and dump/importwallet."""

import base64
import os
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)


def _compact_size(n):
    if n < 253:
        return bytes([n])
    elif n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    elif n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    else:
        return b"\xff" + n.to_bytes(8, "little")


def _inject_psbt_input0_kv(psbt_b64, extra_kv_pairs):
    """Inject (key_bytes, val_bytes) into input 0 of a BIP 174 PSBT before input 0's 0x00 separator."""
    raw = bytearray(base64.b64decode(psbt_b64))
    assert raw[:5] == b"psbt\xff"
    pos = 5

    def read_cs():
        nonlocal pos
        b = raw[pos]
        pos += 1
        if b < 253:
            return b
        elif b == 253:
            v = int.from_bytes(raw[pos:pos + 2], "little")
            pos += 2
            return v
        elif b == 254:
            v = int.from_bytes(raw[pos:pos + 4], "little")
            pos += 4
            return v
        else:
            v = int.from_bytes(raw[pos:pos + 8], "little")
            pos += 8
            return v

    # Skip global map
    while True:
        klen = read_cs()
        if klen == 0:
            break
        pos += klen
        vlen = read_cs()
        pos += vlen

    # Walk input 0 map until its 0x00 terminator
    while True:
        klen_pos = pos
        klen = read_cs()
        if klen == 0:
            insert_at = klen_pos
            break
        pos += klen
        vlen = read_cs()
        pos += vlen

    blob = bytearray()
    for k, v in extra_kv_pairs:
        blob += _compact_size(len(k)) + k + _compact_size(len(v)) + v
    raw[insert_at:insert_at] = blob
    return base64.b64encode(bytes(raw)).decode("ascii")


class Falcon512PsbtDescriptorsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [
            ["-conf=bitcoin.conf", "-txindex=1"],
            ["-conf=bitcoin.conf", "-txindex=1"],
            ["-conf=bitcoin.conf", "-txindex=1"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def run_test(self):
        n0, n1, n2 = self.nodes

        # Mine initial maturity blocks on node 0
        n0.createwallet("miner")
        w_miner = n0.get_wallet_rpc("miner")
        miner_addr = w_miner.getnewaddress("", "bech32")
        n0.generatetoaddress(110, miner_addr)
        self.sync_all()

        # =====================================================================
        # 1. Multi-party PSBT flow (Watch-only -> Signer -> 3rd-node Broadcaster)
        # =====================================================================
        self.log.info("1. Multi-party PSBT flow with Falcon-512 inputs (3 nodes)")
        n1.createwallet("signer_legacy")
        w_signer = n1.get_wallet_rpc("signer_legacy")
        falcon_addr = w_signer.getnewaddress("f_psbt", "falcon512")
        assert falcon_addr.startswith("wjrt1z"), f"Unexpected addr: {falcon_addr}"

        # Fund Falcon-512 address on node 1
        fund_txid = w_miner.sendtoaddress(falcon_addr, Decimal("10.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        utxos = w_signer.listunspent(1, 9999999, [falcon_addr])
        assert_equal(len(utxos), 1)
        f_utxo = utxos[0]
        assert_equal(f_utxo["solvable"], True)
        assert f_utxo["desc"].startswith("falcon512("), f"Expected falcon512() desc, got {f_utxo['desc']}"

        # Watch-only node 0 creates unsigned PSBT + utxoupdatepsbt + analyzepsbt
        dest_addr = w_miner.getnewaddress("", "bech32")
        psbt_unsigned = n0.createpsbt(
            [{"txid": f_utxo["txid"], "vout": f_utxo["vout"]}],
            [{dest_addr: Decimal("9.99")}],
        )
        psbt_updated = n0.utxoupdatepsbt(psbt_unsigned)
        an0 = n0.analyzepsbt(psbt_updated)
        assert_equal(an0["next"], "signer")
        assert_greater_than(an0["estimated_vsize"], 350)
        assert_equal(an0["fee"], Decimal("0.01"))

        # Signer updates with sign=False -> populates falcon512_pubkey proprietary field
        proc_pub = w_signer.walletprocesspsbt(psbt_updated, False)
        assert_equal(proc_pub["complete"], False)
        dec_pub = n0.decodepsbt(proc_pub["psbt"])
        assert "falcon512_pubkey" in dec_pub["inputs"][0]
        assert_equal(len(dec_pub["inputs"][0]["falcon512_pubkey"]), 897 * 2)
        f_pubkey_hex = dec_pub["inputs"][0]["falcon512_pubkey"]

        # Signer signs with sign=True -> complete: True
        proc_signed = w_signer.walletprocesspsbt(proc_pub["psbt"], True)
        assert_equal(proc_signed["complete"], True)

        # Third node (node 2, no wallet) finalizes & broadcasts!
        fin = n2.finalizepsbt(proc_signed["psbt"])
        assert_equal(fin["complete"], True)
        raw_tx = fin["hex"]
        txid_psbt = n2.sendrawtransaction(raw_tx)
        self.sync_mempools()
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        assert_greater_than(n2.getrawtransaction(txid_psbt, True)["confirmations"], 0)

        # =====================================================================
        # 2. Tampered Falcon-512 PSBT signature rejected at finalizepsbt
        # =====================================================================
        self.log.info("2. Verify tampered Falcon-512 signature in PSBT is rejected at finalizepsbt")
        # Extract the real signature bytes from the broadcast tx witness and tamper 1 bit
        dec_tx = n2.decoderawtransaction(raw_tx)
        real_sig_hex = dec_tx["vin"][0]["txinwitness"][0]
        bad_sig = bytearray.fromhex(real_sig_hex)
        bad_sig[25] ^= 0x01

        # Build an unfinalized PSBT for a fresh Falcon UTXO and inject pubkey + tampered sig
        falcon_addr2 = w_signer.getnewaddress("f_tamper", "falcon512")
        w_miner.sendtoaddress(falcon_addr2, Decimal("5.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        u2 = w_signer.listunspent(1, 9999999, [falcon_addr2])[0]
        psbt_t = n0.utxoupdatepsbt(n0.createpsbt(
            [{"txid": u2["txid"], "vout": u2["vout"]}],
            [{dest_addr: Decimal("4.99")}],
        ))
        pk2_hex = n0.decodepsbt(w_signer.walletprocesspsbt(psbt_t, False)["psbt"])["inputs"][0]["falcon512_pubkey"]

        prop_pk_key = b"\xfc\x05wojak\x01"
        prop_sig_key = b"\xfc\x05wojak\x02"
        other_unknown_key = b"\xfc\x04test\x01"
        other_unknown_val = b"\xde\xad\xbe\xef"
        psbt_tampered = _inject_psbt_input0_kv(psbt_t, [
            (prop_pk_key, bytes.fromhex(pk2_hex)),
            (prop_sig_key, bytes(bad_sig)),
            (other_unknown_key, other_unknown_val),
        ])
        dec_t = n0.decodepsbt(psbt_tampered)
        assert_equal(dec_t["inputs"][0]["falcon512_pubkey"], pk2_hex)
        assert_equal(dec_t["inputs"][0]["falcon512_sig"], bytes(bad_sig).hex())
        assert_equal(dec_t["inputs"][0]["unknown"][other_unknown_key.hex()], other_unknown_val.hex())
        assert_equal(n0.analyzepsbt(psbt_tampered)["next"], "signer")
        fin_t = n2.finalizepsbt(psbt_tampered)
        assert_equal(fin_t["complete"], False)

        # =====================================================================
        # 3. Mixed ECDSA (bech32) + Falcon-512 multi-input PSBT via combinepsbt
        # =====================================================================
        self.log.info("3. Mixed ECDSA + Falcon-512 multi-input PSBT with combinepsbt")
        ecdsa_addr = w_miner.getnewaddress("ecdsa_mix", "bech32")
        w_miner.sendtoaddress(ecdsa_addr, Decimal("3.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        u_ecdsa = w_miner.listunspent(1, 9999999, [ecdsa_addr])[0]

        psbt_mix = n0.utxoupdatepsbt(n0.createpsbt(
            [
                {"txid": u_ecdsa["txid"], "vout": u_ecdsa["vout"]},
                {"txid": u2["txid"], "vout": u2["vout"]},
            ],
            [{dest_addr: Decimal("7.98")}],
        ))
        part_a = w_miner.walletprocesspsbt(psbt_mix, True)
        assert_equal(part_a["complete"], False)
        part_b = w_signer.walletprocesspsbt(psbt_mix, True)
        assert_equal(part_b["complete"], False)
        combined = n2.combinepsbt([part_a["psbt"], part_b["psbt"]])
        fin_mix = n2.finalizepsbt(combined)
        assert_equal(fin_mix["complete"], True)
        txid_mix = n2.sendrawtransaction(fin_mix["hex"])
        self.sync_mempools()
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        assert_greater_than(n2.getrawtransaction(txid_mix, True)["confirmations"], 0)

        # =====================================================================
        # 4. Encrypted legacy wallet PSBT signing
        # =====================================================================
        self.log.info("4. Encrypted legacy wallet PSBT signing")
        falcon_addr3 = w_signer.getnewaddress("f_enc", "falcon512")
        w_miner.sendtoaddress(falcon_addr3, Decimal("4.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        u3 = w_signer.listunspent(1, 9999999, [falcon_addr3])[0]
        psbt_enc = n0.utxoupdatepsbt(n0.createpsbt(
            [{"txid": u3["txid"], "vout": u3["vout"]}],
            [{dest_addr: Decimal("3.99")}],
        ))
        w_signer.encryptwallet("falcon_psbt_pass")
        # Locked wallet cannot sign
        proc_locked = w_signer.walletprocesspsbt(psbt_enc, True)
        assert_equal(proc_locked["complete"], False)
        # Unlock and sign
        w_signer.walletpassphrase("falcon_psbt_pass", 120)
        proc_unlocked = w_signer.walletprocesspsbt(psbt_enc, True)
        assert_equal(proc_unlocked["complete"], True)
        fin_enc = n2.finalizepsbt(proc_unlocked["psbt"])
        assert_equal(fin_enc["complete"], True)
        n2.sendrawtransaction(fin_enc["hex"])
        self.sync_mempools()
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        # =====================================================================
        # 5. Legacy signmessage / verifymessage & dumpwallet / importwallet
        # =====================================================================
        self.log.info("5. signmessage/verifymessage and dumpwallet/importwallet for Falcon-512")
        msg = "WojakCoin Falcon-512 message signing test"
        sig_leg = w_signer.signmessage(falcon_addr, msg)
        assert_equal(n0.verifymessage(falcon_addr, sig_leg, msg), True)
        assert_equal(n0.verifymessage(falcon_addr, sig_leg, msg + "!"), False)
        assert_equal(n0.verifymessage(falcon_addr2, sig_leg, msg), False)

        # Fund a fresh Falcon address in signer_legacy, dumpwallet, import into fresh legacy wallet
        falcon_dump_addr = w_signer.getnewaddress("dump_lbl", "falcon512")
        w_miner.sendtoaddress(falcon_dump_addr, Decimal("2.5"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        dump_path = os.path.join(self.options.tmpdir, "falcon_legacy.dump")
        w_signer.dumpwallet(dump_path)
        n1.createwallet("restored_legacy")
        w_rest = n1.get_wallet_rpc("restored_legacy")
        w_rest.importwallet(dump_path)
        assert_equal(w_rest.getreceivedbyaddress(falcon_dump_addr, 1), Decimal("2.5"))
        # Verify restored wallet can spend the Falcon-512 UTXO
        w_rest.sendtoaddress(dest_addr, Decimal("1.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        # =====================================================================
        # 6. Descriptor Wallet (SQLite) full lifecycle
        # =====================================================================
        self.log.info("6. Descriptor wallet (SQLite): create, listdescriptors, fund, spend, PSBT, encrypt, restart, backup/restore")
        n0.createwallet("desc_falcon", False, False, "", False, True)
        w_desc = n0.get_wallet_rpc("desc_falcon")

        # Before deriving any Falcon address, listdescriptors(False) must NOT leak any xpub/tpub for Falcon
        descs_pub_initial = w_desc.listdescriptors()
        f_descs_pub_initial = [d for d in descs_pub_initial["descriptors"] if d["desc"].startswith("falcon512(")]
        assert_equal(len(f_descs_pub_initial), 0)

        descs_priv = w_desc.listdescriptors(True)
        f_descs_priv = [d for d in descs_priv["descriptors"] if d["desc"].startswith("falcon512(")]
        assert_equal(len(f_descs_priv), 2)
        for fd in f_descs_priv:
            assert "/512'/1'/0'/" in fd["desc"] and "/*')" in fd["desc"], f"Expected all-hardened v2 path: {fd}"

        desc_faddr = w_desc.getnewaddress("desc_recv", "falcon512")
        assert desc_faddr.startswith("wjrt1z")
        ainfo = w_desc.getaddressinfo(desc_faddr)
        assert_equal(ainfo["ismine"], True)
        assert_equal(ainfo["solvable"], True)
        assert ainfo["desc"].startswith("falcon512("), f"Unexpected desc: {ainfo}"

        # Fund & check listunspent
        w_miner.sendtoaddress(desc_faddr, Decimal("15.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        du = w_desc.listunspent(1, 9999999, [desc_faddr])
        assert_equal(len(du), 1)
        assert_equal(du[0]["solvable"], True)
        assert du[0]["desc"].startswith("falcon512(")

        # signmessage / verifymessage on descriptor wallet Falcon-512 address
        sig_desc = w_desc.signmessage(desc_faddr, "Descriptor Falcon sig")
        assert_equal(n0.verifymessage(desc_faddr, sig_desc, "Descriptor Falcon sig"), True)
        assert_equal(n0.verifymessage(desc_faddr, sig_desc, "Tampered"), False)

        # Spend from descriptor wallet (exercises signing + Falcon change output!)
        spend_txid = w_desc.sendtoaddress(dest_addr, Decimal("3.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        assert_greater_than(n0.getrawtransaction(spend_txid, True)["confirmations"], 0)

        # PSBT signing with descriptor wallet — fund a Falcon-512 UTXO and verify NO bip32_derivs (ECDSA pubkey/xpub) leaked
        desc_faddr_psbt = w_desc.getnewaddress("desc_psbt", "falcon512")
        assert desc_faddr_psbt.startswith("wjrt1z")
        w_miner.sendtoaddress(desc_faddr_psbt, Decimal("5.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        du2 = w_desc.listunspent(1, 9999999, [desc_faddr_psbt])[0]
        psbt_desc = n0.utxoupdatepsbt(n0.createpsbt(
            [{"txid": du2["txid"], "vout": du2["vout"]}],
            [{dest_addr: du2["amount"] - Decimal("0.01")}],
        ))
        proc_desc_unsigned = w_desc.walletprocesspsbt(psbt_desc, False)
        dec_desc_unsigned = n0.decodepsbt(proc_desc_unsigned["psbt"])
        assert "bip32_derivs" not in dec_desc_unsigned["inputs"][0], f"Falcon PSBT input leaked bip32_derivs: {dec_desc_unsigned['inputs'][0]}"
        for out_psbt in dec_desc_unsigned["outputs"]:
            assert "bip32_derivs" not in out_psbt, f"Falcon PSBT output leaked bip32_derivs: {out_psbt}"
        proc_desc = w_desc.walletprocesspsbt(psbt_desc, True)
        assert_equal(proc_desc["complete"], True)
        fin_desc = n2.finalizepsbt(proc_desc["psbt"])
        assert_equal(fin_desc["complete"], True)
        n2.sendrawtransaction(fin_desc["hex"])
        self.sync_mempools()
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        # Encrypt descriptor wallet, restart node while locked, derive address while LOCKED from persisted cache!
        w_desc.encryptwallet("desc_pass_123")
        self.restart_node(0, self.extra_args[0])
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        n0.loadwallet("desc_falcon")
        n0.loadwallet("miner")
        w_desc = n0.get_wallet_rpc("desc_falcon")
        w_miner = n0.get_wallet_rpc("miner")

        # Must be able to generate a new Falcon-512 address while LOCKED from persisted walletdescriptorfalconcache
        locked_addr = w_desc.getnewaddress("while_locked", "falcon512")
        assert locked_addr.startswith("wjrt1z")
        # Also verify getrawchangeaddress("falcon512") works while locked from persisted cache
        locked_change = w_desc.getrawchangeaddress("falcon512")
        assert locked_change.startswith("wjrt1z")
        w_miner.sendtoaddress(locked_addr, Decimal("8.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        # Locked encrypted descriptor wallet MUST NOT sign messages or transactions
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", w_desc.signmessage, locked_addr, "locked_test")
        assert_raises_rpc_error(-13, "Please enter the wallet passphrase", w_desc.sendtoaddress, dest_addr, Decimal("1.0"))

        # Unlock and spend from the address generated while locked
        w_desc.walletpassphrase("desc_pass_123", 120)
        w_desc.sendtoaddress(dest_addr, Decimal("2.0"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        # Deterministic backup/restore + rescan into a brand-new blank descriptor wallet
        rest_faddr = w_desc.getnewaddress("restore_target", "falcon512")
        w_miner.sendtoaddress(rest_faddr, Decimal("6.5"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        priv_export = [d for d in w_desc.listdescriptors(True)["descriptors"] if d["desc"].startswith("falcon512(")]
        n0.createwallet("desc_restored", False, True, "", False, True)
        w_drest = n0.get_wallet_rpc("desc_restored")
        imp_reqs = []
        for d in priv_export:
            req = {
                "desc": d["desc"],
                "timestamp": 0,
                "active": d["active"],
                "range": [0, 49],
            }
            if d["active"]:
                req["internal"] = d.get("internal", False)
            imp_reqs.append(req)
        imp_res = w_drest.importdescriptors(imp_reqs)
        for r in imp_res:
            assert_equal(r["success"], True)
        # Restored wallet recovers both locked_addr (8.0) and rest_faddr (6.5) = 14.5 WJK
        assert_equal(w_drest.getbalance(), Decimal("14.5"))
        # Restored Falcon-only wallet can spend to both Falcon and legacy addresses,
        # and TransactionChangeType must pick Falcon-512 change in both cases!
        txid_rest1 = w_drest.sendtoaddress(w_desc.getnewaddress("from_restored", "falcon512"), Decimal("1.0"))
        raw_rest1 = n0.getrawtransaction(txid_rest1, True)
        change_addrs_1 = [o["scriptPubKey"]["addresses"][0] for o in raw_rest1["vout"] if o["value"] != Decimal("1.0")]
        assert_equal(len(change_addrs_1), 1)
        assert change_addrs_1[0].startswith("wjrt1z"), f"Expected Falcon-512 change, got {change_addrs_1[0]}"
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        legacy_target = w_miner.getnewaddress("legacy_recv", "legacy")
        txid_rest2 = w_drest.sendtoaddress(legacy_target, Decimal("1.0"))
        raw_rest2 = n0.getrawtransaction(txid_rest2, True)
        change_addrs_2 = [o["scriptPubKey"]["addresses"][0] for o in raw_rest2["vout"] if o["scriptPubKey"]["addresses"][0] != legacy_target]
        assert_equal(len(change_addrs_2), 1)
        assert change_addrs_2[0].startswith("wjrt1z"), f"Expected Falcon-512 change fallback, got {change_addrs_2[0]}"
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()

        # Watch-only descriptor wallet + getdescriptorinfo + deriveaddresses + scantxoutset
        ext_priv_desc = [d["desc"] for d in priv_export if d["active"] and not d.get("internal", False)][0]
        dinfo = n0.getdescriptorinfo(ext_priv_desc)
        assert_equal(dinfo["isrange"], True)
        assert_equal(dinfo["issolvable"], True)
        assert_equal(dinfo["hasprivatekeys"], True)
        # Quantum-safe check: getdescriptorinfo canonical descriptor MUST NOT contain xpub, tpub, or any 33B ECDSA pubkey
        assert "xpub" not in dinfo["descriptor"] and "tpub" not in dinfo["descriptor"], f"Leaked xpub/tpub: {dinfo}"
        assert dinfo["descriptor"].startswith("falcon512(id:"), f"Unexpected public descriptor: {dinfo}"
        derived = n0.deriveaddresses(ext_priv_desc, [0, 2])
        assert_equal(derived[0], locked_addr)

        # Quantum-safe check: listdescriptors(False) exports ONLY standalone falcon512(<897B pubkey>) descriptors
        pub_export = [d for d in w_desc.listdescriptors(False)["descriptors"] if d["desc"].startswith("falcon512(")]
        assert_greater_than(len(pub_export), 0)
        for d in pub_export:
            ds = d["desc"]
            assert "xpub" not in ds and "tpub" not in ds and "xprv" not in ds and "tprv" not in ds, f"Leaked extkey: {ds}"
            inner_hex = ds[len("falcon512("):ds.index(")")]
            assert_equal(len(inner_hex), 897 * 2)  # exact 897-byte Falcon-512 pubkey, never a 33-byte ECDSA pubkey

        # Static pubkey descriptor + scantxoutset
        static_pk_desc = ainfo["desc"]
        sdinfo = n0.getdescriptorinfo(static_pk_desc)
        assert_equal(sdinfo["isrange"], False)
        assert_equal(sdinfo["issolvable"], True)
        assert_equal(sdinfo["hasprivatekeys"], False)
        assert_equal(n0.deriveaddresses(static_pk_desc), [desc_faddr])

        # Fund desc_faddr again so scantxoutset finds an active UTXO
        w_miner.sendtoaddress(desc_faddr, Decimal("1.23"))
        n0.generatetoaddress(1, miner_addr)
        self.sync_all()
        scan = n0.scantxoutset("start", [static_pk_desc])
        assert_equal(scan["success"], True)
        assert_equal(scan["total_amount"], Decimal("1.23"))

        # Watch-only wallet directly imports ALL public Falcon descriptors from listdescriptors(False)
        n0.createwallet("watch_desc", True, True, "", False, True)
        w_watch = n0.get_wallet_rpc("watch_desc")
        watch_reqs = [{"desc": d["desc"], "timestamp": 0} for d in pub_export]
        wres = w_watch.importdescriptors(watch_reqs)
        for r in wres:
            assert_equal(r["success"], True)
        assert_greater_than(w_watch.getbalance(), Decimal("1.22"))

        self.log.info("All Falcon-512 PSBT, Descriptor, signmessage, and dump/importwallet tests passed!")


if __name__ == "__main__":
    Falcon512PsbtDescriptorsTest().main()
