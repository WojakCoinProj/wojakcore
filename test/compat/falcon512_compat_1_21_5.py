#!/usr/bin/env python3
"""
Standalone 1.21.5.0 <-> Falcon-512 PR compatibility test suite.

Usage:
  python3 test/compat/falcon512_compat_1_21_5.py \
      /path/to/1.21.5.0/wojakcoind /path/to/1.21.5.0/wojakcoin-cli \
      /path/to/pr/wojakcoind /path/to/pr/wojakcoin-cli

Covers:
  1. Mixed-version activation (Part A):
     1.21.5.0 node (SegwitHeight=0 on regtest) + PR node (-segwitheight=0 -falcon512height=50).
     - Pre-activation consensus (< 50)
     - Post-activation consensus (>= 50) with Falcon-512 funding & valid Falcon-512 spend
       (soft fork from 1.21.5.0's SegWit view; 1.21.5.0 follows the chain)
     - 1.21.5.0 mines a Falcon-invalid block (corrupted witness sig via generateblock);
       PR node rejects it (status=invalid in getchaintips), forks away, and 1.21.5.0 reorgs
       back onto the longer valid PR chain.
  2. Wallet upgrade & downgrade (BDB and SQLite tested in SEPARATE processes):
     - Create plain & encrypted wallets on 1.21.5.0, fund, spend ECDSA, stop cleanly.
     - Open on PR build, run upgradewallet (provisions Falcon-512 descriptors on SQLite),
       generate wjrt1z... Falcon-512 addresses, fund & spend Falcon-512, backupwallet,
       dumpwallet (BDB) / listdescriptors true (SQLite), stop cleanly.
     - Re-open on 1.21.5.0 (downgrade):
       * BDB: loads cleanly without corruption; ECDSA funds remain spendable on 1.21.5.0.
       * SQLite: 1.21.5.0 refuses to load a wallet containing the unknown falcon512() descriptor
         (loadwallet fails with an error; the node stays up). This is the expected downgrade
         behavior. The wallet files must be byte-for-byte unchanged by the refused load, and
         re-opening on the PR build must show the same transactions and balances.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

OLD_BIN = sys.argv[1] if len(sys.argv) > 1 else "/tmp/wjk-1.21.5.0/wojakcoind"
OLD_CLI = sys.argv[2] if len(sys.argv) > 2 else "/tmp/wjk-1.21.5.0/wojakcoin-cli"
NEW_BIN = sys.argv[3] if len(sys.argv) > 3 else "./src/wojakcoind"
NEW_CLI = sys.argv[4] if len(sys.argv) > 4 else "./src/wojakcoin-cli"


class Node:
    def __init__(self, name, bin_path, cli_path, datadir, rpcport, p2pport, extra_args=None):
        self.name = name
        self.bin_path = bin_path
        self.cli_path = cli_path
        self.datadir = datadir
        self.rpcport = rpcport
        self.p2pport = p2pport
        self.extra_args = extra_args or []
        self.proc = None

    def start(self):
        os.makedirs(self.datadir, exist_ok=True)
        cmd = [
            self.bin_path, "-regtest",
            f"-datadir={self.datadir}",
            f"-rpcport={self.rpcport}",
            f"-port={self.p2pport}",
            "-rpcuser=test", "-rpcpassword=test",
            "-listen=1", "-server=1", "-fallbackfee=0.0002", "-txindex=1",
        ] + self.extra_args
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.name} exited early ({self.proc.returncode})")
            try:
                self.rpc("getblockchaininfo")
                return
            except Exception:
                time.sleep(0.15)
        raise RuntimeError(f"{self.name} failed to start RPC")

    def rpc(self, *args, wallet=None):
        cmd = [
            self.cli_path, "-regtest",
            f"-datadir={self.datadir}",
            f"-rpcport={self.rpcport}",
            "-rpcuser=test", "-rpcpassword=test",
        ]
        if wallet is not None:
            cmd.append(f"-rpcwallet={wallet}")
        cmd.extend(str(a) for a in args)
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise RuntimeError(f"RPC {self.name} {args} (wallet={wallet}) failed: {res.stderr.strip()}")
        out = res.stdout.strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def stop(self, timeout=20):
        t0 = time.time()
        hung = False
        if self.proc and self.proc.poll() is None:
            try:
                self.rpc("stop")
            except Exception:
                pass
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                hung = True
                self.proc.kill()
                self.proc.wait()
        self.proc = None
        return hung, time.time() - t0


def wait_sync(nodes, height=None, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        tips = [n.rpc("getbestblockhash") for n in nodes]
        heights = [n.rpc("getblockcount") for n in nodes]
        if len(set(tips)) == 1 and (height is None or heights[0] >= height):
            return heights[0], tips[0]
        time.sleep(0.2)
    raise RuntimeError(f"Nodes failed to sync: heights={[n.rpc('getblockcount') for n in nodes]}")


def wallet_file_hashes(datadir):
    """sha256 of every file in the wallets directory (node must be stopped)."""
    import hashlib
    root = os.path.join(datadir, "regtest", "wallets")
    out = {}
    for dirpath, _, files in os.walk(root):
        for f in sorted(files):
            p = os.path.join(dirpath, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


def wallet_snapshot(node, wname):
    """Transactions (txid, category, amount, confirmations) and balances of a wallet."""
    txs = sorted((t["txid"], t["category"], str(t["amount"]), t["confirmations"])
                 for t in node.rpc("listtransactions", "*", 100000, 0, "true", wallet=wname))
    return {"balances": node.rpc("getbalances", wallet=wname), "txs": txs}


def test_mixed_version_part_a(base_dir):
    print("\n=== PART A: 1.21.5.0 + PR node (-segwitheight=0 -falcon512height=50) ===")
    old_node = Node("old_12150", OLD_BIN, OLD_CLI, os.path.join(base_dir, "a_old"), 18701, 18711)
    new_node = Node("new_pr", NEW_BIN, NEW_CLI, os.path.join(base_dir, "a_new"), 18702, 18712,
                    ["-segwitheight=0", "-falcon512height=50"])
    try:
        old_node.start()
        new_node.start()
        old_node.rpc("createwallet", "w_old")
        new_node.rpc("createwallet", "w_new")
        old_node.rpc("addnode", f"127.0.0.1:{new_node.p2pport}", "onetry")
        time.sleep(0.8)

        old_addr = old_node.rpc("getnewaddress")
        new_addr = new_node.rpc("getnewaddress")
        old_node.rpc("generatetoaddress", 25, old_addr)
        wait_sync([old_node, new_node], 25)
        new_node.rpc("generatetoaddress", 24, new_addr)
        h, _ = wait_sync([old_node, new_node], 49)
        print(f"[PASS] Pre-activation consensus at height {h}")

        new_node.rpc("generatetoaddress", 56, new_addr)
        h, _ = wait_sync([old_node, new_node], 105)

        f_addr1 = new_node.rpc("getnewaddress", "", "falcon512")
        assert f_addr1.startswith("wjrt1z")
        new_node.rpc("sendtoaddress", f_addr1, "10.0")
        new_node.rpc("generatetoaddress", 1, new_addr)
        wait_sync([old_node, new_node], 106)

        u1 = new_node.rpc("listunspent", 1, 9999, json.dumps([f_addr1]))[0]
        raw_spend = new_node.rpc("createrawtransaction",
                                 json.dumps([{"txid": u1["txid"], "vout": u1["vout"]}]),
                                 json.dumps({new_addr: round(u1["amount"] - 0.001, 8)}))
        signed_spend = new_node.rpc("signrawtransactionwithwallet", raw_spend)
        assert signed_spend["complete"]
        spend_txid = new_node.rpc("sendrawtransaction", signed_spend["hex"])
        new_node.rpc("generatetoaddress", 1, new_addr)
        h, _ = wait_sync([old_node, new_node], 107)
        assert old_node.rpc("getrawtransaction", spend_txid, "true")["confirmations"] >= 1
        print(f"[PASS] 1.21.5.0 followed valid Falcon-512 spend at height {h}")

        # Falcon-invalid block mined by 1.21.5.0
        f_addr2 = new_node.rpc("getnewaddress", "", "falcon512")
        new_node.rpc("sendtoaddress", f_addr2, "10.0")
        new_node.rpc("generatetoaddress", 1, new_addr)
        _, common_tip = wait_sync([old_node, new_node], 108)

        u2 = new_node.rpc("listunspent", 1, 9999, json.dumps([f_addr2]))[0]
        raw_bad = new_node.rpc("createrawtransaction",
                               json.dumps([{"txid": u2["txid"], "vout": u2["vout"]}]),
                               json.dumps({old_addr: round(u2["amount"] - 0.001, 8)}))
        signed_good2 = new_node.rpc("signrawtransactionwithwallet", raw_bad)
        good_hex = signed_good2["hex"]
        orig_sig = new_node.rpc("decoderawtransaction", good_hex)["vin"][0]["txinwitness"][0]
        pos = good_hex.find(orig_sig)
        bad_sig = f"{int(orig_sig[:2], 16) ^ 0xFF:02x}" + orig_sig[2:]
        bad_hex = good_hex[:pos] + bad_sig + good_hex[pos + len(orig_sig):]

        try:
            new_node.rpc("sendrawtransaction", bad_hex)
            raise AssertionError("PR node accepted Falcon-invalid tx in mempool!")
        except RuntimeError:
            pass

        old_bad_blk = old_node.rpc("generateblock", old_addr, json.dumps([bad_hex]))["hash"]
        time.sleep(1.2)
        assert old_node.rpc("getblockcount") == 109
        assert new_node.rpc("getblockcount") == 108
        assert new_node.rpc("getbestblockhash") == common_tip
        invalid_tips = [t for t in new_node.rpc("getchaintips") if t["hash"] == old_bad_blk and t["status"] == "invalid"]
        assert len(invalid_tips) == 1
        print(f"[PASS] PR node rejected 1.21.5.0 Falcon-invalid block {old_bad_blk[:16]}...")

        new_node.rpc("generatetoaddress", 2, new_addr)
        try:
            old_node.rpc("addnode", f"127.0.0.1:{new_node.p2pport}", "onetry")
        except Exception:
            pass
        h, _ = wait_sync([old_node, new_node], 110, timeout=15)
        print(f"[PASS] PR node forked away; 1.21.5.0 reorged onto valid PR chain at height {h}")
    finally:
        old_node.stop()
        new_node.stop()


def test_wallet_compat(base_dir, label, is_descriptors, port_base):
    print(f"\n=== WALLET UPGRADE/DOWNGRADE: {label} (descriptors={is_descriptors}) ===")
    datadir = os.path.join(base_dir, f"w_{label}")
    backup_dir = os.path.join(base_dir, f"bak_{label}")
    os.makedirs(backup_dir, exist_ok=True)
    w_plain, w_enc = f"plain_{label}", f"enc_{label}"

    # 1. Create & fund on 1.21.5.0
    n_old = Node(f"old_{label}", OLD_BIN, OLD_CLI, datadir, port_base, port_base + 10)
    n_old.start()
    try:
        n_old.rpc("createwallet", w_plain, "false", "false", "", "false", "true" if is_descriptors else "false")
        n_old.rpc("createwallet", w_enc, "false", "false", "", "false", "true" if is_descriptors else "false")
        addr_plain = n_old.rpc("getnewaddress", "", "legacy", wallet=w_plain)
        addr_enc = n_old.rpc("getnewaddress", "", "legacy", wallet=w_enc)
        n_old.rpc("generatetoaddress", 105, addr_plain, wallet=w_plain)
        n_old.rpc("sendtoaddress", addr_enc, "50.0", wallet=w_plain)
        n_old.rpc("sendtoaddress", addr_enc, "50.0", wallet=w_plain)
        n_old.rpc("generatetoaddress", 2, addr_plain, wallet=w_plain)
        n_old.rpc("encryptwallet", "secret123", wallet=w_enc)
        n_old.rpc("walletpassphrase", "secret123", "120", wallet=w_enc)
        n_old.rpc("sendtoaddress", addr_plain, "5.0", wallet=w_enc)
        n_old.rpc("generatetoaddress", 1, addr_plain, wallet=w_plain)
        n_old.rpc("walletlock", wallet=w_enc)
    finally:
        hung, _ = n_old.stop()
        assert not hung

    # 2. Upgrade & spend Falcon-512 on PR build
    n_new = Node(f"new_{label}", NEW_BIN, NEW_CLI, datadir, port_base, port_base + 10,
                 ["-segwitheight=0", "-falcon512height=0"])
    n_new.start()
    bals_after_pr = {}
    try:
        n_new.rpc("loadwallet", w_plain)
        n_new.rpc("loadwallet", w_enc)
        n_new.rpc("upgradewallet", wallet=w_plain)
        n_new.rpc("walletpassphrase", "secret123", "300", wallet=w_enc)
        n_new.rpc("upgradewallet", wallet=w_enc)

        for wname in (w_plain, w_enc):
            f_addr = n_new.rpc("getnewaddress", "falcon_test", "falcon512", wallet=wname)
            assert f_addr.startswith("wjrt1z")
            ecdsa_addr = n_new.rpc("getnewaddress", "ecdsa_keep", "legacy", wallet=wname)
            n_new.rpc("sendtoaddress", f_addr, "10.0", wallet=wname)
            n_new.rpc("sendtoaddress", ecdsa_addr, "12.0", wallet=wname)
            n_new.rpc("generatetoaddress", 1, addr_plain, wallet=w_plain)

            u = n_new.rpc("listunspent", 1, 9999, json.dumps([f_addr]), wallet=wname)[0]
            raw = n_new.rpc("createrawtransaction",
                            json.dumps([{"txid": u["txid"], "vout": u["vout"]}]),
                            json.dumps({ecdsa_addr: round(u["amount"] - 0.001, 8)}), wallet=wname)
            signed = n_new.rpc("signrawtransactionwithwallet", raw, wallet=wname)
            assert signed["complete"]
            n_new.rpc("sendrawtransaction", signed["hex"], wallet=wname)
            n_new.rpc("generatetoaddress", 1, addr_plain, wallet=w_plain)

            bpath = os.path.join(backup_dir, f"{wname}.bak")
            n_new.rpc("backupwallet", bpath, wallet=wname)
            assert os.path.exists(bpath) and os.path.getsize(bpath) > 0
            if not is_descriptors:
                dpath = os.path.join(backup_dir, f"{wname}.dump")
                n_new.rpc("dumpwallet", dpath, wallet=wname)
                assert os.path.getsize(dpath) > 100
            else:
                descs = n_new.rpc("listdescriptors", "true", wallet=wname)
                assert any("falcon512(" in d["desc"] for d in descs["descriptors"])
        # Snapshot after ALL mining is done: mining for the second wallet adds blocks that can
        # mature earlier coinbases of the first wallet, so a per-wallet snapshot taken inside the
        # loop would not match the balance seen on a later reopen.
        for wname in (w_plain, w_enc):
            bals_after_pr[wname] = wallet_snapshot(n_new, wname)
        print(f"[PASS] PR build upgraded, spent Falcon-512, and backed up {w_plain} & {w_enc}")
    finally:
        hung, _ = n_new.stop()
        assert not hung

    # 3. Downgrade to 1.21.5.0
    wallet_hashes_before = wallet_file_hashes(datadir) if is_descriptors else None
    n_down = Node(f"down_{label}", OLD_BIN, OLD_CLI, datadir, port_base, port_base + 10)
    n_down.start()
    try:
        for wname, encrypted in ((w_plain, False), (w_enc, True)):
            if not is_descriptors:
                n_down.rpc("loadwallet", wname)
                if encrypted:
                    n_down.rpc("walletpassphrase", "secret123", "120", wallet=wname)
                dest = n_down.rpc("getnewaddress", "", "legacy", wallet=wname)
                utxos = [u for u in n_down.rpc("listunspent", 1, 9999, wallet=wname)
                         if not u.get("address", "").startswith("wjrt1z") and u.get("spendable") and u["amount"] >= 1.0]
                assert len(utxos) > 0
                u = utxos[0]
                raw = n_down.rpc("createrawtransaction",
                                 json.dumps([{"txid": u["txid"], "vout": u["vout"]}]),
                                 json.dumps({dest: round(u["amount"] - 0.001, 8)}), wallet=wname)
                signed = n_down.rpc("signrawtransactionwithwallet", raw, wallet=wname)
                assert signed["complete"]
                n_down.rpc("sendrawtransaction", signed["hex"], wallet=wname)
                n_down.rpc("generatetoaddress", 1, dest, wallet=wname)
                print(f"[PASS] 1.21.5.0 downgraded BDB {wname}: loaded cleanly & spent ECDSA UTXO")
            else:
                try:
                    n_down.rpc("loadwallet", wname)
                    raise AssertionError("Expected 1.21.5.0 to refuse unknown falcon512() descriptor")
                except RuntimeError as e:
                    msg = str(e)
                    assert "error" in msg.lower(), f"loadwallet failed without an RPC error: {msg}"
                # The refusal must be clean: the old node keeps running and serving RPC.
                assert n_down.proc.poll() is None, "1.21.5.0 exited while refusing the SQLite descriptor wallet"
                assert wname not in n_down.rpc("listwallets"), f"{wname} loaded on 1.21.5.0 despite unknown descriptor"
                n_down.rpc("getblockchaininfo")
                log = open(os.path.join(datadir, "regtest", "debug.log"), errors="replace").read()
                assert "falcon512(" in log and "not a valid descriptor function" in log, \
                    "1.21.5.0 debug.log does not record the unknown falcon512() descriptor"
                print(f"[PASS] 1.21.5.0 refused SQLite {wname} (unknown falcon512() descriptor) and stayed up: "
                      f"{msg.strip().splitlines()[-1]}")
    finally:
        hung, _ = n_down.stop()
        assert not hung

    if is_descriptors:
        wallet_hashes_after = wallet_file_hashes(datadir)
        assert wallet_hashes_after == wallet_hashes_before, \
            f"SQLite wallet files changed during refused 1.21.5.0 load: {wallet_hashes_before} -> {wallet_hashes_after}"
        print("[PASS] SQLite wallet files unchanged (sha256) after 1.21.5.0 refused to load them")

    # For SQLite, re-open on PR build to verify zero DB corruption after downgrade attempt
    if is_descriptors:
        n_reopen = Node(f"reopen_{label}", NEW_BIN, NEW_CLI, datadir, port_base, port_base + 10,
                        ["-segwitheight=0", "-falcon512height=0"])
        n_reopen.start()
        try:
            for wname in (w_plain, w_enc):
                n_reopen.rpc("loadwallet", wname)
                snap = wallet_snapshot(n_reopen, wname)
                assert snap == bals_after_pr[wname], f"Wallet state mismatch after reopen: {snap} != {bals_after_pr[wname]}"
                descs = n_reopen.rpc("listdescriptors", wallet=wname)
                assert any("falcon512(" in d["desc"] for d in descs["descriptors"]), "Falcon-512 descriptors missing after reopen"
            print(f"[PASS] PR build reopened SQLite {w_plain} & {w_enc} with identical transactions, balances, and Falcon-512 descriptors")
        finally:
            hung, _ = n_reopen.stop()
            assert not hung


if __name__ == "__main__":
    base = tempfile.mkdtemp(prefix="wjk_compat_1215_")
    try:
        test_mixed_version_part_a(base)
        test_wallet_compat(base, "bdb", False, 18721)
        test_wallet_compat(base, "sqlite", True, 18741)
        print("\nALL 1.21.5.0 COMPATIBILITY TESTS PASSED!")
    finally:
        shutil.rmtree(base, ignore_errors=True)
