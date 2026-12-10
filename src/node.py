# src/node.py
import hashlib
import json
import os
import socket
import sqlite3
import threading
import time

from core.crypto_utils import get_compressed_pubkey_hex, load_private_key_from_hex, sign_data_ecc, verify_signature_ecc
from core.network import MAX_PAYLOAD_BYTES, MAX_PEERS, PeerRateLimiter, send_tcp_request
from core.smart_contract import SmartContractERDK

NODE_IDENTITY = os.environ.get("NODE_IDENTITY", "NODE_VM1").strip()
NODE_HOST = os.environ.get("NODE_HOST", "0.0.0.0").strip()
NODE_PORT = int((os.environ.get("PORT") or os.environ.get("NODE_PORT") or "5001").strip())
VALIDATOR_PRIV_HEX = (os.environ.get("MY_PRIV_KEY") or os.environ.get("VALIDATOR_PRIV_KEY") or "").strip()
BOOTNODE_ENV = os.environ.get("BOOTNODE", "").strip()
PEERS_ENV = os.environ.get("PEERS", "").strip()
DATA_DIR = os.environ.get("DATA_DIR", "data").strip()
SEAL_INTERVAL_SEC = float(os.environ.get("SEAL_INTERVAL_SEC", "3.0"))


def detect_public_addr() -> str:
    explicit = os.environ.get("PUBLIC_ADDR", "").strip()
    if explicit:
        return explicit
    if NODE_HOST not in ("0.0.0.0", "::", ""):
        return f"{NODE_HOST}:{NODE_PORT}"
    if BOOTNODE_ENV:
        boot_host = BOOTNODE_ENV.split(":")[0].strip()
        if boot_host in ("127.0.0.1", "localhost"):
            return f"127.0.0.1:{NODE_PORT}"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((boot_host, 80))
                local_ip = s.getsockname()[0]
                if local_ip and local_ip != "0.0.0.0":
                    return f"{local_ip}:{NODE_PORT}"
        except Exception:
            pass
    return f"127.0.0.1:{NODE_PORT}"


PUBLIC_ADDR = detect_public_addr()

# Kunci publik Genesis yang berpasangan dengan MY_PRIV_KEY tiap instansi
GENESIS_KEMENTAN_PUB = os.environ.get(
    "GENESIS_KEMENTAN_PUBKEY",
    "027254315e398fe26fa5d055509897e2b86ca8ae07ef8ef56abb1c9f2fbed529ef",
).strip()
GENESIS_PUPUK_PUB = os.environ.get(
    "GENESIS_PUPUK_PUBKEY",
    "0363c2562f704d4cbd0ec8e082c8ec0d72d527e9cb32ef41e296863ae3b7d2074a",
).strip()
GENESIS_DINAS_PUB = os.environ.get(
    "GENESIS_DINAS_PUBKEY",
    "02a65ac105ac2a44e7a537c64872df441cf3cb755fe52ef0d896f54cc23db94823",
).strip()
GENESIS_ORACLE_PUB = os.environ.get(
    "GENESIS_ORACLE_PUBKEY",
    "02d1e45efca41a66ff014ce50744a4d3db9893392a6d6a4d7535b5de52a4bc5aa5",
).strip()


def is_usable_peer_addr(addr: str) -> bool:
    if not addr or ":" not in addr:
        return False
    host, _, port_s = addr.rpartition(":")
    host = host.strip()
    if not host or host in ("0.0.0.0", "::"):
        return False
    try:
        port = int(port_s)
        return 1 <= port <= 65535
    except ValueError:
        return False


def hitung_merkle_tx(tx_list: list[dict]) -> str:
    if not tx_list:
        return hashlib.sha256(b"EMPTY_TX").hexdigest()
    hashes_lvl = [hashlib.sha256(json.dumps(t, sort_keys=True).encode("utf-8")).hexdigest() for t in tx_list]
    while len(hashes_lvl) > 1:
        if len(hashes_lvl) % 2 == 1:
            hashes_lvl.append(hashes_lvl[-1])
        hashes_lvl = [
            hashlib.sha256((hashes_lvl[i] + hashes_lvl[i + 1]).encode("utf-8")).hexdigest()
            for i in range(0, len(hashes_lvl), 2)
        ]
    return hashes_lvl[0]


def hitung_state_root(state: dict) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode("utf-8")).hexdigest()


def hitung_hash_blok(block: dict) -> str:
    header = {
        "index": block["index"],
        "timestamp": block["timestamp"],
        "previous_hash": block["previous_hash"],
        "merkle_root": block["merkle_root"],
        "state_root": block["state_root"],
        "validator_id": block["validator_id"],
        "transactions_data": block["transactions_data"],
    }
    return hashlib.sha256(json.dumps(header, sort_keys=True).encode("utf-8")).hexdigest()


class SQLiteWALLedgerStorage:
    """Penyimpanan rantai blok atomik berbasis SQLite WAL."""

    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self.db_path = db_path
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocks (
                    idx INTEGER PRIMARY KEY,
                    block_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ledger_meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, timeout=10.0)

    def load_chain_and_state(self) -> tuple[list[dict], dict | None]:
        with self._conn() as conn:
            rows = conn.execute("SELECT block_json FROM blocks ORDER BY idx ASC").fetchall()
            chain = [json.loads(r[0]) for r in rows]
            meta = conn.execute("SELECT v FROM ledger_meta WHERE k = 'current_state'").fetchone()
            state = json.loads(meta[0]) if meta else None
            return chain, state

    def append_block_and_state(self, block: dict, state: dict):
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocks (idx, block_json) VALUES (?, ?)",
                (block["index"], json.dumps(block)),
            )
            conn.execute(
                "INSERT OR REPLACE INTO ledger_meta (k, v) VALUES ('current_state', ?)",
                (json.dumps(state),),
            )
            conn.commit()

    def replace_full_chain(self, chain: list[dict], state: dict):
        with self._conn() as conn:
            conn.execute("DELETE FROM blocks")
            for b in chain:
                conn.execute("INSERT INTO blocks (idx, block_json) VALUES (?, ?)", (b["index"], json.dumps(b)))
            conn.execute(
                "INSERT OR REPLACE INTO ledger_meta (k, v) VALUES ('current_state', ?)",
                (json.dumps(state),),
            )
            conn.commit()


class PoABlockchainNode:
    def __init__(self):
        self.lock = threading.RLock()
        self.rate_limiter = PeerRateLimiter()
        self.priv_key = load_private_key_from_hex(VALIDATOR_PRIV_HEX) if VALIDATOR_PRIV_HEX else None
        self.pub_key_hex = get_compressed_pubkey_hex(self.priv_key) if self.priv_key else ""

        self.peers: set[str] = set()
        raw_peers = [BOOTNODE_ENV] + PEERS_ENV.split(",")
        for p in raw_peers:
            self._add_peer_safe(p)

        db_file = os.path.join(DATA_DIR, f"chain_{NODE_IDENTITY}.db")
        self.storage = SQLiteWALLedgerStorage(db_file)
        self.mempool: list[dict] = []
        self.seen_tx_hashes: set[str] = set()
        self.seen_block_hashes: set[str] = set()

        chain, state = self.storage.load_chain_and_state()
        if not chain:
            genesis_block, genesis_state = self._buat_genesis()
            self.chain = [genesis_block]
            self.current_state = genesis_state
            self.storage.append_block_and_state(genesis_block, genesis_state)
        else:
            self.chain = chain
            self.current_state = state if state is not None else self._rebuild_state_from_chain(chain)

        for b in self.chain:
            if b.get("hash"):
                self.seen_block_hashes.add(b["hash"])

    def _buat_genesis(self) -> tuple[dict, dict]:
        genesis_state = {
            "current_period": 1,
            "periode_label": "2026-MT1",
            "erdkk_merkle_root": "0" * 64,
            "total_kuota_terdaftar_kg": 10000,
            "validators": {
                "VAL_KEMENTAN": {"pub_key": GENESIS_KEMENTAN_PUB, "status": "ACTIVE"},
                "VAL_PT_PUPUK": {"pub_key": GENESIS_PUPUK_PUB, "status": "ACTIVE"},
                "VAL_DINAS_PERTANIAN": {"pub_key": GENESIS_DINAS_PUB, "status": "ACTIVE"},
            },
            "kios_terdaftar": {
                "KIOS_PALU_01": {
                    "pub_key": GENESIS_ORACLE_PUB,
                    "wilayah_kode": "PALU",
                    "status": "ACTIVE",
                }
            },
            "proposal_validator": {},
            "petani": {},
            "karung_pupuk": {
                "KRG-2026-001": {"jenis": "UREA", "berat_kg": 50, "kios_id": "KIOS_PALU_01", "status": "STOK_KIOS", "pemilik_pub_key": None},
                "KRG-2026-002": {"jenis": "UREA", "berat_kg": 50, "kios_id": "KIOS_PALU_01", "status": "STOK_KIOS", "pemilik_pub_key": None},
                "KRG-2026-003": {"jenis": "NPK", "berat_kg": 50, "kios_id": "KIOS_PALU_01", "status": "DIPRODUKSI_PABRIK", "pemilik_pub_key": None},
            },
        }
        txs = [{"tipe": "GENESIS_INIT", "konsorsium": "e-RDKK Nasional"}]
        blk = {
            "index": 0,
            "timestamp": 0,
            "previous_hash": "0" * 64,
            "merkle_root": hitung_merkle_tx(txs),
            "state_root": hitung_state_root(genesis_state),
            "validator_id": "GENESIS",
            "transactions_data": txs,
            "signature": "GENESIS_SIG",
        }
        blk["hash"] = hitung_hash_blok(blk)
        return blk, genesis_state

    def _rebuild_state_from_chain(self, chain: list[dict]) -> dict:
        _, state = self._buat_genesis()
        for blk in chain[1:]:
            for tx in blk.get("transactions_data", []):
                ok, _, next_state = SmartContractERDK.validasi_dan_eksekusi(tx, state)
                if ok:
                    state = next_state
        return state

    def verifikasi_rantai(self) -> tuple[bool, int | None, str]:
        """Memeriksa integritas salinan chain tanpa mengubah ledger node."""
        with self.lock:
            chain = json.loads(json.dumps(self.chain))

        if not chain:
            return False, None, "Chain kosong."

        expected_genesis, state = self._buat_genesis()

        # Genesis harus sama dengan genesis yang dikonfigurasi pada node.
        try:
            genesis = chain[0]
            if genesis.get("index") != 0:
                return False, 0, "Indeks Genesis tidak valid."
            if genesis.get("previous_hash") != "0" * 64:
                return False, 0, "Previous hash Genesis tidak valid."
            if genesis.get("hash") != expected_genesis.get("hash"):
                return False, 0, "Genesis berbeda dari Genesis node ini."
            if hitung_hash_blok(genesis) != genesis.get("hash"):
                return False, 0, "Hash Genesis tidak valid."
            if genesis.get("merkle_root") != hitung_merkle_tx(genesis.get("transactions_data", [])):
                return False, 0, "Merkle root Genesis tidak valid."
            if genesis.get("state_root") != hitung_state_root(state):
                return False, 0, "State root Genesis tidak valid."
        except Exception as exc:
            return False, 0, f"Genesis tidak dapat diverifikasi: {exc}"

        # Replay transaksi setiap blok ke state lokal, tanpa menyentuh state node.
        for index in range(1, len(chain)):
            block = chain[index]
            previous = chain[index - 1]

            try:
                if block.get("index") != index:
                    return False, index, "Indeks blok tidak berurutan."

                if block.get("previous_hash") != previous.get("hash"):
                    return False, index, "Previous hash tidak cocok."

                transactions = block.get("transactions_data", [])
                if not isinstance(transactions, list):
                    return False, index, "Format transaksi pada blok tidak valid."

                if block.get("merkle_root") != hitung_merkle_tx(transactions):
                    return False, index, "Merkle root tidak cocok dengan transaksi."

                if hitung_hash_blok(block) != block.get("hash"):
                    return False, index, "Hash blok tidak valid."

                validator_id = block.get("validator_id", "")
                validator = state.get("validators", {}).get(validator_id)
                if not validator or validator.get("status") != "ACTIVE":
                    return False, index, f"Validator {validator_id} tidak aktif atau tidak dikenal."

                if not verify_signature_ecc(
                    validator.get("pub_key", ""),
                    block.get("hash", ""),
                    block.get("signature", ""),
                ):
                    return False, index, "Tanda tangan validator tidak valid."

                block_time = float(block.get("timestamp", 0))
                if block_time <= 0:
                    return False, index, "Timestamp blok tidak valid."

                for tx in transactions:
                    ok, reason, next_state = SmartContractERDK.validasi_dan_eksekusi(
                        tx,
                        state,
                        validation_time=block_time,
                    )
                    if not ok:
                        return False, index, f"Transaksi blok tidak valid: {reason}"
                    state = next_state

                if hitung_state_root(state) != block.get("state_root"):
                    return False, index, "State root tidak cocok."

            except Exception as exc:
                return False, index, f"Blok tidak dapat diverifikasi: {exc}"

        return True, None, "Seluruh chain valid."

    def get_active_validator_id(self) -> str | None:
        if not self.pub_key_hex:
            return None
        for vid, vinfo in self.current_state.get("validators", {}).items():
            if vinfo.get("status") == "ACTIVE" and vinfo.get("pub_key") == self.pub_key_hex:
                return vid
        return None

    def is_validator(self) -> bool:
        return self.get_active_validator_id() is not None

    def _add_peer_safe(self, addr: str):
        addr = (addr or "").strip()
        if addr and addr != PUBLIC_ADDR and is_usable_peer_addr(addr) and len(self.peers) < MAX_PEERS:
            self.peers.add(addr)

    def _broadcast_async(self, payload: dict):
        with self.lock:
            targets = list(self.peers)
        for p in targets:
            threading.Thread(target=send_tcp_request, args=(p, payload, 2.5), daemon=True).start()

    def tambah_transaksi(self, tx: dict, relay: bool = True) -> tuple[bool, str]:
        with self.lock:
            tx_hash = hashlib.sha256(json.dumps(tx, sort_keys=True).encode("utf-8")).hexdigest()
            if tx_hash in self.seen_tx_hashes:
                return True, "Transaksi sudah ada di mempool."

            temp_state = self.current_state
            for pending in self.mempool:
                ok_p, _, st_p = SmartContractERDK.validasi_dan_eksekusi(pending, temp_state)
                if ok_p:
                    temp_state = st_p

            ok, err, _ = SmartContractERDK.validasi_dan_eksekusi(tx, temp_state)
            if not ok:
                return False, err

            self.seen_tx_hashes.add(tx_hash)
            self.mempool.append(tx)

        if relay:
            self._broadcast_async({"action": "NEW_TX", "payload": tx})
        return True, "Transaksi diterima di mempool."

    def segel_blok_jika_validator(self):
        with self.lock:
            val_id = self.get_active_validator_id()
            if not val_id or not self.priv_key or not self.mempool:
                return

            active_ids = sorted(
                [k for k, v in self.current_state.get("validators", {}).items() if v.get("status") == "ACTIVE"]
            )
            if not active_ids:
                return

            next_idx = len(self.chain)
            designated_val = active_ids[next_idx % len(active_ids)]
            oldest_ts = float(self.mempool[0].get("timestamp", time.time()))
            if designated_val != val_id and (time.time() - oldest_ts) < (SEAL_INTERVAL_SEC * 2.5):
                return

            valid_txs = []
            working_state = self.current_state
            for tx in self.mempool:
                ok, _, next_st = SmartContractERDK.validasi_dan_eksekusi(tx, working_state)
                if ok:
                    valid_txs.append(tx)
                    working_state = next_st

            self.mempool.clear()
            if not valid_txs:
                return

            prev_block = self.chain[-1]
            new_block = {
                "index": next_idx,
                "timestamp": time.time(),
                "previous_hash": prev_block["hash"],
                "merkle_root": hitung_merkle_tx(valid_txs),
                "state_root": hitung_state_root(working_state),
                "validator_id": val_id,
                "transactions_data": valid_txs,
            }
            new_block["hash"] = hitung_hash_blok(new_block)
            new_block["signature"] = sign_data_ecc(self.priv_key, new_block["hash"])

            self.chain.append(new_block)
            self.current_state = working_state
            self.seen_block_hashes.add(new_block["hash"])
            self.storage.append_block_and_state(new_block, working_state)
            print(f"[{NODE_IDENTITY}] Blok #{new_block['index']} disegel oleh {val_id} ({len(valid_txs)} TX)")

        self._broadcast_async({"action": "NEW_BLOCK", "block": new_block})

    def terima_blok_peer(self, block: dict) -> tuple[bool, str]:
        should_relay = False
        with self.lock:
            block_hash = block.get("hash", "")
            if block_hash and block_hash in self.seen_block_hashes:
                return True, "Blok sudah diproses."

            expected_idx = len(self.chain)
            if block.get("index") < expected_idx:
                if block.get("hash") != self.chain[block["index"]]["hash"]:
                    threading.Thread(target=self.sinkronisasi_dari_peers, daemon=True).start()
                return True, "Blok sudah ada."
            if block.get("index") > expected_idx:
                threading.Thread(target=self.sinkronisasi_dari_peers, daemon=True).start()
                return False, "Ketinggalan blok, memicu sinkronisasi rantai."

            prev_block = self.chain[-1]
            if block.get("previous_hash") != prev_block["hash"]:
                threading.Thread(target=self.sinkronisasi_dari_peers, daemon=True).start()
                return False, "Previous hash tidak cocok, menyelaraskan rantai."
            if hitung_hash_blok(block) != block_hash:
                return False, "Hash blok tidak valid."

            val_id = block.get("validator_id", "")
            val_info = self.current_state.get("validators", {}).get(val_id)
            if not val_info or val_info.get("status") != "ACTIVE":
                return False, f"Validator {val_id} tidak aktif."
            if not verify_signature_ecc(val_info["pub_key"], block_hash, block.get("signature", "")):
                return False, "Tanda tangan blok validator tidak valid."

            working_state = self.current_state
            for tx in block.get("transactions_data", []):
                ok, err, next_st = SmartContractERDK.validasi_dan_eksekusi(tx, working_state)
                if not ok:
                    return False, f"Transaksi dalam blok tidak valid: {err}"
                working_state = next_st

            if hitung_state_root(working_state) != block.get("state_root"):
                return False, "State root blok tidak konsisten."

            self.chain.append(block)
            self.current_state = working_state
            self.seen_block_hashes.add(block_hash)
            self.storage.append_block_and_state(block, working_state)

            block_tx_hashes = {
                hashlib.sha256(json.dumps(t, sort_keys=True).encode("utf-8")).hexdigest()
                for t in block.get("transactions_data", [])
            }
            self.mempool = [
                t
                for t in self.mempool
                if hashlib.sha256(json.dumps(t, sort_keys=True).encode("utf-8")).hexdigest() not in block_tx_hashes
            ]
            should_relay = True
            print(f"[{NODE_IDENTITY}] Blok #{block['index']} diterima dari jaringan (Validator: {val_id})")

        if should_relay:
            self._broadcast_async({"action": "NEW_BLOCK", "block": block})
        return True, "Blok diterima."

    def sinkronisasi_dari_peers(self):
        with self.lock:
            peers_snapshot = list(self.peers)

        for peer in peers_snapshot:
            reg_resp = send_tcp_request(peer, {"action": "REGISTER_PEER", "peer_addr": PUBLIC_ADDR}, timeout=2.5)
            if reg_resp.get("status") == "OK":
                with self.lock:
                    for p in reg_resp.get("peers", []):
                        self._add_peer_safe(p)

            resp = send_tcp_request(peer, {"action": "GET_CHAIN"}, timeout=3.0)
            remote_chain = resp.get("chain", [])
            if not remote_chain:
                continue

            with self.lock:
                local_len = len(self.chain)
                local_tip_hash = self.chain[-1]["hash"]

            remote_len = len(remote_chain)
            remote_tip_hash = remote_chain[-1].get("hash", "")
            is_longer = remote_len > local_len
            is_canonical_tie = (remote_len == local_len) and (remote_tip_hash < local_tip_hash)
            if not (is_longer or is_canonical_tie):
                continue

            _, state = self._buat_genesis()
            if remote_chain[0].get("hash") != self.chain[0]["hash"]:
                continue

            valid = True
            for i in range(1, remote_len):
                blk = remote_chain[i]
                if blk.get("previous_hash") != remote_chain[i - 1]["hash"] or hitung_hash_blok(blk) != blk.get("hash"):
                    valid = False
                    break
                val_id = blk.get("validator_id", "")
                val_info = state.get("validators", {}).get(val_id)
                if not val_info or val_info.get("status") != "ACTIVE":
                    valid = False
                    break
                if not verify_signature_ecc(val_info["pub_key"], blk["hash"], blk.get("signature", "")):
                    valid = False
                    break
                for tx in blk.get("transactions_data", []):
                    ok, _, next_st = SmartContractERDK.validasi_dan_eksekusi(tx, state)
                    if not ok:
                        valid = False
                        break
                    state = next_st
                if not valid or hitung_state_root(state) != blk.get("state_root"):
                    valid = False
                    break

            if valid:
                with self.lock:
                    cur_len = len(self.chain)
                    cur_tip = self.chain[-1]["hash"]
                    if remote_len > cur_len or (remote_len == cur_len and remote_tip_hash < cur_tip):
                        self.chain = remote_chain
                        self.current_state = state
                        for b in remote_chain:
                            if b.get("hash"):
                                self.seen_block_hashes.add(b["hash"])
                        self.storage.replace_full_chain(remote_chain, state)
                        print(f"[{NODE_IDENTITY}] Sinkronisasi rantai berhasil dari {peer} (Total blok: {len(self.chain)})")

    def jalankan_uji_tampering(self) -> str:
        with self.lock:
            if len(self.chain) < 2:
                return "Uji Tampering: Minimal diperlukan 2 blok (Genesis + 1 blok transaksi) untuk menguji manipulasi."
            tampered = json.loads(json.dumps(self.chain[1]))
            if tampered["transactions_data"]:
                tampered["transactions_data"][0]["jumlah_kg"] = 999999
            recalc = hitung_hash_blok(tampered)
            if recalc != self.chain[1]["hash"]:
                return (
                    f"TAMPERING TERDETEKSI & DIBLOKIR! Perubahan nominal pada Blok #1 mengubah hash "
                    f"dari {self.chain[1]['hash'][:16]}... menjadi {recalc[:16]}... dan membatalkan tanda tangan validator."
                )
            return "Uji Tampering selesai."

    def handle_request(self, req: dict, client_ip: str = "") -> dict:
        action = req.get("action", "")
        if action == "VERIFY_CHAIN":
            valid, index, reason = self.verifikasi_rantai()
            return {
                "status": "OK",
                "valid": valid,
                "index": index,
                "message": reason,
            }

        if action == "REGISTER_PEER":
            with self.lock:
                peer_addr = req.get("peer_addr", "").strip()
                if peer_addr.startswith("0.0.0.0:") and client_ip:
                    peer_addr = f"{client_ip}:{peer_addr.split(':', 1)[1]}"
                self._add_peer_safe(peer_addr)
                all_known = list(self.peers | {PUBLIC_ADDR})
                return {"status": "OK", "peers": all_known}

        if action == "GET_CHAIN":
            with self.lock:
                return {
                    "status": "OK",
                    "node_identity": NODE_IDENTITY,
                    "public_addr": PUBLIC_ADDR,
                    "node_public_key": self.pub_key_hex,
                    "is_validator": self.is_validator(),
                    "active_validator_id": self.get_active_validator_id(),
                    "peers_count": len(self.peers),
                    "peers": sorted(self.peers),
                    "mempool_size": len(self.mempool),
                    "chain": self.chain,
                    "current_state": self.current_state,
                }

        if action == "NEW_TX":
            ok, msg = self.tambah_transaksi(req.get("payload", {}), relay=True)
            return {"status": "OK", "message": msg} if ok else {"status": "ERROR", "error": msg}

        if action == "NEW_BLOCK":
            ok, msg = self.terima_blok_peer(req.get("block", {}))
            return {"status": "OK", "message": msg} if ok else {"status": "ERROR", "error": msg}

        if action == "CEK_KUOTA":
            pub = req.get("pub_key", "").strip()
            with self.lock:
                period = self.current_state.get("current_period", 1)
                rec = self.current_state.get("petani", {}).get(f"{period}:{pub}", {})
                return {
                    "status": "OK",
                    "nonce": rec.get("nonce", 0),
                    "sisa_kuota_kg": rec.get("sisa_kuota_kg", 0),
                }

        if action == "CEK_KARUNG":
            kode = req.get("kode_karung", "").strip()
            with self.lock:
                krg = self.current_state.get("karung_pupuk", {}).get(kode)
                if not krg:
                    return {"status": "ERROR", "error": f"Karung {kode} tidak ditemukan di blockchain."}
                if krg.get("status") != "STOK_KIOS":
                    return {"status": "ERROR", "error": f"Karung {kode} berstatus {krg.get('status')}, tidak bisa ditebus."}
                return {"status": "OK", "berat_kg": krg["berat_kg"], "kios_id": krg["kios_id"]}

        if action == "TAMPER_TEST":
            return {"status": "OK", "pesan": self.jalankan_uji_tampering()}

        return {"status": "ERROR", "error": f"Aksi P2P tidak dikenal: {action}"}

    def _client_worker(self, conn: socket.socket, addr: tuple):
        try:
            ip = addr[0]
            if not self.rate_limiter.allow(ip):
                conn.sendall(json.dumps({"status": "ERROR", "error": "Rate limit P2P terlampaui."}).encode("utf-8"))
                return

            chunks = []
            total = 0
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                total += len(data)
                if total > MAX_PAYLOAD_BYTES:
                    conn.sendall(json.dumps({"status": "ERROR", "error": "Payload terlalu besar."}).encode("utf-8"))
                    return
                chunks.append(data)

            if not chunks:
                return
            req = json.loads(b"".join(chunks).decode("utf-8"))
            resp = self.handle_request(req, client_ip=ip)
            conn.sendall(json.dumps(resp).encode("utf-8"))
        except Exception as e:
            try:
                conn.sendall(json.dumps({"status": "ERROR", "error": str(e)}).encode("utf-8"))
            except Exception:
                pass
        finally:
            conn.close()

    def start(self):
        def sync_and_gossip_loop():
            while True:
                try:
                    self.sinkronisasi_dari_peers()
                except Exception as e:
                    print(f"[{NODE_IDENTITY}] Error sync peer: {e}")
                time.sleep(SEAL_INTERVAL_SEC)

        def sealer_loop():
            while True:
                time.sleep(SEAL_INTERVAL_SEC)
                try:
                    self.segel_blok_jika_validator()
                except Exception as e:
                    print(f"[{NODE_IDENTITY}] Error sealer: {e}")

        threading.Thread(target=sync_and_gossip_loop, daemon=True).start()
        threading.Thread(target=sealer_loop, daemon=True).start()

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((NODE_HOST, NODE_PORT))
        srv.listen(64)
        print(
            f"[{NODE_IDENTITY}] Node PoA aktif di {NODE_HOST}:{NODE_PORT} (Advertise: {PUBLIC_ADDR}) | "
            f"Validator: {self.get_active_validator_id() or 'OBSERVER'} | Storage: SQLite WAL"
        )
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=self._client_worker, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    PoABlockchainNode().start()