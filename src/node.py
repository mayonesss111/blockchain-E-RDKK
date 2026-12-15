# src/node.py
import hashlib
import json
import os
import socket
import sqlite3
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.block import Block, compute_merkle_root
from core.consensus import DEFAULT_SLOT_DURATION, get_expected_validator, is_chain_valid, is_chain_valid_detailed
from core.crypto_utils import (
    get_public_key_from_hex,
    sign_data_ecc,
    verify_signature_ecc,
)
from core.network import (
    MAX_PAYLOAD_BYTES,
    MAX_PEERS,
    PeerRateLimiter,
    is_valid_peer_addr,
    send_handshake_peers,
    send_tcp_request,
)
from core.smart_contract import SmartContractERDK
from core.state import compute_state_root, get_state_at_chain

NODE_IDENTITY = os.environ.get("NODE_IDENTITY", "NODE_VM1").strip()
NODE_HOST = os.environ.get("NODE_HOST", "0.0.0.0").strip()
NODE_PORT = int((os.environ.get("PORT") or os.environ.get("NODE_PORT") or "5001").strip())
BOOTNODE_ENV = os.environ.get("BOOTNODE", "").strip()
PEERS_ENV = os.environ.get("PEERS", "").strip()
DATA_DIR = os.getenv("DATA_DIR", "data").strip()
KEY_FILE = os.path.join(DATA_DIR, f"node_identity_{NODE_IDENTITY}.json")
SEAL_INTERVAL_SEC = float(os.environ.get("SEAL_INTERVAL_SEC", "2.0"))
SLOT_DURATION_SEC = int(os.environ.get("SLOT_DURATION_SEC", str(DEFAULT_SLOT_DURATION)))


def init_node_keys():
    """Membaca MY_PRIV_KEY dari .env atau membangkitkan keypair persisten di DATA_DIR."""
    os.makedirs(DATA_DIR, exist_ok=True)
    priv_hex = (os.getenv("MY_PRIV_KEY") or os.getenv("VALIDATOR_PRIV_KEY") or "").strip()

    if not priv_hex and os.path.exists(KEY_FILE):
        with open(KEY_FILE, "r", encoding="utf-8") as f:
            priv_hex = json.load(f).get("private_key", "").strip()

    if not priv_hex:
        private_key = ec.generate_private_key(ec.SECP256K1())
        priv_hex = private_key.private_numbers().private_value.to_bytes(32, "big").hex()
    else:
        private_key = ec.derive_private_key(int(priv_hex, 16), ec.SECP256K1())

    pub_hex = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.CompressedPoint,
    ).hex()

    with open(KEY_FILE, "w", encoding="utf-8") as f:
        json.dump(
            {
                "node_identity": NODE_IDENTITY,
                "private_key": priv_hex,
                "public_key": pub_hex,
            },
            f,
            indent=2,
        )

    print(f"[NODE INIT] ({NODE_IDENTITY}) Public Key Node: {pub_hex}")
    return private_key, priv_hex, pub_hex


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

GENESIS_KEMENTAN_PUB = os.environ.get("GENESIS_KEMENTAN_PUBKEY", "").strip()
GENESIS_PUPUK_PUB = os.environ.get("GENESIS_PUPUK_PUBKEY", "").strip()
GENESIS_DINAS_PUB = os.environ.get("GENESIS_DINAS_PUBKEY", "").strip()
GENESIS_ORACLE_PUB = os.environ.get("GENESIS_ORACLE_PUBKEY", "").strip()


def _block_hash_from_dict(block: dict) -> str:
    b = Block(
        block["index"],
        block["transactions_data"],
        block["validator_id"],
        block["previous_hash"],
        timestamp=block["timestamp"],
    )
    b.merkle_root = block["merkle_root"]
    b.state_root = block["state_root"]
    return b.compute_hash()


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

        # Auto-keygen persisten: node Observer/VM baru otomatis punya keypair 66-hex
        self.priv_key, self.my_priv_key, self.my_pub_key = init_node_keys()
        self._last_known_validator_id: str | None = None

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
            if state is not None:
                self.current_state = state
            else:
                print(
                    f"[{NODE_IDENTITY}] [STATE REBUILD] Snapshot state SQLite kosong! "
                    f"Memproses ulang rantai dari Blok #0 hingga Blok #{len(chain) - 1}..."
                )
                self.current_state = get_state_at_chain(chain)
                self.storage.append_block_and_state(chain[-1], self.current_state)
                print(
                    f"[{NODE_IDENTITY}] [STATE REBUILD] Berhasil membangun ulang state dari "
                    f"{len(chain)} blok dan menyimpannya ke SQLite."
                )

        for b in self.chain:
            b_hash = b.get("hash") or _block_hash_from_dict(b)
            self.seen_block_hashes.add(b_hash)

        self._last_known_validator_id = self.get_active_validator_id()

    def _buat_genesis(self) -> tuple[dict, dict]:
        if not all([GENESIS_KEMENTAN_PUB, GENESIS_PUPUK_PUB, GENESIS_DINAS_PUB, GENESIS_ORACLE_PUB]):
            raise RuntimeError(
                "GENESIS_*_PUBKEY belum lengkap di .env. Jalankan 'python src/keygen.py --env > .env' terlebih dahulu."
            )

        contract_meta = SmartContractERDK.deploy_contract(deployer_id="GENESIS", genesis_ts=0)
        genesis_state = {
            "contract_info": contract_meta,
            "current_period": 1,
            "periode_label": "2026-MT1",
            "erdkk_merkle_root": "0" * 64,
            "total_kuota_terdaftar_kg": 10000,
            "validators": {
                "VAL_KEMENTAN": {"pub_key": GENESIS_KEMENTAN_PUB, "status": "ACTIVE", "block_index": 0},
                "VAL_PT_PUPUK": {"pub_key": GENESIS_PUPUK_PUB, "status": "ACTIVE", "block_index": 0},
                "VAL_DINAS_PERTANIAN": {"pub_key": GENESIS_DINAS_PUB, "status": "ACTIVE", "block_index": 0},
            },
            "kios_terdaftar": {
                "KIOS_PALU_01": {
                    "pub_key": GENESIS_ORACLE_PUB,
                    "wilayah_kode": "PALU",
                    "status": "ACTIVE",
                    "block_index": 0,
                }
            },
            "proposal_validator": {},
            "petani_registry": {},
            "petani": {},
            "riwayat_kuota": [],
            "karung_pupuk": {
                "KRG-2026-001": {"jenis": "UREA", "berat_kg": 50, "kios_id": "KIOS_PALU_01", "status": "STOK_KIOS", "pemilik_pub_key": None, "block_index": 0},
                "KRG-2026-002": {"jenis": "UREA", "berat_kg": 50, "kios_id": "KIOS_PALU_01", "status": "STOK_KIOS", "pemilik_pub_key": None, "block_index": 0},
                "KRG-2026-003": {"jenis": "NPK", "berat_kg": 50, "kios_id": "KIOS_PALU_01", "status": "DIPRODUKSI_PABRIK", "pemilik_pub_key": None, "block_index": 0},
            },
        }
        gen_block = Block(
            index=0,
            transactions_data=[genesis_state],
            validator_id="GENESIS",
            previous_hash="0" * 64,
            chain_context=[],
            timestamp=0,
        )
        gen_block.signature_validator = "GENESIS_SIG"
        return gen_block.to_dict(), genesis_state

    def get_active_validator_id(self) -> str | None:
        """Memeriksa secara dinamis apakah self.my_pub_key terdaftar sebagai validator ACTIVE di state terkini."""
        if not self.my_pub_key:
            return None
        active_validators = SmartContractERDK.get_active_validators(self.current_state)
        for vid, pub in active_validators.items():
            if pub == self.my_pub_key:
                return vid
        return None

    def is_validator(self) -> bool:
        return self.get_active_validator_id() is not None

    def _add_peer_safe(self, addr: str):
        addr = (addr or "").strip()
        if addr and addr != PUBLIC_ADDR and is_valid_peer_addr(addr) and len(self.peers) < MAX_PEERS:
            self.peers.add(addr)

    def _normalize_peer_addr(self, addr: str, client_ip: str = "") -> str:
        addr = (addr or "").strip()
        if addr.startswith("0.0.0.0:") and client_ip:
            return f"{client_ip}:{addr.split(':', 1)[1]}"
        return addr

    def bootstrap_network(self, public_addr: str = PUBLIC_ADDR, bootnode_addr: str = BOOTNODE_ENV):
        """Menghubungi Bootnode saat startup untuk bertukar daftar peer dan menyinkronkan rantai."""
        if not bootnode_addr or bootnode_addr == public_addr:
            self.sinkronisasi_dari_peers()
            return

        with self.lock:
            self._add_peer_safe(bootnode_addr)
            initial_peers = list(self.peers | {public_addr})

        remote_peers = send_handshake_peers(bootnode_addr, public_addr, initial_peers, timeout=2.5)
        discovered_peers = []
        with self.lock:
            for peer in remote_peers:
                if peer != public_addr and peer not in self.peers:
                    self._add_peer_safe(peer)
                    discovered_peers.append(peer)

        for peer in discovered_peers:
            send_handshake_peers(peer, public_addr, [public_addr], timeout=2.5)

        self.sinkronisasi_dari_peers()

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
            pending_idx = len(self.chain)
            for pending in self.mempool:
                ok_p, _, st_p = SmartContractERDK.validasi_dan_eksekusi(
                    pending, temp_state, block_index=pending_idx
                )
                if ok_p:
                    temp_state = st_p

            ok, err, _ = SmartContractERDK.validasi_dan_eksekusi(
                tx, temp_state, block_index=pending_idx
            )
            if not ok:
                print(f"[{NODE_IDENTITY}] [SMART CONTRACT REJECT] TX {tx.get('tipe', 'TX')} ditolak kontrak: {err}")
                return False, err

            self.seen_tx_hashes.add(tx_hash)
            self.mempool.append(tx)
            print(f"[{NODE_IDENTITY}] [MEMPOOL] Transaksi masuk pool: {tx.get('tipe', 'TX')} ({tx_hash[:12]}...) | Mempool: {len(self.mempool)}")

        if relay:
            self._broadcast_async({"action": "NEW_TX", "payload": tx})
        return True, "Transaksi diterima di mempool."

    def segel_blok_jika_validator(self):
        """State-driven auto-sealer: langsung menyegel blok jika my_pub_key lolos voting validator tanpa restart."""
        new_block = None
        with self.lock:
            val_id = self.get_active_validator_id()

            if val_id != self._last_known_validator_id:
                if val_id:
                    print(
                        f"[{NODE_IDENTITY}] PROMOSI OTOMATIS -> Node kini aktif sebagai Validator PoA '{val_id}' "
                        f"(PubKey: {self.my_pub_key[:16]}...)"
                    )
                else:
                    print(
                        f"[{NODE_IDENTITY}] DEMOSI OTOMATIS -> Hak validator '{self._last_known_validator_id}' "
                        f"telah dicabut, kembali ke mode OBSERVER."
                    )
                self._last_known_validator_id = val_id

            if not val_id or not self.priv_key or not self.mempool:
                return

            active_vals = SmartContractERDK.get_active_validators(self.current_state)
            if not active_vals or self.my_pub_key not in active_vals.values():
                return

            prev_block = self.chain[-1]
            if len(active_vals) > 1 and prev_block.get("validator_id") == val_id:
                return

            next_idx = len(self.chain)
            now_ts = time.time()
            expected_val = get_expected_validator(
                self.chain,
                next_idx,
                prev_block["timestamp"],
                SLOT_DURATION_SEC,
                current_ts=now_ts,
            )
            if expected_val != val_id:
                return

            valid_txs = []
            working_state = self.current_state
            print(f"[{NODE_IDENTITY}] [POA SEAL] Validator {val_id} menyegel {len(self.mempool)} transaksi dari mempool...")
            for tx in self.mempool:
                ok, _, next_st = SmartContractERDK.validasi_dan_eksekusi(
                    tx, working_state, reference_ts=now_ts, block_index=next_idx
                )
                if ok:
                    valid_txs.append(tx)
                    working_state = next_st

            self.mempool.clear()
            if not valid_txs:
                return

            prev_hash = _block_hash_from_dict(prev_block)
            new_block_obj = Block(
                index=next_idx,
                transactions_data=valid_txs,
                validator_id=val_id,
                previous_hash=prev_hash,
                chain_context=self.chain,
                timestamp=now_ts,
            )
            block_hash = new_block_obj.compute_hash()
            new_block_obj.signature_validator = sign_data_ecc(self.priv_key, block_hash)
            new_block = new_block_obj.to_dict()

            self.chain.append(new_block)
            self.current_state = working_state
            self.seen_block_hashes.add(block_hash)
            self.storage.append_block_and_state(new_block, working_state)
            print(
                f"[{NODE_IDENTITY}] Konsensus PoA -> Blok #{new_block['index']} disegel oleh {val_id} "
                f"({len(valid_txs)} TX | Sig: {new_block['signature_validator'][:16]}...)"
            )

        if new_block:
            self._broadcast_async({"action": "NEW_BLOCK", "block": new_block})
            print(f"[{NODE_IDENTITY}] [CHAIN ACCEPT] Blok #{new_block['index']} ({new_block['hash'][:12]}...) disegel & diterima chain | Mempool: {len(self.mempool)}")

    def terima_blok_peer(self, block: dict) -> tuple[bool, str]:
        should_relay = False
        with self.lock:
            calc_hash = _block_hash_from_dict(block)
            claimed_hash = block.get("hash") or calc_hash
            if claimed_hash != calc_hash:
                return False, "Hash blok tidak sesuai dengan header blok."
            if calc_hash in self.seen_block_hashes:
                return True, "Blok sudah diproses."

            expected_idx = len(self.chain)
            if block.get("index") < expected_idx:
                local_hash = _block_hash_from_dict(self.chain[block["index"]])
                if calc_hash != local_hash:
                    threading.Thread(target=self.sinkronisasi_dari_peers, daemon=True).start()
                return True, "Blok sudah ada."
            if block.get("index") > expected_idx:
                threading.Thread(target=self.sinkronisasi_dari_peers, daemon=True).start()
                return False, "Ketinggalan blok, memicu sinkronisasi rantai."

            prev_block = self.chain[-1]
            if block.get("previous_hash") != _block_hash_from_dict(prev_block):
                threading.Thread(target=self.sinkronisasi_dari_peers, daemon=True).start()
                return False, "Previous hash tidak cocok, menyelaraskan rantai."

            if block.get("merkle_root") != compute_merkle_root(block.get("transactions_data", [])):
                return False, "Merkle root transaksi blok tidak valid."

            active_vals = SmartContractERDK.get_active_validators(self.current_state)
            val_id = block.get("validator_id", "")
            if val_id not in active_vals:
                return False, f"Validator PoA '{val_id}' tidak aktif atau tidak berwenang."

            if len(active_vals) > 1 and prev_block.get("validator_id") == val_id:
                return False, f"Validator PoA '{val_id}' tidak diizinkan menyegel blok berturut-turut."

            expected_val = get_expected_validator(
                self.chain,
                expected_idx,
                prev_block["timestamp"],
                SLOT_DURATION_SEC,
                current_ts=block["timestamp"],
            )
            if val_id != expected_val:
                return False, f"Bukan giliran validator '{val_id}' (ekspektasi: {expected_val})."

            sig_val = block.get("signature_validator") or block.get("signature") or ""
            val_pub = get_public_key_from_hex(active_vals[val_id])
            if not verify_signature_ecc(val_pub, calc_hash, sig_val):
                return False, "Tanda tangan ECDSA validator PoA tidak valid."

            working_state = self.current_state
            for tx in block.get("transactions_data", []):
                ok, err, next_st = SmartContractERDK.validasi_dan_eksekusi(
                    tx, working_state, reference_ts=block["timestamp"], block_index=expected_idx
                )
                if not ok:
                    return False, f"Transaksi dalam blok tidak valid: {err}"
                working_state = next_st

            stored_block = dict(block)
            stored_block["hash"] = calc_hash
            stored_block["signature_validator"] = sig_val

            if compute_state_root(self.chain + [stored_block]) != block.get("state_root"):
                return False, "State root blok tidak konsisten."

            self.chain.append(stored_block)
            self.current_state = working_state
            self.seen_block_hashes.add(calc_hash)
            self.storage.append_block_and_state(stored_block, working_state)

            block_tx_hashes = {
                hashlib.sha256(json.dumps(t, sort_keys=True).encode("utf-8")).hexdigest()
                for t in stored_block.get("transactions_data", [])
            }
            self.mempool = [
                t
                for t in self.mempool
                if hashlib.sha256(json.dumps(t, sort_keys=True).encode("utf-8")).hexdigest() not in block_tx_hashes
            ]
            should_relay = True
            print(f"[{NODE_IDENTITY}] Blok #{stored_block['index']} diterima dari jaringan (Validator PoA: {val_id})")

        if should_relay:
            self._broadcast_async({"action": "NEW_BLOCK", "block": stored_block})
            print(f"[{NODE_IDENTITY}] [PEER SYNC] Blok #{stored_block['index']} ({stored_block['hash'][:12]}...) diterima dari {stored_block.get('validator_id', 'PEER')} | Mempool: {len(self.mempool)}")
        return True, "Blok diterima."

    def sinkronisasi_dari_peers(self):
        with self.lock:
            peers_snapshot = list(self.peers)
            known_now = list(self.peers | {PUBLIC_ADDR})

        for peer in peers_snapshot:
            remote_peers = send_handshake_peers(peer, PUBLIC_ADDR, known_now, timeout=2.5)
            if remote_peers:
                with self.lock:
                    for p in remote_peers:
                        self._add_peer_safe(p)

            resp = send_tcp_request(peer, {"action": "GET_CHAIN"}, timeout=3.0)
            remote_chain = resp.get("chain", [])
            if not remote_chain:
                continue

            with self.lock:
                local_len = len(self.chain)
                local_tip_hash = _block_hash_from_dict(self.chain[-1])
                local_genesis_hash = _block_hash_from_dict(self.chain[0])

            remote_len = len(remote_chain)
            remote_tip_hash = _block_hash_from_dict(remote_chain[-1])
            is_longer = remote_len > local_len
            is_canonical_tie = (remote_len == local_len) and (remote_tip_hash < local_tip_hash)
            if not (is_longer or is_canonical_tie):
                continue

            if _block_hash_from_dict(remote_chain[0]) != local_genesis_hash:
                continue

            if is_chain_valid(remote_chain, slot_duration=SLOT_DURATION_SEC):
                rebuilt_state = get_state_at_chain(remote_chain)
                with self.lock:
                    cur_len = len(self.chain)
                    cur_tip = _block_hash_from_dict(self.chain[-1])
                    if remote_len > cur_len or (remote_len == cur_len and remote_tip_hash < cur_tip):
                        self.chain = remote_chain
                        self.current_state = rebuilt_state
                        for b in remote_chain:
                            self.seen_block_hashes.add(_block_hash_from_dict(b))
                        self.storage.replace_full_chain(remote_chain, rebuilt_state)
                        print(f"[{NODE_IDENTITY}] Sinkronisasi rantai berhasil dari {peer} (Total blok: {len(self.chain)})")

    def verifikasi_rantai_lokal(self) -> tuple[bool, str, int | None]:
        with self.lock:
            return is_chain_valid_detailed(self.chain, slot_duration=SLOT_DURATION_SEC)

    def jalankan_uji_tampering(self, target_index: int = 1) -> tuple[bool, str]:
        """Menyuntikkan manipulasi pada blok aktif di memori node untuk menguji deteksi verifier."""
        with self.lock:
            if len(self.chain) < 2:
                return False, "Uji Tampering: Minimal diperlukan 2 blok (Genesis + 1 blok transaksi)."
            idx = max(1, min(target_index, len(self.chain) - 1))
            if self.chain[idx]["transactions_data"]:
                self.chain[idx]["transactions_data"][0]["_tampered_payload"] = "DATA_DIMANIPULASI_PENYERANG"
            return (
                True,
                f"Simulasi Tampering diterapkan pada Blok #{idx} di memori node! "
                f"Klik 'Verifikasi Integritas Seluruh Chain PoA' untuk memeriksa indeks blok yang rusak.",
            )

    def replay_dan_pulihkan_state(self) -> tuple[bool, str, dict]:
        """Memuat ulang rantai bersih dari ledger/peer dan me-replay seluruh state dari Blok #0."""
        with self.lock:
            disk_chain, _ = self.storage.load_chain_and_state()
            if disk_chain and is_chain_valid(disk_chain, slot_duration=SLOT_DURATION_SEC):
                clean_chain = disk_chain
            else:
                clean_chain = self.chain

            ok, msg, bad_idx = is_chain_valid_detailed(clean_chain, slot_duration=SLOT_DURATION_SEC)
            if not ok:
                return False, f"Gagal replay: Rantai rusak pada Blok #{bad_idx} ({msg}).", self.current_state

            print(
                f"[{NODE_IDENTITY}] [STATE REPLAY] Memproses ulang rantai dari Blok #0 "
                f"hingga Blok #{len(clean_chain) - 1}..."
            )
            rebuilt_state = get_state_at_chain(clean_chain)
            self.chain = clean_chain
            self.current_state = rebuilt_state
            self.seen_block_hashes = {_block_hash_from_dict(b) for b in clean_chain}
            self.storage.replace_full_chain(clean_chain, rebuilt_state)
            print(
                f"[{NODE_IDENTITY}] [STATE REPLAY] Selesai! {len(clean_chain)} blok berhasil "
                f"di-replay dan snapshot state disimpan ulang ke SQLite."
            )
            return (
                True,
                f"Replay berhasil! Seluruh state dibangun ulang dari Blok #0 hingga Blok #{len(clean_chain) - 1}.",
                rebuilt_state,
            )

    def handle_request(self, req: dict, client_ip: str = "") -> dict:
        action = (req.get("action") or req.get("type") or "").strip()

        if action == "HANDSHAKE_PEERS":
            with self.lock:
                sender_addr = self._normalize_peer_addr(req.get("sender_addr", ""), client_ip)
                self._add_peer_safe(sender_addr)
                for p in req.get("known_peers", []):
                    self._add_peer_safe(self._normalize_peer_addr(p, client_ip))
                all_known = sorted(self.peers | {PUBLIC_ADDR})
                return {
                    "status": "OK",
                    "type": "PEER_LIST",
                    "peers": all_known,
                }

        if action == "REGISTER_PEER":
            with self.lock:
                peer_addr = self._normalize_peer_addr(req.get("peer_addr", ""), client_ip)
                self._add_peer_safe(peer_addr)
                all_known = sorted(self.peers | {PUBLIC_ADDR})
                return {"status": "OK", "type": "PEER_LIST", "peers": all_known}

        if action == "GET_CHAIN":
            with self.lock:
                return {
                    "status": "OK",
                    "node_identity": NODE_IDENTITY,
                    "public_addr": PUBLIC_ADDR,
                    "node_public_key": self.my_pub_key,
                    "consensus": "Proof of Authority (PoA)",
                    "slot_duration_sec": SLOT_DURATION_SEC,
                    "is_validator": self.is_validator(),
                    "active_validator_id": self.get_active_validator_id(),
                    "peers_count": len(self.peers),
                    "peers": sorted(self.peers),
                    "mempool_size": len(self.mempool),
                    "contract_info": SmartContractERDK.read_contract_info(self.current_state),
                    "chain": self.chain,
                    "current_state": self.current_state,
                }

        if action == "NEW_TX":
            ok, msg = self.tambah_transaksi(req.get("payload", {}), relay=True)
            return {"status": "OK", "message": msg} if ok else {"status": "ERROR", "error": msg}

        if action == "NEW_BLOCK":
            ok, msg = self.terima_blok_peer(req.get("block", {}))
            if not ok:
             blk = req.get("block", {})
             print(
                 f"[{NODE_IDENTITY}] [BLOCK REJECT] Blok #{blk.get('index', '?')} "
                 f"(Validator: {blk.get('validator_id', 'UNKNOWN')}) ditolak: {msg}"
             )
            return {"status": "OK", "message": msg} if ok else {"status": "ERROR", "error": msg}

        if action == "CEK_KUOTA":
            pub = req.get("pub_key", "").strip()
            with self.lock:
                info = SmartContractERDK.read_kuota_petani(self.current_state, pub)
                return {
                    "status": "OK",
                    "nonce": info["nonce"],
                    "sisa_kuota_kg": info["sisa_kuota_kg"],
                    "data": info,
                }

        if action == "CEK_KARUNG":
            kode = req.get("kode_karung", "").strip()
            with self.lock:
                krg = SmartContractERDK.read_status_karung(self.current_state, kode)
                if not krg:
                    return {"status": "ERROR", "error": f"Karung {kode} tidak ditemukan di blockchain."}
                if krg.get("status") != "STOK_KIOS":
                    return {"status": "ERROR", "error": f"Karung {kode} berstatus {krg.get('status')}, tidak bisa ditebus."}
                return {"status": "OK", "berat_kg": krg["berat_kg"], "kios_id": krg["kios_id"], "data": krg}

        if action == "CONTRACT_READ":
            fn = req.get("function", "").strip()
            with self.lock:
                if fn == "read_contract_info":
                    return {"status": "OK", "result": SmartContractERDK.read_contract_info(self.current_state)}
                if fn == "read_kuota_petani":
                    return {"status": "OK", "result": SmartContractERDK.read_kuota_petani(self.current_state, req.get("pub_key", ""))}
                if fn == "read_status_karung":
                    return {"status": "OK", "result": SmartContractERDK.read_status_karung(self.current_state, req.get("kode_karung", ""))}
                if fn == "read_daftar_petani_onchain":
                    return {"status": "OK", "result": SmartContractERDK.read_daftar_petani_onchain(self.current_state)}
                if fn == "read_riwayat_kuota":
                    return {"status": "OK", "result": SmartContractERDK.read_riwayat_kuota(self.current_state, req.get("pub_key"))}
                if fn == "read_aturan_kuota":
                    return {"status": "OK", "result": SmartContractERDK.read_aturan_kuota()}
                if fn == "hitung_kuota_pupuk":
                    try:
                        kuota = SmartContractERDK.hitung_kuota_pupuk(
                            int(req.get("luas_lahan_m2", 0)),
                            req.get("komoditas", "PADI"),
                        )
                        return {"status": "OK", "result": {"kuota_kg": kuota}}
                    except ValueError as e:
                        return {"status": "ERROR", "error": str(e)}
                return {"status": "ERROR", "error": f"Fungsi baca smart contract tidak dikenal: {fn}"}

        if action == "VERIFY_CHAIN":
            ok, msg, bad_idx = self.verifikasi_rantai_lokal()
            return {"status": "OK" if ok else "ERROR", "valid": ok, "pesan": msg, "corrupted_index": bad_idx}

        if action == "TAMPER_TEST":
            ok, msg = self.jalankan_uji_tampering(int(req.get("target_index", 1)))
            return {"status": "OK" if ok else "ERROR", "pesan": msg}

        if action == "REPLAY_STATE":
            ok, msg, rebuilt_state = self.replay_dan_pulihkan_state()
            return {
                "status": "OK" if ok else "ERROR",
                "pesan": msg,
                "current_state": rebuilt_state,
            }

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
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((NODE_HOST, NODE_PORT))
        srv.listen(64)

        def bootstrap_and_sync_loop():
            try:
                self.bootstrap_network(PUBLIC_ADDR, BOOTNODE_ENV)
            except Exception as e:
                print(f"[{NODE_IDENTITY}] Error bootstrap peer: {e}")

            while True:
                time.sleep(SEAL_INTERVAL_SEC)
                try:
                    self.sinkronisasi_dari_peers()
                except Exception as e:
                    print(f"[{NODE_IDENTITY}] Error sync peer: {e}")

        def sealer_loop():
            while True:
                time.sleep(SEAL_INTERVAL_SEC)
                try:
                    self.segel_blok_jika_validator()
                except Exception as e:
                    print(f"[{NODE_IDENTITY}] Error sealer: {e}")

        threading.Thread(target=bootstrap_and_sync_loop, daemon=True).start()
        threading.Thread(target=sealer_loop, daemon=True).start()

        contract_addr = SmartContractERDK.read_contract_info(self.current_state).get("address", "-")
        print(
            f"[{NODE_IDENTITY}] Node PoA aktif di {NODE_HOST}:{NODE_PORT} (Advertise: {PUBLIC_ADDR}) | "
            f"Contract: {contract_addr} | PubKey: {self.my_pub_key[:16]}... | "
            f"Validator: {self.get_active_validator_id() or 'OBSERVER'}"
        )
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=self._client_worker, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    PoABlockchainNode().start()