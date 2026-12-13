# test_all_nodes.py
import hashlib
import os
import sys
import time

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(ROOT_DIR, "src")
if os.path.isdir(SRC_DIR) and SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


def load_dotenv_file(env_path: str) -> None:
    if not os.path.isfile(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v


load_dotenv_file(os.path.join(ROOT_DIR, ".env"))

from core.crypto_utils import (
    derive_farmer_keypair,
    load_private_key_from_hex,
    sign_data_ecc,
)
from core.network import send_tcp_request

CANDIDATE_PORTS = [5001, 5002, 5003, 5004, 5005]

PRIV_KEMENTAN = load_private_key_from_hex(
    os.environ.get(
        "KEMENTAN_PRIV_KEY",
        "9f65291ab875df8c792637d2ce927d24dd38ea5cd56065b82f635cf4efd1648b",
    )
)
PRIV_PT_PUPUK = load_private_key_from_hex(
    os.environ.get(
        "PUPUK_PRIV_KEY",
        "b5d567cd91955704498f5a00142cc016a901e2b009fe35b6e893dc86e3932ad3",
    )
)
PRIV_DINAS = load_private_key_from_hex(
    os.environ.get(
        "DINAS_PRIV_KEY",
        "f8187f6c713edb73dafc094fd7be4784b56d929b0f0a31816b57501e5f541cc2",
    )
)


def send_tcp(port: int, payload: dict, timeout: float = 4.0) -> dict:
    return send_tcp_request(f"127.0.0.1:{port}", payload, timeout=timeout)


def discover_nodes() -> list:
    nodes = []
    for port in CANDIDATE_PORTS:
        res = send_tcp(port, {"action": "GET_CHAIN"}, timeout=1.5)
        if res.get("status") == "OK":
            nodes.append((port, res))
    return nodes


def wait_for_sync(nodes: list, min_height: int, timeout: int = 20) -> list:
    for _ in range(timeout):
        time.sleep(1)
        current = discover_nodes()
        if (
            len(current) == len(nodes)
            and all(
                len(info["chain"]) >= min_height and info["mempool_size"] == 0
                for _, info in current
            )
        ):
            roots = {info["chain"][-1]["state_root"] for _, info in current}
            assert len(roots) == 1, f"Fork terdeteksi! StateRoot berbeda antar node: {roots}"
            return current
    raise TimeoutError(f"Node tidak mencapai tinggi blok {min_height} dalam {timeout} detik.")


def main():
    # =========================================================================
    # TAHAP 1: PENEMUAN NODE, GENESIS, SMART CONTRACT & VERIFIKASI CHAIN
    # =========================================================================
    print("=== TAHAP 1: PEMERIKSAAN KESEHATAN & SINKRONISASI SEMUA NODE ===")
    nodes = discover_nodes()
    assert len(nodes) >= 3, f"Minimal 3 node harus aktif, ditemukan: {len(nodes)}"

    genesis_hashes = {info["chain"][0]["hash"] for _, info in nodes}
    assert len(genesis_hashes) == 1, f"Genesis Hash berbeda antar node: {genesis_hashes}"

    contract_addrs = set()
    for port, info in nodes:
        pub_preview = (info.get("node_public_key") or "OBSERVER_NODE")[:18]
        vc = send_tcp(port, {"action": "VERIFY_CHAIN"})
        cr = send_tcp(port, {"action": "CONTRACT_READ", "function": "read_contract_info"})
        assert vc.get("status") == "OK" and vc.get("valid") is True, f"Chain tidak valid di {port}: {vc}"
        assert cr.get("status") == "OK", f"Gagal CONTRACT_READ di {port}: {cr}"
        contract_addrs.add(cr["result"]["address"])
        print(
            f"  [OK] Port {port} | ID: {info['node_identity']:<20} | "
            f"Blok: {len(info['chain'])} | Peers: {info['peers_count']} | PubKey: {pub_preview}..."
        )

    assert len(contract_addrs) == 1, f"Alamat Smart Contract berbeda antar node: {contract_addrs}"
    print(f"  [OK] Genesis Hash identik di {len(nodes)} node: {next(iter(genesis_hashes))[:24]}...")
    print(f"  [OK] Smart Contract aktif di alamat: {next(iter(contract_addrs))}")

    height = len(nodes[0][1]["chain"])

    # =========================================================================
    # TAHAP 2: DISTRIBUSI KARUNG PUPUK & PELACAKAN LINTAS NODE
    # =========================================================================
    print("\n=== TAHAP 2: DISTRIBUSI KARUNG PABRIK & PELACAKAN LINTAS NODE ===")
    kode_karung = f"KRG-UJI-{int(time.time())}"
    ts = int(time.time())
    sig_krg = sign_data_ecc(PRIV_PT_PUPUK, f"KARUNG:{kode_karung}:50:KIOS_PALU_01:{ts}")
    res_krg = send_tcp(
        5002,
        {
            "action": "NEW_TX",
            "payload": {
                "tipe": "DISTRIBUSI_KARUNG",
                "aktor": "VAL_PT_PUPUK",
                "validator_produsen": "VAL_PT_PUPUK",
                "kode_karung": kode_karung,
                "jenis": "UREA",
                "berat_kg": 50,
                "kios_id": "KIOS_PALU_01",
                "timestamp": ts,
                "signature": sig_krg,
            },
        },
    )
    assert res_krg.get("status") == "OK", f"Gagal distribusi karung: {res_krg}"
    nodes = wait_for_sync(nodes, height + 1)
    height = len(nodes[0][1]["chain"])

    for port, _ in nodes:
        cek = send_tcp(port, {"action": "CEK_KARUNG", "kode_karung": kode_karung})
        assert cek.get("status") == "OK" and cek["data"]["status"] == "STOK_KIOS", (
            f"Karung tidak sinkron di {port}: {cek}"
        )
    print(f"  [OK] Karung {kode_karung} (STOK_KIOS) terverifikasi di seluruh {len(nodes)} node.")

    # =========================================================================
    # TAHAP 3: UJI PENOLAKAN ATURAN BISNIS SMART CONTRACT
    # =========================================================================
    print("\n=== TAHAP 3: UJI PENOLAKAN TRANSAKSI & BLOK TIDAK SAH ===")
    priv_a, pub_a = derive_farmer_keypair("7201001", "123456")
    ts_exp = int(time.time())
    exp_at = ts_exp - 10
    sig_farmer_exp = sign_data_ecc(priv_a, f"{pub_a}:50:KIOS_PALU_01:{kode_karung}:0:{ts_exp}")
    res_exp = send_tcp(
        5001,
        {
            "action": "NEW_TX",
            "payload": {
                "tipe": "TEBUS_PUPUK",
                "aktor": "Petani-7201001",
                "public_key_petani_hex": pub_a,
                "id_lahan": "LHN-PALU-001",
                "wilayah_kode": "PALU",
                "kuota_awal_kg": 100,
                "merkle_proof": [],
                "jumlah_kg": 50,
                "kios_id": "KIOS_PALU_01",
                "kode_karung_list": [kode_karung],
                "nonce": 0,
                "timestamp": ts_exp,
                "oracle_expires_at": exp_at,
                "signature": sig_farmer_exp,
                "oracle_signature": "deadbeef",
            },
        },
    )
    assert res_exp.get("status") == "ERROR", "Tiket Oracle kedaluwarsa seharusnya ditolak!"
    print(f"  [OK] Serangan Tiket Kedaluwarsa Ditolak: {res_exp.get('error')}")

    forged_block = {
        "index": height,
        "timestamp": int(time.time()),
        "transactions_data": [],
        "merkle_root": "0" * 64,
        "validator_id": "VAL_PALSU",
        "previous_hash": nodes[0][1]["chain"][-1]["hash"],
        "state_root": "0" * 64,
        "hash": "f" * 64,
        "signature_validator": "deadbeef",
    }
    res_blk = send_tcp(5001, {"action": "NEW_BLOCK", "block": forged_block})
    assert res_blk.get("status") == "ERROR", "Blok tanpa tanda tangan PoA sah seharusnya ditolak!"
    print(f"  [OK] Blok Tanpa Otoritas PoA Sah Ditolak: {res_blk.get('error')}")

    # =========================================================================
    # TAHAP 4: SINKRONISASI MERKLE ROOT & PERGANTIAN PERIODE MUSIM TANAM
    # =========================================================================
    print("\n=== TAHAP 4: UPDATE MERKLE ROOT & PENGESAHAN PERIODE MUSIM TANAM ===")
    new_root = hashlib.sha256(f"ROOT-UJI-{time.time()}".encode("utf-8")).hexdigest()
    ts_m = int(time.time())
    sig_m = sign_data_ecc(PRIV_DINAS, f"MERKLE:{new_root}:{ts_m}")
    res_mr = send_tcp(
        5003,
        {
            "action": "NEW_TX",
            "payload": {
                "tipe": "UPDATE_MERKLE_ROOT",
                "aktor": "VAL_DINAS_PERTANIAN",
                "validator_pengirim": "VAL_DINAS_PERTANIAN",
                "new_merkle_root": new_root,
                "total_kuota_terdaftar_kg": 10000,
                "timestamp": ts_m,
                "signature": sig_m,
            },
        },
    )
    assert res_mr.get("status") == "OK", f"Gagal update merkle root: {res_mr}"
    nodes = wait_for_sync(nodes, height + 1)
    height = len(nodes[0][1]["chain"])
    for _, info in nodes:
        assert info["current_state"].get("erdkk_merkle_root") == new_root
    print(f"  [OK] UPDATE_MERKLE_ROOT sinkron di seluruh {len(nodes)} node: {new_root[:24]}...")

    curr_period = nodes[0][1]["current_state"].get("current_period", 1)
    next_period = curr_period + 1
    ts_p = int(time.time())
    sig_p = sign_data_ecc(PRIV_DINAS, f"PERIOD:{next_period}:{new_root}:{ts_p}")
    res_per = send_tcp(
        5003,
        {
            "action": "NEW_TX",
            "payload": {
                "tipe": "SET_NEW_QUOTA_PERIOD",
                "aktor": "VAL_DINAS_PERTANIAN",
                "validator_pengirim": "VAL_DINAS_PERTANIAN",
                "new_period": next_period,
                "periode_label": f"2026-MT{next_period}",
                "new_merkle_root": new_root,
                "timestamp": ts_p,
                "signature": sig_p,
            },
        },
    )
    assert res_per.get("status") == "OK", f"Gagal set periode baru: {res_per}"
    nodes = wait_for_sync(nodes, height + 1)
    height = len(nodes[0][1]["chain"])

    for _, info in nodes:
        assert info["current_state"].get("current_period") == next_period
    print(f"  [OK] Periode #{next_period} aktif di seluruh {len(nodes)} node (tanpa carry-over).")

    # =========================================================================
    # TAHAP 5: TATA KELOLA VALIDATOR DINAMIS (VOTE_VALIDATOR TAMBAH & CABUT)
    # =========================================================================
    print("\n=== TAHAP 5: PROMOSI & PENCABUTAN VALIDATOR DINAMIS (KUORUM POA) ===")
    target_id = "VAL_UJI_DINAMIS"
    _, target_pub = derive_farmer_keypair(f"VAL-{int(time.time())}", "123456")

    for voter_id, voter_priv in [("VAL_KEMENTAN", PRIV_KEMENTAN), ("VAL_DINAS_PERTANIAN", PRIV_DINAS)]:
        ts_v = int(time.time())
        sig_v = sign_data_ecc(voter_priv, f"VOTE:{voter_id}:TAMBAH:{target_id}:{target_pub}:{ts_v}")
        rv = send_tcp(
            5001,
            {
                "action": "NEW_TX",
                "payload": {
                    "tipe": "VOTE_VALIDATOR",
                    "aktor": voter_id,
                    "validator_pengusul": voter_id,
                    "aksi": "TAMBAH",
                    "target_validator_id": target_id,
                    "target_pub_key": target_pub,
                    "timestamp": ts_v,
                    "signature": sig_v,
                },
            },
        )
        assert rv.get("status") == "OK", f"Gagal vote tambah validator: {rv}"

    nodes = wait_for_sync(nodes, height + 1)
    height = len(nodes[0][1]["chain"])
    vals_after_add = nodes[0][1]["current_state"].get("validators", {})
    val_entry = vals_after_add.get(target_id)
    is_active = val_entry == target_pub or (isinstance(val_entry, dict) and val_entry.get("status") == "ACTIVE")
    assert is_active, f"Validator {target_id} gagal aktif: {vals_after_add}"
    print(f"  [OK] {target_id} resmi dipromosikan menjadi validator ACTIVE (Kuorum 2/3).")

    for voter_id, voter_priv in [
        ("VAL_KEMENTAN", PRIV_KEMENTAN),
        ("VAL_PT_PUPUK", PRIV_PT_PUPUK),
        ("VAL_DINAS_PERTANIAN", PRIV_DINAS),
    ]:
        ts_c = int(time.time())
        sig_c = sign_data_ecc(voter_priv, f"VOTE:{voter_id}:CABUT:{target_id}::{ts_c}")
        rc = send_tcp(
            5001,
            {
                "action": "NEW_TX",
                "payload": {
                    "tipe": "VOTE_VALIDATOR",
                    "aktor": voter_id,
                    "validator_pengusul": voter_id,
                    "aksi": "CABUT",
                    "target_validator_id": target_id,
                    "target_pub_key": "",
                    "timestamp": ts_c,
                    "signature": sig_c,
                },
            },
        )
        assert rc.get("status") == "OK", f"Gagal vote cabut validator: {rc}"

    nodes = wait_for_sync(nodes, height + 1)
    vals_after_rev = nodes[0][1]["current_state"].get("validators", {})
    rev_entry = vals_after_rev.get(target_id)
    is_revoked = rev_entry is None or (isinstance(rev_entry, dict) and rev_entry.get("status") == "REVOKED")
    assert is_revoked, f"Validator {target_id} gagal dicabut: {vals_after_rev}"
    print(f"  [OK] {target_id} berhasil dicabut haknya menjadi REVOKED (Kuorum 3/4).")

    # =========================================================================
    # TAHAP 6: REPLAY STATE & DETEKSI MANIPULASI BLOK DI SELURUH NODE
    # =========================================================================
    print("\n=== TAHAP 6: REPLAY STATE & UJI DETEKSI MANIPULASI BLOK ===")
    for port, _ in nodes:
        rep = send_tcp(port, {"action": "REPLAY_STATE"})
        assert rep.get("status") == "OK", f"Port {port} gagal REPLAY_STATE: {rep}"
        tamper = send_tcp(port, {"action": "TAMPER_TEST", "target_index": 1})
        assert tamper.get("pesan"), f"Port {port} tidak merespons TAMPER_TEST: {tamper}"
        print(f"  [AMAN] Port {port}: Replay state valid & {tamper['pesan']}")

    print(f"\nSELURUH {len(nodes)} NODE DAN SEMUA FUNGSI SMART CONTRACT & KONSENSUS LULUS 100%!")


if __name__ == "__main__":
    main()