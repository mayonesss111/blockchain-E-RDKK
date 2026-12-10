# test_all_nodes.py
import http.cookiejar
import json
import os
import re
import socket
import sys
import time
import urllib.parse
import urllib.request

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(ROOT_DIR, "src")
if os.path.isdir(SRC_DIR) and SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from core.crypto_utils import (
    derive_farmer_keypair,
    generate_random_keypair,
    load_private_key_from_hex,
    sign_data_ecc,
)
from core.smart_contract import SmartContractERDK

CANDIDATE_PORTS = [5001, 5002, 5003, 5004, 5005]
WEB_URL = os.environ.get("WEB_URL", "http://127.0.0.1:8000").rstrip("/")

PRIV_KEMENTAN = load_private_key_from_hex("9f65291ab875df8c792637d2ce927d24dd38ea5cd56065b82f635cf4efd1648b")
PRIV_PT_PUPUK = load_private_key_from_hex("b5d567cd91955704498f5a00142cc016a901e2b009fe35b6e893dc86e3932ad3")
PRIV_DINAS = load_private_key_from_hex("f8187f6c713edb73dafc094fd7be4784b56d929b0f0a31816b57501e5f541cc2")


def send_tcp(port: int, payload: dict, timeout: float = 4.0) -> dict:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        raw = json.dumps(payload).encode("utf-8")
        s.sendall(len(raw).to_bytes(4, "big") + raw)
        header = s.recv(4)
        if not header:
            raise ConnectionError(f"Respons kosong dari port {port}")
        length = int.from_bytes(header, "big")
        chunks = b""
        while len(chunks) < length:
            chunks += s.recv(length - len(chunks))
        return json.loads(chunks.decode("utf-8"))


def discover_nodes() -> list:
    nodes = []
    for port in CANDIDATE_PORTS:
        try:
            res = send_tcp(port, {"action": "GET_CHAIN"}, timeout=1.5)
            if res.get("status") == "OK":
                nodes.append((port, res))
        except Exception:
            pass
    return nodes


def wait_for_sync(nodes: list, min_height: int, timeout: int = 18) -> list:
    for _ in range(timeout):
        time.sleep(1)
        current = discover_nodes()
        if (
            len(current) == len(nodes)
            and all(info["panjang"] >= min_height and info["mempool_size"] == 0 for _, info in current)
        ):
            roots = {info["chain"][-1]["state_root"] for _, info in current}
            assert len(roots) == 1, f"Fork terdeteksi! StateRoot berbeda antar node: {roots}"
            return current
    raise TimeoutError(f"Node tidak mencapai tinggi blok {min_height} dalam {timeout} detik.")


def build_genesis_merkle_proof(target_pub: str) -> list:
    _, pub_a = derive_farmer_keypair("7201001", "123456")
    _, pub_b = derive_farmer_keypair("7201002", "654321")
    leaves = sorted(
        [
            (pub_a, SmartContractERDK.buat_leaf_erdkk(pub_a, "LHN-PALU-001", "PALU", 100)),
            (pub_b, SmartContractERDK.buat_leaf_erdkk(pub_b, "LHN-PALU-002", "PALU", 100)),
        ],
        key=lambda x: x[0],
    )
    if leaves[0][0] == target_pub:
        return [{"hash": leaves[1][1], "posisi": "RIGHT"}]
    return [{"hash": leaves[0][1], "posisi": "LEFT"}]


def main():
    # =========================================================================
    # TAHAP 1: PENEMUAN NODE, KEYPAIR OTOMATIS, MEMPOOL & RESOLVE
    # =========================================================================
    print("=== TAHAP 1: PEMERIKSAAN KESEHATAN & SINKRONISASI SEMUA NODE ===")
    nodes = discover_nodes()
    assert len(nodes) >= 3, f"Minimal 3 node harus aktif, ditemukan: {len(nodes)}"

    node_map = {}
    for port, info in nodes:
        node_map[info["node_identity"]] = (port, info["node_public_key"])
        mp = send_tcp(port, {"action": "GET_MEMPOOL"})
        rs = send_tcp(port, {"action": "RESOLVE"})
        assert mp["status"] == "OK" and rs["status"] == "OK"
        print(
            f"  [OK] Port {port} | ID: {info['node_identity']:<20} | "
            f"Blok: {info['panjang']} | PubKey: {info['node_public_key'][:18]}..."
        )

    height = nodes[0][1]["panjang"]
    state = nodes[0][1]["current_state"]
    merkle_root = state["erdkk_merkle_root"]

    # =========================================================================
    # TAHAP 2: DISTRIBUSI KARUNG PUPUK & PELACAKAN (DISTRIBUSI_KARUNG, CEK_KARUNG)
    # =========================================================================
    print("\n=== TAHAP 2: DISTRIBUSI KARUNG PABRIK & PELACAKAN LINTAS NODE ===")
    kode_karung = f"KRG-UJI-{int(time.time())}"
    ts = int(time.time())
    sig_krg = sign_data_ecc(PRIV_PT_PUPUK, f"KARUNG:{kode_karung}:50:KIOS_PALU_01:{ts}")
    res_krg = send_tcp(
        nodes[-1][0],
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
    assert res_krg["status"] == "OK", f"Gagal distribusi karung: {res_krg}"
    nodes = wait_for_sync(nodes, height + 1)
    height = nodes[0][1]["panjang"]

    for port, _ in nodes:
        cek = send_tcp(port, {"action": "CEK_KARUNG", "kode_karung": kode_karung})
        assert cek["status"] == "OK" and cek["status_karung"] == "STOK_KIOS", f"Karung tidak sinkron di {port}: {cek}"
    print(f"  [OK] Karung {kode_karung} (STOK_KIOS) terverifikasi di seluruh {len(nodes)} node.")

    # =========================================================================
    # TAHAP 3: UJI KEAMANAN KIOS & PENEBUSAN PUPUK (TEBUS_PUPUK, CEK_KUOTA)
    # =========================================================================
    print("\n=== TAHAP 3: UJI PENOLAKAN SERANGAN & PENEBUSAN PUPUK VALID ===")
    priv_a, pub_a = derive_farmer_keypair("7201001", "123456")
    proof_a = build_genesis_merkle_proof(pub_a)

    # 3A. Uji Negatif: Tiket Biometrik Oracle Kedaluwarsa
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
                "merkle_proof": proof_a,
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
    assert res_exp["status"] == "ERROR", "Tiket Oracle kedaluwarsa seharusnya ditolak!"
    print(f"  [OK] Serangan Tiket Kedaluwarsa Ditolak: {res_exp['error']}")

    # 3B. Uji Positif: Penebusan Sah melalui Web Kios (RBAC Session + Client ECDSA + Liveness)
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    login_data = urllib.parse.urlencode({"username": "kios01", "password": "kios123"}).encode("utf-8")
    opener.open(urllib.request.Request(f"{WEB_URL}/login", data=login_data, method="POST"), timeout=5)

    home_html = opener.open(f"{WEB_URL}/", timeout=5).read().decode("utf-8")
    token_match = re.search(r'name="challenge_token"\s+value="([^"]+)"', home_html)
    challenge_token = token_match.group(1) if token_match else ""

    kuota_before = send_tcp(5001, {"action": "CEK_KUOTA", "pub_key": pub_a})
    current_nonce = kuota_before.get("nonce", 0)
    sisa_before = kuota_before.get("sisa_kuota_kg", 100)

    ts_redeem = f"{time.time():.3f}"
    sign_payload = f"{pub_a}:50:KIOS_PALU_01:{kode_karung}:{current_nonce}:{ts_redeem}"
    sig_farmer_ok = sign_data_ecc(priv_a, sign_payload)
    emb_128d = "FACEEMB1:" + ",".join(["0.08839"] * 128)

    form_data = urllib.parse.urlencode(
        {
            "nik": "7201001",
            "pub_key": pub_a,
            "tx_timestamp": ts_redeem,
            "farmer_signature": sig_farmer_ok,
            "face_code": emb_128d,
            "challenge_token": challenge_token,
            "liveness_ok": "1",
            "kios_id": "KIOS_PALU_01",
            "kode_karung": kode_karung,
        }
    ).encode("utf-8")
    req = urllib.request.Request(f"{WEB_URL}/kios/tebus", data=form_data, method="POST")
    with opener.open(req, timeout=5) as resp:
        redirected_qs = urllib.parse.parse_qs(urllib.parse.urlparse(resp.geturl()).query)
        assert redirected_qs.get("type", ["success"])[0] == "success", f"Web Kios menolak penebusan: {redirected_qs}"

    nodes = wait_for_sync(nodes, height + 1)
    height = nodes[0][1]["panjang"]

    for port, _ in nodes:
        kuota = send_tcp(port, {"action": "CEK_KUOTA", "pub_key": pub_a})
        krg = send_tcp(port, {"action": "CEK_KARUNG", "kode_karung": kode_karung})
        assert kuota["sisa_kuota_kg"] == (sisa_before - 50) and kuota["nonce"] == (current_nonce + 1)
        assert krg["status_karung"] == "TERPAKAI" and krg["pemilik_pub_key"] == pub_a
    print(
        f"  [OK] Penebusan 50 kg sah: sisa kuota={sisa_before - 50} kg, "
        f"nonce={current_nonce + 1}, karung=TERPAKAI di semua node."
    )

    # =========================================================================
    # TAHAP 4: ADMINISTRASI DINAS (UPDATE_KUOTA, KEY RECOVERY, SOFT-DELETE)
    # =========================================================================
    print("\n=== TAHAP 4: ADMINISTRASI DINAS PERTANIAN (KUOTA, RECOVERY, REVOKE) ===")
    ts_k = int(time.time())
    sig_k = sign_data_ecc(PRIV_DINAS, f"KUOTA:{pub_a}:75:{merkle_root}:{ts_k}")
    res_uk = send_tcp(
        5003,
        {
            "action": "NEW_TX",
            "payload": {
                "tipe": "UPDATE_KUOTA_PETANI",
                "aktor": "VAL_DINAS_PERTANIAN",
                "validator_pengirim": "VAL_DINAS_PERTANIAN",
                "pub_key": pub_a,
                "kuota_baru_kg": 75,
                "new_merkle_root": merkle_root,
                "timestamp": ts_k,
                "signature": sig_k,
            },
        },
    )
    assert res_uk["status"] == "OK", f"Gagal update kuota: {res_uk}"
    nodes = wait_for_sync(nodes, height + 1)
    height = nodes[0][1]["panjang"]
    assert send_tcp(5004, {"action": "CEK_KUOTA", "pub_key": pub_a})["sisa_kuota_kg"] == 75
    print("  [OK] UPDATE_KUOTA_PETANI: Kuota Petani A diperbarui menjadi 75 kg.")

    _, pub_a_baru = derive_farmer_keypair("7201001", "999888")
    ts_r = int(time.time())
    sig_r = sign_data_ecc(PRIV_DINAS, f"RECOVER:{pub_a}:{pub_a_baru}:{ts_r}")
    res_rec = send_tcp(
        5003,
        {
            "action": "NEW_TX",
            "payload": {
                "tipe": "UPDATE_FARMER_KEY",
                "aktor": "VAL_DINAS_PERTANIAN",
                "validator_pengirim": "VAL_DINAS_PERTANIAN",
                "old_pub_key": pub_a,
                "new_pub_key": pub_a_baru,
                "timestamp": ts_r,
                "signature": sig_r,
            },
        },
    )
    assert res_rec["status"] == "OK", f"Gagal recovery key: {res_rec}"
    nodes = wait_for_sync(nodes, height + 1)
    height = nodes[0][1]["panjang"]
    lama_info = send_tcp(5001, {"action": "CEK_KUOTA", "pub_key": pub_a})
    baru_info = send_tcp(5001, {"action": "CEK_KUOTA", "pub_key": pub_a_baru})
    assert lama_info["status_akun"] == "MIGRATED" and baru_info["sisa_kuota_kg"] == 75
    print("  [OK] UPDATE_FARMER_KEY: Kunci lama berstatus MIGRATED, saldo 75 kg pindah ke kunci baru.")

    ts_n = int(time.time())
    sig_n = sign_data_ecc(PRIV_DINAS, f"REVOKE_FARMER:{pub_a_baru}:{ts_n}")
    res_non = send_tcp(
        5003,
        {
            "action": "NEW_TX",
            "payload": {
                "tipe": "NONAKTIFKAN_PETANI",
                "aktor": "VAL_DINAS_PERTANIAN",
                "validator_pengirim": "VAL_DINAS_PERTANIAN",
                "pub_key": pub_a_baru,
                "timestamp": ts_n,
                "signature": sig_n,
            },
        },
    )
    assert res_non["status"] == "OK", f"Gagal nonaktifkan petani: {res_non}"
    nodes = wait_for_sync(nodes, height + 1)
    height = nodes[0][1]["panjang"]
    assert send_tcp(5002, {"action": "CEK_KUOTA", "pub_key": pub_a_baru})["status_akun"] == "REVOKED"
    print("  [OK] NONAKTIFKAN_PETANI: Status akun berubah menjadi REVOKED di seluruh node.")

    # =========================================================================
    # TAHAP 5: PERGANTIAN PERIODE MUSIM TANAM (SET_NEW_QUOTA_PERIOD)
    # =========================================================================
    print("\n=== TAHAP 5: PENGESAHAN PERIODE MUSIM TANAM BARU (NO CARRY-OVER) ===")
    curr_period = nodes[0][1]["current_state"].get("current_period", 1)
    next_period = curr_period + 1
    ts_p = int(time.time())
    sig_p = sign_data_ecc(PRIV_DINAS, f"PERIOD:{next_period}:{merkle_root}:{ts_p}")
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
                "new_merkle_root": merkle_root,
                "timestamp": ts_p,
                "signature": sig_p,
            },
        },
    )
    assert res_per["status"] == "OK", f"Gagal set periode baru: {res_per}"
    nodes = wait_for_sync(nodes, height + 1)
    height = nodes[0][1]["panjang"]

    reset_info = send_tcp(5001, {"action": "CEK_KUOTA", "pub_key": pub_a})
    assert reset_info["current_period"] == next_period and reset_info["nonce"] == 0
    print(f"  [OK] Periode #{next_period} aktif: kuota & nonce ter-reset otomatis tanpa carry-over.")

    # =========================================================================
    # TAHAP 6: TATA KELOLA VALIDATOR DINAMIS (VOTE_VALIDATOR TAMBAH & CABUT)
    # =========================================================================
    print("\n=== TAHAP 6: PROMOSI & PENCABUTAN VALIDATOR DINAMIS (KUORUM POA) ===")
    target_id = "VAL_OMBUDSMAN" if "VAL_OMBUDSMAN" in node_map else "VAL_UJI_DINAMIS"
    target_pub = node_map[target_id][1] if target_id in node_map else generate_random_keypair()[1]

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
        assert rv["status"] == "OK", f"Gagal vote tambah validator: {rv}"

    nodes = wait_for_sync(nodes, height + 1)
    height = nodes[0][1]["panjang"]
    vals_after_add = send_tcp(5001, {"action": "GET_VALIDATORS"})["validators"]
    assert vals_after_add.get(target_id, {}).get("status") == "ACTIVE"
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
        assert rc["status"] == "OK", f"Gagal vote cabut validator: {rc}"

    nodes = wait_for_sync(nodes, height + 1)
    vals_after_rev = send_tcp(5001, {"action": "GET_VALIDATORS"})["validators"]
    assert vals_after_rev.get(target_id, {}).get("status") == "REVOKED"
    print(f"  [OK] {target_id} berhasil dicabut haknya menjadi REVOKED (Kuorum 3/4).")

    # =========================================================================
    # TAHAP 7: UJI DETEKSI MANIPULASI BLOK (TAMPER_TEST) DI SELURUH NODE
    # =========================================================================
    print("\n=== TAHAP 7: UJI DETEKSI MANIPULASI BLOK DI SEMUA NODE ===")
    for port, _ in nodes:
        tamper = send_tcp(port, {"action": "TAMPER_TEST"})
        assert tamper.get("tamper_detected") is True, f"Port {port} gagal mendeteksi manipulasi!"
        print(f"  [AMAN] Port {port}: Manipulasi Blok #1 terdeteksi & ditolak.")

    print(f"\nSELURUH {len(nodes)} NODE DAN SEMUA FUNGSI SMART CONTRACT & KONSENSUS LULUS 100%!")


if __name__ == "__main__":
    main()