# client/client.py
import json
import os
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from core.crypto_utils import load_private_key_from_hex, sign_data_ecc
from core.network import send_tcp_request


def print_chain(node_addr: str):
    res = send_tcp_request(node_addr, {"action": "GET_CHAIN"})
    if res.get("status") != "OK":
        print(f"[ERROR] {res.get('error')}")
        return

    chain = res["chain"]
    print("=" * 76)
    print(f" LEDGER BLOCKCHAIN E-RDKK (Pure PoA TCP) | Total: {len(chain)} Blok | Mempool: {res['mempool_size']} Tx")
    print("=" * 76)

    for b in chain:
        waktu = "Genesis (Awal Sistem)" if b["timestamp"] == 0 else datetime.fromtimestamp(b["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
        print(f"┌─ BLOK #{b['index']} ──────────────────────────────────────────────────────────────")
        print(f"│ Validator     : {b['validator_id']}")
        print(f"│ Waktu         : {waktu}")
        print(f"│ Previous Hash : {b['previous_hash'][:24]}...")
        print(f"│ Merkle Root   : {b['merkle_root'][:24]}...")
        print(f"│ State Root    : {b['state_root'][:24]}...")
        print(f"│ Jumlah Item   : {len(b['transactions_data'])}")
        for tx in b["transactions_data"]:
            if b["index"] == 0:
                print(f"│   • [Genesis State] e-RDKK Merkle Root: {tx.get('erdkk_merkle_root', '')[:24]}...")
            else:
                aktor = tx.get("aktor", "Tidak diketahui")
                print(f"│   • [{tx.get('tipe', 'TX')}] Pelaku: {aktor}")
        print("└────────────────────────────────────────────────────────────────────────")


def vote_validator(node_addr: str, pengusul: str, priv_hex: str, aksi: str, target_id: str, target_pub: str = ""):
    ts = time.time()
    priv_obj = load_private_key_from_hex(priv_hex)
    sign_str = f"VOTE:{pengusul}:{aksi}:{target_id}:{target_pub}:{ts}"
    sig = sign_data_ecc(priv_obj, sign_str)

    tx = {
        "tipe": "VOTE_VALIDATOR",
        "aktor": f"Konsorsium CLI: {pengusul}",
        "validator_pengusul": pengusul,
        "aksi": aksi,
        "target_validator_id": target_id,
        "target_pub_key": target_pub,
        "timestamp": ts,
        "signature": sig
    }
    print(json.dumps(send_tcp_request(node_addr, {"action": "NEW_TX", "payload": tx}), indent=2))


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Penggunaan:")
        print("  python3 client/client.py chain <host:port>")
        print("  python3 client/client.py validators <host:port>")
        print("  python3 client/client.py cek_karung <host:port> <KODE_KARUNG>")
        print("  python3 client/client.py vote <host:port> <PENGUSUL> <PRIV_HEX> <TAMBAH|CABUT> <TARGET_ID> [TARGET_PUB]")
        print("  python3 client/client.py seal <host:port>")
        print("  python3 client/client.py resolve <host:port>")
        print("  python3 client/client.py tamper <host:port>")
        sys.exit(1)

    cmd = sys.argv[1].lower()
    target = sys.argv[2]

    if cmd == "chain":
        print_chain(target)
    elif cmd == "validators":
        print(json.dumps(send_tcp_request(target, {"action": "GET_VALIDATORS"}), indent=2))
    elif cmd == "cek_karung" and len(sys.argv) >= 4:
        print(json.dumps(send_tcp_request(target, {"action": "CEK_KARUNG", "kode_karung": sys.argv[3]}), indent=2))
    elif cmd == "vote" and len(sys.argv) >= 7:
        t_pub = sys.argv[7] if len(sys.argv) >= 8 else ""
        vote_validator(target, sys.argv[3], sys.argv[4], sys.argv[5].upper(), sys.argv[6], t_pub)
    elif cmd == "seal":
        print(json.dumps(send_tcp_request(target, {"action": "SEAL"}), indent=2))
    elif cmd == "resolve":
        print(json.dumps(send_tcp_request(target, {"action": "RESOLVE"}), indent=2))
    elif cmd == "tamper":
        print(json.dumps(send_tcp_request(target, {"action": "TAMPER_TEST"}), indent=2))
    else:
        print("[ERROR] Perintah atau argumen tidak lengkap.")