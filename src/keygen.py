# src/keygen.py
import argparse
import base64
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from core.crypto_utils import generate_ecc_keypair


def generate_consortium_bundle(out_dir: str = ".") -> dict[str, str]:
    """Menghasilkan file .env terpisah per instansi agar private key & Supabase terisolasi."""
    kementan_priv, kementan_pub = generate_ecc_keypair()
    pupuk_priv, pupuk_pub = generate_ecc_keypair()
    dinas_priv, dinas_pub = generate_ecc_keypair()
    kios_priv, kios_pub = generate_ecc_keypair()

    pepper = secrets.token_hex(32)
    challenge_secret = secrets.token_hex(32)
    oracle_api_key = secrets.token_hex(24)

    session_offchain = secrets.token_hex(32)
    session_kementan = secrets.token_hex(32)
    session_pupuk = secrets.token_hex(32)
    session_dinas = secrets.token_hex(32)
    session_kios = secrets.token_hex(32)

    dinas_pass = f"Dns-{secrets.token_hex(6)}"
    kementan_pass = f"Kmt-{secrets.token_hex(6)}"
    pupuk_pass = f"Ppk-{secrets.token_hex(6)}"
    kios_pass = f"Kio-{secrets.token_hex(6)}"

    genesis_block_pubs = f"""# Kunci Publik Genesis Konsorsium (Publik — Boleh Diketahui Semua Node)
GENESIS_KEMENTAN_PUBKEY={kementan_pub}
GENESIS_PUPUK_PUBKEY={pupuk_pub}
GENESIS_DINAS_PUBKEY={dinas_pub}
GENESIS_ORACLE_PUBKEY={kios_pub}"""

    files = {
        ".env.offchain": f"""# ==============================================================================
# 1. PORTAL PENDAFTARAN & VERIFIKASI OFF-CHAIN (DI LUAR ARSITEKTUR BLOCKCHAIN)
#    Hanya portal ini yang terhubung ke Supabase & menyimpan pepper biometrik.
# ==============================================================================
OFFCHAIN_PORT=8001
OFFCHAIN_DB_PATH=data/erdkk_offchain.db
BLOCKCHAIN_NODE=127.0.0.1:5001

# Hanya Private Key Dinas Pertanian untuk mengesahkan Merkle Root Whitelist
DINAS_PRIV_KEY={dinas_priv}

# Rahasia Kriptografi Off-Chain & API Oracle untuk Kios
IDENTITY_PEPPER={pepper}
CHALLENGE_SECRET={challenge_secret}
ORACLE_API_KEY={oracle_api_key}
SESSION_SECRET={session_offchain}

# Akun Operator Verifikator Dinas Pertanian
DINAS_PASS={dinas_pass}

# Database Off-Chain Supabase (Kosong = otomatis pakai SQLite lokal)
SUPABASE_URL=
SUPABASE_SERVICE_KEY=
""",
        ".env.kementan": f"""# ==============================================================================
# 2. NODE VALIDATOR 1: KEMENTERIAN PERTANIAN (ON-CHAIN ONLY — TANPA SUPABASE)
# ==============================================================================
NODE_IDENTITY=NODE_KEMENTAN
NODE_HOST=0.0.0.0
NODE_PORT=5001
PUBLIC_ADDR=127.0.0.1:5001
BOOTNODE=
PEERS=127.0.0.1:5002,127.0.0.1:5003
DATA_DIR=data/kementan
SEAL_INTERVAL_SEC=2.0
SLOT_DURATION_SEC=6

# Hanya Private Key milik Kementan sendiri
MY_PRIV_KEY={kementan_priv}
{genesis_block_pubs}

# Portal Explorer & Governance Node Kementan
WEB_PORT=8000
WEB_ROLE=KEMENTAN
BLOCKCHAIN_NODE=127.0.0.1:5001
OFFCHAIN_API_URL=http://127.0.0.1:8001
ORACLE_API_KEY={oracle_api_key}
SESSION_SECRET={session_kementan}
KEMENTAN_PASS={kementan_pass}
""",
        ".env.pupuk": f"""# ==============================================================================
# 3. NODE VALIDATOR 2: PT PUPUK INDONESIA (ON-CHAIN ONLY — TANPA SUPABASE)
# ==============================================================================
NODE_IDENTITY=NODE_PT_PUPUK
NODE_HOST=0.0.0.0
NODE_PORT=5002
PUBLIC_ADDR=127.0.0.1:5002
BOOTNODE=127.0.0.1:5001
PEERS=127.0.0.1:5001,127.0.0.1:5003
DATA_DIR=data/pupuk
SEAL_INTERVAL_SEC=2.0
SLOT_DURATION_SEC=6

# Hanya Private Key milik PT Pupuk sendiri
MY_PRIV_KEY={pupuk_priv}
{genesis_block_pubs}

# Portal Logistik Karung & Governance PT Pupuk
WEB_PORT=8002
WEB_ROLE=PT_PUPUK
BLOCKCHAIN_NODE=127.0.0.1:5002
OFFCHAIN_API_URL=http://127.0.0.1:8001
ORACLE_API_KEY={oracle_api_key}
SESSION_SECRET={session_pupuk}
PUPUK_PASS={pupuk_pass}
""",
        ".env.dinas_node": f"""# ==============================================================================
# 4. NODE VALIDATOR 3: DINAS PERTANIAN (ON-CHAIN ONLY — TANPA SUPABASE)
# ==============================================================================
NODE_IDENTITY=NODE_DINAS
NODE_HOST=0.0.0.0
NODE_PORT=5003
PUBLIC_ADDR=127.0.0.1:5003
BOOTNODE=127.0.0.1:5001
PEERS=127.0.0.1:5001,127.0.0.1:5002
DATA_DIR=data/dinas
SEAL_INTERVAL_SEC=2.0
SLOT_DURATION_SEC=6

# Hanya Private Key milik Dinas Pertanian sendiri
MY_PRIV_KEY={dinas_priv}
{genesis_block_pubs}

# Portal Node Dinas Pertanian
WEB_PORT=8003
WEB_ROLE=DINAS
BLOCKCHAIN_NODE=127.0.0.1:5003
OFFCHAIN_API_URL=http://127.0.0.1:8001
ORACLE_API_KEY={oracle_api_key}
SESSION_SECRET={session_dinas}
DINAS_PASS={dinas_pass}
""",
        ".env.kios": f"""# ==============================================================================
# 5. TERMINAL KIOS PENYALUR (CLIENT NODE — TANPA SUPABASE & TANPA KUNCI VALIDATOR)
# ==============================================================================
WEB_PORT=8004
WEB_ROLE=DISTRIBUTOR
BLOCKCHAIN_NODE=127.0.0.1:5001
OFFCHAIN_API_URL=http://127.0.0.1:8001
ORACLE_API_KEY={oracle_api_key}

# Hanya Private Key milik Kios untuk menandatangani tiket verifikasi biometrik
KIOS_PRIV_KEY={kios_priv}
SESSION_SECRET={session_kios}
KIOS_PASS={kios_pass}
""",
    }

    os.makedirs(out_dir, exist_ok=True)
    for fname, content in files.items():
        with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as f:
            f.write(content)
    return files


def generate_new_validator_env(node_id: str, port: int, web_port: int, bootnode: str, kementan_pub: str, pupuk_pub: str, dinas_pub: str, kios_pub: str) -> str:
    """Membuat .env mandiri untuk node validator baru yang akan diusulkan lewat voting PoA."""
    priv_hex, pub_hex = generate_ecc_keypair()
    session_secret = secrets.token_hex(32)
    val_pass = f"Val-{secrets.token_hex(6)}"
    return f"""# Node Calon Validator Baru: {node_id}
# Public Key untuk diajukan di Voting Konsorsium: {pub_hex}
NODE_IDENTITY={node_id}
NODE_HOST=0.0.0.0
NODE_PORT={port}
PUBLIC_ADDR=127.0.0.1:{port}
BOOTNODE={bootnode}
PEERS={bootnode}
DATA_DIR=data/{node_id.lower()}
SEAL_INTERVAL_SEC=2.0
SLOT_DURATION_SEC=6

MY_PRIV_KEY={priv_hex}
GENESIS_KEMENTAN_PUBKEY={kementan_pub}
GENESIS_PUPUK_PUBKEY={pupuk_pub}
GENESIS_DINAS_PUBKEY={dinas_pub}
GENESIS_ORACLE_PUBKEY={kios_pub}

WEB_PORT={web_port}
WEB_ROLE=VALIDATOR
BLOCKCHAIN_NODE=127.0.0.1:{port}
SESSION_SECRET={session_secret}
VALIDATOR_PASS={val_pass}
"""

# Tambahkan fungsi ini di src/keygen.py (di bawah generate_new_validator_env)
def generate_kios_env(
    kios_id: str,
    wilayah: str = "PALU",
    web_port: int = 8005,
    node_addr: str = "127.0.0.1:5001",
    offchain_url: str = "http://127.0.0.1:8001",
    oracle_api_key: str = "",
) -> tuple[str, str, str, str]:
    """Membuat file .env mandiri untuk terminal kios/distributor baru."""
    kios_clean = kios_id.strip().upper()
    kios_user = kios_clean.lower()
    kios_pass = f"Kio-{secrets.token_hex(6)}"
    priv_hex, pub_hex = generate_ecc_keypair()
    session_secret = secrets.token_hex(32)

    content = f"""# Terminal Kios Penyalur: {kios_clean}
WEB_PORT={web_port}
WEB_ROLE=DISTRIBUTOR
BLOCKCHAIN_NODE={node_addr}
OFFCHAIN_API_URL={offchain_url}
ORACLE_API_KEY={oracle_api_key}

KIOS_ID={kios_clean}
KIOS_WILAYAH={wilayah.strip().upper()}
KIOS_USER={kios_user}
KIOS_PASS={kios_pass}
KIOS_PRIV_KEY={priv_hex}
SESSION_SECRET={session_secret}
"""
    return content, kios_user, kios_pass, pub_hex

def save_encrypted_keystore(name: str, password: str, out_dir: str = "data") -> tuple[str, str]:
    priv_hex, pub_hex = generate_ecc_keypair()
    salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    encrypted_priv = Fernet(key).encrypt(priv_hex.encode("utf-8")).decode("utf-8")

    os.makedirs(out_dir, exist_ok=True)
    safe_name = "".join(c for c in name.strip() if c.isalnum() or c in ("-", "_")) or "validator"
    filepath = os.path.join(out_dir, f"keystore_{safe_name}.json")
    payload = {
        "name": safe_name,
        "curve": "secp256k1",
        "public_key": pub_hex,
        "kdf": "PBKDF2HMAC-SHA256",
        "iterations": 480_000,
        "salt_hex": salt.hex(),
        "encrypted_private_key": encrypted_priv,
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return filepath, pub_hex


def main():
    parser = argparse.ArgumentParser(description="Generator Kunci ECDSA & Konfigurasi .env Terisolasi e-RDKK")
    parser.add_argument("--bundle", action="store_true", help="Buat 5 file .env terpisah (.env.offchain, .env.kementan, .env.pupuk, .env.dinas_node, .env.kios)")
    parser.add_argument("--out-dir", type=str, default=".", help="Direktori output file .env")
    parser.add_argument("--name", type=str, help="Nama identitas untuk encrypted keystore")
    parser.add_argument("--password", type=str, help="Password enkripsi keystore")
    # Tambahkan di bagian argparse pada main() src/keygen.py:
    parser.add_argument("--kios", type=str, help="Buat .env untuk kios baru (contoh: KIOS_PALU_02)")
    parser.add_argument("--wilayah", type=str, default="PALU", help="Kode wilayah kios baru")
    parser.add_argument("--web-port", type=int, default=8005, help="Port web terminal kios baru")
    parser.add_argument("--node", type=str, default="127.0.0.1:5001", help="Alamat node blockchain")
    parser.add_argument("--offchain-url", type=str, default="http://127.0.0.1:8001", help="URL portal off-chain")
    parser.add_argument("--oracle-key", type=str, default="", help="ORACLE_API_KEY dari .env.offchain")
    args = parser.parse_args()

    if args.bundle:
        files = generate_consortium_bundle(args.out_dir)
        print("Berhasil membuat konfigurasi terisolasi per instansi:")
        for fname in files:
            print(f" - {os.path.join(args.out_dir, fname)}")
        return

    if args.name:
        if not args.password:
            parser.error("--password wajib diisi saat menggunakan --name")
        path, pub_hex = save_encrypted_keystore(args.name, args.password)
        print(f"Keystore terenkripsi disimpan : {path}")
        print(f"Compressed Public Key (66 hex): {pub_hex}")
        return

    # Tambahkan cabang eksekusi ini di dalam main() src/keygen.py:
    if args.kios:
        content, k_user, k_pass, k_pub = generate_kios_env(
            kios_id=args.kios,
            wilayah=args.wilayah,
            web_port=args.web_port,
            node_addr=args.node,
            offchain_url=args.offchain_url,
            oracle_api_key=args.oracle_key,
        )
        fname = os.path.join(args.out_dir, f".env.{k_user}")
        with open(fname, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"Konfigurasi kios disimpan : {fname}")
        print(f"Username Login Web        : {k_user}")
        print(f"Password Login Web        : {k_pass}")
        print(f"Public Key Kios (66 hex)  : {k_pub}  <-- Daftarkan di menu Dinas (REGISTER_KIOS)")
        return

    priv_hex, pub_hex = generate_ecc_keypair()
    print(f"Private Key (64 hex)           : {priv_hex}")
    print(f"Compressed Public Key (66 hex) : {pub_hex}")


if __name__ == "__main__":
    main()