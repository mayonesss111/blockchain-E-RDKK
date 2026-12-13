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


def generate_env_content() -> str:
    kementan_priv, kementan_pub = generate_ecc_keypair()
    pupuk_priv, pupuk_pub = generate_ecc_keypair()
    dinas_priv, dinas_pub = generate_ecc_keypair()
    kios_priv, kios_pub = generate_ecc_keypair()

    pepper = secrets.token_hex(32)
    challenge_secret = secrets.token_hex(32)
    session_secret = secrets.token_hex(32)

    admin_pass = f"Adm-{secrets.token_hex(6)}"
    dinas_pass = f"Dns-{secrets.token_hex(6)}"
    kementan_pass = f"Kmt-{secrets.token_hex(6)}"
    pupuk_pass = f"Ppk-{secrets.token_hex(6)}"
    kios_pass = f"Kio-{secrets.token_hex(6)}"

    return f"""# Konfigurasi Jaringan & Konsensus PoA
NODE_IDENTITY=NODE_VM1
NODE_HOST=0.0.0.0
NODE_PORT=5001
PUBLIC_ADDR=127.0.0.1:5001
BOOTNODE=
PEERS=
DATA_DIR=data
SEAL_INTERVAL_SEC=2.0
SLOT_DURATION_SEC=4

# Kunci Validator & Kios (Otomatis digenerate oleh keygen.py)
MY_PRIV_KEY={kementan_priv}
GENESIS_KEMENTAN_PUBKEY={kementan_pub}
GENESIS_PUPUK_PUBKEY={pupuk_pub}
GENESIS_DINAS_PUBKEY={dinas_pub}
GENESIS_ORACLE_PUBKEY={kios_pub}

# Konfigurasi Portal Web Flask
WEB_PORT=8000
WEB_ROLE=ALL
BLOCKCHAIN_NODE=127.0.0.1:5001
KEMENTAN_PRIV_KEY={kementan_priv}
PUPUK_PRIV_KEY={pupuk_priv}
DINAS_PRIV_KEY={dinas_priv}
KIOS_PRIV_KEY={kios_priv}

# Rahasia Kriptografi & Sesi
IDENTITY_PEPPER={pepper}
CHALLENGE_SECRET={challenge_secret}
SESSION_SECRET={session_secret}

# Kredensial Operator RBAC
ADMIN_PASS={admin_pass}
DINAS_PASS={dinas_pass}
KEMENTAN_PASS={kementan_pass}
PUPUK_PASS={pupuk_pass}
KIOS_PASS={kios_pass}

# Opsional: Supabase Cloud (kosong = otomatis pakai SQLite lokal)
SUPABASE_URL=
SUPABASE_SERVICE_KEY=
"""


def save_encrypted_keystore(name: str, password: str, out_dir: str = "data") -> str:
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
    parser = argparse.ArgumentParser(description="Generator Kunci ECDSA secp256k1 & Konfigurasi .env e-RDKK")
    parser.add_argument("--env", action="store_true", help="Cetak konfigurasi .env lengkap dengan kunci & secret acak")
    parser.add_argument("--name", type=str, help="Nama identitas untuk encrypted keystore")
    parser.add_argument("--password", type=str, help="Password enkripsi keystore")
    args = parser.parse_args()

    if args.env:
        print(generate_env_content(), end="")
        return

    if args.name:
        if not args.password:
            parser.error("--password wajib diisi saat menggunakan --name")
        path, pub_hex = save_encrypted_keystore(args.name, args.password)
        print(f"Keystore terenkripsi disimpan : {path}")
        print(f"Compressed Public Key (66 hex): {pub_hex}")
        return

    priv_hex, pub_hex = generate_ecc_keypair()
    print(f"Private Key (64 hex)           : {priv_hex}")
    print(f"Compressed Public Key (66 hex) : {pub_hex}")


if __name__ == "__main__":
    main()