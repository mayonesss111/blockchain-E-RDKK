# src/keygen.py
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from core.crypto_utils import encrypt_keystore, generate_random_keypair


def main():
    parser = argparse.ArgumentParser(description="Generator Keypair & Encrypted Keystore Validator e-RDKK")
    parser.add_argument("--name", required=True, help="Nama identitas validator (misal: VAL_OMBUDSMAN)")
    parser.add_argument("--out-dir", default="keys", help="Direktori output keystore")
    parser.add_argument("--password", default="", help="Passphrase untuk mengenkripsi keystore JSON")
    args = parser.parse_args()

    priv_hex, pub_hex = generate_random_keypair()
    print("=" * 68)
    print(f" IDENTITAS VALIDATOR BARU : {args.name}")
    print(f" PUBLIC KEY (Untuk Voting): {pub_hex}")
    print(f" PRIVATE KEY (Rahasia)    : {priv_hex}")
    print("=" * 68)

    if args.password:
        os.makedirs(args.out_dir, exist_ok=True)
        ks = encrypt_keystore(priv_hex, args.password)
        ks_path = os.path.join(args.out_dir, f"keystore_{args.name}.json")
        with open(ks_path, "w", encoding="utf-8") as f:
            json.dump(ks, f, indent=2)
        os.chmod(ks_path, 0o600)
        print(f"[OK] Encrypted Keystore tersimpan di: {ks_path} (izin 600)")


if __name__ == "__main__":
    main()