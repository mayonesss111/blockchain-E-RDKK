# src/core/crypto_utils.py
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def load_local_dotenv() -> None:
    """Memuat variabel dari file .env lokal di root proyek jika belum disetel di environment."""
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    env_path = os.path.join(base_dir, ".env")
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


load_local_dotenv()

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def get_identity_pepper() -> bytes:
    """Mengambil IDENTITY_PEPPER saat dibutuhkan agar keygen.py bisa dijalankan sebelum .env ada."""
    pepper_raw = os.environ.get("IDENTITY_PEPPER", "").strip()
    if not pepper_raw:
        load_local_dotenv()
        pepper_raw = os.environ.get("IDENTITY_PEPPER", "").strip()
    if not pepper_raw:
        raise RuntimeError(
            "Environment variable IDENTITY_PEPPER belum disetel. "
            "Jalankan 'python src/keygen.py --env > .env' untuk membuat secret lokal."
        )
    return pepper_raw.encode("utf-8")


def hmac_hash_identitas(nilai: str) -> str:
    """Menghasilkan HMAC-SHA256 dengan secret pepper untuk mencegah GPU brute-force pada NIK/KK."""
    clean = str(nilai).strip().encode("utf-8")
    return hmac.new(get_identity_pepper(), clean, hashlib.sha256).hexdigest()


def load_private_key_from_hex(priv_hex: str) -> ec.EllipticCurvePrivateKey:
    priv_int = int(priv_hex.strip(), 16)
    return ec.derive_private_key(priv_int, ec.SECP256K1())


def get_public_key_from_hex(pub_hex: str) -> ec.EllipticCurvePublicKey:
    pub_bytes = bytes.fromhex(pub_hex.strip())
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub_bytes)


def get_compressed_pubkey_hex(priv_key: ec.EllipticCurvePrivateKey) -> str:
    return priv_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    ).hex()


def generate_ecc_keypair() -> tuple[str, str]:
    priv_key = ec.generate_private_key(ec.SECP256K1())
    priv_val = priv_key.private_numbers().private_value
    priv_hex = f"{priv_val:064x}"
    pub_hex = get_compressed_pubkey_hex(priv_key)
    return priv_hex, pub_hex


def derive_farmer_keypair(nik: str, pin: str) -> tuple[ec.EllipticCurvePrivateKey, str]:
    """Derivasi deterministik secp256k1 dari NIK + PIN (identik dengan implementasi JS client-side)."""
    seed = hashlib.sha256(f"ERDKK_FARMER_SEED:{nik.strip()}:{pin.strip()}".encode("utf-8")).digest()
    priv_int = (int.from_bytes(seed, "big") % (SECP256K1_N - 1)) + 1
    priv_key = ec.derive_private_key(priv_int, ec.SECP256K1())
    pub_hex = get_compressed_pubkey_hex(priv_key)
    return priv_key, pub_hex


def sign_data_ecc(priv_key: ec.EllipticCurvePrivateKey, message: str) -> str:
    sig = priv_key.sign(message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return sig.hex()


def verify_signature_ecc(
    pub_key_or_hex: str | ec.EllipticCurvePublicKey,
    message: str,
    sig_hex: str,
) -> bool:
    try:
        if isinstance(pub_key_or_hex, str):
            pub_key = get_public_key_from_hex(pub_key_or_hex)
        else:
            pub_key = pub_key_or_hex
        sig_bytes = bytes.fromhex(sig_hex.strip())
        pub_key.verify(sig_bytes, message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except (ValueError, InvalidSignature):
        return False