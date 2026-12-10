# src/core/crypto_utils.py
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
IDENTITY_PEPPER = os.environ.get("IDENTITY_PEPPER", "ERDKK_SECRET_PEPPER_2026_CHANGE_ME").encode("utf-8")


def hmac_hash_identitas(nilai: str) -> str:
    """Menghasilkan HMAC-SHA256 dengan secret pepper untuk mencegah GPU brute-force pada NIK/KK."""
    clean = str(nilai).strip().encode("utf-8")
    return hmac.new(IDENTITY_PEPPER, clean, hashlib.sha256).hexdigest()


def load_private_key_from_hex(priv_hex: str) -> ec.EllipticCurvePrivateKey:
    priv_int = int(priv_hex.strip(), 16)
    return ec.derive_private_key(priv_int, ec.SECP256K1())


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


def verify_signature_ecc(pub_hex: str, message: str, sig_hex: str) -> bool:
    try:
        pub_bytes = bytes.fromhex(pub_hex.strip())
        sig_bytes = bytes.fromhex(sig_hex.strip())
        pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub_bytes)
        pub_key.verify(sig_bytes, message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except (ValueError, InvalidSignature):
        return False