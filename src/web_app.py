# src/web_app.py
import hashlib
import hmac
import html
import json
import os
import re
import time
import urllib.parse
from datetime import datetime

from flask import Flask, jsonify, make_response, redirect, request

from core.crypto_utils import load_private_key_from_hex, sign_data_ecc
from core.network import send_tcp_request
from offchain_db import OffChainDatabase

app = Flask(__name__)

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_DATA_DIR = (
    "/app/data"
    if os.path.isdir("/app") and os.access("/app", os.W_OK)
    else os.path.join(BASE_DIR, "data")
)

NODE_ADDR = os.environ.get("BLOCKCHAIN_NODE", "127.0.0.1:5001")
WEB_ROLE = os.environ.get("WEB_ROLE", "ALL").upper()

SIGNER_PRIV_HEX = os.environ.get("SIGNER_PRIV_KEY", "").strip()
SIGNER_ID = os.environ.get("SIGNER_ID", "").strip()

KEMENTAN_PRIV_HEX = os.environ.get("KEMENTAN_PRIV_KEY", "").strip()
PUPUK_PRIV_HEX = os.environ.get("PUPUK_PRIV_KEY", "").strip()
DINAS_PRIV_HEX = os.environ.get("DINAS_PRIV_KEY", "").strip()
KIOS_PRIV_HEX = (os.environ.get("KIOS_PRIV_KEY", "") or os.environ.get("ORACLE_PRIV_KEY", "")).strip()

_SESSION_RAW = os.environ.get("SESSION_SECRET", "").strip()
if not _SESSION_RAW:
    raise RuntimeError(
        "Environment variable SESSION_SECRET belum disetel. "
        "Jalankan 'python src/keygen.py --env > .env' terlebih dahulu."
    )
SESSION_SECRET = _SESSION_RAW.encode("utf-8")
SESSION_TTL_SEC = 8 * 3600

PORTAL_ACCOUNTS = {
    "admin": {"password": os.environ.get("ADMIN_PASS", "").strip(), "role": "ALL", "label": "Administrator Konsorsium"},
    "dinas": {"password": os.environ.get("DINAS_PASS", "").strip(), "role": "DINAS", "label": "Operator Dinas Pertanian"},
    "kementan": {"password": os.environ.get("KEMENTAN_PASS", "").strip(), "role": "KEMENTAN", "label": "Validator Kementerian Pertanian"},
    "pupuk": {"password": os.environ.get("PUPUK_PASS", "").strip(), "role": "PT_PUPUK", "label": "Produsen PT Pupuk Indonesia"},
    "kios01": {"password": os.environ.get("KIOS_PASS", "").strip(), "role": "DISTRIBUTOR", "label": "Operator Kios Penyalur"},
}

ROLE_DEFAULT_VALIDATOR_ID = {
    "KEMENTAN": "VAL_KEMENTAN",
    "PT_PUPUK": "VAL_PT_PUPUK",
    "DINAS": "VAL_DINAS_PERTANIAN",
}


def build_validator_key_map() -> dict:
    keys = {}
    if KEMENTAN_PRIV_HEX:
        keys["VAL_KEMENTAN"] = KEMENTAN_PRIV_HEX
    if PUPUK_PRIV_HEX:
        keys["VAL_PT_PUPUK"] = PUPUK_PRIV_HEX
    if DINAS_PRIV_HEX:
        keys["VAL_DINAS_PERTANIAN"] = DINAS_PRIV_HEX

    if SIGNER_PRIV_HEX:
        resolved_id = SIGNER_ID or ROLE_DEFAULT_VALIDATOR_ID.get(WEB_ROLE, "")
        if not resolved_id:
            info = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"}, timeout=2.0)
            resolved_id = info.get("active_validator_id") or info.get("node_identity") or "CUSTOM_VALIDATOR"
        keys[resolved_id] = SIGNER_PRIV_HEX
    return keys


VALIDATOR_KEYS = build_validator_key_map()
DB = OffChainDatabase(os.environ.get("OFFCHAIN_DB_PATH", os.path.join(DEFAULT_DATA_DIR, "erdkk_offchain.db")))


def esc(val) -> str:
    return html.escape(str(val))


def build_session_token(username: str, role: str) -> str:
    exp = int(time.time() + SESSION_TTL_SEC)
    payload = f"{username}:{role}:{exp}"
    sig = hmac.new(SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{payload}:{sig}"


def current_session() -> dict | None:
    raw = request.cookies.get("erdkk_session", "")
    if not raw:
        return None
    parts = raw.split(":")
    if len(parts) != 4:
        return None
    username, role, exp_s, sig = parts
    try:
        if time.time() > int(exp_s):
            return None
    except ValueError:
        return None
    expected = hmac.new(SESSION_SECRET, f"{username}:{role}:{exp_s}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    acct = PORTAL_ACCOUNTS.get(username, {})
    return {"username": username, "role": role, "label": acct.get("label", username)}


def redirect_with_msg(msg: str, msg_type: str = "success", set_token: str | None = None, clear_cookie: bool = False):
    q = urllib.parse.urlencode({"msg": msg, "type": msg_type})
    resp = make_response(redirect(f"/?{q}", code=303))
    if set_token is not None:
        resp.set_cookie("erdkk_session", set_token, max_age=SESSION_TTL_SEC, httponly=True, samesite="Strict", path="/")
    if clear_cookie:
        resp.set_cookie("erdkk_session", "", max_age=0, httponly=True, samesite="Strict", path="/")
    return resp


def get_form_data() -> dict:
    if request.is_json:
        return request.get_json(silent=True) or {}
    return {k: v for k, v in request.form.items()}


def has_permission(session: dict | None, allowed_roles: tuple[str, ...]) -> bool:
    if not session:
        return False
    user_role = session.get("role", "")
    if user_role == "ALL":
        return True
    if WEB_ROLE != "ALL" and user_role != WEB_ROLE:
        return False
    return user_role in allowed_roles


def get_dinas_priv_hex() -> str:
    return VALIDATOR_KEYS.get("VAL_DINAS_PERTANIAN") or SIGNER_PRIV_HEX


def get_pupuk_priv_hex() -> str:
    return VALIDATOR_KEYS.get("VAL_PT_PUPUK") or SIGNER_PRIV_HEX


def expand_kode_karung(kode_input: str, max_batch: int = 500) -> list[str]:
    kode_input = kode_input.strip()
    if not kode_input:
        return []

    range_match = re.match(r"^([A-Za-z0-9\-]+?)(\d+)\.\.([A-Za-z0-9\-]+?)?(\d+)$", kode_input)
    if range_match:
        prefix1, start_s, prefix2, end_s = range_match.groups()
        if prefix2 and prefix2 != prefix1:
            raise ValueError(f"Prefix rentang karung tidak cocok: '{prefix1}' vs '{prefix2}'.")
        start_num, end_num = int(start_s), int(end_s)
        if end_num < start_num:
            raise ValueError("Nomor akhir rentang karung tidak boleh lebih kecil dari nomor awal.")
        total = (end_num - start_num) + 1
        if total > max_batch:
            raise ValueError(f"Maksimal {max_batch} karung per pengiriman batch (diminta: {total}).")
        width = len(start_s)
        return [f"{prefix1}{str(i).zfill(width)}" for i in range(start_num, end_num + 1)]

    return [k.strip() for k in kode_input.split(",") if k.strip()]


def deskripsi_transaksi(tx: dict) -> tuple[str, str]:
    tipe = tx.get("tipe", "TEBUS_PUPUK")
    aktor = tx.get("aktor")

    if tipe == "REGISTER_PETANI":
        return aktor or f"Pendaftaran: {tx.get('nama', '')}", f"Registrasi petani {tx.get('nama')} ({tx.get('id_lahan')}, kuota awal {tx.get('kuota_awal_kg')} kg)"
    if tipe == "APPROVE_PETANI":
        return aktor or "Validator: Dinas Pertanian", f"Setujui petani {tx.get('nama_petani', tx.get('pub_key', '')[:14])} & kunci Merkle Root"
    if tipe == "TEBUS_PUPUK":
        nama = aktor or f"Petani: {tx.get('nama_petani', tx.get('public_key_petani_hex', '')[:16] + '...')}"
        karung = ", ".join(tx.get("kode_karung_list", []))
        detail = f"Menebus {tx.get('jumlah_kg')} kg ({karung}) di {tx.get('kios_id')}"
        return nama, detail
    if tipe == "SET_NEW_QUOTA_PERIOD":
        return aktor or "Validator: Dinas Pertanian", f"Sahkan Periode Baru #{tx.get('new_period')} ({tx.get('periode_label')}) | Root: {tx.get('new_merkle_root', '')[:14]}..."
    if tipe == "UPDATE_MERKLE_ROOT":
        return aktor or "Validator: Dinas Pertanian", f"Sinkronisasi Merkle Root e-RDKK ({tx.get('new_merkle_root', '')[:16]}...)"
    if tipe == "UPDATE_KUOTA_PETANI":
        lama = tx.get("kuota_lama_kg", "?")
        baru = tx.get("kuota_baru_kg", "?")
        return aktor or "Validator: Dinas Pertanian", f"Ubah kuota {tx.get('nama_petani', tx.get('pub_key', '')[:14])}: {lama} kg → {baru} kg"
    if tipe == "UPDATE_FARMER_KEY":
        return aktor or "Validator: Dinas Pertanian", f"Pemulihan Kunci / PIN {tx.get('nama_petani', '')} ke PubKey baru"
    if tipe == "NONAKTIFKAN_PETANI":
        return aktor or "Validator: Dinas Pertanian", f"Menonaktifkan akun {tx.get('nama_petani', tx.get('pub_key', '')[:14])}"
    if tipe == "REGISTER_KIOS":
        return aktor or "Validator: Dinas Pertanian", f"Daftarkan Kios {tx.get('kios_id')} (Wilayah {tx.get('wilayah_kode')})"
    if tipe == "REVOKE_KIOS":
        return aktor or "Validator: Dinas Pertanian", f"Cabut izin Kios {tx.get('kios_id')}"
    if tipe == "DISTRIBUSI_KARUNG":
        return aktor or "Validator: PT Pupuk Indonesia", f"Kirim karung {tx.get('kode_karung')} ({tx.get('jenis', 'UREA')} {tx.get('berat_kg')} kg) ke {tx.get('kios_id')}"
    if tipe == "VOTE_VALIDATOR":
        return aktor or f"Validator: {tx.get('validator_pengusul')}", f"Vote {tx.get('aksi')} validator {tx.get('target_validator_id')}"
    return aktor or "Sistem", tipe


def kirim_merkle_root_onchain(new_root: str, aktor_label: str, approved_pubs: list[str] | None = None) -> tuple[bool, str]:
    dinas_hex = get_dinas_priv_hex()
    if not dinas_hex:
        return False, "Private key Dinas Pertanian tidak tersedia di server ini."
    ts = time.time()
    dinas_priv = load_private_key_from_hex(dinas_hex)
    sig = sign_data_ecc(dinas_priv, f"MERKLE:{new_root}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "UPDATE_MERKLE_ROOT",
        "aktor": aktor_label,
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "new_merkle_root": new_root,
        "approved_pub_keys": approved_pubs or [],
        "total_kuota_terdaftar_kg": DB.total_kuota_disetujui(),
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return False, node_res.get("error", "Gagal kirim TX UPDATE_MERKLE_ROOT")
    return True, new_root


def render_face_scanner_widget(prefix: str, label_btn: str, challenge_token: str, multi_sample: bool = False) -> str:
    sample_flag = "true" if multi_sample else "false"
    return f"""
    <div class="scanner">
        <div class="scanner__head">
            <span class="scanner__label">Biometrik Wajah + Liveness</span>
            <span class="scanner__badge" id="{prefix}_status">Belum dipindai</span>
        </div>
        <div class="scanner__hint">
            Pastikan hanya <strong>1 wajah</strong> di depan kamera. Saat menekan Scan,
            gerakkan kepala sedikit ke kiri/kanan agar sistem mendeteksi liveness.
        </div>
        <div class="scanner__video-wrap">
            <video class="scanner__video" id="{prefix}_video" autoplay playsinline muted></video>
            <canvas class="scanner__overlay" id="{prefix}_overlay"></canvas>
        </div>
        <div class="scanner__actions">
            <button type="button" class="btn btn--secondary btn--sm" onclick="startFaceCam('{prefix}')">1. Buka Kamera</button>
            <button type="button" class="btn btn--primary btn--sm" onclick="captureFaceWithLiveness('{prefix}', {sample_flag})">2. {esc(label_btn)}</button>
        </div>
        <input type="hidden" name="challenge_token" value="{esc(challenge_token)}">
        <input type="hidden" id="{prefix}_liveness_ok" name="liveness_ok" value="0">
        <input type="text" id="{prefix}_face_code" name="face_code" class="input--readonly"
               placeholder="Terisi otomatis setelah liveness lolos" readonly required>
    </div>
    """


# ========================= CSS =========================
_UI_CSS = """
:root{
  --bg:#fafafa; --panel:#ffffff;
  --border:#e5e5e5; --border-strong:#d4d4d4;
  --text:#171717; --text-muted:#737373;
  --accent:#2563eb; --accent-hover:#1d4ed8;
  --success:#15803d; --danger:#b91c1c; --warning:#a16207;
  --code-bg:#f4f4f5;
  --radius:6px; --radius-lg:8px;
  --font:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
body{margin:0;font-family:var(--font);font-size:14px;line-height:1.5;color:var(--text);background:var(--bg)}
code,pre,.mono{font-family:var(--mono)}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
h1,h2,h3,h4{margin:0;font-weight:600;letter-spacing:-.015em}
h1{font-size:20px}h2{font-size:16px}h3{font-size:14px}
hr{border:none;border-top:1px solid var(--border);margin:12px 0}

.app-header{background:var(--panel);border-bottom:1px solid var(--border);padding:0 24px;position:sticky;top:0;z-index:10}
.app-header__inner{max-width:1120px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;height:56px;gap:16px;flex-wrap:wrap}
.app-header__brand{display:flex;align-items:center;gap:10px}
.app-header__logo{width:26px;height:26px;border-radius:6px;background:var(--text);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:11px;letter-spacing:-.02em}
.app-header__title{font-weight:600;font-size:14px;letter-spacing:-.01em}
.app-header__meta{font-size:12px;color:var(--text-muted);font-family:var(--mono);text-align:right;line-height:1.6}
.app-header__meta code{background:var(--code-bg);padding:1px 5px;border-radius:3px;font-size:11px}
.app-header__meta strong{color:var(--text);font-weight:600}

.meta-strip{display:flex;flex-wrap:wrap;gap:16px;padding:12px 0;font-size:12px;color:var(--text-muted);border-bottom:1px solid var(--border);margin-bottom:20px}
.meta-strip__item{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.meta-strip__item strong{color:var(--text);font-weight:600}

.container{max-width:1120px;margin:0 auto;padding:16px 24px 32px}
.grid-2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:860px){.grid-2{grid-template-columns:1fr}}
.stack{display:flex;flex-direction:column;gap:12px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}

.card{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius-lg);margin-bottom:16px;overflow:hidden}
.card--accent{border-left:3px solid var(--warning)}
.card__header{padding:12px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.card__title{font-weight:600;font-size:13px;letter-spacing:-.01em;margin:0}
.card__subtitle{font-size:12px;color:var(--text-muted);margin-top:2px}
.card__body{padding:16px}
.card__body form{margin-bottom:12px}
.card__body form:last-child{margin-bottom:0}

.field{margin-bottom:12px}
label,.label{display:block;font-size:12px;font-weight:500;color:var(--text);margin-bottom:4px}
input[type=text],input[type=password],input[type=number],select,textarea{
  width:100%;padding:6px 10px;font:inherit;font-size:13px;
  background:var(--panel);color:var(--text);
  border:1px solid var(--border-strong);border-radius:var(--radius);
  transition:border-color .15s,box-shadow .15s;outline:none;margin-bottom:10px;
}
input:focus,select:focus,textarea:focus{
  border-color:var(--accent);box-shadow:0 0 0 3px rgba(37,99,235,.12);
}
.input--readonly,input[readonly]{background:var(--code-bg);color:var(--text-muted);font-family:var(--mono);font-size:11px}

.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;
  padding:6px 12px;font:inherit;font-size:13px;font-weight:500;line-height:1.4;
  border-radius:var(--radius);border:1px solid transparent;cursor:pointer;
  background:var(--text);color:#fff;transition:background .15s,border-color .15s}
.btn:hover{background:#0a0a0a;text-decoration:none}
.btn--primary{background:var(--accent)}.btn--primary:hover{background:var(--accent-hover)}
.btn--success{background:var(--success)}.btn--success:hover{background:#166534}
.btn--danger{background:var(--danger)}.btn--danger:hover{background:#991b1b}
.btn--warning{background:var(--warning)}.btn--warning:hover{background:#854d0e}
.btn--secondary{background:var(--panel);color:var(--text);border-color:var(--border-strong)}
.btn--secondary:hover{background:var(--bg)}
.btn--sm{padding:4px 10px;font-size:12px}
.btn--block{width:100%;margin-bottom:8px}
.btn--block:last-child{margin-bottom:0}

.badge{display:inline-flex;align-items:center;padding:1px 8px;font-size:11px;font-weight:500;
  border-radius:10px;letter-spacing:.01em;line-height:1.6;white-space:nowrap}
.badge--neutral{background:var(--code-bg);color:var(--text-muted)}
.badge--accent{background:#dbeafe;color:#1e40af}
.badge--success{background:#dcfce7;color:#166534}
.badge--danger{background:#fee2e2;color:#991b1b}
.badge--warning{background:#fef3c7;color:#92400e}
.badge--mono{font-family:var(--mono);font-size:10px;letter-spacing:0}

.table{width:100%;border-collapse:collapse;font-size:13px}
.table th{text-align:left;padding:8px 12px;font-weight:500;font-size:11px;color:var(--text-muted);
  background:var(--bg);border-bottom:1px solid var(--border);text-transform:uppercase;letter-spacing:.04em}
.table td{padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:top}
.table tr:last-child td{border-bottom:none}
.table tr:hover td{background:#fafafa}
.table code{font-size:11px}

.alert{padding:10px 14px;border-radius:var(--radius);font-size:13px;margin-bottom:16px;
  border:1px solid;display:flex;align-items:flex-start;justify-content:space-between;
  gap:12px;flex-wrap:wrap;font-weight:500}
.alert--success{background:#f0fdf4;color:#166534;border-color:#bbf7d0}
.alert--error{background:#fef2f2;color:#991b1b;border-color:#fecaca}
.alert--warning{background:#fffbeb;color:#92400e;border-color:#fde68a}
.alert--info{background:#eff6ff;color:#1e40af;border-color:#bfdbfe}

.auth-bar{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius-lg);
  padding:10px 14px;margin-bottom:16px;display:flex;justify-content:space-between;
  align-items:center;font-size:13px;gap:12px;flex-wrap:wrap}
.auth-bar__info{display:flex;align-items:center;gap:8px;color:var(--text-muted);flex-wrap:wrap}
.auth-bar__user{color:var(--text);font-weight:600}
.auth-bar__login{display:flex;gap:8px;align-items:center;margin:0}
.auth-bar__login input{margin-bottom:0;width:130px}

.scanner{border:1px solid var(--border);background:var(--bg);border-radius:var(--radius);
  padding:12px;margin-bottom:12px}
.scanner__head{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:8px}
.scanner__label{font-size:12px;font-weight:600;color:var(--text)}
.scanner__badge{font-size:11px;font-weight:500;padding:1px 8px;border-radius:10px;
  background:#fef3c7;color:#92400e;white-space:nowrap}
.scanner__hint{font-size:11px;color:var(--text-muted);margin-bottom:10px;line-height:1.5}
.scanner__video-wrap{position:relative;width:100%;max-width:320px;margin:0 auto 10px;
  background:#0f172a;border-radius:6px;overflow:hidden;aspect-ratio:4/3}
.scanner__video{width:100%;height:100%;object-fit:cover;transform:scaleX(-1);display:block}
.scanner__overlay{position:absolute;inset:0;width:100%;height:100%;
  transform:scaleX(-1);pointer-events:none}
.scanner__actions{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.scanner__actions .btn{margin-bottom:0;flex:1}

.block{padding:14px;border:1px solid var(--border);border-radius:var(--radius);
  margin-bottom:10px;background:var(--panel)}
.block:last-child{margin-bottom:0}
.block__head{display:flex;justify-content:space-between;align-items:flex-start;
  gap:12px;margin-bottom:8px;flex-wrap:wrap}
.block__meta{font-size:11px;color:var(--text-muted);line-height:1.7;
  font-family:var(--mono);margin-bottom:8px}
.block__meta code{background:var(--code-bg);padding:1px 5px;border-radius:3px}
.block__tx{background:var(--bg);border-left:2px solid var(--accent);padding:6px 10px;
  margin-top:6px;border-radius:4px;font-size:12px;display:flex;gap:8px;
  align-items:flex-start;flex-wrap:wrap}
.block details{margin-top:8px}
.block summary{cursor:pointer;font-size:12px;color:var(--text-muted);font-weight:500}
.block pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;
  font-size:11px;overflow-x:auto;margin-top:8px;line-height:1.5}

.muted{color:var(--text-muted)}
.small{font-size:12px}
.mono{font-family:var(--mono)}
.inline{display:inline}
"""


# ========================= JS =========================
_UI_JS = r"""
const SECP_P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

function mod(a, m) { const r = a % m; return r >= 0n ? r : r + m; }
function modInv(a, m) {
    let [t, newT] = [0n, 1n], [r, newR] = [m, mod(a, m)];
    while (newR !== 0n) {
        const q = r / newR;
        [t, newT] = [newT, t - q * newT];
        [r, newR] = [newR, r - q * newR];
    }
    return mod(t, m);
}
function ptAdd(P, Q) {
    if (!P) return Q; if (!Q) return P;
    if (P[0] === Q[0]) {
        if (P[1] !== Q[1]) return null;
        const lam = mod(3n * P[0] * P[0] * modInv(2n * P[1], SECP_P), SECP_P);
        const rx = mod(lam * lam - 2n * P[0], SECP_P);
        return [rx, mod(lam * (P[0] - rx) - P[1], SECP_P)];
    }
    const lam = mod((Q[1] - P[1]) * modInv(Q[0] - P[0], SECP_P), SECP_P);
    const rx = mod(lam * lam - P[0] - Q[0], SECP_P);
    return [rx, mod(lam * (P[0] - rx) - P[1], SECP_P)];
}
function ptMul(k, P = [SECP_GX, SECP_GY]) {
    let R = null, A = P, d = k;
    while (d > 0n) {
        if (d & 1n) R = ptAdd(R, A);
        A = ptAdd(A, A);
        d >>= 1n;
    }
    return R;
}
async function sha256Hex(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}
async function deriveClientFarmerKeypair(nik, pin) {
    const seedHex = await sha256Hex('ERDKK_FARMER_SEED:' + nik.trim() + ':' + pin.trim());
    const privInt = (BigInt('0x' + seedHex) % (SECP_N - 1n)) + 1n;
    const pubPt = ptMul(privInt);
    const prefix = (pubPt[1] % 2n === 0n) ? '02' : '03';
    const pubHex = prefix + pubPt[0].toString(16).padStart(64, '0');
    return { privInt, pubHex };
}
function intToDerBytes(n) {
    let hex = n.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    const bytes = hex.match(/.{2}/g).map(h => parseInt(h, 16));
    if (bytes[0] & 0x80) bytes.unshift(0x00);
    return bytes;
}
async function signEcdsaDerHex(privInt, message) {
    const zHex = await sha256Hex(message);
    const z = BigInt('0x' + zHex);
    const kHex = await sha256Hex(privInt.toString(16).padStart(64, '0') + ':' + zHex);
    const k = (BigInt('0x' + kHex) % (SECP_N - 1n)) + 1n;
    const R = ptMul(k);
    const r = mod(R[0], SECP_N);
    let s = mod(modInv(k, SECP_N) * (z + r * privInt), SECP_N);
    if (s > SECP_N / 2n) s = SECP_N - s;
    const rDer = intToDerBytes(r);
    const sDer = intToDerBytes(s);
    const seqLen = 2 + rDer.length + 2 + sDer.length;
    const der = [0x30, seqLen, 0x02, rDer.length, ...rDer, 0x02, sDer.length, ...sDer];
    return der.map(b => b.toString(16).padStart(2, '0')).join('');
}

async function signRegFarmer(ev) {
    ev.preventDefault();
    const nik = document.getElementById('reg_nik').value.trim();
    const pin = document.getElementById('reg_pin').value.trim();
    const idLahan = document.getElementById('reg_lahan').value.trim().toUpperCase();
    const wilayah = document.getElementById('reg_wilayah').value.trim().toUpperCase();
    const kuota = parseInt(document.getElementById('reg_kuota').value || '100', 10);
    if (pin.length < 4) { alert('PIN minimal 4 karakter.'); return false; }

    const kp = await deriveClientFarmerKeypair(nik, pin);
    const ts = (Date.now() / 1000).toFixed(3);
    const regMsg = 'REG_PETANI:' + kp.pubHex + ':' + idLahan + ':' + wilayah + ':' + kuota + ':' + ts;
    const sigHex = await signEcdsaDerHex(kp.privInt, regMsg);

    document.getElementById('reg_pub_key').value = kp.pubHex;
    document.getElementById('reg_tx_timestamp').value = ts;
    document.getElementById('reg_signature').value = sigHex;
    document.getElementById('reg_pin').value = '';
    ev.target.submit();
    return true;
}

async function signKiosRedemption(ev) {
    ev.preventDefault();
    const nik = document.getElementById('kios_nik').value.trim();
    const pin = document.getElementById('kios_pin').value.trim();
    const kiosId = document.getElementById('kios_id').value.trim();
    const karungRaw = document.getElementById('kios_karung').value;
    const karungList = karungRaw.split(',').map(s => s.trim()).filter(Boolean);
    if (!karungList.length || pin.length < 4) {
        alert('Lengkapi PIN dan kode karung terlebih dahulu.');
        return false;
    }

    const kp = await deriveClientFarmerKeypair(nik, pin);
    const infoResp = await fetch('/api/farmer-nonce?pub_key=' + encodeURIComponent(kp.pubHex) + '&karung=' + encodeURIComponent(karungList.join(',')));
    const info = await infoResp.json();
    if (info.status !== 'OK') {
        alert(info.error || 'Gagal memeriksa nonce/karung.');
        return false;
    }

    const ts = (Date.now() / 1000).toFixed(3);
    const signStr = kp.pubHex + ':' + info.total_kg + ':' + kiosId + ':' + karungList.join(',') + ':' + info.nonce + ':' + ts;
    const sigHex = await signEcdsaDerHex(kp.privInt, signStr);

    document.getElementById('kios_pub_key').value = kp.pubHex;
    document.getElementById('kios_tx_timestamp').value = ts;
    document.getElementById('kios_farmer_signature').value = sigHex;
    document.getElementById('kios_pin').value = '';
    ev.target.submit();
    return true;
}

const MODEL_URL = 'https://cdn.jsdelivr.net/npm/@vladmandic/face-api/model/';
const activeStreams = {};
const detectTimers = {};
let faceModelsLoaded = false;

async function ensureFaceModels(badge) {
    if (faceModelsLoaded) return true;
    if (typeof faceapi === 'undefined') {
        alert('Library face-api.js belum siap. Periksa koneksi internet.');
        return false;
    }
    try {
        if (badge) { badge.textContent = 'Memuat Model AI...'; }
        await Promise.all([
            faceapi.nets.tinyFaceDetector.loadFromUri(MODEL_URL),
            faceapi.nets.ssdMobilenetv1.loadFromUri(MODEL_URL),
            faceapi.nets.faceLandmark68Net.loadFromUri(MODEL_URL),
            faceapi.nets.faceRecognitionNet.loadFromUri(MODEL_URL)
        ]);
        faceModelsLoaded = true;
        return true;
    } catch (err) {
        alert('Gagal memuat model AI wajah: ' + err.message);
        return false;
    }
}

async function startFaceCam(prefix) {
    const video = document.getElementById(prefix + '_video');
    const overlay = document.getElementById(prefix + '_overlay');
    const badge = document.getElementById(prefix + '_status');
    if (!(await ensureFaceModels(badge))) return;

    try {
        if (detectTimers[prefix]) clearInterval(detectTimers[prefix]);
        if (activeStreams[prefix]) activeStreams[prefix].getTracks().forEach(t => t.stop());
        const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user', width: 640, height: 480 }, audio: false });
        activeStreams[prefix] = stream;
        video.srcObject = stream;
        badge.textContent = 'Kamera Aktif — Pastikan Hanya 1 Wajah di Layar';
        badge.style.background = '#dbeafe';
        badge.style.color = '#1e40af';

        detectTimers[prefix] = setInterval(async () => {
            if (!video.videoWidth || video.paused) return;
            overlay.width = video.videoWidth;
            overlay.height = video.videoHeight;
            const ctx = overlay.getContext('2d');
            ctx.clearRect(0, 0, overlay.width, overlay.height);
            const dets = await faceapi.detectAllFaces(video, new faceapi.TinyFaceDetectorOptions({ inputSize: 320, scoreThreshold: 0.5 })).withFaceLandmarks();
            dets.forEach((det, idx) => {
                const box = det.detection.box;
                ctx.strokeStyle = dets.length === 1 ? '#22c55e' : '#ef4444';
                ctx.lineWidth = 3;
                ctx.strokeRect(box.x, box.y, box.width, box.height);
                if (idx === 0) faceapi.draw.drawFaceLandmarks(overlay, det);
            });
        }, 250);
    } catch (err) {
        alert('Gagal membuka webcam: ' + err.message);
    }
}

function calcNoseYawRatio(landmarks) {
    const pts = landmarks.positions;
    const leftCheek = pts[1].x;
    const rightCheek = pts[15].x;
    const noseTip = pts[30].x;
    const span = Math.max(1, rightCheek - leftCheek);
    return (noseTip - leftCheek) / span;
}

async function captureFaceWithLiveness(prefix, multiSample) {
    const video = document.getElementById(prefix + '_video');
    const badge = document.getElementById(prefix + '_status');
    if (!video.videoWidth) { alert('Klik "1. Buka Kamera" terlebih dahulu.'); return; }
    if (!(await ensureFaceModels(badge))) return;

    badge.textContent = 'Uji Liveness: Gerakkan Kepala...';
    const captured = [];
    const framesToCapture = multiSample ? 6 : 5;

    for (let i = 0; i < framesToCapture; i++) {
        const dets = await faceapi
            .detectAllFaces(video, new faceapi.SsdMobilenetv1Options({ minConfidence: 0.6 }))
            .withFaceLandmarks()
            .withFaceDescriptors();

        if (dets.length > 1) {
            document.getElementById(prefix + '_liveness_ok').value = '0';
            badge.textContent = 'Gagal: Terdeteksi Lebih dari 1 Wajah';
            badge.style.background = '#fee2e2';
            badge.style.color = '#991b1b';
            alert('Terdeteksi ' + dets.length + ' wajah di kamera. Pastikan hanya 1 orang berada di depan kamera saat memindai.');
            return;
        }
        if (dets.length === 1 && dets[0].descriptor) {
            const yaw = calcNoseYawRatio(dets[0].landmarks);
            captured.push({
                descriptor: dets[0].descriptor,
                yaw: yaw,
                frontalError: Math.abs(yaw - 0.5)
            });
        }
        await new Promise(r => setTimeout(r, 220));
    }

    if (captured.length < 2) {
        alert('Wajah tidak terdeteksi konsisten. Pastikan pencahayaan cukup.');
        return;
    }

    const yawRatios = captured.map(c => c.yaw);
    const yawDelta = Math.max(...yawRatios) - Math.min(...yawRatios);
    if (yawDelta < 0.035) {
        document.getElementById(prefix + '_liveness_ok').value = '0';
        badge.textContent = 'Liveness Gagal (Foto Statis Terdeteksi)';
        badge.style.background = '#fee2e2';
        badge.style.color = '#991b1b';
        alert('Uji Liveness gagal: Tidak terdeteksi gerakan kepala (delta: ' + yawDelta.toFixed(3) + '). Gerakkan wajah sedikit ke kiri/kanan saat memindai.');
        return;
    }

    captured.sort((a, b) => a.frontalError - b.frontalError);
    const bestFrames = captured.slice(0, Math.min(2, captured.length));

    const avg = new Float32Array(128);
    for (const item of bestFrames) {
        for (let j = 0; j < 128; j++) avg[j] += item.descriptor[j] / bestFrames.length;
    }

    const code = 'FACEEMB1:' + Array.from(avg).map(v => Number(v).toFixed(5)).join(',');
    document.getElementById(prefix + '_face_code').value = code;
    document.getElementById(prefix + '_liveness_ok').value = '1';
    badge.textContent = 'Liveness (Δ' + yawDelta.toFixed(3) + ') & Biometrik 128-D Terkunci';
    badge.style.background = '#dcfce7';
    badge.style.color = '#166534';
}
"""


# ========================= PAGE RENDER =========================
def render_page(session: dict | None, msg: str = "", msg_type: str = "success") -> str:
    chain_resp = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"})
    chain = chain_resp.get("chain", [])
    mempool_size = chain_resp.get("mempool_size", 0)
    connected_node_id = chain_resp.get("node_identity", NODE_ADDR)
    connected_node_pub = chain_resp.get("node_public_key", "-")
    is_node_validator = chain_resp.get("is_validator", False)
    active_val_id = chain_resp.get("active_validator_id")
    peers_count = chain_resp.get("peers_count", 0)
    slot_duration = chain_resp.get("slot_duration_sec", 12)
    onchain_state = chain_resp.get("current_state", {})
    contract_info = chain_resp.get("contract_info") or onchain_state.get("contract_info", {})
    contract_addr = contract_info.get("address", "-")

    current_period = onchain_state.get("current_period", 1)
    periode_label = onchain_state.get("periode_label", "2026-MT1")
    petani_registry = onchain_state.get("petani_registry", {})
    petani_onchain = onchain_state.get("petani", {})
    riwayat_kuota = onchain_state.get("riwayat_kuota", [])
    karung_onchain = onchain_state.get("karung_pupuk", {})
    validators_onchain = onchain_state.get("validators", {})
    kios_onchain = onchain_state.get("kios_terdaftar", {})
    proposals_onchain = onchain_state.get("proposal_validator", {})
    erdkk_root = onchain_state.get("erdkk_merkle_root", "-")

    can_kios = has_permission(session, ("DISTRIBUTOR",))
    can_dinas = has_permission(session, ("DINAS",))
    can_pupuk = has_permission(session, ("PT_PUPUK",))
    can_vote = has_permission(session, ("KEMENTAN", "PT_PUPUK", "DINAS"))

    db_mode_label = "Supabase Cloud" if DB.use_supabase else "SQLite Lokal"
    all_farmers = DB.list_semua_petani()
    pending_farmers = [f for f in all_farmers if f.get("status") == "PENDING"]
    active_or_revoked_farmers = [f for f in all_farmers if f.get("status") == "APPROVED"]

    offchain_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=False)
    merkle_out_of_sync = (offchain_root != "0" * 64) and (offchain_root != erdkk_root) and (erdkk_root != "-")

    active_vals_count = sum(1 for v in validators_onchain.values() if v.get("status") == "ACTIVE")
    quorum_needed = (active_vals_count // 2) + 1 if active_vals_count > 0 else 1
    pubkey_to_nama = {p["pub_key"]: p["nama"] for p in all_farmers}

    # ===== Auth bar =====
    if session:
        auth_bar_html = f"""
        <div class="auth-bar">
          <div class="auth-bar__info">
            <span>Masuk sebagai <span class="auth-bar__user">{esc(session['label'])}</span></span>
            <span class="badge badge--accent">{esc(session['role'])}</span>
            <span class="mono small muted">@{esc(session['username'])}</span>
          </div>
          <form method="POST" action="/logout" style="margin:0">
            <button type="submit" class="btn btn--secondary btn--sm">Logout</button>
          </form>
        </div>"""
    else:
        auth_bar_html = """
        <div class="auth-bar">
          <div class="auth-bar__info">
            <strong>Mode Publik</strong>
            <span>Pendaftaran mandiri terbuka; operasi Kios/Dinas/Pupuk memerlukan login.</span>
          </div>
          <form method="POST" action="/login" class="auth-bar__login">
            <input name="username" placeholder="username" required>
            <input type="password" name="password" placeholder="password" required>
            <button type="submit" class="btn btn--primary btn--sm">Masuk</button>
          </form>
        </div>"""

    # ===== Alert =====
    alert_html = ""
    if msg:
        variant = "success" if msg_type == "success" else "error"
        alert_html = f'<div class="alert alert--{variant}">{esc(msg)}</div>'

    # ===== Sync banner =====
    sync_banner_html = ""
    if merkle_out_of_sync:
        sync_btn = ""
        if can_dinas:
            sync_btn = '<form method="POST" action="/merkle/sync" style="margin:0"><button type="submit" class="btn btn--warning btn--sm">Sinkronkan Root</button></form>'
        sync_banner_html = f"""
        <div class="alert alert--warning">
          <span><strong>Batch Anchoring Siap.</strong> Ada perubahan APPROVED yang belum disinkronkan ke on-chain.</span>
          {sync_btn}
        </div>"""

    # ===== Pending panel =====
    pending_panel_html = ""
    if pending_farmers:
        bulk_batch_btn = ""
        if can_dinas and len(pending_farmers) > 1:
            bulk_batch_btn = f"""
            <form method="POST" action="/petani/approve_batch_all" style="margin:0">
              <button type="submit" class="btn btn--primary btn--sm">Setujui Semua ({len(pending_farmers)})</button>
            </form>"""

        rows_pending = ""
        for pf in pending_farmers:
            reg_oc = petani_registry.get(pf["pub_key"], {})
            blk_idx = reg_oc.get("block_index")
            blk_badge = f'<span class="badge badge--accent badge--mono">Blok #{blk_idx}</span>' if blk_idx is not None else '<span class="badge badge--warning">Mempool</span>'
            aksi_pending = '<span class="muted small">Login Dinas untuk menyetujui</span>'
            if can_dinas:
                aksi_pending = f"""
                <form method="POST" action="/petani/approve" class="inline" style="margin:0">
                  <input type="hidden" name="farmer_id" value="{esc(pf['id'])}">
                  <button type="submit" class="btn btn--success btn--sm">Setujui</button>
                </form>
                <form method="POST" action="/petani/revoke" class="inline" style="margin:0 0 0 6px">
                  <input type="hidden" name="farmer_id" value="{esc(pf['id'])}">
                  <button type="submit" class="btn btn--danger btn--sm">Tolak</button>
                </form>"""
            rows_pending += f"""
            <tr>
              <td><strong>{esc(pf['nama'])}</strong><br><span class="mono small muted">NIK: {esc(pf['nik_hash'][:14])}...</span></td>
              <td>{esc(pf['id_lahan'])} · {esc(pf['wilayah_kode'])}</td>
              <td class="mono small">{esc(pf['pub_key'][:22])}...</td>
              <td>{pf['kuota_awal_kg']} kg</td>
              <td>{blk_badge}</td>
              <td><span class="badge badge--warning">PENDING</span></td>
              <td>{aksi_pending}</td>
            </tr>"""

        pending_panel_html = f"""
        <div class="card card--accent">
          <div class="card__header">
            <div>
              <h3 class="card__title">Antrean Pendaftaran ({len(pending_farmers)})</h3>
              <div class="card__subtitle">Menunggu persetujuan Dinas Pertanian</div>
            </div>
            {bulk_batch_btn}
          </div>
          <div class="card__body" style="padding:0">
            <table class="table">
              <thead><tr><th>Nama</th><th>Lahan</th><th>Public Key</th><th>Kuota</th><th>Blok</th><th>Status</th><th>Tindakan</th></tr></thead>
              <tbody>{rows_pending}</tbody>
            </table>
          </div>
        </div>"""

    # ===== Farmers table =====
    rows_petani = ""
    for p in active_or_revoked_farmers:
        pub = p["pub_key"]
        oc = petani_onchain.get(f"{current_period}:{pub}", {})
        reg_oc = petani_registry.get(pub, {})
        sisa_kuota = oc.get("sisa_kuota_kg", p["kuota_awal_kg"])
        nonce = oc.get("nonce", 0)
        status_chain = oc.get("status", p["status"])
        blk_idx = oc.get("block_index") if oc.get("block_index") is not None else reg_oc.get("block_index")
        blk_badge = f'<span class="badge badge--accent badge--mono">Blok #{blk_idx}</span>' if blk_idx is not None else '<span class="badge badge--warning">Mempool</span>'
        status_variant = "success" if status_chain in ("ACTIVE", "APPROVED") else "danger"
        proof_len = len(p.get("merkle_proof") or [])

        aksi_td = "—"
        if can_dinas and p["status"] == "APPROVED":
            aksi_td = f"""
            <form method="POST" action="/petani/revoke" style="margin:0">
              <input type="hidden" name="farmer_id" value="{esc(p['id'])}">
              <button type="submit" class="btn btn--danger btn--sm">Nonaktifkan</button>
            </form>"""

        rows_petani += f"""
        <tr>
          <td class="mono small">
            NIK: {esc(p['nik_hash'][:14])}...<br>
            <span class="muted">KK: {esc(p['kk_hash'][:14])}...</span>
          </td>
          <td><strong>{esc(p['nama'])}</strong><br><span class="small muted">{esc(p['id_lahan'])} · {esc(p['wilayah_kode'])}</span></td>
          <td class="mono small">{esc(pub[:22])}...<br><span class="muted small">Nonce {nonce} · Proof {proof_len}</span></td>
          <td><strong>{sisa_kuota}</strong> / {p['kuota_awal_kg']} kg</td>
          <td>{blk_badge}</td>
          <td><span class="badge badge--{status_variant}">{esc(status_chain)}</span></td>
          <td>{aksi_td}</td>
        </tr>"""

    if not rows_petani:
        rows_petani = '<tr><td colspan="7" class="muted" style="text-align:center;padding:24px">Belum ada data petani terverifikasi.</td></tr>'

    farmers_card = f"""
    <div class="card">
      <div class="card__header">
        <div>
          <h3 class="card__title">Penerima Subsidi Terverifikasi</h3>
          <div class="card__subtitle">Periode {esc(periode_label)} · HMAC-SHA256 + Pepper</div>
        </div>
      </div>
      <div class="card__body" style="padding:0">
        <table class="table">
          <thead><tr><th>HMAC Identitas</th><th>Nama &amp; Lahan</th><th>Public Key</th><th>Kuota</th><th>Blok</th><th>Status</th><th>Aksi</th></tr></thead>
          <tbody>{rows_petani}</tbody>
        </table>
      </div>
    </div>"""

    # ===== Riwayat kuota =====
    rows_riwayat_kuota = ""
    for rq in reversed(riwayat_kuota):
        blk_r = f'<span class="badge badge--accent badge--mono">Blok #{rq["block_index"]}</span>' if rq.get("block_index") is not None else '<span class="badge badge--warning">Mempool</span>'
        wkt_r = datetime.fromtimestamp(rq["timestamp"]).strftime("%Y-%m-%d %H:%M:%S") if rq.get("timestamp") else "-"
        rows_riwayat_kuota += f"""
        <tr>
          <td>{blk_r}</td>
          <td><strong>{esc(rq.get('nama_petani', '-'))}</strong><br><span class="mono small muted">{esc(rq.get('pub_key', '')[:18])}...</span></td>
          <td><span style="color:var(--danger);font-weight:600">{rq.get('kuota_lama_kg', 0)} kg</span> → <span style="color:var(--success);font-weight:700">{rq.get('kuota_baru_kg', 0)} kg</span></td>
          <td class="small muted">{esc(wkt_r)}</td>
        </tr>"""

    riwayat_kuota_html = ""
    if rows_riwayat_kuota:
        riwayat_kuota_html = f"""
        <div class="card">
          <div class="card__header">
            <h3 class="card__title">Riwayat Perubahan Kuota</h3>
          </div>
          <div class="card__body" style="padding:0">
            <table class="table">
              <thead><tr><th>Blok</th><th>Petani</th><th>Perubahan</th><th>Waktu</th></tr></thead>
              <tbody>{rows_riwayat_kuota}</tbody>
            </table>
          </div>
        </div>"""

    # ===== Karung =====
    rows_karung = ""
    for kode, k in karung_onchain.items():
        st = k["status"]
        variant = "success" if st == "STOK_KIOS" else ("danger" if st == "TERPAKAI" else "warning")
        blk_k = f'<span class="badge badge--accent badge--mono">Blok #{k["block_index"]}</span>' if k.get("block_index") is not None else '<span class="badge badge--neutral">Genesis</span>'
        pub_pemilik = k.get("pemilik_pub_key")
        if pub_pemilik:
            nama_pemilik = pubkey_to_nama.get(pub_pemilik, "Petani Terdaftar")
            pemilik_html = f"<strong>{esc(nama_pemilik)}</strong><br><span class='mono small muted'>{esc(pub_pemilik[:18])}...</span>"
        else:
            pemilik_html = '<span class="muted">—</span>'
        rows_karung += f"""
        <tr>
          <td class="mono"><strong>{esc(kode)}</strong></td>
          <td>{esc(k['jenis'])} · {k['berat_kg']} kg</td>
          <td>{esc(k['kios_id'])}</td>
          <td>{blk_k}</td>
          <td><span class="badge badge--{variant}">{esc(st)}</span></td>
          <td>{pemilik_html}</td>
        </tr>"""

    if not rows_karung:
        rows_karung = '<tr><td colspan="6" class="muted" style="text-align:center;padding:24px">Belum ada karung tercatat.</td></tr>'

    karung_card = f"""
    <div class="card">
      <div class="card__header">
        <h3 class="card__title">Rantai Pasok Karung ({len(karung_onchain)})</h3>
      </div>
      <div class="card__body" style="padding:0">
        <table class="table">
          <thead><tr><th>Kode</th><th>Jenis</th><th>Kios</th><th>Blok</th><th>Status</th><th>Penerima</th></tr></thead>
          <tbody>{rows_karung}</tbody>
        </table>
      </div>
    </div>"""

    # ===== Kios panel =====
    kios_panel_html = ""
    if can_kios:
        kios_scanner = render_face_scanner_widget("kios", "Scan Wajah + Liveness", DB.challenges.issue_token(), multi_sample=False)
        kios_panel_html = f"""
        <div class="card">
          <div class="card__header">
            <div>
              <h3 class="card__title">Penebusan Pupuk</h3>
              <div class="card__subtitle">Non-custodial ECDSA · PIN tidak dikirim ke server</div>
            </div>
          </div>
          <div class="card__body">
            <form method="POST" action="/kios/tebus" onsubmit="return signKiosRedemption(event)">
              {kios_scanner}
              <div class="grid-2">
                <div class="field"><label>NIK Petani</label><input id="kios_nik" name="nik" required></div>
                <div class="field"><label>PIN Rahasia (lokal)</label><input id="kios_pin" type="password" required></div>
              </div>
              <div class="grid-2">
                <div class="field"><label>ID Kios</label><input id="kios_id" name="kios_id" value="KIOS_PALU_01" required></div>
                <div class="field"><label>Kode Karung</label><input id="kios_karung" name="kode_karung" value="KRG-2026-001" required></div>
              </div>
              <input type="hidden" id="kios_pub_key" name="pub_key">
              <input type="hidden" id="kios_tx_timestamp" name="tx_timestamp">
              <input type="hidden" id="kios_farmer_signature" name="farmer_signature">
              <button type="submit" class="btn btn--success btn--block">Tanda Tangani &amp; Tebus</button>
            </form>
          </div>
        </div>"""

    # ===== Registration =====
    reg_scanner = render_face_scanner_widget("reg", "Scan Wajah + Liveness", DB.challenges.issue_token(), multi_sample=True)
    public_daftar_html = f"""
    <div class="card">
      <div class="card__header">
        <div>
          <h3 class="card__title">Pendaftaran Petani Mandiri</h3>
          <div class="card__subtitle">Kunci privat diturunkan di browser dari NIK + PIN</div>
        </div>
      </div>
      <div class="card__body">
        <form method="POST" action="/petani/create" onsubmit="return signRegFarmer(event)">
          {reg_scanner}
          <div class="grid-2">
            <div class="field"><label>NIK</label><input id="reg_nik" name="nik" required></div>
            <div class="field"><label>PIN (tidak dikirim)</label><input id="reg_pin" type="password" required></div>
          </div>
          <div class="grid-2">
            <div class="field"><label>No. Kartu Keluarga</label><input name="no_kk" required></div>
            <div class="field"><label>Nama Lengkap</label><input name="nama" required></div>
          </div>
          <div class="grid-2">
            <div class="field"><label>ID Lahan</label><input id="reg_lahan" name="id_lahan" required></div>
            <div class="field"><label>Kode Wilayah</label><input id="reg_wilayah" name="wilayah_kode" value="PALU" required></div>
          </div>
          <div class="field"><label>Kuota Musim Tanam (kg)</label><input type="number" id="reg_kuota" name="kuota" value="100" required></div>
          <input type="hidden" id="reg_pub_key" name="pub_key">
          <input type="hidden" id="reg_tx_timestamp" name="tx_timestamp">
          <input type="hidden" id="reg_signature" name="reg_signature">
          <button type="submit" class="btn btn--primary btn--block">Tanda Tangani &amp; Kirim</button>
        </form>
      </div>
    </div>"""

    top_forms_html = f'<div class="grid-2">{kios_panel_html}{public_daftar_html}</div>' if kios_panel_html else public_daftar_html

    # ===== Dinas panel =====
    dinas_period_card = ""
    if can_dinas:
        next_period_num = current_period + 1
        dinas_period_card = f"""
        <div class="card">
          <div class="card__header">
            <h3 class="card__title">Otoritas Dinas Pertanian</h3>
          </div>
          <div class="card__body">
            <form method="POST" action="/merkle/sync">
              <button type="submit" class="btn btn--primary btn--block">Sinkronkan Merkle Root (Batch)</button>
            </form>
            <hr>
            <form method="POST" action="/set_period">
              <div class="grid-2">
                <div class="field"><label>Periode Baru</label><input type="number" name="new_period" value="{next_period_num}" required></div>
                <div class="field"><label>Label Musim</label><input type="text" name="periode_label" value="2026-MT{next_period_num}" required></div>
              </div>
              <div class="field"><label>Merkle Root (opsional)</label><input name="new_merkle_root" placeholder="Kosongkan untuk otomatis"></div>
              <button type="submit" class="btn btn--warning btn--block">Sahkan Periode Baru</button>
            </form>
            <hr>
            <form method="POST" action="/petani/update_kuota">
              <div class="grid-2">
                <div class="field"><label>NIK Petani</label><input name="nik" required></div>
                <div class="field"><label>Kuota Baru (kg)</label><input type="number" name="kuota_baru" value="150" required></div>
              </div>
              <button type="submit" class="btn btn--primary btn--block">Update Kuota</button>
            </form>
            <hr>
            <form method="POST" action="/kios/register">
              <div class="field"><label>ID Kios</label><input name="kios_id" required></div>
              <div class="grid-2">
                <div class="field"><label>Wilayah</label><input name="wilayah_kode" value="PALU" required></div>
                <div class="field"><label>Public Key (66 hex)</label><input name="kios_pub_key" required></div>
              </div>
              <button type="submit" class="btn btn--primary btn--block">Daftarkan Kios</button>
            </form>
            <hr>
            <form method="POST" action="/kios/revoke">
              <div class="field"><label>ID Kios</label><input name="kios_id" required></div>
              <button type="submit" class="btn btn--danger btn--block">Cabut Izin Kios</button>
            </form>
          </div>
        </div>"""

    # ===== Governance =====
    available_voters = list(VALIDATOR_KEYS.keys()) or ["VAL_KEMENTAN", "VAL_PT_PUPUK", "VAL_DINAS_PERTANIAN"]
    default_voter = available_voters[0]

    proposal_info = ""
    if proposals_onchain:
        prop_cards = []
        for prop_key, prop_val in proposals_onchain.items():
            parts = prop_key.split(":", 1)
            p_aksi = prop_val.get("aksi") or (parts[0] if len(parts) == 2 else "TAMBAH")
            p_target = prop_val.get("target_validator_id") or (parts[1] if len(parts) == 2 else prop_key)
            p_pub = prop_val.get("target_pub_key", "")
            voters = prop_val.get("voters", [])
            quick_btn = ""
            if can_vote and VALIDATOR_KEYS and default_voter not in voters:
                quick_btn = f"""
                <form method="POST" action="/validator/vote" style="margin:6px 0 0">
                  <input type="hidden" name="pengusul" value="{esc(default_voter)}">
                  <input type="hidden" name="aksi" value="{esc(p_aksi)}">
                  <input type="hidden" name="target_id" value="{esc(p_target)}">
                  <input type="hidden" name="target_pub" value="{esc(p_pub)}">
                  <button type="submit" class="btn btn--success btn--sm">Setujui sebagai {esc(default_voter)}</button>
                </form>"""
            prop_cards.append(f"""
            <div style="margin-bottom:8px">
              <div><strong>{esc(prop_key)}</strong> — Suara {len(voters)}/{quorum_needed} <span class="muted small">({esc(', '.join(voters))})</span></div>
              {quick_btn}
            </div>""")
        proposal_info = f'<div class="alert alert--warning" style="display:block"><strong>Proposal Pending:</strong>{"".join(prop_cards)}</div>'

    governance_cards = []
    if can_vote:
        voter_options = "".join([f'<option value="{esc(vid)}">{esc(vid)}</option>' for vid in available_voters])
        governance_cards.append(f"""
        <div class="card">
          <div class="card__header">
            <div>
              <h3 class="card__title">Tata Kelola Konsorsium PoA</h3>
              <div class="card__subtitle">Kuorum ≥ {quorum_needed} dari {active_vals_count} validator</div>
            </div>
          </div>
          <div class="card__body">
            {proposal_info}
            <form method="POST" action="/validator/vote">
              <div class="grid-2">
                <div class="field"><label>Validator Pemilih</label><select name="pengusul">{voter_options}</select></div>
                <div class="field"><label>Aksi</label><select name="aksi"><option value="TAMBAH">TAMBAH</option><option value="CABUT">CABUT</option></select></div>
              </div>
              <div class="grid-2">
                <div class="field"><label>Target ID</label><input name="target_id" required></div>
                <div class="field"><label>Public Key Target</label><input name="target_pub"></div>
              </div>
              <button type="submit" class="btn btn--primary btn--block">Kirim Suara On-Chain</button>
            </form>
          </div>
        </div>""")

    if can_pupuk:
        governance_cards.append("""
        <div class="card">
          <div class="card__header">
            <h3 class="card__title">Logistik Produsen Pupuk</h3>
          </div>
          <div class="card__body">
            <form method="POST" action="/karung/distribusi">
              <div class="field"><label>Kode Karung / Rentang</label><input name="kode_karung" placeholder="KRG-2026-005..KRG-2026-015" required></div>
              <div class="field"><label>Kios Tujuan</label><input name="kios_id" value="KIOS_PALU_01" required></div>
              <div class="grid-2">
                <div class="field"><label>Jenis</label><select name="jenis"><option value="UREA">UREA</option><option value="NPK">NPK</option><option value="ORGANIK">ORGANIK</option></select></div>
                <div class="field"><label>Berat / Karung (kg)</label><input type="number" name="berat_kg" value="50" required></div>
              </div>
              <button type="submit" class="btn btn--primary btn--block">Catat Pengiriman</button>
            </form>
          </div>
        </div>""")

    right_gov_html = "".join(governance_cards)
    if dinas_period_card and right_gov_html:
        pemerintah_governance_html = f'<div class="grid-2">{dinas_period_card}<div class="stack">{right_gov_html}</div></div>'
    elif dinas_period_card:
        pemerintah_governance_html = dinas_period_card
    elif len(governance_cards) == 2:
        pemerintah_governance_html = f'<div class="grid-2">{governance_cards[0]}{governance_cards[1]}</div>'
    else:
        pemerintah_governance_html = right_gov_html

    # ===== Chain ops =====
    chain_ops_card = """
    <div class="card">
      <div class="card__header">
        <div>
          <h3 class="card__title">Verifikasi &amp; Replay</h3>
          <div class="card__subtitle">Uji konsensus, integritas, dan pemulihan state</div>
        </div>
      </div>
      <div class="card__body">
        <form method="POST" action="/verify-chain">
          <button type="submit" class="btn btn--primary btn--block">Verifikasi Integritas Chain</button>
        </form>
        <form method="POST" action="/tamper-demo">
          <button type="submit" class="btn btn--danger btn--block">Simulasi Tampering</button>
        </form>
        <form method="POST" action="/replay-chain">
          <button type="submit" class="btn btn--success btn--block">Replay Chain &amp; Pulihkan DB</button>
        </form>
      </div>
    </div>"""

    # ===== Blocks =====
    blocks_html = ""
    for b in reversed(chain):
        waktu = "Genesis Block" if b["timestamp"] == 0 else datetime.fromtimestamp(b["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
        tx_summary = json.dumps(b["transactions_data"], indent=2)
        sig_val = b.get("signature_validator") or b.get("signature") or "-"
        blk_hash = b.get("hash", "-")

        tx_badges_html = ""
        if b["index"] == 0:
            tx_badges_html = f'<div class="block__tx"><strong>Genesis</strong> · deploy contract <code>{esc(contract_addr)}</code></div>'
        else:
            for tx in b["transactions_data"]:
                pelaku, rincian = deskripsi_transaksi(tx)
                tx_badges_html += f"""
                <div class="block__tx">
                  <span class="badge badge--accent">{esc(pelaku)}</span>
                  <span>{esc(rincian)}</span>
                </div>"""

        blocks_html += f"""
        <div class="block">
          <div class="block__head">
            <div>
              <strong>Blok #{b['index']}</strong>
              <span class="muted small">· {esc(b['validator_id'])}</span>
            </div>
            <span class="mono small muted">{esc(waktu)}</span>
          </div>
          <div class="block__meta">
            hash <code>{esc(blk_hash[:28])}...</code> · prev <code>{esc(b['previous_hash'][:28])}...</code><br>
            merkle <code>{esc(b['merkle_root'][:28])}...</code> · state <code>{esc(b['state_root'][:28])}...</code><br>
            sig <code>{esc(sig_val[:16])}...</code>
          </div>
          {tx_badges_html}
          <details>
            <summary>Raw JSON · {len(b['transactions_data'])} transaksi</summary>
            <pre>{esc(tx_summary)}</pre>
          </details>
        </div>"""

    blocks_card = f"""
    <div class="card">
      <div class="card__header">
        <div>
          <h3 class="card__title">Block Explorer</h3>
          <div class="card__subtitle">SQLite WAL Ledger · {len(chain)} blok</div>
        </div>
      </div>
      <div class="card__body">
        {blocks_html}
      </div>
    </div>"""

    # ===== Badges strip =====
    val_badges = " ".join([
        f'<span class="badge {"badge--success" if v["status"]=="ACTIVE" else "badge--neutral"}">{esc(k)} · {esc(v["status"])}</span>'
        for k, v in validators_onchain.items()
    ]) or '<span class="muted small">—</span>'

    kios_badges = " ".join([
        f'<span class="badge {"badge--accent" if v["status"]=="ACTIVE" else "badge--danger"}">{esc(k)} · {esc(v["status"])}</span>'
        for k, v in kios_onchain.items()
    ]) or '<span class="muted small">—</span>'

    node_role_badge = f'VALIDATOR ({esc(active_val_id)})' if is_node_validator else 'OBSERVER'

    # ===== Compose =====
    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>e-RDKK Portal</title>
  <script defer src="https://cdn.jsdelivr.net/npm/@vladmandic/face-api/dist/face-api.js"></script>
  <style>{_UI_CSS}</style>
</head>
<body>
<header class="app-header">
  <div class="app-header__inner">
    <div class="app-header__brand">
      <div class="app-header__logo">eR</div>
      <div>
        <div class="app-header__title">e-RDKK Portal</div>
        <div class="small muted" style="font-size:11px">Flask · PoA · ECDSA · Liveness</div>
      </div>
    </div>
    <div class="app-header__meta">
      Node <strong>{esc(connected_node_id)}</strong> · Blok <strong>{len(chain)}</strong>
      · Mempool <strong>{mempool_size}</strong> · Peers <strong>{peers_count}</strong>
      · Slot <strong>{slot_duration}s</strong><br>
      <code>{esc(contract_addr[:14])}...</code> · root <code>{esc(erdkk_root[:14])}...</code>
    </div>
  </div>
</header>
<div class="container">
  <div class="meta-strip">
    <div class="meta-strip__item">Periode <strong>{esc(periode_label)}</strong> <span class="muted">#{current_period}</span></div>
    <div class="meta-strip__item">Portal <strong>{esc(WEB_ROLE)}</strong></div>
    <div class="meta-strip__item">Node <strong>{node_role_badge}</strong></div>
    <div class="meta-strip__item">DB <strong>{esc(db_mode_label)}</strong></div>
    <div class="meta-strip__item" style="margin-left:auto">Validator: {val_badges}</div>
    <div class="meta-strip__item">Kios: {kios_badges}</div>
  </div>

  {auth_bar_html}
  {alert_html}
  {sync_banner_html}
  {pending_panel_html}
  {top_forms_html}
  {farmers_card}
  {riwayat_kuota_html}
  {pemerintah_governance_html}
  <div class="grid-2">{karung_card}{chain_ops_card}</div>
  {blocks_card}

</div>

<script>{_UI_JS}</script>
</body>
</html>"""


# ========================= ROUTES =========================
@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.get("/")
def index():
    msg = request.args.get("msg", "")
    msg_type = request.args.get("type", "success")
    return render_page(current_session(), msg=msg, msg_type=msg_type)


@app.get("/api/farmer-nonce")
def api_farmer_nonce():
    pub_key = request.args.get("pub_key", "").strip()
    karung_raw = request.args.get("karung", "")
    karung_list = expand_kode_karung(karung_raw)

    oc = send_tcp_request(NODE_ADDR, {"action": "CEK_KUOTA", "pub_key": pub_key})
    total_kg = 0
    for kode in karung_list:
        krg = send_tcp_request(NODE_ADDR, {"action": "CEK_KARUNG", "kode_karung": kode})
        if krg.get("status") != "OK":
            return jsonify({"status": "ERROR", "error": krg.get("error", "Karung tidak valid")}), 400
        total_kg += int(krg["berat_kg"])
    return jsonify({"status": "OK", "nonce": oc.get("nonce", 0), "total_kg": total_kg})


@app.get("/api/contract/read")
def api_contract_read():
    fn = request.args.get("fn", "read_contract_info").strip()
    payload = {"action": "CONTRACT_READ", "function": fn}
    if request.args.get("pub_key"):
        payload["pub_key"] = request.args.get("pub_key", "").strip()
    if request.args.get("kode_karung"):
        payload["kode_karung"] = request.args.get("kode_karung", "").strip()
    res = send_tcp_request(NODE_ADDR, payload)
    return jsonify(res), (200 if res.get("status") == "OK" else 400)


@app.post("/login")
def login():
    form = get_form_data()
    uname = form.get("username", "").strip()
    pwd = form.get("password", "").strip()
    acct = PORTAL_ACCOUNTS.get(uname)
    if not acct or not acct["password"] or not hmac.compare_digest(acct["password"], pwd):
        return redirect_with_msg("Login gagal: Username/password salah atau akun belum dikonfigurasi di .env.", "error")
    if WEB_ROLE != "ALL" and acct["role"] not in ("ALL", WEB_ROLE):
        return redirect_with_msg(f"Akun {uname} tidak memiliki izin akses pada portal {WEB_ROLE}.", "error")
    token = build_session_token(uname, acct["role"])
    return redirect_with_msg(f"Selamat datang, {acct['label']}!", "success", set_token=token)


@app.post("/logout")
def logout():
    return redirect_with_msg("Sesi instansi berhasil ditutup.", "success", clear_cookie=True)


@app.route("/petani/create", methods=["POST"])
@app.route("/api/farmers/register", methods=["POST"])
def create_petani():
    form = get_form_data()
    is_api = request.path == "/api/farmers/register"
    try:
        nama_petani = form["nama"].strip()
        liveness_ok = str(form.get("liveness_ok", "1")) == "1"
        ok, rec_or_err = DB.validasi_calon_petani(
            nik=form["nik"].strip(),
            no_kk=form["no_kk"].strip(),
            nama=nama_petani,
            id_lahan=form["id_lahan"].strip(),
            wilayah_kode=form.get("wilayah_kode", "PALU").strip(),
            face_code=form["face_code"].strip(),
            pub_key=form.get("pub_key", "").strip(),
            pin=form.get("pin", "").strip(),
            challenge_token=form.get("challenge_token", "").strip(),
            liveness_ok=liveness_ok,
            kuota_awal_kg=int(form.get("kuota", "100")),
            status_awal="PENDING",
        )
        if not ok:
            return (jsonify({"status": "ERROR", "error": rec_or_err}), 400) if is_api else redirect_with_msg(rec_or_err, "error")

        rec = rec_or_err
        tx_ts = float(form.get("tx_timestamp") or time.time())
        reg_sig = form.get("reg_signature", "").strip()

        if not reg_sig and form.get("pin", "").strip():
            from core.crypto_utils import derive_farmer_keypair
            priv_tmp, _ = derive_farmer_keypair(form["nik"].strip(), form["pin"].strip())
            reg_msg = f"REG_PETANI:{rec['pub_key']}:{rec['id_lahan']}:{rec['wilayah_kode']}:{rec['kuota_awal_kg']}:{tx_ts}"
            reg_sig = sign_data_ecc(priv_tmp, reg_msg)
            del priv_tmp

        tx = {
            "tipe": "REGISTER_PETANI",
            "aktor": f"Pendaftaran: {rec['nama']}",
            "nik_hash": rec["nik_hash"],
            "kk_hash": rec["kk_hash"],
            "nama": rec["nama"],
            "id_lahan": rec["id_lahan"],
            "wilayah_kode": rec["wilayah_kode"],
            "pub_key": rec["pub_key"],
            "face_code": rec["face_code"],
            "kuota_awal_kg": rec["kuota_awal_kg"],
            "created_at": rec["created_at"],
            "timestamp": tx_ts,
            "signature": reg_sig,
        }
        node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
        if node_res.get("status") != "OK":
            err = node_res.get("error", "Pendaftaran ditolak oleh node blockchain.")
            return (jsonify({"status": "ERROR", "error": err}), 400) if is_api else redirect_with_msg(err, "error")

        DB.simpan_record_petani(rec)
        msg_ok = f"Pendaftaran {nama_petani} tercatat di Blockchain (REGISTER_PETANI) & DB Off-Chain sebagai PENDING."
        return (jsonify({"status": "OK", "message": msg_ok}), 201) if is_api else redirect_with_msg(msg_ok)
    except Exception as e:
        return (jsonify({"status": "ERROR", "error": str(e)}), 400) if is_api else redirect_with_msg(f"Terjadi kesalahan: {e}", "error")


@app.post("/petani/approve")
def approve_petani():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    form = get_form_data()
    farmer_id = form["farmer_id"].strip()

    ok_prev, prev_info = DB.preview_merkle_setelah_perubahan(farmer_id, by_id=True, new_status="APPROVED")
    if not ok_prev:
        return redirect_with_msg(prev_info, "error")

    target = prev_info["target"]
    new_root = prev_info["new_root"]
    dinas_hex = get_dinas_priv_hex()
    if not dinas_hex:
        return redirect_with_msg("Private key Dinas Pertanian tidak tersedia.", "error")

    ts = time.time()
    dinas_priv = load_private_key_from_hex(dinas_hex)
    sig = sign_data_ecc(dinas_priv, f"APPROVE_PETANI:{target['pub_key']}:{new_root}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "APPROVE_PETANI",
        "aktor": f"Dinas Pertanian (Approve: {target['nama']})",
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "nama_petani": target["nama"],
        "pub_key": target["pub_key"],
        "new_merkle_root": new_root,
        "total_kuota_terdaftar_kg": prev_info["total_kuota_kg"],
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(f"Gagal approve on-chain (DB tidak diubah): {node_res.get('error')}", "error")

    DB.setujui_petani(farmer_id)
    return redirect_with_msg(f"Petani {target['nama']} disetujui (APPROVED) di Blockchain & DB Off-Chain (Root: {new_root[:16]}...)!")


@app.post("/petani/approve_batch_all")
def approve_batch_all():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    pending_list = DB.list_semua_petani(status="PENDING")
    if not pending_list:
        return redirect_with_msg("Tidak ada antrean petani berstatus PENDING.", "error")

    semua = DB.list_semua_petani()
    pending_ids = {str(p["id"]) for p in pending_list}
    approved_pubs = []
    for f in semua:
        if str(f["id"]) in pending_ids:
            f["status"] = "APPROVED"
            approved_pubs.append(f["pub_key"])
    approved_all = [f for f in semua if f["status"] == "APPROVED"]
    new_root, _ = DB._hitung_merkle_dari_daftar(approved_all)

    synced, info = kirim_merkle_root_onchain(
        new_root, f"Dinas Pertanian (Batch Approval {len(pending_list)} Petani)", approved_pubs=approved_pubs
    )
    if not synced:
        return redirect_with_msg(f"Gagal batch approval ke node (DB tidak diubah): {info}", "error")

    for pf in pending_list:
        DB._update_row_by_id(pf["id"], {"status": "APPROVED"})
    DB.bangun_merkle_tree(simpan_proof_ke_db=True)
    return redirect_with_msg(f"{len(pending_list)} petani disetujui sekaligus & Merkle Root ({new_root[:16]}...) dikunci on-chain!")


@app.post("/merkle/sync")
def merkle_sync():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    approved_pubs = [f["pub_key"] for f in DB.list_semua_petani(status="APPROVED")]
    new_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=True)
    synced, info = kirim_merkle_root_onchain(new_root, "Dinas Pertanian (Batch Anchoring Merkle Root)", approved_pubs=approved_pubs)
    if not synced:
        return redirect_with_msg(info, "error")
    return redirect_with_msg(f"Batch Merkle Root ({new_root[:20]}...) dikirim ke Mempool dalam 1 transaksi!")


@app.post("/kios/tebus")
def kios_tebus():
    session = current_session()
    if not has_permission(session, ("DISTRIBUTOR",)):
        return redirect_with_msg("Akses ditolak: Login sebagai Operator Kios terlebih dahulu.", "error")

    form = get_form_data()
    nik = form["nik"].strip()
    face_code = form["face_code"].strip()
    kios_id = form["kios_id"].strip()
    karung_list = expand_kode_karung(form["kode_karung"])
    client_pub_key = form.get("pub_key", "").strip()
    client_ts = float(form.get("tx_timestamp", "0"))
    sig_petani = form.get("farmer_signature", "").strip()
    liveness_ok = str(form.get("liveness_ok", "0")) == "1"

    if not client_pub_key or not sig_petani or client_ts <= 0:
        return redirect_with_msg("Tanda tangan ECDSA sisi klien tidak lengkap.", "error")

    chain_info = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"})
    onchain_root = chain_info.get("current_state", {}).get("erdkk_merkle_root", "")

    ok, tiket = DB.terbitkan_tiket_oracle_biometrik(
        nik=nik,
        live_face_code=face_code,
        kios_id=kios_id,
        kios_priv_hex=KIOS_PRIV_HEX,
        onchain_merkle_root=onchain_root,
        challenge_token=form.get("challenge_token", "").strip(),
        liveness_ok=liveness_ok,
        client_timestamp=client_ts,
    )
    if not ok:
        return redirect_with_msg(tiket, "error")

    petani = tiket["petani"]
    if petani["pub_key"] != client_pub_key:
        return redirect_with_msg("PIN salah: Public Key klien tidak cocok dengan pemilik NIK.", "error")

    info_oc = send_tcp_request(NODE_ADDR, {"action": "CEK_KUOTA", "pub_key": client_pub_key})
    nonce = info_oc.get("nonce", 0)

    total_kg = 0
    for kode in karung_list:
        krg = send_tcp_request(NODE_ADDR, {"action": "CEK_KARUNG", "kode_karung": kode})
        if krg.get("status") != "OK":
            return redirect_with_msg(krg.get("error", "Karung tidak valid"), "error")
        total_kg += krg["berat_kg"]

    tx = {
        "tipe": "TEBUS_PUPUK",
        "aktor": f"Petani: {petani['nama']}",
        "nama_petani": petani["nama"],
        "public_key_petani_hex": client_pub_key,
        "id_lahan": petani["id_lahan"],
        "wilayah_kode": petani["wilayah_kode"],
        "kuota_awal_kg": petani["kuota_awal_kg"],
        "merkle_proof": tiket["merkle_proof"],
        "jumlah_kg": total_kg,
        "kios_id": kios_id,
        "kode_karung_list": karung_list,
        "nonce": nonce,
        "timestamp": client_ts,
        "oracle_expires_at": tiket["oracle_expires_at"],
        "oracle_signature": tiket["oracle_signature"],
        "signature": sig_petani,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(node_res.get("error", "Transaksi ditolak"), "error")
    return redirect_with_msg(
        f"Liveness & Wajah terverifikasi ({tiket['similarity_pct']}% match, jarak vektor: {tiket.get('distance', 0):.3f})! "
        f"Penebusan {total_kg} kg oleh {petani['nama']} dikirim ke P2P!"
    )


@app.post("/kios/register")
def kios_register():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Hanya Dinas Pertanian yang dapat mendaftarkan kios.", "error")
    form = get_form_data()
    dinas_hex = get_dinas_priv_hex()
    kios_id = form["kios_id"].strip()
    kios_pub = form["kios_pub_key"].strip()
    wilayah = form.get("wilayah_kode", "PALU").strip().upper()
    ts = time.time()
    dinas_priv = load_private_key_from_hex(dinas_hex)
    sig = sign_data_ecc(dinas_priv, f"REG_KIOS:{kios_id}:{kios_pub}:{wilayah}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "REGISTER_KIOS",
        "aktor": f"Dinas Pertanian (Registrasi {kios_id})",
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "kios_id": kios_id,
        "kios_pub_key": kios_pub,
        "wilayah_kode": wilayah,
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(node_res.get("error", "Gagal mendaftarkan kios"), "error")
    return redirect_with_msg(f"Kios {kios_id} berhasil didaftarkan on-chain!")


@app.post("/kios/revoke")
def kios_revoke():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Hanya Dinas Pertanian yang dapat mencabut izin kios.", "error")
    form = get_form_data()
    dinas_hex = get_dinas_priv_hex()
    kios_id = form["kios_id"].strip()
    ts = time.time()
    dinas_priv = load_private_key_from_hex(dinas_hex)
    sig = sign_data_ecc(dinas_priv, f"REVOKE_KIOS:{kios_id}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "REVOKE_KIOS",
        "aktor": f"Dinas Pertanian (Revoke {kios_id})",
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "kios_id": kios_id,
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(node_res.get("error", "Gagal mencabut izin kios"), "error")
    return redirect_with_msg(f"Izin kios {kios_id} berhasil dicabut on-chain!")


@app.post("/set_period")
def set_period():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    form = get_form_data()
    dinas_hex = get_dinas_priv_hex()
    new_period = int(form.get("new_period", "2"))
    periode_label = form.get("periode_label", f"2026-MT{new_period}").strip()
    new_root = form.get("new_merkle_root", "").strip()
    if not new_root:
        new_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=True)

    ts = time.time()
    dinas_priv = load_private_key_from_hex(dinas_hex)
    sig = sign_data_ecc(dinas_priv, f"PERIOD:{new_period}:{new_root}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "SET_NEW_QUOTA_PERIOD",
        "aktor": f"Dinas Pertanian (Periode {periode_label})",
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "new_period": new_period,
        "periode_label": periode_label,
        "new_merkle_root": new_root,
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(node_res.get("error", "Gagal mengesahkan periode baru."), "error")
    return redirect_with_msg(f"Periode baru #{new_period} ({periode_label}) dikirim ke Mempool!")


@app.post("/petani/update_kuota")
def update_kuota_petani():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    form = get_form_data()
    dinas_hex = get_dinas_priv_hex()
    nik = form["nik"].strip()
    kuota_baru = int(form["kuota_baru"])

    ok_prev, prev_info = DB.preview_merkle_setelah_perubahan(nik, by_id=False, new_kuota_kg=kuota_baru)
    if not ok_prev:
        return redirect_with_msg(prev_info, "error")

    target = prev_info["target"]
    kuota_lama = prev_info["kuota_lama_kg"]
    new_root = prev_info["new_root"]

    ts = time.time()
    dinas_priv = load_private_key_from_hex(dinas_hex)
    sig = sign_data_ecc(dinas_priv, f"KUOTA:{target['pub_key']}:{kuota_baru}:{new_root}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "UPDATE_KUOTA_PETANI",
        "aktor": f"Dinas Pertanian (Target: {target['nama']})",
        "nama_petani": target["nama"],
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "pub_key": target["pub_key"],
        "kuota_lama_kg": kuota_lama,
        "kuota_baru_kg": kuota_baru,
        "new_merkle_root": new_root,
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(f"Gagal update kuota di node (DB off-chain tidak diubah): {node_res.get('error')}", "error")

    DB.update_kuota_offchain(nik, kuota_baru)
    return redirect_with_msg(f"Kuota {target['nama']} diperbarui ({kuota_lama} kg -> {kuota_baru} kg) di Chain & DB!")


@app.post("/petani/revoke")
def revoke_petani():
    session = current_session()
    if not has_permission(session, ("DINAS",)):
        return redirect_with_msg("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    form = get_form_data()
    dinas_hex = get_dinas_priv_hex()
    by_id = "farmer_id" in form
    ident = form["farmer_id"].strip() if by_id else form["nik"].strip()

    ok_prev, prev_info = DB.preview_merkle_setelah_perubahan(ident, by_id=by_id, new_status="REVOKED")
    if not ok_prev:
        return redirect_with_msg(prev_info, "error")

    p = prev_info["target"]
    new_root = prev_info["new_root"]
    ts = time.time()
    dinas_priv = load_private_key_from_hex(dinas_hex)
    sig = sign_data_ecc(dinas_priv, f"REVOKE_FARMER:{p['pub_key']}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "NONAKTIFKAN_PETANI",
        "aktor": f"Dinas Pertanian (Revoke: {p['nama']})",
        "nama_petani": p["nama"],
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "pub_key": p["pub_key"],
        "id_lahan": p["id_lahan"],
        "wilayah_kode": p["wilayah_kode"],
        "new_merkle_root": new_root,
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(f"Gagal menonaktifkan petani di node (DB tidak diubah): {node_res.get('error')}", "error")

    DB.nonaktifkan_petani(ident, by_id=by_id)
    return redirect_with_msg(f"Akun {p['nama']} berhasil dinonaktifkan (REVOKED) di Chain & DB!")


@app.post("/validator/vote")
def validator_vote():
    session = current_session()
    if not has_permission(session, ("KEMENTAN", "PT_PUPUK", "DINAS")):
        return redirect_with_msg("Akses ditolak: Login sebagai Validator Konsorsium terlebih dahulu.", "error")
    form = get_form_data()
    pengusul = form["pengusul"].strip()
    aksi = form["aksi"].strip()
    target_id = form["target_id"].strip()
    target_pub = form.get("target_pub", "").strip()
    priv_hex = VALIDATOR_KEYS.get(pengusul, "")
    if not priv_hex:
        return redirect_with_msg(f"Private key {pengusul} tidak tersedia di node ini.", "error")

    ts = time.time()
    val_priv = load_private_key_from_hex(priv_hex)
    sig = sign_data_ecc(val_priv, f"VOTE:{pengusul}:{aksi}:{target_id}:{target_pub}:{ts}")
    del val_priv

    tx = {
        "tipe": "VOTE_VALIDATOR",
        "aktor": f"Konsorsium: {pengusul}",
        "validator_pengusul": pengusul,
        "aksi": aksi,
        "target_validator_id": target_id,
        "target_pub_key": target_pub,
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(node_res.get("error", "Gagal mengirim suara voting"), "error")
    return redirect_with_msg(f"Suara {aksi} untuk {target_id} dari {pengusul} tercatat!")


@app.post("/karung/distribusi")
def distribusi_karung():
    session = current_session()
    if not has_permission(session, ("PT_PUPUK",)):
        return redirect_with_msg("Akses ditolak: Login sebagai PT Pupuk Indonesia terlebih dahulu.", "error")
    form = get_form_data()
    pupuk_hex = get_pupuk_priv_hex()
    daftar_kode = expand_kode_karung(form["kode_karung"])
    berat = int(form.get("berat_kg", "50"))
    jenis = form.get("jenis", "UREA").strip().upper()
    kios = form["kios_id"].strip()

    pupuk_priv = load_private_key_from_hex(pupuk_hex)
    terkirim = 0
    gagal_msg = ""
    for kode in daftar_kode:
        ts = time.time()
        sig = sign_data_ecc(pupuk_priv, f"KARUNG:{kode}:{berat}:{kios}:{ts}")
        tx = {
            "tipe": "DISTRIBUSI_KARUNG",
            "aktor": "Produsen: PT Pupuk Indonesia",
            "validator_produsen": "VAL_PT_PUPUK",
            "kode_karung": kode,
            "jenis": jenis,
            "berat_kg": berat,
            "kios_id": kios,
            "timestamp": ts,
            "signature": sig,
        }
        node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
        if node_res.get("status") == "OK":
            terkirim += 1
        else:
            gagal_msg = node_res.get("error", "Gagal distribusi")
    del pupuk_priv

    if terkirim == 0:
        return redirect_with_msg(f"Gagal distribusi karung: {gagal_msg}", "error")
    return redirect_with_msg(f"{terkirim}/{len(daftar_kode)} karung tercatat dikirim ke {kios}!")


@app.post("/verify-chain")
def verify_chain():
    res = send_tcp_request(NODE_ADDR, {"action": "VERIFY_CHAIN"})
    is_ok = bool(res.get("valid", False))
    bad_idx = res.get("corrupted_index")
    pesan = res.get("pesan", "Verifikasi rantai selesai.")
    if not is_ok and bad_idx is not None:
        pesan = f"[Terdeteksi pada Indeks Blok #{bad_idx}] {pesan}"
    return redirect_with_msg(pesan, "success" if is_ok else "error")


@app.post("/tamper-demo")
def tamper_demo():
    res = send_tcp_request(NODE_ADDR, {"action": "TAMPER_TEST", "target_index": 1})
    return redirect_with_msg(res.get("pesan", "Uji tampering selesai."), "error")

@app.post("/replay-chain")
def replay_chain():
    res = send_tcp_request(NODE_ADDR, {"action": "REPLAY_STATE"})
    if res.get("status") != "OK":
        return redirect_with_msg(res.get("pesan", "Replay rantai gagal."), "error")
    rebuilt_state = res.get("current_state", {})
    jumlah_petani = DB.rebuild_dari_onchain_state(rebuilt_state)
    return redirect_with_msg(
        f"{res.get('pesan')} Database petani off-chain ({jumlah_petani} data petani) ikut dipulihkan sepenuhnya!"
    )

if __name__ == "__main__":
    port = int(os.environ.get("WEB_PORT", "8000"))
    print(f"Flask Web Portal & Blockchain Explorer aktif di http://0.0.0.0:{port} (Node: {NODE_ADDR} | Role: {WEB_ROLE})")
    app.run(host="0.0.0.0", port=port, threaded=True)