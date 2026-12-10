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
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core.crypto_utils import load_private_key_from_hex, sign_data_ecc
from core.network import send_tcp_request
from offchain_db import OffChainDatabase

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

SESSION_SECRET = os.environ.get("SESSION_SECRET", "ERDKK_PORTAL_SESSION_SECRET_2026").encode("utf-8")
SESSION_TTL_SEC = 8 * 3600

PORTAL_ACCOUNTS = {
    "admin": {"password": os.environ.get("ADMIN_PASS", "admin123"), "role": "ALL", "label": "Administrator Konsorsium"},
    "dinas": {"password": os.environ.get("DINAS_PASS", "dinas123"), "role": "DINAS", "label": "Operator Dinas Pertanian"},
    "kementan": {"password": os.environ.get("KEMENTAN_PASS", "kementan123"), "role": "KEMENTAN", "label": "Validator Kementerian Pertanian"},
    "pupuk": {"password": os.environ.get("PUPUK_PASS", "pupuk123"), "role": "PT_PUPUK", "label": "Produsen PT Pupuk Indonesia"},
    "kios01": {"password": os.environ.get("KIOS_PASS", "kios123"), "role": "DISTRIBUTOR", "label": "Operator Kios Penyalur"},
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


def create_session_cookie(username: str, role: str) -> str:
    exp = int(time.time() + SESSION_TTL_SEC)
    payload = f"{username}:{role}:{exp}"
    sig = hmac.new(SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    token = f"{payload}:{sig}"
    return f"erdkk_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SEC}"


def verify_session_cookie(cookie_header: str) -> dict | None:
    if not cookie_header:
        return None
    cookie = SimpleCookie()
    cookie.load(cookie_header)
    if "erdkk_session" not in cookie:
        return None
    raw = cookie["erdkk_session"].value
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
        return aktor or "Validator: Dinas Pertanian", f"Ubah kuota {tx.get('nama_petani', tx.get('pub_key', '')[:14])} menjadi {tx.get('kuota_baru_kg')} kg"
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


def render_face_scanner_widget(prefix: str, label_btn: str, challenge_token: str, multi_sample: bool = False) -> str:
    sample_flag = "true" if multi_sample else "false"
    return f"""
    <div style="border:1px solid #cbd5e1; background:#f8fafc; border-radius:8px; padding:12px; margin-bottom:12px">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px">
            <strong style="font-size:13px; color:#0f172a">AI Face Biometrics + Active Liveness Check</strong>
            <span id="{prefix}_status" style="font-size:11px; font-weight:700; color:#b45309; background:#fef3c7; padding:2px 8px; border-radius:10px">Belum Dipindai</span>
        </div>
        <div style="font-size:11px; color:#475569; margin-bottom:8px">
            Instruksi Liveness: Pastikan <strong>hanya 1 wajah</strong> di depan kamera, lalu saat menekan Scan <strong>gerakkan kepala sedikit ke kiri/kanan</strong>.
        </div>
        <div style="position:relative; width:100%; max-width:340px; margin:0 auto 8px auto; background:#0f172a; border-radius:8px; overflow:hidden; aspect-ratio:4/3">
            <video id="{prefix}_video" autoplay playsinline muted style="width:100%; height:100%; object-fit:cover; transform:scaleX(-1)"></video>
            <canvas id="{prefix}_overlay" style="position:absolute; inset:0; width:100%; height:100%; transform:scaleX(-1); pointer-events:none"></canvas>
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:8px">
            <button type="button" onclick="startFaceCam('{prefix}')" style="flex:1; background:#334155; color:white; border:none; padding:7px 10px; border-radius:6px; font-size:12px; font-weight:600; cursor:pointer">1. Buka Kamera</button>
            <button type="button" onclick="captureFaceWithLiveness('{prefix}', {sample_flag})" style="flex:1; background:#0284c7; color:white; border:none; padding:7px 10px; border-radius:6px; font-size:12px; font-weight:600; cursor:pointer">2. {esc(label_btn)}</button>
        </div>
        <input type="hidden" name="challenge_token" value="{esc(challenge_token)}">
        <input type="hidden" id="{prefix}_liveness_ok" name="liveness_ok" value="0">
        <input type="text" id="{prefix}_face_code" name="face_code" placeholder="Otomatis terisi FACEEMB1:... setelah liveness &amp; wajah lolos" required readonly style="background:#e2e8f0; font-family:monospace; font-size:11px; margin-bottom:0">
    </div>
    """


def render_page(session: dict | None, msg: str = "", msg_type: str = "success") -> str:
    chain_resp = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"})
    chain = chain_resp.get("chain", [])
    mempool_size = chain_resp.get("mempool_size", 0)
    connected_node_id = chain_resp.get("node_identity", NODE_ADDR)
    connected_node_pub = chain_resp.get("node_public_key", "-")
    is_node_validator = chain_resp.get("is_validator", False)
    active_val_id = chain_resp.get("active_validator_id")
    peers_count = chain_resp.get("peers_count", 0)
    onchain_state = chain_resp.get("current_state", {})

    current_period = onchain_state.get("current_period", 1)
    periode_label = onchain_state.get("periode_label", "2026-MT1")
    petani_onchain = onchain_state.get("petani", {})
    karung_onchain = onchain_state.get("karung_pupuk", {})
    validators_onchain = onchain_state.get("validators", {})
    kios_onchain = onchain_state.get("kios_terdaftar", {})
    proposals_onchain = onchain_state.get("proposal_validator", {})
    erdkk_root = onchain_state.get("erdkk_merkle_root", "-")

    can_kios = has_permission(session, ("DISTRIBUTOR",))
    can_dinas = has_permission(session, ("DINAS",))
    can_pupuk = has_permission(session, ("PT_PUPUK",))
    can_vote = has_permission(session, ("KEMENTAN", "PT_PUPUK", "DINAS"))

    db_mode_label = "Supabase Cloud (public.farmers)" if DB.use_supabase else "SQLite Lokal Fallback"
    all_farmers = DB.list_semua_petani()
    pending_farmers = [f for f in all_farmers if f.get("status") == "PENDING"]
    active_or_revoked_farmers = [f for f in all_farmers if f.get("status") != "PENDING"]

    offchain_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=False)
    merkle_out_of_sync = (offchain_root != "0" * 64) and (offchain_root != erdkk_root) and (erdkk_root != "-")

    active_vals_count = sum(1 for v in validators_onchain.values() if v.get("status") == "ACTIVE")
    quorum_needed = (active_vals_count // 2) + 1 if active_vals_count > 0 else 1
    pubkey_to_nama = {p["pub_key"]: p["nama"] for p in all_farmers}

    if session:
        auth_bar_html = f"""
        <div style="background:#1e293b; color:#e2e8f0; padding:10px 16px; border-radius:8px; margin-bottom:16px; display:flex; justify-content:space-between; align-items:center; font-size:13px">
            <div>Login Aktif: <strong>{esc(session['label'])}</strong> (<code>{esc(session['username'])}</code> | Role: <span style="color:#38bdf8">{esc(session['role'])}</span>)</div>
            <form method="POST" action="/logout" style="margin:0">
                <button type="submit" style="background:#ef4444; color:white; border:none; padding:5px 12px; border-radius:6px; font-size:12px; font-weight:600; cursor:pointer">Logout</button>
            </form>
        </div>
        """
    else:
        auth_bar_html = """
        <div class="card" style="background:#fffbeb; border:1px solid #f59e0b; padding:14px 18px">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px">
                <div style="font-size:13px; color:#92400e">
                    <strong>Mode Publik (Belum Login Instansi):</strong> Pendaftaran petani mandiri terbuka, namun operasi Kios, Dinas, PT Pupuk, dan Konsorsium memerlukan autentikasi sesi RBAC.
                    <div style="font-size:11px; margin-top:3px">Akun uji: <code>admin/admin123</code> | <code>dinas/dinas123</code> | <code>kios01/kios123</code> | <code>pupuk/pupuk123</code> | <code>kementan/kementan123</code></div>
                </div>
                <form method="POST" action="/login" style="display:flex; gap:8px; align-items:center; margin:0">
                    <input name="username" placeholder="Username" required style="width:120px; margin:0; padding:6px 8px">
                    <input type="password" name="password" placeholder="Password" required style="width:120px; margin:0; padding:6px 8px">
                    <button type="submit" style="background:#0f172a; color:white; border:none; padding:7px 14px; border-radius:6px; font-weight:600; cursor:pointer">Login Instansi</button>
                </form>
            </div>
        </div>
        """

    alert_html = ""
    if msg:
        bg = "#dcfce7; color:#166534; border:1px solid #86efac" if msg_type == "success" else "#fee2e2; color:#991b1b; border:1px solid #fca5a5"
        alert_html = f'<div style="padding:14px 18px; border-radius:8px; margin-bottom:20px; font-weight:600; background:{bg};">{esc(msg)}</div>'

    sync_banner_html = ""
    if merkle_out_of_sync:
        sync_btn = ""
        if can_dinas:
            sync_btn = """
            <form method="POST" action="/merkle/sync" style="margin:0">
                <button type="submit" style="background:#b45309; color:white; border:none; padding:8px 14px; border-radius:6px; font-weight:600; cursor:pointer">
                    Sinkronkan Merkle Root ke Blockchain (Batch)
                </button>
            </form>
            """
        sync_banner_html = f"""
        <div style="background:#fef3c7; color:#92400e; border:1px solid #f59e0b; padding:12px 16px; border-radius:8px; margin-bottom:20px; display:flex; justify-content:space-between; align-items:center; gap:12px">
            <div><strong>Batch Anchoring Siap:</strong> Terdapat perubahan petani <code>APPROVED</code> di Supabase yang belum disinkronkan ke root on-chain.</div>
            {sync_btn}
        </div>
        """

    pending_panel_html = ""
    if pending_farmers:
        bulk_batch_btn = ""
        if can_dinas and len(pending_farmers) > 1:
            bulk_batch_btn = f"""
            <form method="POST" action="/petani/approve_batch_all" style="margin:0">
                <button type="submit" style="background:#0284c7; color:white; border:none; padding:6px 12px; border-radius:6px; cursor:pointer; font-size:12px; font-weight:600">
                    Setujui Semua ({len(pending_farmers)}) ke Batch
                </button>
            </form>
            """

        rows_pending = ""
        for pf in pending_farmers:
            aksi_pending = "<span style='color:#64748b; font-size:12px'>Login sebagai Dinas untuk menyetujui</span>"
            if can_dinas:
                aksi_pending = f"""
                <div style="display:flex; gap:6px; flex-wrap:wrap">
                    <form method="POST" action="/petani/approve" style="margin:0">
                        <input type="hidden" name="farmer_id" value="{esc(pf['id'])}">
                        <input type="hidden" name="sync_now" value="0">
                        <button type="submit" style="background:#0284c7; color:white; border:none; padding:5px 10px; border-radius:5px; cursor:pointer; font-size:12px; font-weight:600" title="Setujui di Supabase tanpa transaksi blok langsung (hemat storage)">Setujui (Batch)</button>
                    </form>
                    <form method="POST" action="/petani/approve" style="margin:0">
                        <input type="hidden" name="farmer_id" value="{esc(pf['id'])}">
                        <input type="hidden" name="sync_now" value="1">
                        <button type="submit" style="background:#16a34a; color:white; border:none; padding:5px 10px; border-radius:5px; cursor:pointer; font-size:12px; font-weight:600" title="Setujui &amp; langsung kirim UPDATE_MERKLE_ROOT ke blockchain">Setujui &amp; Sync</button>
                    </form>
                    <form method="POST" action="/petani/revoke" style="margin:0">
                        <input type="hidden" name="farmer_id" value="{esc(pf['id'])}">
                        <button type="submit" style="background:#ef4444; color:white; border:none; padding:5px 10px; border-radius:5px; cursor:pointer; font-size:12px">Tolak</button>
                    </form>
                </div>
                """
            rows_pending += f"""
            <tr>
                <td><strong>{esc(pf['nama'])}</strong><br><small style="color:#64748b">NIK-HMAC: <code>{esc(pf['nik_hash'][:14])}...</code></small></td>
                <td>{esc(pf['id_lahan'])} ({esc(pf['wilayah_kode'])})</td>
                <td><code style="font-size:11px">{esc(pf['pub_key'][:22])}...</code></td>
                <td>{pf['kuota_awal_kg']} kg</td>
                <td><span style="background:#f59e0b; color:white; padding:3px 8px; border-radius:12px; font-size:11px">PENDING</span></td>
                <td>{aksi_pending}</td>
            </tr>
            """
        pending_panel_html = f"""
        <div class="card" style="border-left:4px solid #f59e0b">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px">
                <h3 style="margin:0">Antrean Verifikasi Pendaftaran Baru ({len(pending_farmers)} Menunggu Persetujuan Dinas)</h3>
                {bulk_batch_btn}
            </div>
            <table>
                <thead>
                    <tr><th>Nama &amp; NIK-HMAC</th><th>Lahan &amp; Wilayah</th><th>Public Key</th><th>Kuota</th><th>Status</th><th>Tindakan (Hybrid Batch / Real-Time)</th></tr>
                </thead>
                <tbody>{rows_pending}</tbody>
            </table>
        </div>
        """

    rows_petani = ""
    for p in active_or_revoked_farmers:
        pub = p["pub_key"]
        oc = petani_onchain.get(f"{current_period}:{pub}", {})
        sisa_kuota = oc.get("sisa_kuota_kg", p["kuota_awal_kg"])
        nonce = oc.get("nonce", 0)
        status_chain = oc.get("status", p["status"])
        badge_color = "#16a34a" if status_chain in ("ACTIVE", "APPROVED") else "#dc2626"
        proof_len = len(p.get("merkle_proof") or [])

        aksi_td = "-"
        if can_dinas and p["status"] == "APPROVED":
            aksi_td = f"""
                <form method="POST" action="/petani/revoke" style="display:inline">
                    <input type="hidden" name="farmer_id" value="{esc(p['id'])}">
                    <button type="submit" style="background:#ef4444; color:white; border:none; padding:5px 10px; border-radius:5px; cursor:pointer; font-size:12px">Nonaktifkan</button>
                </form>
            """

        rows_petani += f"""
        <tr>
            <td><small style="color:#475569">NIK-HMAC: <code>{esc(p['nik_hash'][:14])}...</code></small><br><small style="color:#64748b">KK-HMAC: <code>{esc(p['kk_hash'][:14])}...</code></small></td>
            <td><strong>{esc(p['nama'])}</strong><br><small style="color:#0284c7">{esc(p['id_lahan'])} ({esc(p['wilayah_kode'])})</small></td>
            <td><code style="font-size:11px">{esc(pub[:22])}...</code><br><small style="color:#64748b">Nonce: {nonce} | Proof: {proof_len} node</small></td>
            <td><strong>{sisa_kuota} kg</strong> / {p['kuota_awal_kg']} kg</td>
            <td><span style="background:{badge_color}; color:white; padding:3px 8px; border-radius:12px; font-size:12px">{esc(status_chain)}</span></td>
            <td>{aksi_td}</td>
        </tr>
        """

    rows_karung = ""
    for kode, k in karung_onchain.items():
        st_color = "#16a34a" if k["status"] == "STOK_KIOS" else ("#dc2626" if k["status"] == "TERPAKAI" else "#d97706")
        pub_pemilik = k.get("pemilik_pub_key")
        if pub_pemilik:
            nama_pemilik = pubkey_to_nama.get(pub_pemilik, "Petani Terdaftar")
            pemilik_html = f"<strong>{esc(nama_pemilik)}</strong><br><code style='font-size:11px'>{esc(pub_pemilik[:18])}...</code>"
        else:
            pemilik_html = "-"

        rows_karung += f"""
        <tr>
            <td><strong>{esc(kode)}</strong></td>
            <td>{esc(k['jenis'])} ({k['berat_kg']} kg)</td>
            <td>{esc(k['kios_id'])}</td>
            <td><span style="background:{st_color}; color:white; padding:3px 8px; border-radius:12px; font-size:12px">{esc(k['status'])}</span></td>
            <td>{pemilik_html}</td>
        </tr>
        """

    blocks_html = ""
    for b in reversed(chain):
        waktu = "Genesis Block" if b["timestamp"] == 0 else datetime.fromtimestamp(b["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
        tx_summary = json.dumps(b["transactions_data"], indent=2)

        tx_badges_html = ""
        if b["index"] == 0:
            tx_badges_html = "<div style='font-size:12px; color:#475569; margin-top:6px'>• <strong>Inisialisasi Genesis:</strong> Periode 2026-MT1, Whitelist Merkle Root e-RDKK &amp; 3 Validator Konsorsium</div>"
        else:
            for tx in b["transactions_data"]:
                pelaku, rincian = deskripsi_transaksi(tx)
                tx_badges_html += f"""
                <div style="background:white; border-left:3px solid #2563eb; padding:6px 10px; margin-top:6px; border-radius:4px; font-size:12px">
                    <span style="background:#dbeafe; color:#1e40af; padding:2px 6px; border-radius:4px; font-weight:700">{esc(pelaku)}</span>
                    <span style="margin-left:6px; color:#1e293b">{esc(rincian)}</span>
                </div>
                """

        blocks_html += f"""
        <div style="border:1px solid #cbd5e1; border-radius:8px; padding:14px; margin-bottom:12px; background:#f8fafc">
            <div style="display:flex; justify-content:space-between; margin-bottom:6px">
                <strong>Blok #{b['index']} — Disegel Validator: <span style="color:#2563eb">{esc(b['validator_id'])}</span></strong>
                <span style="color:#64748b; font-size:13px">{esc(waktu)}</span>
            </div>
            <div style="font-size:12px; color:#334155; line-height:1.6">
                <div><strong>Prev Hash:</strong> <code>{esc(b['previous_hash'][:28])}...</code></div>
                <div><strong>Merkle Root:</strong> <code>{esc(b['merkle_root'][:28])}...</code> | <strong>State Root:</strong> <code>{esc(b['state_root'][:28])}...</code></div>
            </div>
            {tx_badges_html}
            <details style="margin-top:8px">
                <summary style="cursor:pointer; color:#0f172a; font-size:12px; font-weight:600">Lihat Raw JSON Blok ({len(b['transactions_data'])} item)</summary>
                <pre style="background:#0f172a; color:#e2e8f0; padding:10px; border-radius:6px; font-size:11px; overflow-x:auto; margin-top:6px">{esc(tx_summary)}</pre>
            </details>
        </div>
        """

    val_badges = " ".join([
        f'<span style="background:{"#16a34a" if v["status"]=="ACTIVE" else "#64748b"}; color:white; padding:4px 10px; border-radius:14px; font-size:12px; margin-right:6px">{esc(k)} ({esc(v["status"])})</span>'
        for k, v in validators_onchain.items()
    ])

    kios_badges = " ".join([
        f'<span style="background:{"#0284c7" if v["status"]=="ACTIVE" else "#dc2626"}; color:white; padding:3px 9px; border-radius:12px; font-size:11px; margin-right:6px">{esc(k)} ({esc(v["status"])})</span>'
        for k, v in kios_onchain.items()
    ])

    kios_panel_html = ""
    if can_kios:
        kios_scanner = render_face_scanner_widget("kios", "Scan Wajah + Liveness", DB.challenges.issue_token(), multi_sample=False)
        kios_panel_html = f"""
        <div class="card">
            <h3>1. Penebusan Pupuk di Kios (Non-Custodial ECDSA + Liveness)</h3>
            <p style="font-size:11px; color:#0f766e; margin-top:-4px; margin-bottom:10px">
                Zero-Trust PIN: Kunci &amp; tanda tangan ECDSA dihitung di browser klien; <strong>PIN tidak pernah dikirim ke server kios</strong>.
            </p>
            <form id="kios_tebus_form" method="POST" action="/kios/tebus" onsubmit="return signKiosRedemption(event)">
                {kios_scanner}
                <div class="grid-2" style="gap:10px">
                    <div><label>NIK Petani</label><input id="kios_nik" name="nik" placeholder="7201020" required></div>
                    <div><label>PIN Rahasia (Lokal di Browser)</label><input id="kios_pin" type="password" placeholder="123456" required></div>
                </div>
                <div class="grid-2" style="gap:10px">
                    <div><label>ID Kios Penyalur</label><input id="kios_id" name="kios_id" value="KIOS_PALU_01" required></div>
                    <div><label>Kode Seri Karung</label><input id="kios_karung" name="kode_karung" value="KRG-2026-001" required></div>
                </div>
                <input type="hidden" id="kios_pub_key" name="pub_key">
                <input type="hidden" id="kios_tx_timestamp" name="tx_timestamp">
                <input type="hidden" id="kios_farmer_signature" name="farmer_signature">
                <button class="btn" type="submit" style="background:#16a34a">Tanda Tangani di Klien &amp; Tebus Pupuk</button>
            </form>
        </div>
        """

    reg_scanner = render_face_scanner_widget("reg", "Scan Wajah + Liveness (3-Sample)", DB.challenges.issue_token(), multi_sample=True)
    public_daftar_html = f"""
    <div class="card">
        <h3>2. Pendaftaran Petani Mandiri (Publik Non-Custodial)</h3>
        <p style="font-size:12px; color:#475569; margin-top:-4px; margin-bottom:10px">PIN diturunkan menjadi <code>pub_key</code> langsung di browser Anda; server hanya menerima kunci publik, HMAC NIK/KK, dan embedding 128-D.</p>
        <form id="reg_farmer_form" method="POST" action="/petani/create" onsubmit="return deriveRegPubKey(event)">
            {reg_scanner}
            <div class="grid-2" style="gap:10px">
                <div><label>NIK (Di-HMAC dengan Pepper)</label><input id="reg_nik" name="nik" placeholder="7201020" required></div>
                <div><label>PIN Baru (Tidak Dikirim ke Server)</label><input id="reg_pin" type="password" placeholder="123456" required></div>
            </div>
            <div class="grid-2" style="gap:10px">
                <div><label>No. Kartu Keluarga (Di-HMAC)</label><input name="no_kk" placeholder="7201000020" required></div>
                <div><label>Nama Lengkap</label><input name="nama" placeholder="Jahes Haikal" required></div>
            </div>
            <div class="grid-2" style="gap:10px">
                <div><label>ID Lahan</label><input name="id_lahan" placeholder="LHN-PALU-020" required></div>
                <div><label>Kode Wilayah</label><input name="wilayah_kode" value="PALU" required></div>
            </div>
            <label>Pengajuan Kuota Musim Tanam (Kg)</label>
            <input type="number" name="kuota" value="100" required>
            <input type="hidden" id="reg_pub_key" name="pub_key">
            <button class="btn" type="submit">Kirim Pendaftaran ke Supabase</button>
        </form>
    </div>
    """

    top_forms_html = f'<div class="grid-2">{kios_panel_html}{public_daftar_html}</div>' if kios_panel_html else public_daftar_html

    dinas_period_card = ""
    if can_dinas:
        next_period_num = current_period + 1
        dinas_period_card = f"""
        <div class="card">
            <h3>4. Otoritas Dinas Pertanian (Batch Sync, Periode &amp; Kios)</h3>
            <form method="POST" action="/merkle/sync" style="margin-bottom:12px">
                <button class="btn" type="submit" style="background:#0d9488">Sinkronkan Merkle Root e-RDKK ke Blockchain (Batch)</button>
            </form>
            <form method="POST" action="/set_period">
                <div class="grid-2" style="gap:10px">
                    <div><label>Nomor Periode Baru</label><input type="number" name="new_period" value="{next_period_num}" required></div>
                    <div><label>Label Musim Tanam</label><input type="text" name="periode_label" value="2026-MT{next_period_num}" required></div>
                </div>
                <input name="new_merkle_root" placeholder="Merkle Root Baru (kosongkan untuk otomatis)">
                <button class="btn" type="submit" style="background:#b45309">Sahkan Periode Baru (Reset Kuota O(1))</button>
            </form>
            <hr style="margin:14px 0; border:none; border-top:1px solid #e2e8f0">
            <form method="POST" action="/petani/update_kuota">
                <div class="grid-2" style="gap:10px">
                    <div><label>NIK Petani (Ubah Kuota)</label><input name="nik" placeholder="7201020" required></div>
                    <div><label>Kuota Baru (Kg)</label><input type="number" name="kuota_baru" value="150" required></div>
                </div>
                <button class="btn" type="submit">Update Kuota ke Supabase &amp; Blockchain</button>
            </form>
            <hr style="margin:14px 0; border:none; border-top:1px solid #e2e8f0">
            <form method="POST" action="/kios/register">
                <label>Daftarkan / Rotasi Kunci Kios On-Chain</label>
                <div class="grid-2" style="gap:10px">
                    <div><input name="kios_id" placeholder="ID Kios (misal KIOS_PALU_02)" required></div>
                    <div><input name="wilayah_kode" value="PALU" required></div>
                </div>
                <input name="kios_pub_key" placeholder="Public Key Kios (66 char hex terkompresi)" required>
                <button class="btn" type="submit" style="background:#0284c7">Daftarkan Kunci Publik Kios</button>
            </form>
            <form method="POST" action="/kios/revoke" style="margin-top:8px">
                <div class="grid-2" style="gap:10px">
                    <div><input name="kios_id" placeholder="ID Kios yang dicabut" required></div>
                    <div><button class="btn" type="submit" style="background:#dc2626">Cabut Izin Kios</button></div>
                </div>
            </form>
        </div>
        """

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
                <form method="POST" action="/validator/vote" style="margin-top:6px">
                    <input type="hidden" name="pengusul" value="{esc(default_voter)}">
                    <input type="hidden" name="aksi" value="{esc(p_aksi)}">
                    <input type="hidden" name="target_id" value="{esc(p_target)}">
                    <input type="hidden" name="target_pub" value="{esc(p_pub)}">
                    <button type="submit" style="background:#0f766e; color:white; border:none; padding:5px 10px; border-radius:5px; font-size:11px; font-weight:600; cursor:pointer">
                        1-Klik Setujui sebagai {esc(default_voter)}
                    </button>
                </form>
                """
            prop_cards.append(f"<div style='margin-bottom:6px'>• <strong>{esc(prop_key)}</strong> — Suara: {len(voters)}/{quorum_needed} ({esc(', '.join(voters))}){quick_btn}</div>")
        proposal_info = f"<div style='font-size:12px; color:#b45309; background:#fef3c7; padding:10px; border-radius:6px; margin-bottom:12px'><strong>Proposal Pending Kuorum:</strong><div style='margin-top:6px'>{''.join(prop_cards)}</div></div>"

    governance_cards = []
    if can_vote:
        voter_options = "".join([f'<option value="{esc(vid)}">{esc(vid)}</option>' for vid in available_voters])
        governance_cards.append(f"""
        <div class="card">
            <h3>5A. Tata Kelola Konsorsium PoA (Voting Quorum &ge; {quorum_needed}/{active_vals_count})</h3>
            {proposal_info}
            <form method="POST" action="/validator/vote">
                <div class="grid-2" style="gap:10px">
                    <div><label>Validator Pemilih</label><select name="pengusul">{voter_options}</select></div>
                    <div><label>Aksi Quorum</label><select name="aksi"><option value="TAMBAH">TAMBAH Validator</option><option value="CABUT">CABUT Validator</option></select></div>
                </div>
                <div class="grid-2" style="gap:10px">
                    <div><label>ID Target Validator</label><input name="target_id" placeholder="NODE_VM4" required></div>
                    <div><label>Public Key Target</label><input name="target_pub" placeholder="02/03... (66 hex)"></div>
                </div>
                <button class="btn" type="submit" style="background:#0f766e">Kirim Suara Voting On-Chain</button>
            </form>
        </div>
        """)

    if can_pupuk:
        governance_cards.append("""
        <div class="card">
            <h3>5B. Logistik Batch Produsen Pupuk (Cek Plafon Stok Wilayah)</h3>
            <form method="POST" action="/karung/distribusi">
                <div class="grid-2" style="gap:10px">
                    <div><label>Kode Seri / Rentang Karung</label><input name="kode_karung" placeholder="KRG-2026-005..KRG-2026-015" required></div>
                    <div><label>Kios Tujuan</label><input name="kios_id" value="KIOS_PALU_01" required></div>
                </div>
                <div class="grid-2" style="gap:10px">
                    <div><label>Jenis Pupuk</label><select name="jenis"><option value="UREA">UREA (50 kg)</option><option value="NPK">NPK Phonska (50 kg)</option><option value="ORGANIK">ORGANIK (40 kg)</option></select></div>
                    <div><label>Berat per Karung (Kg)</label><input type="number" name="berat_kg" value="50" required></div>
                </div>
                <button class="btn" type="submit" style="background:#7c3aed">Catat Pengiriman Batch Karung</button>
            </form>
        </div>
        """)

    right_gov_html = "".join(governance_cards)
    if dinas_period_card and right_gov_html:
        pemerintah_governance_html = f'<div class="grid-2">{dinas_period_card}<div>{right_gov_html}</div></div>'
    elif dinas_period_card:
        pemerintah_governance_html = dinas_period_card
    elif len(governance_cards) == 2:
        pemerintah_governance_html = f'<div class="grid-2">{governance_cards[0]}{governance_cards[1]}</div>'
    else:
        pemerintah_governance_html = right_gov_html

    karung_section_html = f"""
        <div class="card">
            <h3>6. Pelacakan Rantai Pasok Karung Pupuk ({len(karung_onchain)} Karung Tercatat)</h3>
            <table>
                <thead><tr><th>Kode Karung</th><th>Jenis</th><th>Kios</th><th>Status</th><th>Penerima</th></tr></thead>
                <tbody>{rows_karung}</tbody>
            </table>
        </div>
    """

    tamper_card_html = """
        <div class="card">
            <h3>7. Uji Keamanan Integritas Rantai</h3>
            <p style="font-size:13px; color:#475569; margin-top:0">
                Uji deteksi manipulasi pada blok lama.
            </p>
            <form method="POST" action="/tamper-demo">
                <button class="btn" type="submit" style="background:#dc2626">
                    Jalankan Simulasi Tampering
                </button>
            </form>

            <hr style="margin:16px 0; border:0; border-top:1px solid #cbd5e1">

            <h3>8. Verifikasi Chain</h3>
            <p style="font-size:13px; color:#475569; margin-top:0">
                Periksa hash, tanda tangan, transaksi, dan state pada seluruh blok.
            </p>
            <form method="POST" action="/chain/verify">
                <button class="btn" type="submit">
                    Verifikasi Chain
                </button>
            </form>
        </div>
    """

    node_role_badge = f"VALIDATOR AKTIF ({esc(active_val_id)})" if is_node_validator else "FULL NODE / OBSERVER"

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>e-RDKK Hardened Blockchain &amp; Biometric System</title>
    <script defer src="https://cdn.jsdelivr.net/npm/@vladmandic/face-api/dist/face-api.js"></script>
    <style>
        body {{ font-family: system-ui, -apple-system, sans-serif; background:#f1f5f9; color:#0f172a; margin:0; padding:24px; }}
        .container {{ max-width:1200px; margin:0 auto; }}
        .card {{ background:white; border-radius:12px; padding:20px; box-shadow:0 1px 3px rgba(0,0,0,0.1); margin-bottom:20px; }}
        .grid-2 {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}
        h1, h2, h3 {{ margin-top:0; }}
        label {{ display:block; font-size:13px; font-weight:600; margin-bottom:4px; color:#334155; }}
        input, select {{ width:100%; padding:8px 10px; border:1px solid #cbd5e1; border-radius:6px; margin-bottom:10px; box-sizing:border-box; }}
        button.btn {{ background:#2563eb; color:white; border:none; padding:10px 16px; border-radius:6px; font-weight:600; cursor:pointer; width:100%; }}
        button.btn:hover {{ background:#1d4ed8; }}
        table {{ width:100%; border-collapse:collapse; font-size:13px; }}
        th, td {{ text-align:left; padding:10px; border-bottom:1px solid #e2e8f0; }}
        th {{ background:#f8fafc; color:#475569; }}
    </style>
</head>
<body>
<div class="container">
    <div class="card" style="background:#0f172a; color:white">
        <div style="display:flex; justify-content:space-between; align-items:center">
            <div>
                <h1 style="margin-bottom:4px">Sistem Penyaluran Pupuk Bersubsidi e-RDKK</h1>
                <div style="color:#94a3b8; font-size:14px">Zero-Trust Client Signing + 1:N Liveness Face Biometrics + Hybrid Anchoring PoA</div>
                <div style="margin-top:8px">
                    <span style="background:#1e293b; color:#fde047; padding:3px 10px; border-radius:6px; font-size:12px; font-weight:600; margin-right:6px">Periode: {esc(periode_label)} (#{current_period})</span>
                    <span style="background:#1e293b; color:#38bdf8; padding:3px 10px; border-radius:6px; font-size:12px; font-weight:600; margin-right:6px">Portal: {esc(WEB_ROLE)}</span>
                    <span style="background:#1e293b; color:#a7f3d0; padding:3px 10px; border-radius:6px; font-size:12px; font-weight:600; margin-right:6px">Node: {node_role_badge}</span>
                    <span style="background:#1e293b; color:#c4b5fd; padding:3px 10px; border-radius:6px; font-size:12px; font-weight:600">DB: {esc(db_mode_label)}</span>
                </div>
            </div>
            <div style="text-align:right">
                <div style="font-size:13px; color:#38bdf8">Total Blok: <strong>{len(chain)}</strong> | Mempool: <strong>{mempool_size}</strong> | Peers: <strong>{peers_count}</strong></div>
                <div style="font-size:11px; color:#94a3b8; margin-top:4px">On-Chain e-RDKK Root: <code>{esc(erdkk_root[:24])}...</code></div>
                <div style="font-size:11px; color:#a7f3d0; margin-top:2px">Node ({esc(connected_node_id)}) PubKey: <code>{esc(connected_node_pub[:26])}...</code></div>
            </div>
        </div>
        <div style="margin-top:14px; padding-top:12px; border-top:1px solid #1e293b; display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px">
            <div><span style="font-size:12px; color:#94a3b8; margin-right:8px">Validator PoA:</span> {val_badges}</div>
            <div><span style="font-size:12px; color:#94a3b8; margin-right:8px">Kios Terdaftar:</span> {kios_badges}</div>
        </div>
    </div>

    {auth_bar_html}
    {alert_html}
    {sync_banner_html}
    {pending_panel_html}
    {top_forms_html}

    <div class="card">
        <h3>3. Data Penerima Subsidi Terverifikasi — Periode {esc(periode_label)} (HMAC-SHA256 + Pepper)</h3>
        <table>
            <thead>
                <tr>
                    <th>HMAC Identitas (Off-Chain)</th>
                    <th>Nama &amp; Lahan</th>
                    <th>Pseudonim Public Key (On-Chain)</th>
                    <th>Sisa Kuota ({esc(periode_label)})</th>
                    <th>Status</th>
                    <th>Aksi</th>
                </tr>
            </thead>
            <tbody>{rows_petani}</tbody>
        </table>
    </div>

    {pemerintah_governance_html}
    <div class="grid-2">{karung_section_html}{tamper_card_html}</div>

    <div class="card">
        <h3>9. Blockchain Explorer (SQLite WAL Ledger Terdistribusi)</h3>
        {blocks_html}
    </div>
</div>

<script>
const SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

function mod(a, m) {{ const r = a % m; return r >= 0n ? r : r + m; }}
function modInv(a, m) {{
    let [t, newT] = [0n, 1n], [r, newR] = [m, mod(a, m)];
    while (newR !== 0n) {{
        const q = r / newR;
        [t, newT] = [newT, t - q * newT];
        [r, newR] = [newR, r - q * newR];
    }}
    return mod(t, m);
}}
function ptAdd(P, Q) {{
    if (!P) return Q; if (!Q) return P;
    if (P[0] === Q[0]) {{
        if (P[1] !== Q[1]) return null;
        const lam = mod(3n * P[0] * P[0] * modInv(2n * P[1], SECP_P), SECP_P);
        const rx = mod(lam * lam - 2n * P[0], SECP_P);
        return [rx, mod(lam * (P[0] - rx) - P[1], SECP_P)];
    }}
    const lam = mod((Q[1] - P[1]) * modInv(Q[0] - P[0], SECP_P), SECP_P);
    const rx = mod(lam * lam - P[0] - Q[0], SECP_P);
    return [rx, mod(lam * (P[0] - rx) - P[1], SECP_P)];
}}
function ptMul(k, P = [SECP_GX, SECP_GY]) {{
    let R = null, A = P, d = k;
    while (d > 0n) {{
        if (d & 1n) R = ptAdd(R, A);
        A = ptAdd(A, A);
        d >>= 1n;
    }}
    return R;
}}
async function sha256Hex(str) {{
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}}
async function deriveClientFarmerKeypair(nik, pin) {{
    const seedHex = await sha256Hex('ERDKK_FARMER_SEED:' + nik.trim() + ':' + pin.trim());
    const privInt = (BigInt('0x' + seedHex) % (SECP_N - 1n)) + 1n;
    const pubPt = ptMul(privInt);
    const prefix = (pubPt[1] % 2n === 0n) ? '02' : '03';
    const pubHex = prefix + pubPt[0].toString(16).padStart(64, '0');
    return {{ privInt, pubHex }};
}}
function intToDerBytes(n) {{
    let hex = n.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    const bytes = hex.match(/.{{2}}/g).map(h => parseInt(h, 16));
    if (bytes[0] & 0x80) bytes.unshift(0x00);
    return bytes;
}}
async function signEcdsaDerHex(privInt, message) {{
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
}}

async function deriveRegPubKey(ev) {{
    ev.preventDefault();
    const nik = document.getElementById('reg_nik').value;
    const pin = document.getElementById('reg_pin').value;
    if (pin.trim().length < 4) {{ alert('PIN minimal 4 karakter.'); return false; }}
    const kp = await deriveClientFarmerKeypair(nik, pin);
    document.getElementById('reg_pub_key').value = kp.pubHex;
    document.getElementById('reg_pin').value = '';
    ev.target.submit();
    return true;
}}

async function signKiosRedemption(ev) {{
    ev.preventDefault();
    const nik = document.getElementById('kios_nik').value.trim();
    const pin = document.getElementById('kios_pin').value.trim();
    const kiosId = document.getElementById('kios_id').value.trim();
    const karungRaw = document.getElementById('kios_karung').value;
    const karungList = karungRaw.split(',').map(s => s.trim()).filter(Boolean);
    if (!karungList.length || pin.length < 4) {{
        alert('Lengkapi PIN dan kode karung terlebih dahulu.');
        return false;
    }}

    const kp = await deriveClientFarmerKeypair(nik, pin);
    const infoResp = await fetch('/api/farmer-nonce?pub_key=' + encodeURIComponent(kp.pubHex) + '&karung=' + encodeURIComponent(karungList.join(',')));
    const info = await infoResp.json();
    if (info.status !== 'OK') {{
        alert(info.error || 'Gagal memeriksa nonce/karung.');
        return false;
    }}

    const ts = (Date.now() / 1000).toFixed(3);
    const signStr = kp.pubHex + ':' + info.total_kg + ':' + kiosId + ':' + karungList.join(',') + ':' + info.nonce + ':' + ts;
    const sigHex = await signEcdsaDerHex(kp.privInt, signStr);

    document.getElementById('kios_pub_key').value = kp.pubHex;
    document.getElementById('kios_tx_timestamp').value = ts;
    document.getElementById('kios_farmer_signature').value = sigHex;
    document.getElementById('kios_pin').value = '';
    ev.target.submit();
    return true;
}}

const MODEL_URL = 'https://cdn.jsdelivr.net/npm/@vladmandic/face-api/model/';
const activeStreams = {{}};
const detectTimers = {{}};
let faceModelsLoaded = false;

async function ensureFaceModels(badge) {{
    if (faceModelsLoaded) return true;
    if (typeof faceapi === 'undefined') {{
        alert('Library face-api.js belum siap. Periksa koneksi internet.');
        return false;
    }}
    try {{
        if (badge) {{ badge.textContent = 'Memuat Model AI...'; }}
        await Promise.all([
            faceapi.nets.tinyFaceDetector.loadFromUri(MODEL_URL),
            faceapi.nets.ssdMobilenetv1.loadFromUri(MODEL_URL),
            faceapi.nets.faceLandmark68Net.loadFromUri(MODEL_URL),
            faceapi.nets.faceRecognitionNet.loadFromUri(MODEL_URL)
        ]);
        faceModelsLoaded = true;
        return true;
    }} catch (err) {{
        alert('Gagal memuat model AI wajah: ' + err.message);
        return false;
    }}
}}

async function startFaceCam(prefix) {{
    const video = document.getElementById(prefix + '_video');
    const overlay = document.getElementById(prefix + '_overlay');
    const badge = document.getElementById(prefix + '_status');
    if (!(await ensureFaceModels(badge))) return;

    try {{
        if (detectTimers[prefix]) clearInterval(detectTimers[prefix]);
        if (activeStreams[prefix]) activeStreams[prefix].getTracks().forEach(t => t.stop());
        const stream = await navigator.mediaDevices.getUserMedia({{ video: {{ facingMode: 'user', width: 640, height: 480 }}, audio: false }});
        activeStreams[prefix] = stream;
        video.srcObject = stream;
        badge.textContent = 'Kamera Aktif — Pastikan Hanya 1 Wajah di Layar';
        badge.style.background = '#dbeafe';
        badge.style.color = '#1e40af';

        detectTimers[prefix] = setInterval(async () => {{
            if (!video.videoWidth || video.paused) return;
            overlay.width = video.videoWidth;
            overlay.height = video.videoHeight;
            const ctx = overlay.getContext('2d');
            ctx.clearRect(0, 0, overlay.width, overlay.height);
            const dets = await faceapi.detectAllFaces(video, new faceapi.TinyFaceDetectorOptions({{ inputSize: 320, scoreThreshold: 0.5 }})).withFaceLandmarks();
            dets.forEach((det, idx) => {{
                const box = det.detection.box;
                ctx.strokeStyle = dets.length === 1 ? '#22c55e' : '#ef4444';
                ctx.lineWidth = 3;
                ctx.strokeRect(box.x, box.y, box.width, box.height);
                if (idx === 0) faceapi.draw.drawFaceLandmarks(overlay, det);
            }});
        }}, 250);
    }} catch (err) {{
        alert('Gagal membuka webcam: ' + err.message);
    }}
}}

function calcNoseYawRatio(landmarks) {{
    const pts = landmarks.positions;
    const leftCheek = pts[1].x;
    const rightCheek = pts[15].x;
    const noseTip = pts[30].x;
    const span = Math.max(1, rightCheek - leftCheek);
    return (noseTip - leftCheek) / span;
}}

async function captureFaceWithLiveness(prefix, multiSample) {{
    const video = document.getElementById(prefix + '_video');
    const badge = document.getElementById(prefix + '_status');
    if (!video.videoWidth) {{ alert('Klik "1. Buka Kamera" terlebih dahulu.'); return; }}
    if (!(await ensureFaceModels(badge))) return;

    badge.textContent = 'Uji Liveness: Gerakkan Kepala...';
    const samples = [];
    const yawRatios = [];
    const framesToCapture = multiSample ? 5 : 4;

    for (let i = 0; i < framesToCapture; i++) {{
        const dets = await faceapi
            .detectAllFaces(video, new faceapi.SsdMobilenetv1Options({{ minConfidence: 0.6 }}))
            .withFaceLandmarks()
            .withFaceDescriptors();

        if (dets.length > 1) {{
            document.getElementById(prefix + '_liveness_ok').value = '0';
            badge.textContent = 'Gagal: Terdeteksi Lebih dari 1 Wajah';
            badge.style.background = '#fee2e2';
            badge.style.color = '#991b1b';
            alert('Terdeteksi ' + dets.length + ' wajah di kamera. Pastikan hanya 1 orang berada di depan kamera saat memindai.');
            return;
        }}
        if (dets.length === 1 && dets[0].descriptor) {{
            samples.push(dets[0].descriptor);
            yawRatios.push(calcNoseYawRatio(dets[0].landmarks));
        }}
        await new Promise(r => setTimeout(r, 220));
    }}

    if (samples.length < 2) {{
        alert('Wajah tidak terdeteksi konsisten. Pastikan pencahayaan cukup.');
        return;
    }}

    const yawDelta = Math.max(...yawRatios) - Math.min(...yawRatios);
    if (yawDelta < 0.035) {{
        document.getElementById(prefix + '_liveness_ok').value = '0';
        badge.textContent = 'Liveness Gagal (Foto Statis Terdeteksi)';
        badge.style.background = '#fee2e2';
        badge.style.color = '#991b1b';
        alert('Uji Liveness gagal: Tidak terdeteksi gerakan kepala (delta: ' + yawDelta.toFixed(3) + '). Gerakkan wajah sedikit ke kiri/kanan saat memindai.');
        return;
    }}

    const avg = new Float32Array(128);
    for (const s of samples) {{
        for (let j = 0; j < 128; j++) avg[j] += s[j] / samples.length;
    }}
    let norm = 0;
    for (let j = 0; j < 128; j++) norm += avg[j] * avg[j];
    norm = Math.sqrt(norm) || 1;
    for (let j = 0; j < 128; j++) avg[j] /= norm;

    const code = 'FACEEMB1:' + Array.from(avg).map(v => Number(v).toFixed(5)).join(',');
    document.getElementById(prefix + '_face_code').value = code;
    document.getElementById(prefix + '_liveness_ok').value = '1';
    badge.textContent = 'Liveness & Biometrik 128-D Terkunci';
    badge.style.background = '#dcfce7';
    badge.style.color = '#166534';
}}
</script>
</body>
</html>"""


class WebCRUDHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _current_session(self) -> dict | None:
        return verify_session_cookie(self.headers.get("Cookie", ""))

    def _redirect(self, msg: str, msg_type: str = "success", extra_cookie: str = ""):
        q = urllib.parse.urlencode({"msg": msg, "type": msg_type})
        self.send_response(303)
        if extra_cookie:
            self.send_header("Set-Cookie", extra_cookie)
        self.send_header("Location", f"/?{q}")
        self.end_headers()

    def _send_json(self, payload: dict, status: int = 200):
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _kirim_merkle_root_onchain(self, new_root: str, aktor_label: str) -> tuple[bool, str]:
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
            "total_kuota_terdaftar_kg": DB.total_kuota_disetujui(),
            "timestamp": ts,
            "signature": sig,
        }
        node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
        if node_res.get("status") != "OK":
            return False, node_res.get("error", "Gagal kirim TX UPDATE_MERKLE_ROOT")
        return True, new_root

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/api/farmer-nonce":
            pub_key = params.get("pub_key", [""])[0].strip()
            karung_raw = params.get("karung", [""])[0]
            karung_list = [k.strip() for k in karung_raw.split(",") if k.strip()]

            oc = send_tcp_request(NODE_ADDR, {"action": "CEK_KUOTA", "pub_key": pub_key})
            total_kg = 0
            for kode in karung_list:
                krg = send_tcp_request(NODE_ADDR, {"action": "CEK_KARUNG", "kode_karung": kode})
                if krg.get("status") != "OK":
                    return self._send_json({"status": "ERROR", "error": krg.get("error", "Karung tidak valid")}, 400)
                total_kg += int(krg["berat_kg"])
            return self._send_json({"status": "OK", "nonce": oc.get("nonce", 0), "total_kg": total_kg})

        msg = params.get("msg", [""])[0]
        msg_type = params.get("type", ["success"])[0]
        session = self._current_session()
        body = render_page(session, msg, msg_type).encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8")
        content_type = self.headers.get("Content-Type", "")

        if "application/json" in content_type:
            form = json.loads(raw) if raw else {}
        else:
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

        session = self._current_session()

        try:
            if self.path == "/login":
                uname = form.get("username", "").strip()
                pwd = form.get("password", "").strip()
                acct = PORTAL_ACCOUNTS.get(uname)
                if not acct or not hmac.compare_digest(acct["password"], pwd):
                    return self._redirect("Login gagal: Username atau password instansi salah.", "error")
                if WEB_ROLE != "ALL" and acct["role"] not in ("ALL", WEB_ROLE):
                    return self._redirect(f"Akun {uname} tidak memiliki izin akses pada portal {WEB_ROLE}.", "error")
                cookie = create_session_cookie(uname, acct["role"])
                return self._redirect(f"Selamat datang, {acct['label']}!", "success", extra_cookie=cookie)

            elif self.path == "/logout":
                expired_cookie = "erdkk_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                return self._redirect("Sesi instansi berhasil ditutup.", "success", extra_cookie=expired_cookie)

            elif self.path in ("/petani/create", "/api/farmers/register"):
                nama_petani = form["nama"].strip()
                liveness_ok = form.get("liveness_ok", "1") == "1"
                ok, res = DB.daftar_petani_baru(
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
                    if self.path == "/api/farmers/register":
                        return self._send_json({"status": "ERROR", "error": res}, 400)
                    return self._redirect(res, "error")

                msg_ok = f"Pendaftaran {nama_petani} berhasil disimpan ke Supabase sebagai PENDING (Non-Custodial PubKey)."
                if self.path == "/api/farmers/register":
                    return self._send_json({"status": "OK", "message": msg_ok}, 201)
                return self._redirect(msg_ok)

            elif self.path == "/petani/approve":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
                farmer_id = form["farmer_id"].strip()
                sync_now = form.get("sync_now", "1") == "1"
                _, new_root = DB.setujui_petani(farmer_id)

                if not sync_now:
                    return self._redirect(
                        "Petani disetujui (APPROVED) di Supabase. Klik 'Sinkronkan Merkle Root e-RDKK ke Blockchain (Batch)' setelah semua antrean selesai."
                    )

                synced, info = self._kirim_merkle_root_onchain(new_root, "Dinas Pertanian (Approval Real-Time e-RDKK)")
                if not synced:
                    return self._redirect(f"Status di Supabase APPROVED, namun gagal sinkron ke node: {info}", "error")
                return self._redirect(f"Petani disetujui (APPROVED) & Merkle Root ({new_root[:16]}...) dikirim ke Blockchain!")

            elif self.path == "/petani/approve_batch_all":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
                pending_list = DB.list_semua_petani(status="PENDING")
                if not pending_list:
                    return self._redirect("Tidak ada antrean petani berstatus PENDING.", "error")
                for pf in pending_list:
                    DB._update_row_by_id(pf["id"], {"status": "APPROVED"})
                DB.bangun_merkle_tree(simpan_proof_ke_db=True)
                return self._redirect(
                    f"{len(pending_list)} petani disetujui sekaligus (APPROVED) di Supabase. Klik 'Sinkronkan Merkle Root e-RDKK ke Blockchain (Batch)' untuk mengunci 1 root on-chain."
                )

            elif self.path == "/merkle/sync":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
                new_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=True)
                synced, info = self._kirim_merkle_root_onchain(new_root, "Dinas Pertanian (Batch Anchoring Merkle Root)")
                if not synced:
                    return self._redirect(info, "error")
                return self._redirect(f"Batch Merkle Root ({new_root[:20]}...) dikirim ke Mempool dalam 1 transaksi!")

            elif self.path == "/kios/tebus":
                if not has_permission(session, ("DISTRIBUTOR",)):
                    return self._redirect("Akses ditolak: Login sebagai Operator Kios terlebih dahulu.", "error")

                nik = form["nik"].strip()
                face_code = form["face_code"].strip()
                kios_id = form["kios_id"].strip()
                karung_list = [k.strip() for k in form["kode_karung"].split(",") if k.strip()]
                client_pub_key = form.get("pub_key", "").strip()
                client_ts = float(form.get("tx_timestamp", "0"))
                sig_petani = form.get("farmer_signature", "").strip()
                liveness_ok = form.get("liveness_ok", "0") == "1"

                if not client_pub_key or not sig_petani or client_ts <= 0:
                    return self._redirect("Tanda tangan ECDSA sisi klien tidak lengkap.", "error")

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
                    return self._redirect(tiket, "error")

                petani = tiket["petani"]
                if petani["pub_key"] != client_pub_key:
                    return self._redirect("PIN salah: Public Key klien tidak cocok dengan pemilik NIK.", "error")

                info_oc = send_tcp_request(NODE_ADDR, {"action": "CEK_KUOTA", "pub_key": client_pub_key})
                nonce = info_oc.get("nonce", 0)

                total_kg = 0
                for kode in karung_list:
                    krg = send_tcp_request(NODE_ADDR, {"action": "CEK_KARUNG", "kode_karung": kode})
                    if krg.get("status") != "OK":
                        return self._redirect(krg.get("error", "Karung tidak valid"), "error")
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
                    return self._redirect(node_res.get("error", "Transaksi ditolak"), "error")
                return self._redirect(
                    f"Liveness & Wajah terverifikasi ({tiket['similarity_pct']}% match, jarak vektor: {tiket.get('distance', 0):.3f})! "
                    f"Penebusan {total_kg} kg oleh {petani['nama']} dikirim ke P2P!"
                )

            elif self.path == "/kios/register":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Hanya Dinas Pertanian yang dapat mendaftarkan kios.", "error")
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
                    return self._redirect(node_res.get("error", "Gagal mendaftarkan kios"), "error")
                return self._redirect(f"Kios {kios_id} berhasil didaftarkan on-chain!")

            elif self.path == "/kios/revoke":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Hanya Dinas Pertanian yang dapat mencabut izin kios.", "error")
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
                    return self._redirect(node_res.get("error", "Gagal mencabut izin kios"), "error")
                return self._redirect(f"Izin kios {kios_id} berhasil dicabut on-chain!")

            elif self.path == "/set_period":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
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
                    return self._redirect(node_res.get("error", "Gagal mengesahkan periode baru."), "error")
                return self._redirect(f"Periode baru #{new_period} ({periode_label}) dikirim ke Mempool!")

            elif self.path == "/petani/update_kuota":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
                dinas_hex = get_dinas_priv_hex()
                nik = form["nik"].strip()
                kuota_baru = int(form["kuota_baru"])
                ok, updated = DB.update_kuota_offchain(nik, kuota_baru)
                if not ok:
                    return self._redirect(updated, "error")

                new_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=True)
                ts = time.time()
                dinas_priv = load_private_key_from_hex(dinas_hex)
                sig = sign_data_ecc(dinas_priv, f"KUOTA:{updated['pub_key']}:{kuota_baru}:{new_root}:{ts}")
                del dinas_priv

                tx = {
                    "tipe": "UPDATE_KUOTA_PETANI",
                    "aktor": f"Dinas Pertanian (Target: {updated['nama']})",
                    "nama_petani": updated["nama"],
                    "validator_pengirim": "VAL_DINAS_PERTANIAN",
                    "pub_key": updated["pub_key"],
                    "kuota_baru_kg": kuota_baru,
                    "new_merkle_root": new_root,
                    "timestamp": ts,
                    "signature": sig,
                }
                node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
                if node_res.get("status") != "OK":
                    return self._redirect(node_res.get("error", "Gagal update kuota"), "error")
                return self._redirect(f"Kuota {updated['nama']} diperbarui menjadi {kuota_baru} kg!")

            elif self.path == "/petani/revoke":
                if not has_permission(session, ("DINAS",)):
                    return self._redirect("Akses ditolak: Login sebagai Dinas Pertanian terlebih dahulu.", "error")
                dinas_hex = get_dinas_priv_hex()
                if "farmer_id" in form:
                    ok, p = DB.nonaktifkan_petani(form["farmer_id"].strip(), by_id=True)
                else:
                    ok, p = DB.nonaktifkan_petani(form["nik"].strip(), by_id=False)
                if not ok:
                    return self._redirect(p, "error")

                new_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=True)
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
                    return self._redirect(node_res.get("error", "Gagal menonaktifkan petani"), "error")
                return self._redirect(f"Akun {p['nama']} berhasil dinonaktifkan (REVOKED)!")

            elif self.path == "/validator/vote":
                if not has_permission(session, ("KEMENTAN", "PT_PUPUK", "DINAS")):
                    return self._redirect("Akses ditolak: Login sebagai Validator Konsorsium terlebih dahulu.", "error")
                pengusul = form["pengusul"].strip()
                aksi = form["aksi"].strip()
                target_id = form["target_id"].strip()
                target_pub = form.get("target_pub", "").strip()
                priv_hex = VALIDATOR_KEYS.get(pengusul, "")
                if not priv_hex:
                    return self._redirect(f"Private key {pengusul} tidak tersedia di node ini.", "error")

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
                    return self._redirect(node_res.get("error", "Gagal mengirim suara voting"), "error")
                return self._redirect(f"Suara {aksi} untuk {target_id} dari {pengusul} tercatat!")

            elif self.path == "/karung/distribusi":
                if not has_permission(session, ("PT_PUPUK",)):
                    return self._redirect("Akses ditolak: Login sebagai PT Pupuk Indonesia terlebih dahulu.", "error")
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
                    return self._redirect(f"Gagal distribusi karung: {gagal_msg}", "error")
                return self._redirect(f"{terkirim}/{len(daftar_kode)} karung tercatat dikirim ke {kios}!")

            elif self.path == "/chain/verify":
                res = send_tcp_request(
                    NODE_ADDR,
                    {"action": "VERIFY_CHAIN"},
                )

                if res.get("status") != "OK":
                    return self._redirect(
                        res.get("error", "Gagal memverifikasi chain."),
                        "error",
                    )

                if res.get("valid"):
                    return self._redirect(
                        res.get("message", "Seluruh chain valid."),
                        "success",
                    )

                index = res.get("index")
                message = res.get("message", "Chain tidak valid.")

                if index is None:
                    return self._redirect(message, "error")

                return self._redirect(
                    f"Chain tidak valid pada blok #{index}: {message}",
                    "error",
                )

            elif self.path == "/tamper-demo":
                res = send_tcp_request(NODE_ADDR, {"action": "TAMPER_TEST"})
                return self._redirect(res.get("pesan", "Uji tampering selesai."), "error")

            return self._redirect(f"Endpoint POST tidak dikenal: {self.path}", "error")
        except Exception as e:
            return self._redirect(f"Terjadi kesalahan: {e}", "error")


if __name__ == "__main__":
    port = int(os.environ.get("WEB_PORT", "8000"))
    print(f"Web CRUD & Blockchain Explorer aktif di http://0.0.0.0:{port} (Node: {NODE_ADDR} | Role: {WEB_ROLE})")
    ThreadingHTTPServer(("0.0.0.0", port), WebCRUDHandler).serve_forever()