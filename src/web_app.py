# src/web_app.py
import hashlib
import hmac
import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from flask import Flask, jsonify, make_response, redirect, request

from core.crypto_utils import get_compressed_pubkey_hex, load_private_key_from_hex, sign_data_ecc
from core.network import send_tcp_request

app = Flask(__name__)

NODE_ADDR = os.environ.get("BLOCKCHAIN_NODE", "127.0.0.1:5001").strip()
WEB_ROLE = os.environ.get("WEB_ROLE", "VALIDATOR").upper()
OFFCHAIN_API_URL = os.environ.get("OFFCHAIN_API_URL", "http://127.0.0.1:8001").strip().rstrip("/")
ORACLE_API_KEY = os.environ.get("ORACLE_API_KEY", "").strip()

# Setiap node/terminal hanya memegang 1 kunci privat miliknya sendiri
MY_PRIV_HEX = (os.environ.get("MY_PRIV_KEY") or os.environ.get("SIGNER_PRIV_KEY") or "").strip()
KIOS_PRIV_HEX = (os.environ.get("KIOS_PRIV_KEY") or "").strip()

_SESSION_RAW = os.environ.get("SESSION_SECRET", "").strip()
if not _SESSION_RAW:
    raise RuntimeError("SESSION_SECRET belum disetel pada .env node/portal.")
SESSION_SECRET = _SESSION_RAW.encode("utf-8")
SESSION_TTL_SEC = 8 * 3600

KIOS_ID_DEFAULT = os.environ.get("KIOS_ID", "KIOS_PALU_01").strip()
KIOS_USER = os.environ.get("KIOS_USER", "kios01").strip()

PORTAL_ACCOUNTS = {
    "kementan": {"password": os.environ.get("KEMENTAN_PASS", "").strip(), "role": "KEMENTAN", "label": "Validator Kementerian Pertanian"},
    "pupuk": {"password": os.environ.get("PUPUK_PASS", "").strip(), "role": "PT_PUPUK", "label": "Produsen PT Pupuk Indonesia"},
    "dinas": {"password": os.environ.get("DINAS_PASS", "").strip(), "role": "DINAS", "label": "Validator Dinas Pertanian"},
    KIOS_USER: {"password": os.environ.get("KIOS_PASS", "").strip(), "role": "DISTRIBUTOR", "label": f"Operator Kios ({KIOS_ID_DEFAULT})"},
    "validator": {"password": os.environ.get("VALIDATOR_PASS", "").strip(), "role": "VALIDATOR", "label": "Operator Node Validator"},
}

VALIDATOR_ROLES = ("KEMENTAN", "PT_PUPUK", "DINAS", "VALIDATOR")


def esc(val) -> str:
    return html.escape(str(val))


def call_offchain_oracle(path: str, method: str = "GET", payload: dict | None = None) -> dict:
    """Berinteraksi dengan Portal Off-Chain melalui HTTP API tanpa akses langsung ke Supabase."""
    url = f"{OFFCHAIN_API_URL}{path}"
    headers = {"Content-Type": "application/json"}
    if ORACLE_API_KEY:
        headers["X-Oracle-Key"] = ORACLE_API_KEY
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="ignore")
        try:
            return json.loads(raw)
        except Exception:
            return {"status": "ERROR", "error": f"Off-chain Oracle HTTP {e.code}"}
    except Exception as e:
        return {"status": "ERROR", "error": f"Gagal menghubungi Portal Off-Chain ({OFFCHAIN_API_URL}): {e}"}


def build_session_token(username: str, role: str) -> str:
    exp = int(time.time() + SESSION_TTL_SEC)
    payload = f"{username}:{role}:{exp}"
    sig = hmac.new(SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{payload}:{sig}"


def current_session() -> dict | None:
    raw = request.cookies.get("erdkk_node_session", "")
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
    portal_role = os.environ.get("WEB_ROLE", "ALL").strip().upper()
    if portal_role != "ALL" and role != portal_role:
        return None
    acct = PORTAL_ACCOUNTS.get(username, {})
    return {"username": username, "role": role, "label": acct.get("label", username)}


def redirect_with_msg(msg: str, msg_type: str = "success", set_token: str | None = None, clear_cookie: bool = False):
    q = urllib.parse.urlencode({"msg": msg, "type": msg_type})
    resp = make_response(redirect(f"/?{q}", code=303))
    if set_token is not None:
        resp.set_cookie("erdkk_node_session", set_token, max_age=SESSION_TTL_SEC, httponly=True, samesite="Strict", path="/")
    if clear_cookie:
        resp.set_cookie("erdkk_node_session", "", max_age=0, httponly=True, samesite="Strict", path="/")
    return resp


def get_form_data() -> dict:
    if request.is_json:
        return request.get_json(silent=True) or {}
    return {k: v for k, v in request.form.items()}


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
            raise ValueError(f"Maksimal {max_batch} karung per pengiriman batch.")
        width = len(start_s)
        return [f"{prefix1}{str(i).zfill(width)}" for i in range(start_num, end_num + 1)]
    return [k.strip() for k in kode_input.split(",") if k.strip()]


def deskripsi_transaksi(tx: dict) -> tuple[str, str]:
    tipe = tx.get("tipe", "")
    aktor = tx.get("aktor")
    if tipe == "TEBUS_PUPUK":
        nama = aktor or f"Petani: {tx.get('public_key_petani_hex', '')[:16]}..."
        karung = ", ".join(tx.get("kode_karung_list", []))
        return nama, f"Menebus {tx.get('jumlah_kg')} kg ({karung}) di {tx.get('kios_id')} [Lahan {tx.get('luas_lahan_m2')} m²]"
    if tipe == "UPDATE_MERKLE_ROOT":
        return aktor or "Validator: Dinas Pertanian", f"Anchor Merkle Whitelist Root ({tx.get('new_merkle_root', '')[:16]}...)"
    if tipe == "SET_NEW_QUOTA_PERIOD":
        return aktor or "Validator: Dinas Pertanian", f"Sahkan Periode Baru #{tx.get('new_period')} ({tx.get('periode_label')})"
    if tipe == "UPDATE_KUOTA_PETANI":
        return aktor or "Validator: Dinas Pertanian", f"Ubah kuota {tx.get('pub_key', '')[:14]}...: {tx.get('kuota_lama_kg')} kg → {tx.get('kuota_baru_kg')} kg"
    if tipe == "REGISTER_KIOS":
        return aktor or "Validator: Dinas Pertanian", f"Daftarkan Kios {tx.get('kios_id')} (Wilayah {tx.get('wilayah_kode')})"
    if tipe == "REVOKE_KIOS":
        return aktor or "Validator: Dinas Pertanian", f"Cabut izin Kios {tx.get('kios_id')}"
    if tipe == "DISTRIBUSI_KARUNG":
        return aktor or "Validator: PT Pupuk Indonesia", f"Kirim karung {tx.get('kode_karung')} ({tx.get('jenis', 'UREA')} {tx.get('berat_kg')} kg) ke {tx.get('kios_id')}"
    if tipe == "VOTE_VALIDATOR":
        return aktor or f"Validator: {tx.get('validator_pengusul')}", f"Vote {tx.get('aksi')} validator {tx.get('target_validator_id')}"
    return aktor or "Sistem", tipe


def render_page(session: dict | None, msg: str = "", msg_type: str = "success") -> str:
    chain_resp = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"})
    chain = chain_resp.get("chain", [])
    mempool_size = chain_resp.get("mempool_size", 0)
    connected_node_id = chain_resp.get("node_identity", NODE_ADDR)
    connected_node_pub = chain_resp.get("node_public_key", "-")
    is_node_validator = bool(chain_resp.get("is_validator", False))
    active_val_id = chain_resp.get("active_validator_id")
    peers_count = chain_resp.get("peers_count", 0)
    slot_duration = chain_resp.get("slot_duration_sec", 6)
    onchain_state = chain_resp.get("current_state", {})
    contract_info = chain_resp.get("contract_info") or onchain_state.get("contract_info", {})
    contract_addr = contract_info.get("address", "-")

    current_period = onchain_state.get("current_period", 1)
    periode_label = onchain_state.get("periode_label", "2026-MT1")
    petani_onchain = onchain_state.get("petani", {})
    karung_onchain = onchain_state.get("karung_pupuk", {})
    validators_onchain = onchain_state.get("validators", {})
    kios_onchain = onchain_state.get("kios_terdaftar", {})
    proposals_onchain = onchain_state.get("proposal_validator", {})
    erdkk_root = onchain_state.get("erdkk_merkle_root", "-")

    # State-Driven UI: hak akses berdasarkan login & status on-chain node lokal
    user_role = session.get("role", "") if session else ""
    can_kios = bool(session and user_role == "DISTRIBUTOR" and KIOS_PRIV_HEX)
    can_dinas = bool(session and user_role == "DINAS" and active_val_id == "VAL_DINAS_PERTANIAN")
    can_pupuk = bool(session and user_role == "PT_PUPUK" and active_val_id == "VAL_PT_PUPUK")
    can_vote = bool(session and user_role in VALIDATOR_ROLES and is_node_validator and MY_PRIV_HEX)

    active_vals_count = sum(1 for v in validators_onchain.values() if v.get("status") == "ACTIVE")
    quorum_needed = (active_vals_count // 2) + 1 if active_vals_count > 0 else 1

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
        auth_bar_html = f"""
        <div class="card" style="background:#fffbeb; border:1px solid #f59e0b; padding:14px 18px">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px">
                <div style="font-size:13px; color:#92400e">
                    <strong>Block Explorer Publik (Read-Only):</strong> Pendaftaran petani dilakukan terpisah di
                    <a href="{esc(OFFCHAIN_API_URL)}" target="_blank" style="color:#b45309; font-weight:700">Portal Off-Chain ({esc(OFFCHAIN_API_URL)})</a>.
                    Operator instansi silakan login untuk eksekusi transaksi node ini.
                </div>
                <form method="POST" action="/login" style="display:flex; gap:8px; align-items:center; margin:0">
                    <input name="username" placeholder="Username" required style="width:120px; margin:0; padding:6px 8px">
                    <input type="password" name="password" placeholder="Password" required style="width:120px; margin:0; padding:6px 8px">
                    <button type="submit" style="background:#0f172a; color:white; border:none; padding:7px 14px; border-radius:6px; font-weight:600; cursor:pointer">Login</button>
                </form>
            </div>
        </div>
        """

    alert_html = ""
    if msg:
        bg = "#dcfce7; color:#166534; border:1px solid #86efac" if msg_type == "success" else "#fee2e2; color:#991b1b; border:1px solid #fca5a5"
        alert_html = f'<div style="padding:14px 18px; border-radius:8px; margin-bottom:20px; font-weight:600; background:{bg};">{esc(msg)}</div>'

    # Panel Kios (mengambil challenge & verifikasi biometrik dari Portal Off-Chain API, tanpa Supabase)
    kios_panel_html = ""
    if can_kios:
        chal_res = call_offchain_oracle("/api/offchain/challenge", method="GET")
        chal_tok = chal_res.get("challenge_token", "")
        kios_panel_html = f"""
        <div class="card">
            <h3>1. Penebusan Pupuk di Kios (Non-Custodial ECDSA + Off-Chain Oracle)</h3>
            <p style="font-size:12px; color:#0f766e; margin-top:-4px; margin-bottom:10px">
                Kios tidak menyimpan database petani. Verifikasi wajah &amp; Merkle Proof dimintakan ke Oracle Off-Chain, lalu transaksi ditandatangani oleh <strong>PIN Petani di browser</strong> &amp; <strong>KIOS_PRIV_KEY</strong>.
            </p>
            <form method="POST" action="/kios/tebus" onsubmit="return signKiosRedemption(event)">
                <div style="border:1px solid #cbd5e1; background:#f8fafc; border-radius:8px; padding:12px; margin-bottom:12px">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px">
                        <strong style="font-size:13px">Biometrik Wajah + Liveness Check</strong>
                        <span id="kios_status" style="font-size:11px; font-weight:700; color:#b45309; background:#fef3c7; padding:2px 8px; border-radius:10px">Belum Dipindai</span>
                    </div>
                    <div style="position:relative; width:100%; max-width:320px; margin:0 auto 8px auto; background:#0f172a; border-radius:8px; overflow:hidden; aspect-ratio:4/3">
                        <video id="kios_video" autoplay playsinline muted style="width:100%; height:100%; object-fit:cover; transform:scaleX(-1)"></video>
                    </div>
                    <div style="display:flex; gap:8px; margin-bottom:8px">
                        <button type="button" onclick="startFaceCam()" style="flex:1; background:#334155; color:white; border:none; padding:7px; border-radius:6px; font-size:12px; cursor:pointer">1. Buka Kamera</button>
                        <button type="button" onclick="captureFaceWithLiveness()" style="flex:1; background:#0284c7; color:white; border:none; padding:7px; border-radius:6px; font-size:12px; cursor:pointer">2. Scan Wajah + Gerak Kepala</button>
                    </div>
                    <input type="hidden" name="challenge_token" value="{esc(chal_tok)}">
                    <input type="hidden" id="kios_liveness_ok" name="liveness_ok" value="0">
                    <input type="text" id="kios_face_code" name="face_code" placeholder="Otomatis terisi FACEEMB1:..." required readonly style="background:#e2e8f0; font-family:monospace; font-size:11px; margin-bottom:0">
                </div>

                <div class="grid-2" style="gap:10px">
                    <div><label>NIK Petani</label><input id="kios_nik" name="nik" placeholder="7201020" required></div>
                    <div><label>PIN Rahasia (Lokal di Browser)</label><input id="kios_pin" type="password" placeholder="123456" required></div>
                </div>
                <div class="grid-2" style="gap:10px">
                    <div>
                        <label>ID Kios Penyalur</label>
                        <input id="kios_id" name="kios_id" value="{esc(KIOS_ID_DEFAULT)}" readonly style="background:#e2e8f0; font-weight:600" required>
                    </div>
                    <div>
                        <label>Kode Karung Pupuk</label>
                        <input id="kios_karung" name="kode_karung" placeholder="KRG-2026-001" required>
                    </div>
                </div>
                <input type="hidden" id="kios_pub_key" name="pub_key">
                <input type="hidden" id="kios_tx_timestamp" name="tx_timestamp">
                <input type="hidden" id="kios_farmer_signature" name="farmer_signature">
                <button class="btn" type="submit" style="background:#16a34a">Tanda Tangani di Klien &amp; Tebus Pupuk</button>
            </form>
        </div>
        """

    # Panel Governance (State-Driven UI: terbuka otomatis pada node mana pun yang berstatus ACTIVE di smart contract)
    governance_html = ""
    if can_vote:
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
                if active_val_id not in voters:
                    quick_btn = f"""
                    <form method="POST" action="/validator/vote" style="margin-top:6px">
                        <input type="hidden" name="aksi" value="{esc(p_aksi)}">
                        <input type="hidden" name="target_id" value="{esc(p_target)}">
                        <input type="hidden" name="target_pub" value="{esc(p_pub)}">
                        <button type="submit" style="background:#0f766e; color:white; border:none; padding:5px 10px; border-radius:5px; font-size:11px; font-weight:600; cursor:pointer">
                            Setujui Proposal sebagai {esc(active_val_id)}
                        </button>
                    </form>
                    """
                prop_cards.append(f"<div style='margin-bottom:6px'>• <strong>{esc(prop_key)}</strong> — Suara: {len(voters)}/{quorum_needed} ({esc(', '.join(voters))}){quick_btn}</div>")
            proposal_info = f"<div style='font-size:12px; color:#b45309; background:#fef3c7; padding:10px; border-radius:6px; margin-bottom:12px'><strong>Proposal Pending Kuorum:</strong><div style='margin-top:6px'>{''.join(prop_cards)}</div></div>"

        governance_html = f"""
        <div class="card">
            <h3>Tata Kelola Konsorsium PoA — Suara Node: {esc(active_val_id)} (Quorum &ge; {quorum_needed}/{active_vals_count})</h3>
            {proposal_info}
            <form method="POST" action="/validator/vote">
                <div class="grid-2" style="gap:10px">
                    <div><label>Aksi Quorum</label><select name="aksi"><option value="TAMBAH">TAMBAH Validator Baru</option><option value="CABUT">CABUT Validator</option></select></div>
                    <div><label>ID Target Validator</label><input name="target_id" placeholder="NODE_OMBUDSMAN" required></div>
                </div>
                <label>Public Key Target (66 hex terkompresi)</label>
                <input name="target_pub" placeholder="02/03...">
                <button class="btn" type="submit" style="background:#0f766e">Tanda Tangani Suara dengan MY_PRIV_KEY Node Ini</button>
            </form>
        </div>
        """

    dinas_onchain_html = ""
    if can_dinas:
        next_period_num = current_period + 1
        dinas_onchain_html = f"""
        <div class="card">
            <h3>Otoritas On-Chain Dinas Pertanian (Periode &amp; Registrasi Kios)</h3>
            <form method="POST" action="/set_period">
                <div class="grid-2" style="gap:10px">
                    <div><label>Nomor Periode Baru</label><input type="number" name="new_period" value="{next_period_num}" required></div>
                    <div><label>Label Musim Tanam</label><input type="text" name="periode_label" value="2026-MT{next_period_num}" required></div>
                </div>
                <input name="new_merkle_root" placeholder="Merkle Root Whitelist Baru (64 hex)" required>
                <button class="btn" type="submit" style="background:#b45309">Sahkan Periode Baru (Reset Kuota O(1))</button>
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

    pupuk_html = ""
    if can_pupuk:
        pupuk_html = """
        <div class="card">
            <h3>Logistik Batch Produsen Pupuk (Cek Plafon Stok Wilayah)</h3>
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
        """

    # Tabel realisasi kuota on-chain (hanya pseudonim public key, zero PII!)
    rows_realisasi = ""
    prefix = f"{current_period}:"
    for key, rec in petani_onchain.items():
        if not key.startswith(prefix):
            continue
        pub = key[len(prefix):]
        blk_badge = f"Blok #{rec['block_index']}" if rec.get("block_index") is not None else "Mempool"
        rows_realisasi += f"""
        <tr>
            <td><code style="font-size:11px">{esc(pub[:26])}...</code><br><small style="color:#64748b">Nonce: {rec.get('nonce', 0)}</small></td>
            <td>{esc(rec.get('id_lahan', '-'))} ({esc(rec.get('wilayah_kode', '-'))})</td>
            <td>{rec.get('luas_lahan_m2', 0):,} m&sup2; ({esc(rec.get('komoditas', '-'))})</td>
            <td><strong>{rec.get('sisa_kuota_kg', 0)} kg</strong> / {rec.get('kuota_awal_kg', 0)} kg</td>
            <td><span style="background:#e0f2fe; color:#0369a1; padding:2px 8px; border-radius:8px; font-size:11px; font-weight:700">{esc(blk_badge)}</span></td>
            <td><span style="background:#16a34a; color:white; padding:3px 8px; border-radius:12px; font-size:11px">{esc(rec.get('status', 'ACTIVE'))}</span></td>
        </tr>
        """

    rows_karung = ""
    for kode, k in karung_onchain.items():
        st_color = "#16a34a" if k["status"] == "STOK_KIOS" else ("#dc2626" if k["status"] == "TERPAKAI" else "#d97706")
        blk_k = f"Blok #{k['block_index']}" if k.get("block_index") is not None else "Genesis"
        pub_pemilik = k.get("pemilik_pub_key")
        pemilik_html = f"<code style='font-size:11px'>{esc(pub_pemilik[:22])}...</code>" if pub_pemilik else "-"
        rows_karung += f"""
        <tr>
            <td><strong>{esc(kode)}</strong></td>
            <td>{esc(k['jenis'])} ({k['berat_kg']} kg)</td>
            <td>{esc(k['kios_id'])}</td>
            <td><span style="background:#e0f2fe; color:#0369a1; padding:2px 7px; border-radius:8px; font-size:11px; font-weight:700">{esc(blk_k)}</span></td>
            <td><span style="background:{st_color}; color:white; padding:3px 8px; border-radius:12px; font-size:12px">{esc(k['status'])}</span></td>
            <td>{pemilik_html}</td>
        </tr>
        """

    blocks_html = ""
    for b in reversed(chain):
        waktu = "Genesis Block" if b["timestamp"] == 0 else datetime.fromtimestamp(b["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")
        tx_summary = json.dumps(b["transactions_data"], indent=2)
        sig_val = b.get("signature_validator") or b.get("signature") or "-"
        blk_hash = b.get("hash", "-")

        tx_badges_html = ""
        if b["index"] == 0:
            tx_badges_html = f"<div style='font-size:12px; color:#475569; margin-top:6px'>• <strong>Deploy Smart Contract &amp; Genesis:</strong> Alamat <code>{esc(contract_addr)}</code>, Periode 2026-MT1 &amp; 3 Validator PoA</div>"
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
                <strong>Blok #{b['index']} — Validator PoA: <span style="color:#2563eb">{esc(b['validator_id'])}</span> | Sig ECDSA: <code style="color:#0f766e">{esc(sig_val[:16])}...</code></strong>
                <span style="color:#64748b; font-size:13px">{esc(waktu)}</span>
            </div>
            <div style="font-size:12px; color:#334155; line-height:1.6">
                <div><strong>Hash:</strong> <code>{esc(blk_hash[:28])}...</code> | <strong>Prev Hash:</strong> <code>{esc(b['previous_hash'][:28])}...</code></div>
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

    node_role_badge = f"VALIDATOR AKTIF ({esc(active_val_id)})" if is_node_validator else "FULL NODE / OBSERVER"

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>e-RDKK Blockchain Node Explorer ({esc(connected_node_id)})</title>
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
                <h1 style="margin-bottom:4px">Node Konsorsium Blockchain e-RDKK ({esc(connected_node_id)})</h1>
                <div style="color:#94a3b8; font-size:14px">Pure On-Chain Ledger (Tanpa Akses Supabase Langsung • Single-Key Node Isolation)</div>
                <div style="margin-top:8px">
                    <span style="background:#1e293b; color:#fde047; padding:3px 10px; border-radius:6px; font-size:12px; font-weight:600; margin-right:6px">Periode: {esc(periode_label)} (#{current_period})</span>
                    <span style="background:#1e293b; color:#38bdf8; padding:3px 10px; border-radius:6px; font-size:12px; font-weight:600; margin-right:6px">Portal: {esc(WEB_ROLE)}</span>
                    <span style="background:#1e293b; color:#a7f3d0; padding:3px 10px; border-radius:6px; font-size:12px; font-weight:600">Status Node: {node_role_badge}</span>
                </div>
            </div>
            <div style="text-align:right">
                <div style="font-size:13px; color:#38bdf8">Total Blok: <strong>{len(chain)}</strong> | Mempool: <strong>{mempool_size}</strong> | Peers: <strong>{peers_count}</strong> | Slot PoA: <strong>{slot_duration}s</strong></div>
                <div style="font-size:11px; color:#fde047; margin-top:4px">Smart Contract: <code>{esc(contract_addr)}</code></div>
                <div style="font-size:11px; color:#94a3b8; margin-top:2px">On-Chain Whitelist Root: <code>{esc(erdkk_root[:24])}...</code></div>
                <div style="font-size:11px; color:#a7f3d0; margin-top:2px">Node PubKey: <code>{esc(connected_node_pub[:26])}...</code></div>
            </div>
        </div>
        <div style="margin-top:14px; padding-top:12px; border-top:1px solid #1e293b; display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px">
            <div><span style="font-size:12px; color:#94a3b8; margin-right:8px">Validator PoA:</span> {val_badges}</div>
            <div><span style="font-size:12px; color:#94a3b8; margin-right:8px">Kios Terdaftar:</span> {kios_badges}</div>
        </div>
    </div>

    {auth_bar_html}
    {alert_html}
    {kios_panel_html}
    {governance_html}
    {dinas_onchain_html}
    {pupuk_html}

    <div class="card">
        <h3>Realisasi Kuota Petani On-Chain — Periode {esc(periode_label)} (Pseudonim Public Key, Zero PII)</h3>
        <table>
            <thead><tr><th>Pseudonim Public Key</th><th>ID Lahan</th><th>Luas &amp; Komoditas</th><th>Sisa Kuota</th><th>Blok</th><th>Status</th></tr></thead>
            <tbody>{rows_realisasi or '<tr><td colspan="6" style="color:#64748b; text-align:center">Belum ada transaksi penebusan pada periode ini.</td></tr>'}</tbody>
        </table>
    </div>

    <div class="grid-2">
        <div class="card">
            <h3>Pelacakan Karung Pupuk ({len(karung_onchain)} Karung)</h3>
            <table>
                <thead><tr><th>Kode Karung</th><th>Jenis</th><th>Kios</th><th>Blok</th><th>Status</th><th>Penerima (PubKey)</th></tr></thead>
                <tbody>{rows_karung}</tbody>
            </table>
        </div>
        <div class="card">
            <h3>Verifikasi Integritas &amp; Replay State On-Chain</h3>
            <form method="POST" action="/verify-chain" style="margin-bottom:10px">
                <button class="btn" type="submit" style="background:#0284c7">1. Verifikasi Integritas Seluruh Chain PoA</button>
            </form>
            <form method="POST" action="/tamper-demo" style="margin-bottom:10px">
                <button class="btn" type="submit" style="background:#dc2626">2. Jalankan Simulasi Serangan Tampering Blok</button>
            </form>
            <form method="POST" action="/replay-chain">
                <button class="btn" type="submit" style="background:#0f766e">3. Replay Chain dari Blok #0</button>
            </form>
        </div>
    </div>

    <div class="card">
        <h3>Blockchain Explorer (SQLite WAL Ledger Node Lokal)</h3>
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
    while (newR !== 0n) {{ const q = r / newR; [t, newT] = [newT, t - q * newT]; [r, newR] = [newR, r - q * newR]; }}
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
    while (d > 0n) {{ if (d & 1n) R = ptAdd(R, A); A = ptAdd(A, A); d >>= 1n; }}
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
    return {{ privInt, pubHex: prefix + pubPt[0].toString(16).padStart(64, '0') }};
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
    const der = [0x30, 2 + rDer.length + 2 + sDer.length, 0x02, rDer.length, ...rDer, 0x02, sDer.length, ...sDer];
    return der.map(b => b.toString(16).padStart(2, '0')).join('');
}}
async function signKiosRedemption(ev) {{
    ev.preventDefault();
    const nik = document.getElementById('kios_nik').value.trim();
    const pin = document.getElementById('kios_pin').value.trim();
    const kiosId = document.getElementById('kios_id').value.trim();
    const karungList = document.getElementById('kios_karung').value.split(',').map(s => s.trim()).filter(Boolean);
    if (!karungList.length || pin.length < 4) {{ alert('Lengkapi PIN dan kode karung.'); return false; }}

    const kp = await deriveClientFarmerKeypair(nik, pin);
    const infoResp = await fetch('/api/farmer-nonce?pub_key=' + encodeURIComponent(kp.pubHex) + '&karung=' + encodeURIComponent(karungList.join(',')));
    const info = await infoResp.json();
    if (info.status !== 'OK') {{ alert(info.error || 'Gagal memeriksa nonce/karung.'); return false; }}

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
let modelsLoaded = false;
async function ensureModels(badge) {{
    if (modelsLoaded) return true;
    badge.textContent = 'Memuat Model AI...';
    await Promise.all([
        faceapi.nets.ssdMobilenetv1.loadFromUri(MODEL_URL),
        faceapi.nets.faceLandmark68Net.loadFromUri(MODEL_URL),
        faceapi.nets.faceRecognitionNet.loadFromUri(MODEL_URL)
    ]);
    modelsLoaded = true;
    return true;
}}
async function startFaceCam() {{
    const video = document.getElementById('kios_video');
    const badge = document.getElementById('kios_status');
    await ensureModels(badge);
    video.srcObject = await navigator.mediaDevices.getUserMedia({{ video: {{ facingMode: 'user' }}, audio: false }});
    badge.textContent = 'Kamera Aktif';
}}
async function captureFaceWithLiveness() {{
    const video = document.getElementById('kios_video');
    const badge = document.getElementById('kios_status');
    if (!video.videoWidth) {{ alert('Buka kamera terlebih dahulu.'); return; }}
    await ensureModels(badge);
    badge.textContent = 'Uji Liveness: Gerakkan Kepala...';
    const captured = [];
    for (let i = 0; i < 5; i++) {{
        const dets = await faceapi.detectAllFaces(video, new faceapi.SsdMobilenetv1Options({{ minConfidence: 0.6 }})).withFaceLandmarks().withFaceDescriptors();
        if (dets.length > 1) {{ alert('Terdeteksi lebih dari 1 wajah.'); return; }}
        if (dets.length === 1) {{
            const pts = dets[0].landmarks.positions;
            const yaw = (pts[30].x - pts[1].x) / Math.max(1, pts[15].x - pts[1].x);
            captured.push({{ desc: dets[0].descriptor, yaw, err: Math.abs(yaw - 0.5) }});
        }}
        await new Promise(r => setTimeout(r, 220));
    }}
    if (captured.length < 2) {{ alert('Wajah kurang jelas.'); return; }}
    const yaws = captured.map(c => c.yaw);
    if (Math.max(...yaws) - Math.min(...yaws) < 0.035) {{ alert('Liveness gagal: gerakkan kepala sedikit saat memindai.'); return; }}
    captured.sort((a, b) => a.err - b.err);
    const best = captured.slice(0, 2);
    const avg = new Float32Array(128);
    for (const f of best) for (let j = 0; j < 128; j++) avg[j] += f.desc[j] / best.length;
    document.getElementById('kios_face_code').value = 'FACEEMB1:' + Array.from(avg).map(v => Number(v).toFixed(5)).join(',');
    document.getElementById('kios_liveness_ok').value = '1';
    badge.textContent = 'Biometrik 128-D Terkunci';
    badge.style.background = '#dcfce7';
    badge.style.color = '#166534';
}}
</script>
</body>
</html>"""


@app.get("/")
def index():
    return render_page(current_session(), msg=request.args.get("msg", ""), msg_type=request.args.get("type", "success"))


@app.get("/api/farmer-nonce")
def api_farmer_nonce():
    pub_key = request.args.get("pub_key", "").strip()
    karung_list = expand_kode_karung(request.args.get("karung", ""))
    oc = send_tcp_request(NODE_ADDR, {"action": "CEK_KUOTA", "pub_key": pub_key})
    total_kg = 0
    for kode in karung_list:
        krg = send_tcp_request(NODE_ADDR, {"action": "CEK_KARUNG", "kode_karung": kode})
        if krg.get("status") != "OK":
            return jsonify({"status": "ERROR", "error": krg.get("error", "Karung tidak valid")}), 400
        total_kg += int(krg["berat_kg"])
    return jsonify({"status": "OK", "nonce": oc.get("nonce", 0), "total_kg": total_kg})


@app.post("/login")
def login():
    form = get_form_data()
    uname = form.get("username", "").strip()
    pwd = form.get("password", "").strip()
    acct = PORTAL_ACCOUNTS.get(uname)
    if not acct or not acct["password"] or not hmac.compare_digest(acct["password"], pwd):
        return redirect_with_msg("Login gagal: Username/password salah atau tidak dikonfigurasi pada node ini.", "error")

    portal_role = os.environ.get("WEB_ROLE", "ALL").strip().upper()
    target_role = acct["role"]

    if portal_role != "ALL" and target_role != portal_role:
        return redirect_with_msg(
            f"Akses ditolak: Akun {target_role} tidak sesuai dengan peran portal ini ({portal_role}).",
            "error",
        )

    if target_role == "DISTRIBUTOR" and not KIOS_PRIV_HEX:
        return redirect_with_msg(
            "Akses ditolak: Node/portal ini tidak menyimpan KIOS_PRIV_KEY.",
            "error",
        )

    if target_role in VALIDATOR_ROLES and not MY_PRIV_HEX:
        return redirect_with_msg(
            "Akses ditolak: Node/portal ini tidak menyimpan MY_PRIV_KEY validator.",
            "error",
        )

    token = build_session_token(uname, acct["role"])
    return redirect_with_msg(f"Selamat datang, {acct['label']}!", "success", set_token=token)


@app.post("/logout")
def logout():
    return redirect_with_msg("Sesi ditutup.", "success", clear_cookie=True)


@app.post("/kios/tebus")
def kios_tebus():
    session = current_session()
    if not session or session.get("role") != "DISTRIBUTOR":
        return redirect_with_msg("Akses ditolak: Login sebagai Operator Kios terlebih dahulu.", "error")
    if not KIOS_PRIV_HEX:
        return redirect_with_msg("KIOS_PRIV_KEY belum dikonfigurasi pada terminal kios ini.", "error")

    form = get_form_data()
    nik = form["nik"].strip()
    face_code = form["face_code"].strip()
    kios_id = form["kios_id"].strip()
    karung_list = expand_kode_karung(form["kode_karung"])
    client_pub_key = form.get("pub_key", "").strip()
    client_ts = float(form.get("tx_timestamp", "0"))
    sig_petani = form.get("farmer_signature", "").strip()
    liveness_ok = str(form.get("liveness_ok", "0")) == "1"

    chain_info = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"})
    onchain_root = chain_info.get("current_state", {}).get("erdkk_merkle_root", "")

    # Minta verifikasi biometrik & Merkle Proof ke Portal Off-Chain API (tanpa akses langsung ke Supabase)
    oracle_res = call_offchain_oracle(
        "/api/offchain/oracle-verify",
        method="POST",
        payload={
            "nik": nik,
            "live_face_code": face_code,
            "onchain_merkle_root": onchain_root,
            "challenge_token": form.get("challenge_token", "").strip(),
            "liveness_ok": liveness_ok,
        },
    )
    if oracle_res.get("status") != "OK":
        return redirect_with_msg(oracle_res.get("error", "Verifikasi Oracle Off-Chain gagal."), "error")

    petani = oracle_res["data"]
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

    expires_at = client_ts + 90.0
    kios_priv = load_private_key_from_hex(KIOS_PRIV_HEX)
    oracle_sig = sign_data_ecc(kios_priv, f"ORACLE_OK:{client_pub_key}:{kios_id}:{onchain_root}:{client_ts}:{expires_at}")
    del kios_priv

    tx = {
        "tipe": "TEBUS_PUPUK",
        "aktor": f"Petani: {petani['nama']}",
        "public_key_petani_hex": client_pub_key,
        "id_lahan": petani["id_lahan"],
        "wilayah_kode": petani["wilayah_kode"],
        "luas_lahan_m2": petani["luas_lahan_m2"],
        "komoditas": petani["komoditas"],
        "kuota_awal_kg": petani["kuota_awal_kg"],
        "merkle_proof": petani["merkle_proof"],
        "jumlah_kg": total_kg,
        "kios_id": kios_id,
        "kode_karung_list": karung_list,
        "nonce": nonce,
        "timestamp": client_ts,
        "oracle_expires_at": expires_at,
        "oracle_signature": oracle_sig,
        "signature": sig_petani,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(node_res.get("error", "Transaksi ditolak node"), "error")
    return redirect_with_msg(
        f"Biometrik ({petani['similarity_pct']}% match) & Merkle Proof sah! Penebusan {total_kg} kg oleh {petani['nama']} dikirim ke P2P!"
    )


@app.post("/validator/vote")
def validator_vote():
    session = current_session()
    chain_info = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"})
    active_val_id = chain_info.get("active_validator_id")
    if (
        not session
        or session.get("role") not in VALIDATOR_ROLES
        or not active_val_id
        or not MY_PRIV_HEX
    ):
        return redirect_with_msg("Akses ditolak: Node ini bukan validator aktif, role tidak berwenang, atau MY_PRIV_KEY belum disetel.", "error")

    form = get_form_data()
    aksi = form["aksi"].strip().upper()
    target_id = form["target_id"].strip()
    target_pub = form.get("target_pub", "").strip()

    ts = time.time()
    val_priv = load_private_key_from_hex(MY_PRIV_HEX)
    sig = sign_data_ecc(val_priv, f"VOTE:{active_val_id}:{aksi}:{target_id}:{target_pub}:{ts}")
    del val_priv

    tx = {
        "tipe": "VOTE_VALIDATOR",
        "aktor": f"Konsorsium: {active_val_id}",
        "validator_pengusul": active_val_id,
        "aksi": aksi,
        "target_validator_id": target_id,
        "target_pub_key": target_pub,
        "timestamp": ts,
        "signature": sig,
    }
    node_res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if node_res.get("status") != "OK":
        return redirect_with_msg(node_res.get("error", "Gagal mengirim suara voting"), "error")
    return redirect_with_msg(f"Suara {aksi} untuk {target_id} dari {active_val_id} berhasil dicatat!")


@app.post("/set_period")
def set_period():
    session = current_session()
    if not session or session.get("role") != "DINAS" or not MY_PRIV_HEX:
        return redirect_with_msg("Akses ditolak.", "error")
    form = get_form_data()
    new_period = int(form.get("new_period", "2"))
    periode_label = form.get("periode_label", f"2026-MT{new_period}").strip()
    new_root = form.get("new_merkle_root", "").strip()
    ts = time.time()
    dinas_priv = load_private_key_from_hex(MY_PRIV_HEX)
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


@app.post("/kios/register")
def kios_register():
    session = current_session()
    if not session or session.get("role") != "DINAS" or not MY_PRIV_HEX:
        return redirect_with_msg("Akses ditolak.", "error")
    form = get_form_data()
    kios_id = form["kios_id"].strip()
    kios_pub = form["kios_pub_key"].strip()
    wilayah = form.get("wilayah_kode", "PALU").strip().upper()
    ts = time.time()
    dinas_priv = load_private_key_from_hex(MY_PRIV_HEX)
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
    if not session or session.get("role") != "DINAS" or not MY_PRIV_HEX:
        return redirect_with_msg("Akses ditolak.", "error")
    form = get_form_data()
    kios_id = form["kios_id"].strip()
    ts = time.time()
    dinas_priv = load_private_key_from_hex(MY_PRIV_HEX)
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


@app.post("/karung/distribusi")
def distribusi_karung():
    session = current_session()
    if not session or session.get("role") != "PT_PUPUK" or not MY_PRIV_HEX:
        return redirect_with_msg("Akses ditolak.", "error")
    form = get_form_data()
    daftar_kode = expand_kode_karung(form["kode_karung"])
    berat = int(form.get("berat_kg", "50"))
    jenis = form.get("jenis", "UREA").strip().upper()
    kios = form["kios_id"].strip()

    pupuk_priv = load_private_key_from_hex(MY_PRIV_HEX)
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
    return redirect_with_msg(res.get("pesan", "Replay rantai selesai."), "success" if res.get("status") == "OK" else "error")


if __name__ == "__main__":
    port = int(os.environ.get("WEB_PORT", "8000"))
    print(f"Node Explorer & Portal Konsorsium aktif di http://0.0.0.0:{port} (Node: {NODE_ADDR} | Role: {WEB_ROLE})")
    app.run(host="0.0.0.0", port=port, threaded=True)