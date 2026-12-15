# src/portal_daftar.py
import hashlib
import hmac
import html
import os
import time
import urllib.parse

from flask import Flask, jsonify, make_response, redirect, request

from core.crypto_utils import load_private_key_from_hex, sign_data_ecc
from core.network import send_tcp_request
from core.smart_contract import SmartContractERDK
from offchain_db import OffChainDatabase

app = Flask(__name__)

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_DATA_DIR = os.path.join(BASE_DIR, "data")

NODE_ADDR = os.environ.get("BLOCKCHAIN_NODE", "127.0.0.1:5001").strip()
DINAS_PRIV_HEX = os.environ.get("DINAS_PRIV_KEY", "").strip()
DINAS_PASS = os.environ.get("DINAS_PASS", "").strip()
ORACLE_API_KEY = os.environ.get("ORACLE_API_KEY", "").strip()

_SESSION_RAW = os.environ.get("SESSION_SECRET", "").strip()
if not _SESSION_RAW:
    raise RuntimeError("SESSION_SECRET belum disetel pada portal pendaftaran off-chain.")
SESSION_SECRET = _SESSION_RAW.encode("utf-8")
SESSION_TTL_SEC = 8 * 3600

DB = OffChainDatabase(os.environ.get("OFFCHAIN_DB_PATH", os.path.join(DEFAULT_DATA_DIR, "erdkk_offchain.db")))


def esc(val) -> str:
    return html.escape(str(val))


def is_dinas_logged_in() -> bool:
    raw = request.cookies.get("offchain_dinas_session", "")
    parts = raw.split(":")
    if len(parts) != 3:
        return False
    role, exp_s, sig = parts
    try:
        if role != "DINAS" or time.time() > int(exp_s):
            return False
    except ValueError:
        return False
    expected = hmac.new(SESSION_SECRET, f"{role}:{exp_s}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return hmac.compare_digest(sig, expected)


def redirect_msg(msg: str, msg_type: str = "success", set_cookie: bool = False, clear_cookie: bool = False):
    q = urllib.parse.urlencode({"msg": msg, "type": msg_type})
    resp = make_response(redirect(f"/?{q}", code=303))
    if set_cookie:
        exp = int(time.time() + SESSION_TTL_SEC)
        sig = hmac.new(SESSION_SECRET, f"DINAS:{exp}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        resp.set_cookie("offchain_dinas_session", f"DINAS:{exp}:{sig}", max_age=SESSION_TTL_SEC, httponly=True, samesite="Strict")
    if clear_cookie:
        resp.set_cookie("offchain_dinas_session", "", max_age=0, httponly=True, samesite="Strict")
    return resp


def anchor_merkle_root_ke_blockchain(new_root: str, total_kuota_kg: int, catatan: str) -> tuple[bool, str]:
    if not DINAS_PRIV_HEX:
        return False, "DINAS_PRIV_KEY belum dikonfigurasi pada .env portal off-chain."
    ts = time.time()
    dinas_priv = load_private_key_from_hex(DINAS_PRIV_HEX)
    sig = sign_data_ecc(dinas_priv, f"MERKLE:{new_root}:{ts}")
    del dinas_priv

    tx = {
        "tipe": "UPDATE_MERKLE_ROOT",
        "aktor": f"Dinas Pertanian ({catatan})",
        "validator_pengirim": "VAL_DINAS_PERTANIAN",
        "new_merkle_root": new_root,
        "total_kuota_terdaftar_kg": int(total_kuota_kg),
        "timestamp": ts,
        "signature": sig,
    }
    res = send_tcp_request(NODE_ADDR, {"action": "NEW_TX", "payload": tx})
    if res.get("status") != "OK":
        return False, res.get("error", "Gagal mengirim Merkle Root ke node blockchain.")
    return True, new_root


# ------------------------------------------------------------------------------
# REST API OFF-CHAIN ORACLE (DIAKSES TERMINAL KIOS TANPA KUNCI SUPABASE)
# ------------------------------------------------------------------------------
def _check_oracle_auth() -> bool:
    if not ORACLE_API_KEY:
        return True
    provided = request.headers.get("X-Oracle-Key", "").strip()
    return hmac.compare_digest(provided, ORACLE_API_KEY)


@app.get("/api/offchain/challenge")
def api_issue_challenge():
    if not _check_oracle_auth():
        return jsonify({"status": "ERROR", "error": "Unauthorized Oracle API key"}), 401
    return jsonify({"status": "OK", "challenge_token": DB.challenges.issue_token()})


@app.post("/api/offchain/oracle-verify")
def api_oracle_verify():
    if not _check_oracle_auth():
        return jsonify({"status": "ERROR", "error": "Unauthorized Oracle API key"}), 401
    data = request.get_json(silent=True) or {}
    ok, res = DB.verifikasi_biometrik_oracle(
        nik=data.get("nik", ""),
        live_face_code=data.get("live_face_code", ""),
        onchain_merkle_root=data.get("onchain_merkle_root", ""),
        challenge_token=data.get("challenge_token", ""),
        liveness_ok=bool(data.get("liveness_ok", False)),
    )
    if not ok:
        return jsonify({"status": "ERROR", "error": res}), 400
    return jsonify({"status": "OK", "data": res})


# ------------------------------------------------------------------------------
# ANTARMUKA WEB PENDAFTARAN MANDIRI & VERIFIKASI DINAS (OFF-CHAIN)
# ------------------------------------------------------------------------------
@app.get("/")
def index():
    msg = request.args.get("msg", "")
    msg_type = request.args.get("type", "success")
    dinas_auth = is_dinas_logged_in()

    chain_info = send_tcp_request(NODE_ADDR, {"action": "GET_CHAIN"})
    onchain_root = chain_info.get("current_state", {}).get("erdkk_merkle_root", "-")
    offchain_root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=False)
    is_synced = (offchain_root == onchain_root) or (offchain_root == "0" * 64 and onchain_root == "0" * 64)

    all_farmers = DB.list_semua_petani()
    pending_list = [f for f in all_farmers if f["status"] == "PENDING"]
    approved_list = [f for f in all_farmers if f["status"] == "APPROVED"]

    alert_html = ""
    if msg:
        bg = "#dcfce7; color:#166534; border:1px solid #86efac" if msg_type == "success" else "#fee2e2; color:#991b1b; border:1px solid #fca5a5"
        alert_html = f'<div style="padding:14px 18px; border-radius:8px; margin-bottom:20px; font-weight:600; background:{bg};">{esc(msg)}</div>'

    if dinas_auth:
        auth_html = """
        <div style="background:#0f766e; color:white; padding:12px 16px; border-radius:8px; margin-bottom:18px; display:flex; justify-content:space-between; align-items:center">
            <div><strong>Mode Verifikator Dinas Pertanian Aktif</strong> — Pemeriksaan Lahan Off-Chain &amp; Anchoring Merkle Whitelist</div>
            <form method="POST" action="/logout" style="margin:0">
                <button type="submit" style="background:#ef4444; color:white; border:none; padding:6px 12px; border-radius:6px; cursor:pointer; font-weight:600">Logout</button>
            </form>
        </div>
        """
    else:
        auth_html = """
        <div class="card" style="background:#fffbeb; border:1px solid #f59e0b; padding:14px 18px">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px">
                <div style="font-size:13px; color:#92400e">
                    <strong>Login Petugas Dinas Pertanian:</strong> Untuk memverifikasi luas lahan pendaftar &amp; mengunci Merkle Root whitelist ke blockchain.
                </div>
                <form method="POST" action="/login" style="display:flex; gap:8px; margin:0">
                    <input type="password" name="password" placeholder="Password Dinas (.env.offchain)" required style="width:220px; margin:0">
                    <button type="submit" style="background:#0f172a; color:white; border:none; padding:8px 14px; border-radius:6px; font-weight:600; cursor:pointer">Login Dinas</button>
                </form>
            </div>
        </div>
        """

    pending_rows = ""
    for pf in pending_list:
        aksi = "<span style='color:#64748b; font-size:12px'>Menunggu verifikasi Dinas</span>"
        if dinas_auth:
            aksi = f"""
            <form method="POST" action="/dinas/approve" style="display:flex; gap:6px; align-items:center; flex-wrap:wrap; margin:0">
                <input type="hidden" name="farmer_id" value="{esc(pf['id'])}">
                <input type="number" name="luas_lahan_m2" value="{pf['luas_lahan_m2']}" min="100" max="20000" title="Luas terverifikasi (m2)" style="width:85px; margin:0; padding:4px 6px; font-size:12px">
                <select name="komoditas" style="width:105px; margin:0; padding:4px 6px; font-size:12px">
                    <option value="PADI" {"selected" if pf["komoditas"]=="PADI" else ""}>PADI</option>
                    <option value="JAGUNG" {"selected" if pf["komoditas"]=="JAGUNG" else ""}>JAGUNG</option>
                    <option value="KEDELAI" {"selected" if pf["komoditas"]=="KEDELAI" else ""}>KEDELAI</option>
                    <option value="HORTIKULTURA" {"selected" if pf["komoditas"]=="HORTIKULTURA" else ""}>HORTIKULTURA</option>
                </select>
                <button type="submit" style="background:#16a34a; color:white; border:none; padding:5px 10px; border-radius:5px; font-size:12px; font-weight:600; cursor:pointer">Setujui &amp; Anchor</button>
            </form>
            <form method="POST" action="/dinas/revoke" style="margin-top:4px">
                <input type="hidden" name="farmer_id" value="{esc(pf['id'])}">
                <button type="submit" style="background:#ef4444; color:white; border:none; padding:4px 8px; border-radius:5px; font-size:11px; cursor:pointer">Tolak</button>
            </form>
            """
        pending_rows += f"""
        <tr>
            <td><strong>{esc(pf['nama'])}</strong><br><small style="color:#64748b">NIK-HMAC: <code>{esc(pf['nik_hash'][:14])}...</code></small></td>
            <td>{esc(pf['id_lahan'])} ({esc(pf['wilayah_kode'])})</td>
            <td><strong>{pf['luas_lahan_m2']:,} m&sup2;</strong> ({pf['luas_lahan_m2']/10000:.2f} ha)<br><small>{esc(pf['komoditas'])}</small></td>
            <td><span style="background:#e0f2fe; color:#0369a1; padding:3px 8px; border-radius:8px; font-weight:700">{pf['kuota_awal_kg']} kg</span><br><small style="color:#64748b">Rumus SC</small></td>
            <td><code style="font-size:11px">{esc(pf['pub_key'][:20])}...</code></td>
            <td>{aksi}</td>
        </tr>
        """

    approved_rows = ""
    for ap in approved_list:
        aksi_ap = "-"
        if dinas_auth:
            aksi_ap = f"""
            <form method="POST" action="/dinas/update-lahan" style="display:flex; gap:5px; align-items:center; margin-bottom:4px">
                <input type="hidden" name="farmer_id" value="{esc(ap['id'])}">
                <input type="number" name="luas_lahan_m2" value="{ap['luas_lahan_m2']}" min="100" max="20000" style="width:80px; margin:0; padding:4px; font-size:11px">
                <select name="komoditas" style="width:95px; margin:0; padding:4px; font-size:11px">
                    <option value="PADI" {"selected" if ap["komoditas"]=="PADI" else ""}>PADI</option>
                    <option value="JAGUNG" {"selected" if ap["komoditas"]=="JAGUNG" else ""}>JAGUNG</option>
                    <option value="KEDELAI" {"selected" if ap["komoditas"]=="KEDELAI" else ""}>KEDELAI</option>
                    <option value="HORTIKULTURA" {"selected" if ap["komoditas"]=="HORTIKULTURA" else ""}>HORTIKULTURA</option>
                </select>
                <button type="submit" style="background:#0284c7; color:white; border:none; padding:4px 8px; border-radius:4px; font-size:11px; cursor:pointer">Ubah Lahan</button>
            </form>
            <form method="POST" action="/dinas/revoke" style="margin:0">
                <input type="hidden" name="farmer_id" value="{esc(ap['id'])}">
                <button type="submit" style="background:#dc2626; color:white; border:none; padding:4px 8px; border-radius:4px; font-size:11px; cursor:pointer">Cabut Whitelist</button>
            </form>
            """
        approved_rows += f"""
        <tr>
            <td><strong>{esc(ap['nama'])}</strong><br><small style="color:#64748b">NIK-HMAC: <code>{esc(ap['nik_hash'][:14])}...</code></small></td>
            <td>{esc(ap['id_lahan'])} ({esc(ap['wilayah_kode'])})</td>
            <td>{ap['luas_lahan_m2']:,} m&sup2; ({esc(ap['komoditas'])})</td>
            <td><strong>{ap['kuota_awal_kg']} kg</strong> (Otomatis SC)</td>
            <td><code style="font-size:11px">{esc(ap['pub_key'][:20])}...</code><br><small style="color:#0f766e">Proof: {len(ap.get('merkle_proof') or [])} hash</small></td>
            <td>{aksi_ap}</td>
        </tr>
        """

    sync_btn_html = ""
    if dinas_auth and not is_synced:
        sync_btn_html = """
        <form method="POST" action="/dinas/sync-merkle" style="margin:0">
            <button type="submit" style="background:#b45309; color:white; border:none; padding:7px 14px; border-radius:6px; font-weight:600; cursor:pointer">
                Anchor Merkle Root ke Blockchain Sekarang
            </button>
        </form>
        """

    challenge_tok = DB.challenges.issue_token()
    db_label = "Supabase Cloud (Terisolasi di Portal Off-Chain)" if DB.use_supabase else "SQLite Lokal Off-Chain"

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <title>Portal Pendaftaran &amp; Verifikasi e-RDKK (Off-Chain)</title>
    <script defer src="https://cdn.jsdelivr.net/npm/@vladmandic/face-api/dist/face-api.js"></script>
    <style>
        body {{ font-family: system-ui, -apple-system, sans-serif; background:#f1f5f9; color:#0f172a; margin:0; padding:24px; }}
        .container {{ max-width:1160px; margin:0 auto; }}
        .card {{ background:white; border-radius:12px; padding:20px; box-shadow:0 1px 3px rgba(0,0,0,0.08); margin-bottom:20px; }}
        .grid-2 {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; }}
        label {{ display:block; font-size:13px; font-weight:600; margin-bottom:4px; color:#334155; }}
        input, select {{ width:100%; padding:8px 10px; border:1px solid #cbd5e1; border-radius:6px; margin-bottom:10px; box-sizing:border-box; }}
        button.btn {{ background:#2563eb; color:white; border:none; padding:10px 16px; border-radius:6px; font-weight:600; cursor:pointer; width:100%; }}
        table {{ width:100%; border-collapse:collapse; font-size:13px; }}
        th, td {{ text-align:left; padding:10px; border-bottom:1px solid #e2e8f0; vertical-align:top; }}
        th {{ background:#f8fafc; color:#475569; }}
    </style>
</head>
<body>
<div class="container">
    <div class="card" style="background:#1e293b; color:white">
        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px">
            <div>
                <h1 style="margin:0 0 6px 0; font-size:22px">Portal Pendaftaran &amp; Verifikasi e-RDKK (Layer Off-Chain)</h1>
                <div style="font-size:13px; color:#cbd5e1">Terpisah di luar arsitektur blockchain — Biodata &amp; biometrik tidak pernah ditulis ke blok.</div>
                <div style="margin-top:8px">
                    <span style="background:#0f172a; color:#38bdf8; padding:3px 10px; border-radius:6px; font-size:12px">DB: {esc(db_label)}</span>
                    <span style="background:#0f172a; color:#a7f3d0; padding:3px 10px; border-radius:6px; font-size:12px; margin-left:6px">Target Node Anchoring: {esc(NODE_ADDR)}</span>
                </div>
            </div>
            <div style="text-align:right; font-size:12px">
                <div>Off-Chain Merkle Root: <code style="color:#fde047">{esc(offchain_root[:22])}...</code></div>
                <div style="margin-top:4px">On-Chain Whitelist Root: <code style="color:#38bdf8">{esc(onchain_root[:22])}...</code></div>
                <div style="margin-top:6px">{sync_btn_html}</div>
            </div>
        </div>
    </div>

    {auth_html}
    {alert_html}

    <div class="grid-2">
        <div class="card">
            <h2 style="margin-top:0; font-size:18px">1. Pendaftaran Petani Baru (Off-Chain)</h2>
            <p style="font-size:12px; color:#475569; margin-top:-4px">
                Identitas &amp; wajah disimpan terenkripsi/HMAC di database off-chain. Besaran kuota dihitung otomatis oleh aturan <strong>Smart Contract</strong> berdasarkan luas lahan (maks. 20.000 m&sup2; / 2 ha).
            </p>
            <form method="POST" action="/daftar" onsubmit="return signRegOffchain(event)">
                <div style="border:1px solid #cbd5e1; background:#f8fafc; border-radius:8px; padding:12px; margin-bottom:12px">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px">
                        <strong style="font-size:13px">Biometrik Wajah 128-D + Liveness</strong>
                        <span id="reg_status" style="font-size:11px; font-weight:700; color:#b45309; background:#fef3c7; padding:2px 8px; border-radius:10px">Belum Dipindai</span>
                    </div>
                    <div style="position:relative; width:100%; max-width:320px; margin:0 auto 8px auto; background:#0f172a; border-radius:8px; overflow:hidden; aspect-ratio:4/3">
                        <video id="reg_video" autoplay playsinline muted style="width:100%; height:100%; object-fit:cover; transform:scaleX(-1)"></video>
                    </div>
                    <div style="display:flex; gap:8px; margin-bottom:8px">
                        <button type="button" onclick="startCam()" style="flex:1; background:#334155; color:white; border:none; padding:7px; border-radius:6px; font-size:12px; cursor:pointer">1. Buka Kamera</button>
                        <button type="button" onclick="captureLiveness()" style="flex:1; background:#0284c7; color:white; border:none; padding:7px; border-radius:6px; font-size:12px; cursor:pointer">2. Scan Wajah + Gerak Kepala</button>
                    </div>
                    <input type="hidden" name="challenge_token" value="{esc(challenge_tok)}">
                    <input type="hidden" id="reg_liveness_ok" name="liveness_ok" value="0">
                    <input type="text" id="reg_face_code" name="face_code" placeholder="Otomatis terisi FACEEMB1:..." required readonly style="background:#e2e8f0; font-family:monospace; font-size:11px; margin-bottom:0">
                </div>

                <div class="grid-2" style="gap:10px">
                    <div><label>NIK</label><input id="reg_nik" name="nik" placeholder="7201020" required></div>
                    <div><label>PIN Rahasia (Kunci Non-Kustodial)</label><input id="reg_pin" type="password" placeholder="123456" required></div>
                </div>
                <div class="grid-2" style="gap:10px">
                    <div><label>No. Kartu Keluarga (KK)</label><input name="no_kk" placeholder="7201000020" required></div>
                    <div><label>Nama Lengkap Petani</label><input name="nama" placeholder="Jahes Haikal" required></div>
                </div>
                <div class="grid-2" style="gap:10px">
                    <div><label>ID Lahan / Sertifikat</label><input name="id_lahan" placeholder="LHN-PALU-020" required></div>
                    <div><label>Kode Wilayah</label><input name="wilayah_kode" value="PALU" required></div>
                </div>
                <div class="grid-2" style="gap:10px">
                    <div>
                        <label>Luas Lahan (m&sup2;) — Maks 20.000 m&sup2;</label>
                        <input type="number" id="reg_luas" name="luas_lahan_m2" value="5000" min="100" oninput="previewKuotaSC()" required>
                    </div>
                    <div>
                        <label>Komoditas Pertanian</label>
                        <select id="reg_komoditas" name="komoditas" onchange="previewKuotaSC()">
                            <option value="PADI">PADI (300 kg/ha)</option>
                            <option value="JAGUNG">JAGUNG (350 kg/ha)</option>
                            <option value="KEDELAI">KEDELAI (150 kg/ha)</option>
                            <option value="HORTIKULTURA">HORTIKULTURA (250 kg/ha)</option>
                        </select>
                    </div>
                </div>
                <div id="sc_quota_preview" style="background:#f0fdf4; border:1px solid #86efac; color:#166534; padding:10px; border-radius:6px; font-size:13px; margin-bottom:12px">
                    Estimasi Alokasi Smart Contract: <strong>150 kg</strong> (untuk 5.000 m&sup2; PADI)
                </div>
                <input type="hidden" id="reg_pub_key" name="pub_key">
                <button class="btn" type="submit">Kirim Pengajuan Pendaftaran (Off-Chain)</button>
            </form>
        </div>

        <div class="card">
            <h2 style="margin-top:0; font-size:18px">2. Antrean Verifikasi Dinas ({len(pending_list)} PENDING)</h2>
            <p style="font-size:12px; color:#475569; margin-top:-4px">
                Petugas Dinas memverifikasi luas lahan garapan di lapangan. Saat disetujui, Smart Contract menetapkan kuota dari luas lahan dan portal mengunci <strong>Merkle Root Whitelist</strong> ke blockchain.
            </p>
            <table>
                <thead><tr><th>Petani</th><th>Lahan</th><th>Luas &amp; Komoditas</th><th>Kuota SC</th><th>PubKey</th><th>Aksi Dinas</th></tr></thead>
                <tbody>{pending_rows or '<tr><td colspan="6" style="color:#64748b; text-align:center">Tidak ada antrean pendaftar baru.</td></tr>'}</tbody>
            </table>
        </div>
    </div>

    <div class="card">
        <h2 style="margin-top:0; font-size:18px">3. Daftar Penerima Sah dalam Whitelist Merkle Off-Chain ({len(approved_list)} APPROVED)</h2>
        <table>
            <thead><tr><th>Petani</th><th>Lahan &amp; Wilayah</th><th>Luas &amp; Komoditas</th><th>Kuota Ditetapkan SC</th><th>Pseudonim &amp; Merkle Proof</th><th>Kelola (Dinas)</th></tr></thead>
            <tbody>{approved_rows or '<tr><td colspan="6" style="color:#64748b; text-align:center">Belum ada penerima yang disetujui.</td></tr>'}</tbody>
        </table>
    </div>
</div>

<script>
const DOSIS_HA = {{ PADI: 300, JAGUNG: 350, KEDELAI: 150, HORTIKULTURA: 250 }};
function previewKuotaSC() {{
    const luas = Math.max(0, parseInt(document.getElementById('reg_luas').value || '0', 10));
    const kom = document.getElementById('reg_komoditas').value;
    const luasEfektif = Math.min(luas, 20000);
    const kg = Math.floor((luasEfektif * (DOSIS_HA[kom] || 300)) / 10000);
    const capNote = luas > 20000 ? ' (dipangkas pada plafon regulasi 20.000 m²)' : '';
    document.getElementById('sc_quota_preview').innerHTML =
        'Estimasi Alokasi Smart Contract: <strong>' + kg + ' kg</strong> (' + luasEfektif.toLocaleString() + ' m² ' + kom + capNote + ')';
}}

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
async function signRegOffchain(ev) {{
    ev.preventDefault();
    const nik = document.getElementById('reg_nik').value.trim();
    const pin = document.getElementById('reg_pin').value.trim();
    if (pin.length < 4) {{ alert('PIN minimal 4 karakter.'); return false; }}
    const seedHex = await sha256Hex('ERDKK_FARMER_SEED:' + nik + ':' + pin);
    const privInt = (BigInt('0x' + seedHex) % (SECP_N - 1n)) + 1n;
    const pubPt = ptMul(privInt);
    const prefix = (pubPt[1] % 2n === 0n) ? '02' : '03';
    document.getElementById('reg_pub_key').value = prefix + pubPt[0].toString(16).padStart(64, '0');
    document.getElementById('reg_pin').value = '';
    ev.target.submit();
    return true;
}}

const MODEL_URL = 'https://cdn.jsdelivr.net/npm/@vladmandic/face-api/model/';
let modelsReady = false;
async function loadModels(badge) {{
    if (modelsReady) return true;
    badge.textContent = 'Memuat Model AI...';
    await Promise.all([
        faceapi.nets.ssdMobilenetv1.loadFromUri(MODEL_URL),
        faceapi.nets.faceLandmark68Net.loadFromUri(MODEL_URL),
        faceapi.nets.faceRecognitionNet.loadFromUri(MODEL_URL)
    ]);
    modelsReady = true;
    return true;
}}
async function startCam() {{
    const video = document.getElementById('reg_video');
    const badge = document.getElementById('reg_status');
    await loadModels(badge);
    const stream = await navigator.mediaDevices.getUserMedia({{ video: {{ facingMode: 'user' }}, audio: false }});
    video.srcObject = stream;
    badge.textContent = 'Kamera Aktif';
}}
async function captureLiveness() {{
    const video = document.getElementById('reg_video');
    const badge = document.getElementById('reg_status');
    if (!video.videoWidth) {{ alert('Buka kamera terlebih dahulu.'); return; }}
    await loadModels(badge);
    badge.textContent = 'Gerakkan Kepala Sedikit...';
    const frames = [];
    for (let i = 0; i < 6; i++) {{
        const dets = await faceapi.detectAllFaces(video, new faceapi.SsdMobilenetv1Options({{ minConfidence: 0.6 }})).withFaceLandmarks().withFaceDescriptors();
        if (dets.length > 1) {{ alert('Pastikan hanya 1 wajah di kamera.'); return; }}
        if (dets.length === 1) {{
            const pts = dets[0].landmarks.positions;
            const yaw = (pts[30].x - pts[1].x) / Math.max(1, pts[15].x - pts[1].x);
            frames.push({{ desc: dets[0].descriptor, yaw, err: Math.abs(yaw - 0.5) }});
        }}
        await new Promise(r => setTimeout(r, 220));
    }}
    if (frames.length < 2) {{ alert('Wajah kurang jelas.'); return; }}
    const yaws = frames.map(f => f.yaw);
    if (Math.max(...yaws) - Math.min(...yaws) < 0.035) {{
        alert('Liveness gagal: gerakkan kepala sedikit saat memindai.');
        return;
    }}
    frames.sort((a, b) => a.err - b.err);
    const best = frames.slice(0, 2);
    const avg = new Float32Array(128);
    for (const f of best) for (let j = 0; j < 128; j++) avg[j] += f.desc[j] / best.length;
    document.getElementById('reg_face_code').value = 'FACEEMB1:' + Array.from(avg).map(v => Number(v).toFixed(5)).join(',');
    document.getElementById('reg_liveness_ok').value = '1';
    badge.textContent = 'Biometrik Terkunci';
    badge.style.background = '#dcfce7';
    badge.style.color = '#166534';
}}
</script>
</body>
</html>"""


@app.post("/login")
def login():
    pwd = request.form.get("password", "").strip()
    if not DINAS_PASS or not hmac.compare_digest(DINAS_PASS, pwd):
        return redirect_msg("Password Dinas Pertanian salah.", "error")
    return redirect_msg("Login verifikator Dinas berhasil.", "success", set_cookie=True)


@app.post("/logout")
def logout():
    return redirect_msg("Sesi Dinas ditutup.", "success", clear_cookie=True)


@app.post("/daftar")
def daftar_offchain():
    form = request.form
    ok, res = DB.daftar_petani_offchain(
        nik=form.get("nik", ""),
        no_kk=form.get("no_kk", ""),
        nama=form.get("nama", ""),
        id_lahan=form.get("id_lahan", ""),
        wilayah_kode=form.get("wilayah_kode", "PALU"),
        luas_lahan_m2=int(form.get("luas_lahan_m2", "5000")),
        komoditas=form.get("komoditas", "PADI"),
        face_code=form.get("face_code", ""),
        pub_key=form.get("pub_key", ""),
        challenge_token=form.get("challenge_token", ""),
        liveness_ok=str(form.get("liveness_ok", "0")) == "1",
    )
    if not ok:
        return redirect_msg(str(res), "error")
    return redirect_msg(
        f"Pengajuan {res['nama']} tersimpan di Database Off-Chain (PENDING) dengan estimasi kuota "
        f"{res['kuota_awal_kg']} kg. Menunggu verifikasi lahan oleh Dinas Pertanian."
    )


@app.post("/dinas/approve")
def dinas_approve():
    if not is_dinas_logged_in():
        return redirect_msg("Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    farmer_id = request.form.get("farmer_id", "").strip()
    luas_m2 = int(request.form.get("luas_lahan_m2", "5000"))
    komoditas = request.form.get("komoditas", "PADI").strip().upper()

    ok, info = DB.setujui_petani(farmer_id, luas_terverifikasi_m2=luas_m2, komoditas=komoditas)
    if not ok:
        return redirect_msg(str(info), "error")

    anchored, err_or_root = anchor_merkle_root_ke_blockchain(
        info["new_root"],
        info["total_kuota_kg"],
        f"Approve {info['petani']['nama']} - {info['petani']['kuota_awal_kg']} kg",
    )
    if not anchored:
        return redirect_msg(f"Disetujui di DB off-chain, namun gagal anchor Merkle Root ke node: {err_or_root}", "error")

    return redirect_msg(
        f"Petani {info['petani']['nama']} disetujui ({luas_m2} m² {komoditas} -> kuota Smart Contract {info['petani']['kuota_awal_kg']} kg) "
        f"& Merkle Root dikunci ke Blockchain!"
    )


@app.post("/dinas/update-lahan")
def dinas_update_lahan():
    if not is_dinas_logged_in():
        return redirect_msg("Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    farmer_id = request.form.get("farmer_id", "").strip()
    luas_m2 = int(request.form.get("luas_lahan_m2", "5000"))
    komoditas = request.form.get("komoditas", "PADI").strip().upper()

    ok, info = DB.ubah_lahan_dan_hitung_ulang(farmer_id, luas_m2, komoditas)
    if not ok:
        return redirect_msg(str(info), "error")

    anchored, err = anchor_merkle_root_ke_blockchain(
        info["new_root"],
        info["total_kuota_kg"],
        f"Update Lahan {info['petani']['nama']}: {info['kuota_lama_kg']}->{info['kuota_baru_kg']} kg",
    )
    if not anchored:
        return redirect_msg(f"Lahan diubah di DB, gagal anchor Merkle Root: {err}", "error")
    return redirect_msg(
        f"Luas lahan {info['petani']['nama']} diperbarui ({luas_m2} m² {komoditas} -> {info['kuota_baru_kg']} kg) & Merkle Root di-anchor!"
    )


@app.post("/dinas/revoke")
def dinas_revoke():
    if not is_dinas_logged_in():
        return redirect_msg("Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    farmer_id = request.form.get("farmer_id", "").strip()
    ok, info = DB.nonaktifkan_petani(farmer_id)
    if not ok:
        return redirect_msg(str(info), "error")

    anchored, err = anchor_merkle_root_ke_blockchain(
        info["new_root"],
        info["total_kuota_kg"],
        f"Revoke Whitelist {info['petani']['nama']}",
    )
    if not anchored:
        return redirect_msg(f"Dicabut di DB, gagal anchor Merkle Root: {err}", "error")
    return redirect_msg(f"Akun {info['petani']['nama']} dicabut dari whitelist & Merkle Root diperbarui!")


@app.post("/dinas/sync-merkle")
def dinas_sync_merkle():
    if not is_dinas_logged_in():
        return redirect_msg("Login sebagai Dinas Pertanian terlebih dahulu.", "error")
    root, _ = DB.bangun_merkle_tree(simpan_proof_ke_db=True)
    anchored, err = anchor_merkle_root_ke_blockchain(root, DB.total_kuota_disetujui(), "Sync Merkle Whitelist")
    if not anchored:
        return redirect_msg(err, "error")
    return redirect_msg(f"Merkle Root ({root[:20]}...) berhasil di-anchor ke Blockchain!")


if __name__ == "__main__":
    port = int(os.environ.get("OFFCHAIN_PORT", "8001"))
    print(f"Portal Pendaftaran & Verifikasi Off-Chain aktif di http://0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, threaded=True)