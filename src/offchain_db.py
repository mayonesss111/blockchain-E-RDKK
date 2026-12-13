# src/offchain_db.py
import copy
import hashlib
import hmac
import json
import math
import os
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from core.crypto_utils import derive_farmer_keypair, hmac_hash_identitas, load_private_key_from_hex, sign_data_ecc
from core.smart_contract import SmartContractERDK

FACE_MAX_DISTANCE = float(os.environ.get("FACE_MAX_DISTANCE", "0.52"))
FACE_DEDUP_DISTANCE = float(os.environ.get("FACE_DEDUP_DISTANCE", "0.54"))
FACE_SIMILARITY_THRESHOLD = float(os.environ.get("FACE_SIMILARITY_THRESHOLD", "0.80"))

_CHALLENGE_RAW = os.environ.get("CHALLENGE_SECRET", "").strip()
if not _CHALLENGE_RAW:
    raise RuntimeError(
        "Environment variable CHALLENGE_SECRET belum disetel. "
        "Jalankan 'python src/keygen.py --env > .env' terlebih dahulu."
    )
CHALLENGE_SECRET = _CHALLENGE_RAW.encode("utf-8")
CHALLENGE_TTL_SEC = 180.0


class LivenessChallengeManager:
    """Menerbitkan dan memvalidasi token challenge sekali pakai untuk mencegah replay attack biometrik."""

    def __init__(self):
        self._used_nonces: dict[str, float] = {}
        self._lock = threading.Lock()

    def issue_token(self) -> str:
        nonce = secrets.token_hex(12)
        exp = int(time.time() + CHALLENGE_TTL_SEC)
        msg = f"{nonce}:{exp}".encode("utf-8")
        mac = hmac.new(CHALLENGE_SECRET, msg, hashlib.sha256).hexdigest()[:24]
        return f"{nonce}:{exp}:{mac}"

    def consume_and_verify(self, token: str, liveness_passed: bool) -> tuple[bool, str]:
        if not liveness_passed:
            return False, "Verifikasi Liveness (gerakan kepala) gagal atau belum dilakukan."
        parts = (token or "").strip().split(":")
        if len(parts) != 3:
            return False, "Token challenge biometrik tidak valid."
        nonce, exp_s, mac = parts
        try:
            exp = int(exp_s)
        except ValueError:
            return False, "Format masa berlaku token biometrik rusak."

        now = time.time()
        if now > exp:
            return False, "Sesi pemindaian wajah kedaluwarsa (>3 menit). Silakan pindai ulang."

        expected_mac = hmac.new(CHALLENGE_SECRET, f"{nonce}:{exp}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
        if not hmac.compare_digest(mac, expected_mac):
            return False, "Tanda tangan token challenge biometrik palsu."

        with self._lock:
            expired_keys = [k for k, v in self._used_nonces.items() if v < now]
            for k in expired_keys:
                self._used_nonces.pop(k, None)

            if nonce in self._used_nonces:
                return False, "Replay Attack terdeteksi: hasil scan wajah ini sudah pernah dipakai."
            self._used_nonces[nonce] = float(exp)

        return True, "OK"


def decode_face_embedding(face_code: str) -> list[float] | None:
    code = (face_code or "").strip()
    if not code.startswith("FACEEMB1:"):
        return None
    parts = code.split(":", 1)[1].strip().split(",")
    if len(parts) != 128:
        return None
    try:
        return [float(x) for x in parts]
    except ValueError:
        return None


def decode_legacy_face_vector(face_code: str) -> list[float] | None:
    code = (face_code or "").strip()
    if not code.startswith("FACEVEC1:"):
        return None
    hex_part = code.split(":", 1)[1].strip()
    if len(hex_part) < 64 or len(hex_part) % 2 != 0:
        return None
    raw = bytes.fromhex(hex_part)
    return [float(b - 256 if b > 127 else b) for b in raw]


def verifikasi_kecocokan_wajah(stored_code: str, live_code: str) -> tuple[bool, float, float]:
    stored_emb = decode_face_embedding(stored_code)
    live_emb = decode_face_embedding(live_code)

    if stored_emb is not None and live_emb is not None:
        dist = math.sqrt(sum((a - b) ** 2 for a, b in zip(stored_emb, live_emb)))
        score = max(0.0, min(1.0, 1.0 - (dist / 1.2)))
        return dist <= FACE_MAX_DISTANCE, score, dist

    stored_vec = decode_legacy_face_vector(stored_code)
    live_vec = decode_legacy_face_vector(live_code)
    if stored_vec is not None and live_vec is not None and len(stored_vec) == len(live_vec):
        dot = sum(a * b for a, b in zip(stored_vec, live_vec))
        norm_a = math.sqrt(sum(a * a for a in stored_vec))
        norm_b = math.sqrt(sum(b * b for b in live_vec))
        if norm_a == 0.0 or norm_b == 0.0:
            return False, 0.0, 1.0
        sim = max(0.0, min(1.0, dot / (norm_a * norm_b)))
        return sim >= FACE_SIMILARITY_THRESHOLD, sim, round(1.0 - sim, 4)

    matched = stored_code.strip() == live_code.strip() and bool(stored_code.strip())
    return matched, (1.0 if matched else 0.0), (0.0 if matched else 1.0)


class OffChainDatabase:
    """Konektor database off-chain ke tabel public.farmers Supabase (dengan fallback SQLite)."""

    def __init__(self, sqlite_path: str = "data/erdkk_offchain.db"):
        self.supabase_url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
        self.supabase_key = os.environ.get("SUPABASE_SERVICE_KEY", "").strip()
        self.use_supabase = bool(self.supabase_url and self.supabase_key)
        self.sqlite_path = sqlite_path
        self.challenges = LivenessChallengeManager()

        if self.use_supabase:
            print(f"[DB] Terhubung ke Supabase: {self.supabase_url}/rest/v1/farmers")
        else:
            print(f"[DB] SUPABASE_URL belum disetel, menggunakan SQLite lokal: {self.sqlite_path}")
            self._init_sqlite()

    def _init_sqlite(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.sqlite_path)), exist_ok=True)
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS farmers (
                    id TEXT PRIMARY KEY,
                    nik_hash TEXT UNIQUE NOT NULL,
                    kk_hash TEXT NOT NULL,
                    nama TEXT NOT NULL,
                    id_lahan TEXT NOT NULL,
                    wilayah_kode TEXT NOT NULL,
                    pub_key TEXT UNIQUE NOT NULL,
                    face_code TEXT NOT NULL,
                    kuota_awal_kg INTEGER NOT NULL DEFAULT 100,
                    merkle_proof TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _sb_request(self, method: str, query: str = "", body: dict | list | None = None):
        url = f"{self.supabase_url}/rest/v1/farmers{query}"
        headers = {
            "apikey": self.supabase_key,
            "Authorization": f"Bearer {self.supabase_key}",
            "Content-Type": "application/json",
            "Prefer": "return=representation",
        }
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else []
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"Supabase HTTP {e.code}: {detail}") from e

    def list_semua_petani(self, status: str | None = None) -> list[dict]:
        if self.use_supabase:
            q = "?select=*&order=created_at.asc"
            if status:
                q += f"&status=eq.{urllib.parse.quote(status)}"
            rows = self._sb_request("GET", q)
            for r in rows:
                if isinstance(r.get("merkle_proof"), str):
                    r["merkle_proof"] = json.loads(r["merkle_proof"])
            return rows

        with sqlite3.connect(self.sqlite_path) as conn:
            conn.row_factory = sqlite3.Row
            if status:
                rows = conn.execute("SELECT * FROM farmers WHERE status = ? ORDER BY created_at ASC", (status,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM farmers ORDER BY created_at ASC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["merkle_proof"] = json.loads(d["merkle_proof"] or "[]")
                out.append(d)
            return out

    def cari_by_nik(self, nik: str) -> dict | None:
        n_hash = hmac_hash_identitas(nik)
        if self.use_supabase:
            rows = self._sb_request("GET", f"?nik_hash=eq.{n_hash}&select=*")
            if not rows:
                return None
            r = rows[0]
            if isinstance(r.get("merkle_proof"), str):
                r["merkle_proof"] = json.loads(r["merkle_proof"])
            return r

        with sqlite3.connect(self.sqlite_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM farmers WHERE nik_hash = ?", (n_hash,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["merkle_proof"] = json.loads(d["merkle_proof"] or "[]")
            return d

    def cari_by_id(self, farmer_id: str) -> dict | None:
        for f in self.list_semua_petani():
            if str(f["id"]) == str(farmer_id):
                return f
        return None

    def validasi_calon_petani(
        self,
        nik: str,
        no_kk: str,
        nama: str,
        id_lahan: str,
        wilayah_kode: str,
        face_code: str,
        pub_key: str = "",
        pin: str = "",
        challenge_token: str = "",
        liveness_ok: bool = True,
        kuota_awal_kg: int = 100,
        status_awal: str = "PENDING",
    ) -> tuple[bool, dict | str]:
        """Memvalidasi pendaftaran petani dan menyiapkan record tanpa menulis ke DB sebelum node menerima TX."""
        nik = nik.strip()
        no_kk = no_kk.strip()
        nama = nama.strip()
        id_lahan = id_lahan.strip().upper()
        wilayah_kode = wilayah_kode.strip().upper()
        face_code = face_code.strip()
        pub_hex = pub_key.strip()

        if len(nik) < 6:
            return False, "NIK minimal 6 digit."
        if not face_code:
            return False, "Data biometrik wajah wajib dipindai terlebih dahulu."

        if challenge_token:
            ok_chal, err_chal = self.challenges.consume_and_verify(challenge_token, liveness_ok)
            if not ok_chal:
                return False, err_chal

        if not pub_hex:
            if len(pin.strip()) < 4:
                return False, "Public Key atau PIN minimal 4 karakter wajib diisi."
            priv_obj, pub_hex = derive_farmer_keypair(nik, pin.strip())
            del priv_obj
        elif len(pub_hex) != 66:
            return False, "Format Public Key terkompresi tidak valid (harus 66 hex)."

        n_hash = hmac_hash_identitas(nik)
        k_hash = hmac_hash_identitas(no_kk)
        new_emb = decode_face_embedding(face_code)

        semua = self.list_semua_petani()
        for row in semua:
            if row["nik_hash"] == n_hash:
                return False, "Ditolak: NIK ini sudah terdaftar di database e-RDKK."
            if row["status"] in ("PENDING", "APPROVED"):
                if row["kk_hash"] == k_hash:
                    return False, "Ditolak: Nomor Kartu Keluarga (KK) sudah digunakan penerima lain (aturan 1 KK = 1 kuota)."
                if row["id_lahan"].upper() == id_lahan:
                    return False, f"Ditolak: ID Lahan {id_lahan} sudah terdaftar."

                existing_emb = decode_face_embedding(row.get("face_code", ""))
                if new_emb is not None and existing_emb is not None:
                    dist = math.sqrt(sum((a - b) ** 2 for a, b in zip(new_emb, existing_emb)))
                    if dist <= FACE_DEDUP_DISTANCE:
                        return (
                            False,
                            f"Ditolak: Wajah biometrik ini sudah terdaftar pada akun penerima lain "
                            f"(jarak vektor: {dist:.3f}, batas: {FACE_DEDUP_DISTANCE}, aturan 1 orang = 1 identitas e-RDKK).",
                        )
                elif row.get("face_code", "").strip() == face_code:
                    return False, "Ditolak: Data biometrik wajah sudah terdaftar pada akun lain."

        record = {
            "nik_hash": n_hash,
            "kk_hash": k_hash,
            "nama": nama,
            "id_lahan": id_lahan,
            "wilayah_kode": wilayah_kode,
            "pub_key": pub_hex,
            "face_code": face_code,
            "kuota_awal_kg": int(kuota_awal_kg),
            "merkle_proof": [],
            "status": status_awal,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        return True, record

    def simpan_record_petani(self, record: dict) -> dict:
        rec = dict(record)
        if self.use_supabase:
            sb_rec = {k: v for k, v in rec.items() if k != "id"}
            inserted = self._sb_request("POST", body=sb_rec)
            return inserted[0] if inserted else rec

        rec.setdefault("id", str(uuid.uuid4()))
        rec.setdefault("created_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                INSERT INTO farmers (id, nik_hash, kk_hash, nama, id_lahan, wilayah_kode, pub_key, face_code, kuota_awal_kg, merkle_proof, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["id"], rec["nik_hash"], rec["kk_hash"], rec["nama"],
                    rec["id_lahan"], rec["wilayah_kode"], rec["pub_key"],
                    rec["face_code"], rec["kuota_awal_kg"], json.dumps(rec.get("merkle_proof", [])),
                    rec["status"], rec["created_at"],
                ),
            )
            conn.commit()
        return rec

    def _update_row_by_id(self, farmer_id: str, fields: dict):
        if self.use_supabase:
            q = f"?id=eq.{urllib.parse.quote(str(farmer_id))}"
            self._sb_request("PATCH", query=q, body=fields)
            return

        db_fields = dict(fields)
        if "merkle_proof" in db_fields and not isinstance(db_fields["merkle_proof"], str):
            db_fields["merkle_proof"] = json.dumps(db_fields["merkle_proof"])
        cols = ", ".join(f"{k} = ?" for k in db_fields.keys())
        vals = list(db_fields.values()) + [farmer_id]
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(f"UPDATE farmers SET {cols} WHERE id = ?", vals)
            conn.commit()

    def total_kuota_disetujui(self) -> int:
        approved = self.list_semua_petani(status="APPROVED")
        return sum(int(f.get("kuota_awal_kg", 0)) for f in approved)

    @staticmethod
    def _hitung_merkle_dari_daftar(approved_list: list[dict]) -> tuple[str, dict]:
        if not approved_list:
            return "0" * 64, {}

        leaves = sorted(
            [
                (
                    f["pub_key"],
                    SmartContractERDK.buat_leaf_erdkk(
                        f["pub_key"], f["id_lahan"], f["wilayah_kode"], int(f["kuota_awal_kg"])
                    ),
                )
                for f in approved_list
            ],
            key=lambda x: x[0],
        )

        proofs = {pk: [] for pk, _ in leaves}
        if len(leaves) == 1:
            root = leaves[0][1]
        else:
            level = [h for _, h in leaves]
            indices = {pk: idx for idx, (pk, _) in enumerate(leaves)}
            while len(level) > 1:
                if len(level) % 2 == 1:
                    level.append(level[-1])
                next_level = []
                for i in range(0, len(level), 2):
                    combined = hashlib.sha256((level[i] + level[i + 1]).encode("utf-8")).hexdigest()
                    next_level.append(combined)
                for pk, idx in indices.items():
                    if idx % 2 == 0:
                        proofs[pk].append({"hash": level[idx + 1], "position": "right"})
                    else:
                        proofs[pk].append({"hash": level[idx - 1], "position": "left"})
                    indices[pk] = idx // 2
                level = next_level
            root = level[0]
        return root, proofs

    def bangun_merkle_tree(self, simpan_proof_ke_db: bool = False) -> tuple[str, dict]:
        approved = self.list_semua_petani(status="APPROVED")
        root, proofs = self._hitung_merkle_dari_daftar(approved)
        if simpan_proof_ke_db:
            for f in approved:
                new_p = proofs.get(f["pub_key"], [])
                if f.get("merkle_proof") != new_p:
                    self._update_row_by_id(f["id"], {"merkle_proof": new_p})
        return root, proofs

    def preview_merkle_setelah_perubahan(
        self,
        target_id_atau_nik: str,
        by_id: bool = False,
        new_status: str | None = None,
        new_kuota_kg: int | None = None,
    ) -> tuple[bool, dict | str]:
        """Menghitung calon Merkle Root baru secara in-memory tanpa menulis ke DB sebelum node menerima TX."""
        semua = copy.deepcopy(self.list_semua_petani())
        target = None
        if by_id:
            for f in semua:
                if str(f["id"]) == str(target_id_atau_nik):
                    target = f
                    break
        else:
            n_hash = hmac_hash_identitas(target_id_atau_nik)
            for f in semua:
                if f["nik_hash"] == n_hash:
                    target = f
                    break

        if not target:
            return False, "Data petani tidak ditemukan di database."
        if new_kuota_kg is not None and target["status"] != "APPROVED":
            return False, f"Status petani masih {target['status']}, setujui terlebih dahulu."

        kuota_lama = int(target["kuota_awal_kg"])
        if new_status is not None:
            target["status"] = new_status
        if new_kuota_kg is not None:
            target["kuota_awal_kg"] = int(new_kuota_kg)

        approved = [f for f in semua if f["status"] == "APPROVED"]
        new_root, _ = self._hitung_merkle_dari_daftar(approved)
        total_kuota = sum(int(f["kuota_awal_kg"]) for f in approved)
        return True, {
            "target": target,
            "kuota_lama_kg": kuota_lama,
            "new_root": new_root,
            "total_kuota_kg": total_kuota,
        }

    def setujui_petani(self, farmer_id: str) -> tuple[bool, str]:
        self._update_row_by_id(farmer_id, {"status": "APPROVED"})
        new_root, _ = self.bangun_merkle_tree(simpan_proof_ke_db=True)
        return True, new_root

    def nonaktifkan_petani(self, nik_atau_id: str, by_id: bool = False) -> tuple[bool, dict | str]:
        target = self.cari_by_id(nik_atau_id) if by_id else self.cari_by_nik(nik_atau_id)
        if not target:
            return False, "Data petani tidak ditemukan."

        self._update_row_by_id(target["id"], {"status": "REVOKED", "merkle_proof": []})
        self.bangun_merkle_tree(simpan_proof_ke_db=True)
        target["status"] = "REVOKED"
        return True, target

    def update_kuota_offchain(self, nik: str, kuota_baru_kg: int) -> tuple[bool, dict | str]:
        target = self.cari_by_nik(nik)
        if not target:
            return False, "NIK petani tidak ditemukan di database."
        if target["status"] != "APPROVED":
            return False, f"Status petani masih {target['status']}, setujui terlebih dahulu."

        self._update_row_by_id(target["id"], {"kuota_awal_kg": int(kuota_baru_kg)})
        self.bangun_merkle_tree(simpan_proof_ke_db=True)
        target["kuota_awal_kg"] = int(kuota_baru_kg)
        return True, target

    def rebuild_dari_onchain_state(self, onchain_state: dict) -> int:
        """Memulihkan seluruh database petani off-chain dari hasil replay state blockchain."""
        registry = onchain_state.get("petani_registry", {})
        records = []
        for pub, reg in registry.items():
            records.append(
                {
                    "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, pub)),
                    "nik_hash": reg["nik_hash"],
                    "kk_hash": reg["kk_hash"],
                    "nama": reg["nama"],
                    "id_lahan": reg["id_lahan"],
                    "wilayah_kode": reg["wilayah_kode"],
                    "pub_key": reg["pub_key"],
                    "face_code": reg.get("face_code", ""),
                    "kuota_awal_kg": int(reg.get("kuota_awal_kg", 100)),
                    "merkle_proof": [],
                    "status": reg.get("status", "PENDING"),
                    "created_at": reg.get("created_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
            )

        if self.use_supabase:
            self._sb_request("DELETE", "?id=neq.00000000-0000-0000-0000-000000000000")
            for rec in records:
                self._sb_request("POST", body=rec)
        else:
            with sqlite3.connect(self.sqlite_path) as conn:
                conn.execute("DELETE FROM farmers")
                for rec in records:
                    conn.execute(
                        """
                        INSERT INTO farmers (id, nik_hash, kk_hash, nama, id_lahan, wilayah_kode, pub_key, face_code, kuota_awal_kg, merkle_proof, status, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["id"], rec["nik_hash"], rec["kk_hash"], rec["nama"],
                            rec["id_lahan"], rec["wilayah_kode"], rec["pub_key"],
                            rec["face_code"], rec["kuota_awal_kg"], "[]",
                            rec["status"], rec["created_at"],
                        ),
                    )
                conn.commit()

        self.bangun_merkle_tree(simpan_proof_ke_db=True)
        return len(records)

    def terbitkan_tiket_oracle_biometrik(
        self,
        nik: str,
        live_face_code: str,
        kios_id: str,
        kios_priv_hex: str,
        onchain_merkle_root: str = "",
        challenge_token: str = "",
        liveness_ok: bool = True,
        client_timestamp: float | None = None,
    ) -> tuple[bool, dict | str]:
        if not kios_priv_hex:
            return False, "KIOS_PRIV_KEY / ORACLE_PRIV_KEY belum dikonfigurasi pada terminal kios ini."

        if challenge_token:
            ok_chal, err_chal = self.challenges.consume_and_verify(challenge_token, liveness_ok)
            if not ok_chal:
                return False, err_chal

        petani = self.cari_by_nik(nik)
        if not petani:
            return False, "Petani tidak ditemukan di database e-RDKK."
        if petani["status"] == "PENDING":
            return False, "Akun petani masih berstatus PENDING (menunggu persetujuan Dinas Pertanian)."
        if petani["status"] != "APPROVED":
            return False, f"Akun petani berstatus {petani['status']} dan tidak berhak menebus subsidi."

        if petani["face_code"].startswith("FACEVEC1:") and live_face_code.startswith("FACEEMB1:"):
            return False, "Data wajah akun ini masih format lama (FACEVEC1). Daftarkan petani baru dengan AI 128-D."

        lolos_wajah, skor, dist = verifikasi_kecocokan_wajah(petani["face_code"], live_face_code)
        if not lolos_wajah:
            return (
                False,
                f"Verifikasi biometrik wajah GAGAL: wajah tidak cocok dengan pemilik NIK "
                f"(jarak vektor: {dist:.3f}, batas maksimal: {FACE_MAX_DISTANCE:.3f}).",
            )

        live_emb = decode_face_embedding(live_face_code)
        if live_emb is not None:
            for other in self.list_semua_petani():
                if str(other.get("id")) == str(petani.get("id")):
                    continue
                if other.get("status") not in ("PENDING", "APPROVED"):
                    continue
                other_emb = decode_face_embedding(other.get("face_code", ""))
                if other_emb is not None:
                    other_dist = math.sqrt(sum((a - b) ** 2 for a, b in zip(live_emb, other_emb)))
                    if other_dist + 0.02 < dist:
                        return (
                            False,
                            f"Verifikasi biometrik DITOLAK: wajah lebih cocok ke akun penerima lain "
                            f"(jarak ke akun target: {dist:.3f}, jarak ke akun lain: {other_dist:.3f}).",
                        )

        db_root, proofs = self.bangun_merkle_tree(simpan_proof_ke_db=True)
        merkle_root = onchain_merkle_root or db_root
        if onchain_merkle_root and onchain_merkle_root != db_root:
            return False, "Merkle Root database belum sinkron dengan Blockchain. Minta Dinas Pertanian melakukan sinkronisasi."

        pub_hex = petani["pub_key"]
        proof = proofs.get(pub_hex, petani.get("merkle_proof", []))
        ts = float(client_timestamp) if client_timestamp else time.time()
        expires_at = ts + 90.0

        kios_priv = load_private_key_from_hex(kios_priv_hex)
        oracle_str = f"ORACLE_OK:{pub_hex}:{kios_id}:{merkle_root}:{ts}:{expires_at}"
        oracle_sig = sign_data_ecc(kios_priv, oracle_str)
        del kios_priv

        return True, {
            "petani": petani,
            "merkle_proof": proof,
            "timestamp": ts,
            "oracle_expires_at": expires_at,
            "oracle_signature": oracle_sig,
            "similarity_pct": round(skor * 100, 1),
            "distance": round(dist, 4),
        }