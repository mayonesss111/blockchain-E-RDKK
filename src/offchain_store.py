# src/offchain_store.py
import hashlib
import json
import os
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
import uuid


def hash_nik(nik: str) -> str:
    return hashlib.sha256(nik.strip().encode("utf-8")).hexdigest()


class OffchainFarmerStore:
    """Abstraksi penyimpanan off-chain: Supabase (PostgREST) dengan fallback otomatis ke SQLite lokal."""

    def __init__(self):
        self.supabase_url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
        self.supabase_key = os.environ.get("SUPABASE_SERVICE_KEY", "").strip()
        self.sqlite_path = os.environ.get("OFFCHAIN_DB_PATH", "/app/data/erdkk_offchain.db")
        self.use_supabase = bool(self.supabase_url and self.supabase_key)
        if not self.use_supabase:
            self._init_sqlite()

    def _init_sqlite(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.sqlite_path)), exist_ok=True)
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS farmers (
                    id TEXT PRIMARY KEY,
                    nik_hash TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    id_lahan TEXT NOT NULL,
                    wilayah TEXT NOT NULL,
                    public_key TEXT UNIQUE NOT NULL,
                    face_embedding TEXT NOT NULL,
                    quota_kg INTEGER NOT NULL DEFAULT 100,
                    merkle_proof TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'PENDING'
                )
                """
            )
            conn.commit()

    def _sb_request(self, method: str, query: str = "", body: dict = None):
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
            with urllib.request.urlopen(req, timeout=8) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else []
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"Supabase error ({e.code}): {detail}") from e

    def register_pending_farmer(
        self,
        nik: str,
        full_name: str,
        id_lahan: str,
        wilayah: str,
        public_key: str,
        face_embedding: list,
        quota_kg: int = 100,
    ) -> dict:
        """Menyimpan pendaftaran baru berstatus PENDING (PIN & Private Key tidak pernah disimpan)."""
        record = {
            "id": str(uuid.uuid4()),
            "nik_hash": hash_nik(nik),
            "full_name": full_name.strip(),
            "id_lahan": id_lahan.strip(),
            "wilayah": wilayah.strip().upper(),
            "public_key": public_key.strip(),
            "face_embedding": face_embedding if self.use_supabase else json.dumps(face_embedding),
            "quota_kg": int(quota_kg),
            "merkle_proof": [] if self.use_supabase else "[]",
            "status": "PENDING",
        }
        if self.use_supabase:
            res = self._sb_request("POST", body=record)
            return res[0] if res else record

        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                INSERT INTO farmers (id, nik_hash, full_name, id_lahan, wilayah, public_key, face_embedding, quota_kg, merkle_proof, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"], record["nik_hash"], record["full_name"], record["id_lahan"],
                    record["wilayah"], record["public_key"], record["face_embedding"],
                    record["quota_kg"], record["merkle_proof"], record["status"],
                ),
            )
            conn.commit()
        return record

    def list_farmers(self, status: str = None) -> list:
        if self.use_supabase:
            q = f"?status=eq.{urllib.parse.quote(status)}" if status else "?select=*"
            return self._sb_request("GET", query=q)

        with sqlite3.connect(self.sqlite_path) as conn:
            conn.row_factory = sqlite3.Row
            if status:
                rows = conn.execute("SELECT * FROM farmers WHERE status = ?", (status,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM farmers").fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["face_embedding"] = json.loads(d["face_embedding"])
                d["merkle_proof"] = json.loads(d["merkle_proof"])
                result.append(d)
            return result

    def get_farmer_by_pubkey(self, public_key: str) -> dict | None:
        if self.use_supabase:
            q = f"?public_key=eq.{urllib.parse.quote(public_key)}"
            rows = self._sb_request("GET", query=q)
            return rows[0] if rows else None

        with sqlite3.connect(self.sqlite_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM farmers WHERE public_key = ?", (public_key,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["face_embedding"] = json.loads(d["face_embedding"])
            d["merkle_proof"] = json.loads(d["merkle_proof"])
            return d

    def update_status_and_proof(self, farmer_id: str, status: str, merkle_proof: list):
        if self.use_supabase:
            q = f"?id=eq.{urllib.parse.quote(farmer_id)}"
            self._sb_request("PATCH", query=q, body={"status": status, "merkle_proof": merkle_proof})
            return

        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                "UPDATE farmers SET status = ?, merkle_proof = ? WHERE id = ?",
                (status, json.dumps(merkle_proof), farmer_id),
            )
            conn.commit()