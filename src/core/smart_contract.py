# src/core/smart_contract.py
import copy
import hashlib
import math
import os
import time

from core.crypto_utils import verify_signature_ecc

REGIONAL_STOCK_BUFFER_RATIO = float(os.environ.get("REGIONAL_STOCK_BUFFER_RATIO", "1.25"))
FACE_DEDUP_DISTANCE = float(os.environ.get("FACE_DEDUP_DISTANCE", "0.54"))

DINAS_VALIDATOR_ID = "VAL_DINAS_PERTANIAN"
PRODUSEN_VALIDATOR_ID = "VAL_PT_PUPUK"


class SmartContractERDK:
    """Smart Contract deterministik untuk tata kelola & penyaluran pupuk bersubsidi e-RDKK."""

    CONTRACT_NAME = "SmartContractERDK"
    CONTRACT_VERSION = "1.0.0"

    @classmethod
    def deploy_contract(cls, deployer_id: str = "GENESIS", genesis_ts: float = 0) -> dict:
        """Menghasilkan metadata deployment & alamat smart contract deterministik (Checkpoint 6)."""
        raw = f"{cls.CONTRACT_NAME}:{cls.CONTRACT_VERSION}:{deployer_id}:{genesis_ts}"
        contract_addr = "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]
        return {
            "address": contract_addr,
            "name": cls.CONTRACT_NAME,
            "version": cls.CONTRACT_VERSION,
            "deployer": deployer_id,
            "deployed_at": genesis_ts,
            "read_functions": [
                "read_contract_info",
                "read_kuota_petani",
                "read_status_karung",
                "read_daftar_petani_onchain",
                "read_riwayat_kuota",
                "get_active_validators",
            ],
            "write_functions": [
                "REGISTER_PETANI",
                "APPROVE_PETANI",
                "TEBUS_PUPUK",
                "UPDATE_MERKLE_ROOT",
                "SET_NEW_QUOTA_PERIOD",
                "UPDATE_KUOTA_PETANI",
                "UPDATE_FARMER_KEY",
                "NONAKTIFKAN_PETANI",
                "REGISTER_KIOS",
                "REVOKE_KIOS",
                "DISTRIBUSI_KARUNG",
                "VOTE_VALIDATOR",
            ],
        }

    # ------------------------------------------------------------------
    # FUNGSI PEMBACA (VIEW / READ FUNCTIONS PADA SMART CONTRACT)
    # ------------------------------------------------------------------
    @staticmethod
    def read_contract_info(state: dict) -> dict:
        return copy.deepcopy(state.get("contract_info", {}))

    @staticmethod
    def read_kuota_petani(state: dict, pub_key: str, period: int | None = None) -> dict:
        target_period = period if period is not None else state.get("current_period", 1)
        pub = (pub_key or "").strip()
        rec = state.get("petani", {}).get(f"{target_period}:{pub}", {})
        reg = state.get("petani_registry", {}).get(pub, {})
        return {
            "period": target_period,
            "pub_key": pub,
            "nama": reg.get("nama", ""),
            "status": rec.get("status", reg.get("status", "UNREGISTERED")),
            "nonce": rec.get("nonce", 0),
            "kuota_awal_kg": reg.get("kuota_awal_kg", 0),
            "sisa_kuota_kg": rec.get("sisa_kuota_kg", 0),
            "block_index": rec.get("block_index", reg.get("block_index")),
        }

    @staticmethod
    def read_status_karung(state: dict, kode_karung: str) -> dict | None:
        krg = state.get("karung_pupuk", {}).get((kode_karung or "").strip())
        if not krg:
            return None
        res = copy.deepcopy(krg)
        res["kode_karung"] = kode_karung.strip()
        return res

    @staticmethod
    def read_daftar_petani_onchain(state: dict, period: int | None = None) -> list[dict]:
        target_period = period if period is not None else state.get("current_period", 1)
        registry = state.get("petani_registry", {})
        petani_period = state.get("petani", {})
        out = []
        for pub, reg in registry.items():
            item = copy.deepcopy(reg)
            p_rec = petani_period.get(f"{target_period}:{pub}", {})
            item["sisa_kuota_kg"] = p_rec.get("sisa_kuota_kg", reg.get("kuota_awal_kg", 0))
            item["nonce"] = p_rec.get("nonce", 0)
            item["last_block_index"] = p_rec.get("block_index", reg.get("block_index"))
            out.append(item)
        return out

    @staticmethod
    def read_riwayat_kuota(state: dict, pub_key: str | None = None) -> list[dict]:
        history = state.get("riwayat_kuota", [])
        if not pub_key:
            return copy.deepcopy(history)
        return [copy.deepcopy(h) for h in history if h.get("pub_key") == pub_key.strip()]

    @staticmethod
    def _decode_embedding(face_code: str) -> list[float] | None:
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

    @classmethod
    def _is_duplicate_face(cls, code_a: str, code_b: str) -> tuple[bool, float]:
        emb_a = cls._decode_embedding(code_a)
        emb_b = cls._decode_embedding(code_b)
        if emb_a is not None and emb_b is not None:
            dist = math.sqrt(sum((a - b) ** 2 for a, b in zip(emb_a, emb_b)))
            return dist <= FACE_DEDUP_DISTANCE, dist
        same_raw = bool(code_a.strip()) and code_a.strip() == code_b.strip()
        return same_raw, (0.0 if same_raw else 1.0)

    @staticmethod
    def buat_leaf_erdkk(pub_key: str, id_lahan: str, wilayah_kode: str, kuota_awal_kg: int) -> str:
        raw = f"{pub_key.strip()}:{id_lahan.strip().upper()}:{wilayah_kode.strip().upper()}:{int(kuota_awal_kg)}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def verifikasi_merkle_proof(leaf_hash: str, proof: list[dict], expected_root: str) -> bool:
        if not expected_root or expected_root == "0" * 64:
            return False
        current = leaf_hash
        for step in proof or []:
            sibling = step.get("hash", "")
            pos = step.get("position", "")
            if pos == "right":
                current = hashlib.sha256((current + sibling).encode("utf-8")).hexdigest()
            elif pos == "left":
                current = hashlib.sha256((sibling + current).encode("utf-8")).hexdigest()
            else:
                return False
        return current == expected_root

    @staticmethod
    def get_active_validators(state: dict) -> dict[str, str]:
        validators = state.get("validators", {})
        active = {}
        for vid, vinfo in validators.items():
            if isinstance(vinfo, dict):
                if vinfo.get("status") == "ACTIVE" and vinfo.get("pub_key"):
                    active[vid] = vinfo["pub_key"]
            elif isinstance(vinfo, str) and vinfo:
                active[vid] = vinfo
        return active

    @staticmethod
    def _get_active_validator_pub(state: dict, validator_id: str) -> str | None:
        return SmartContractERDK.get_active_validators(state).get(validator_id)

    @staticmethod
    def validasi_aturan_bisnis(
        tx: dict,
        current_state: dict,
        reference_ts: float | None = None,
        block_index: int | None = None,
    ) -> tuple[bool, str]:
        ok, err, _ = SmartContractERDK.validasi_dan_eksekusi(
            tx, current_state, reference_ts=reference_ts, block_index=block_index
        )
        return ok, err

    @staticmethod
    def eksekusi_transaksi(
        tx: dict,
        current_state: dict,
        reference_ts: float | None = None,
        block_index: int | None = None,
    ) -> dict:
        ref = reference_ts if reference_ts is not None else tx.get("timestamp")
        ok, _, next_state = SmartContractERDK.validasi_dan_eksekusi(
            tx, current_state, reference_ts=ref, block_index=block_index
        )
        return next_state if ok else copy.deepcopy(current_state)

    @classmethod
    def validasi_dan_eksekusi(
        cls,
        tx: dict,
        current_state: dict,
        reference_ts: float | None = None,
        block_index: int | None = None,
    ) -> tuple[bool, str, dict]:
        tipe = tx.get("tipe", "")
        eval_now = float(reference_ts) if reference_ts is not None else time.time()
        handlers = {
            "REGISTER_PETANI": cls._exec_register_petani,
            "APPROVE_PETANI": cls._exec_approve_petani,
            "TEBUS_PUPUK": cls._exec_tebus_pupuk,
            "UPDATE_MERKLE_ROOT": cls._exec_update_merkle_root,
            "SET_NEW_QUOTA_PERIOD": cls._exec_set_new_quota_period,
            "UPDATE_KUOTA_PETANI": cls._exec_update_kuota_petani,
            "UPDATE_FARMER_KEY": cls._exec_update_farmer_key,
            "NONAKTIFKAN_PETANI": cls._exec_nonaktifkan_petani,
            "REGISTER_KIOS": cls._exec_register_kios,
            "REVOKE_KIOS": cls._exec_revoke_kios,
            "DISTRIBUSI_KARUNG": cls._exec_distribusi_karung,
            "VOTE_VALIDATOR": cls._exec_vote_validator,
        }
        handler = handlers.get(tipe)
        if not handler:
            return False, f"Tipe transaksi tidak dikenal: {tipe}", current_state
        state = copy.deepcopy(current_state)
        return handler(tx, state, current_state, eval_now, block_index)

    # ------------------------------------------------------------------
    # HANDLER FUNGSI WRITE SMART CONTRACT
    # ------------------------------------------------------------------
    @classmethod
    def _exec_register_petani(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        pub_hex = tx.get("pub_key", "").strip()
        nik_hash = tx.get("nik_hash", "").strip()
        kk_hash = tx.get("kk_hash", "").strip()
        nama = tx.get("nama", "").strip()
        id_lahan = tx.get("id_lahan", "").strip().upper()
        wilayah_kode = tx.get("wilayah_kode", "").strip().upper()
        face_code = tx.get("face_code", "").strip()
        kuota_awal_kg = int(tx.get("kuota_awal_kg", 100))
        ts = tx.get("timestamp", 0)
        sig = tx.get("signature", "")

        if len(pub_hex) != 66 or not nik_hash or not kk_hash or not nama or not id_lahan or not face_code:
            return False, "Data pendaftaran petani on-chain tidak lengkap.", orig
        if kuota_awal_kg <= 0:
            return False, "Kuota awal petani harus lebih dari 0 kg.", orig

        reg_msg = f"REG_PETANI:{pub_hex}:{id_lahan}:{wilayah_kode}:{kuota_awal_kg}:{ts}"
        if not verify_signature_ecc(pub_hex, reg_msg, sig):
            return False, "Tanda tangan ECDSA pendaftaran petani tidak valid.", orig

        registry = state.setdefault("petani_registry", {})
        if pub_hex in registry:
            return False, "Public key petani sudah terdaftar on-chain.", orig
        for existing in registry.values():
            if existing.get("nik_hash") == nik_hash:
                return False, "NIK-HMAC petani sudah terdaftar on-chain.", orig
            if existing.get("status") in ("PENDING", "APPROVED"):
                if existing.get("kk_hash") == kk_hash:
                    return False, "KK-HMAC sudah digunakan penerima lain.", orig
                if existing.get("id_lahan", "").upper() == id_lahan:
                    return False, f"ID Lahan {id_lahan} sudah terdaftar.", orig
                dup_face, dist = cls._is_duplicate_face(face_code, existing.get("face_code", ""))
                if dup_face:
                    return (
                        False,
                        f"Ditolak Smart Contract: Wajah biometrik sudah terdaftar pada akun lain "
                        f"(jarak vektor: {dist:.3f}, batas: {FACE_DEDUP_DISTANCE}).",
                        orig,
                    )

        registry[pub_hex] = {
            "nik_hash": nik_hash,
            "kk_hash": kk_hash,
            "nama": nama,
            "id_lahan": id_lahan,
            "wilayah_kode": wilayah_kode,
            "pub_key": pub_hex,
            "face_code": face_code,
            "kuota_awal_kg": kuota_awal_kg,
            "status": "PENDING",
            "created_at": tx.get("created_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ts))),
            "block_index": block_index,
        }
        return True, "OK", state

    @classmethod
    def _exec_approve_petani(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang menyetujui petani.", orig
        pub_val = cls._get_active_validator_pub(state, val_id)
        if not pub_val:
            return False, "Validator Dinas tidak aktif.", orig

        farmer_pub = tx.get("pub_key", "").strip()
        new_root = tx.get("new_merkle_root", "").strip()
        ts = tx.get("timestamp", 0)
        if not verify_signature_ecc(pub_val, f"APPROVE_PETANI:{farmer_pub}:{new_root}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan APPROVE_PETANI tidak valid.", orig

        registry = state.setdefault("petani_registry", {})
        if farmer_pub not in registry:
            return False, "Data pendaftaran petani tidak ditemukan di registry on-chain.", orig

        reg = registry[farmer_pub]
        reg["status"] = "APPROVED"
        reg["block_index"] = block_index
        reg["approved_block_index"] = block_index

        period = state.get("current_period", 1)
        p_key = f"{period}:{farmer_pub}"
        state.setdefault("petani", {})[p_key] = {
            "sisa_kuota_kg": int(reg["kuota_awal_kg"]),
            "nonce": state.get("petani", {}).get(p_key, {}).get("nonce", 0),
            "status": "ACTIVE",
            "id_lahan": reg["id_lahan"],
            "wilayah_kode": reg["wilayah_kode"],
            "block_index": block_index,
        }
        state["erdkk_merkle_root"] = new_root
        if "total_kuota_terdaftar_kg" in tx:
            state["total_kuota_terdaftar_kg"] = int(tx["total_kuota_terdaftar_kg"])
        return True, "OK", state

    @classmethod
    def _exec_tebus_pupuk(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        pub_hex = tx.get("public_key_petani_hex", "").strip()
        id_lahan = tx.get("id_lahan", "").strip().upper()
        wilayah_kode = tx.get("wilayah_kode", "").strip().upper()
        kuota_awal_kg = int(tx.get("kuota_awal_kg", 0))
        merkle_proof = tx.get("merkle_proof", [])
        jumlah_kg = int(tx.get("jumlah_kg", 0))
        kios_id = tx.get("kios_id", "").strip()
        karung_list = tx.get("kode_karung_list", [])
        nonce = int(tx.get("nonce", -1))
        ts = float(tx.get("timestamp", 0))
        expires_at = float(tx.get("oracle_expires_at", 0))
        oracle_sig = tx.get("oracle_signature", "")
        sig_petani = tx.get("signature", "")

        if not karung_list or jumlah_kg <= 0:
            return False, "Daftar karung kosong atau berat tidak valid.", orig

        kios_reg = state.get("kios_terdaftar", {}).get(kios_id)
        if not kios_reg:
            return False, f"Kios '{kios_id}' belum terdaftar di jaringan blockchain.", orig
        if kios_reg.get("status") != "ACTIVE":
            return False, f"Izin kios '{kios_id}' telah DICABUT ({kios_reg.get('status')}).", orig
        kios_wilayah = kios_reg.get("wilayah_kode", "").strip().upper()
        if kios_wilayah and wilayah_kode and kios_wilayah != wilayah_kode:
            return (
                False,
                f"Wilayah tidak cocok: petani terdaftar di '{wilayah_kode}', sedangkan kios berada di '{kios_wilayah}'.",
                orig,
            )

        kios_pub = kios_reg.get("pub_key", "")
        if eval_now > expires_at + 15.0:
            return False, "Tiket biometrik Oracle sudah kedaluwarsa.", orig

        erdkk_root = state.get("erdkk_merkle_root", "")
        oracle_msg = f"ORACLE_OK:{pub_hex}:{kios_id}:{erdkk_root}:{ts}:{expires_at}"
        if not verify_signature_ecc(kios_pub, oracle_msg, oracle_sig):
            return False, "Tanda tangan tiket Oracle/Kios tidak valid.", orig

        leaf = cls.buat_leaf_erdkk(pub_hex, id_lahan, wilayah_kode, kuota_awal_kg)
        if not cls.verifikasi_merkle_proof(leaf, merkle_proof, erdkk_root):
            return False, "Merkle Proof e-RDKK tidak valid atau petani belum disetujui.", orig

        period = state.get("current_period", 1)
        p_key = f"{period}:{pub_hex}"
        petani_rec = state.setdefault("petani", {}).get(
            p_key,
            {
                "sisa_kuota_kg": kuota_awal_kg,
                "nonce": 0,
                "status": "ACTIVE",
                "id_lahan": id_lahan,
                "wilayah_kode": wilayah_kode,
                "block_index": block_index,
            },
        )

        if petani_rec.get("status") != "ACTIVE":
            return False, f"Akun petani berstatus {petani_rec.get('status')}.", orig
        if nonce != petani_rec.get("nonce", 0):
            return False, f"Nonce tidak cocok (ekspektasi {petani_rec.get('nonce', 0)}, diterima {nonce}).", orig
        if petani_rec["sisa_kuota_kg"] < jumlah_kg:
            return False, f"Sisa kuota ({petani_rec['sisa_kuota_kg']} kg) tidak mencukupi ({jumlah_kg} kg).", orig

        karung_joined = ",".join(karung_list)
        farmer_msg = f"{pub_hex}:{jumlah_kg}:{kios_id}:{karung_joined}:{nonce}:{ts}"
        if not verify_signature_ecc(pub_hex, farmer_msg, sig_petani):
            return False, "Tanda tangan digital ECDSA petani tidak valid.", orig

        total_berat_karung = 0
        karung_state = state.setdefault("karung_pupuk", {})
        for kode in karung_list:
            krg = karung_state.get(kode)
            if not krg:
                return False, f"Karung {kode} tidak terdaftar di ledger.", orig
            if krg.get("status") != "STOK_KIOS":
                return False, f"Karung {kode} berstatus {krg.get('status')}, tidak dapat ditebus.", orig
            if krg.get("kios_id") != kios_id:
                return False, f"Karung {kode} terdaftar di {krg.get('kios_id')}, bukan {kios_id}.", orig
            total_berat_karung += int(krg.get("berat_kg", 0))

        if total_berat_karung != jumlah_kg:
            return False, "Akumulasi berat karung tidak sesuai jumlah_kg.", orig

        for kode in karung_list:
            karung_state[kode]["status"] = "TERPAKAI"
            karung_state[kode]["pemilik_pub_key"] = pub_hex
            karung_state[kode]["waktu_tebus"] = ts
            karung_state[kode]["block_index"] = block_index

        petani_rec["sisa_kuota_kg"] -= jumlah_kg
        petani_rec["nonce"] += 1
        petani_rec["block_index"] = block_index
        state["petani"][p_key] = petani_rec
        return True, "OK", state

    @classmethod
    def _exec_update_merkle_root(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang memperbarui Merkle Root.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator Dinas tidak aktif.", orig
        new_root = tx.get("new_merkle_root", "").strip()
        ts = tx.get("timestamp", 0)
        if not verify_signature_ecc(pub, f"MERKLE:{new_root}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan UPDATE_MERKLE_ROOT tidak valid.", orig

        approved_pubs = set(tx.get("approved_pub_keys", []))
        period = state.get("current_period", 1)
        for apub in approved_pubs:
            if apub in state.get("petani_registry", {}):
                reg = state["petani_registry"][apub]
                reg["status"] = "APPROVED"
                reg["block_index"] = block_index
                p_key = f"{period}:{apub}"
                if p_key not in state.setdefault("petani", {}):
                    state["petani"][p_key] = {
                        "sisa_kuota_kg": int(reg["kuota_awal_kg"]),
                        "nonce": 0,
                        "status": "ACTIVE",
                        "id_lahan": reg["id_lahan"],
                        "wilayah_kode": reg["wilayah_kode"],
                        "block_index": block_index,
                    }

        state["erdkk_merkle_root"] = new_root
        if "total_kuota_terdaftar_kg" in tx:
            state["total_kuota_terdaftar_kg"] = int(tx["total_kuota_terdaftar_kg"])
        return True, "OK", state

    @classmethod
    def _exec_set_new_quota_period(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mengesahkan periode baru.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator Dinas tidak aktif.", orig
        new_period = int(tx.get("new_period", 0))
        periode_label = tx.get("periode_label", f"PERIODE-{new_period}")
        new_root = tx.get("new_merkle_root", "").strip()
        ts = tx.get("timestamp", 0)
        if new_period <= int(state.get("current_period", 1)):
            return False, "Nomor periode baru harus lebih besar dari periode aktif.", orig
        if not verify_signature_ecc(pub, f"PERIOD:{new_period}:{new_root}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan SET_NEW_QUOTA_PERIOD tidak valid.", orig
        state["current_period"] = new_period
        state["periode_label"] = periode_label
        state["erdkk_merkle_root"] = new_root
        return True, "OK", state

    @classmethod
    def _exec_update_kuota_petani(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mengubah kuota petani.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator Dinas tidak aktif.", orig
        farmer_pub = tx.get("pub_key", "").strip()
        kuota_baru = int(tx.get("kuota_baru_kg", 0))
        new_root = tx.get("new_merkle_root", "").strip()
        ts = tx.get("timestamp", 0)
        if kuota_baru < 0:
            return False, "Kuota baru tidak boleh negatif.", orig
        if not verify_signature_ecc(pub, f"KUOTA:{farmer_pub}:{kuota_baru}:{new_root}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan UPDATE_KUOTA_PETANI tidak valid.", orig

        period = state.get("current_period", 1)
        p_key = f"{period}:{farmer_pub}"
        reg = state.get("petani_registry", {}).get(farmer_pub)
        petani_map = state.setdefault("petani", {})

        if p_key in petani_map:
            kuota_lama = int(petani_map[p_key].get("sisa_kuota_kg", 0))
            petani_map[p_key]["sisa_kuota_kg"] = kuota_baru
            petani_map[p_key]["block_index"] = block_index
        elif reg:
            kuota_lama = int(reg.get("kuota_awal_kg", 0))
            petani_map[p_key] = {
                "sisa_kuota_kg": kuota_baru,
                "nonce": 0,
                "status": "ACTIVE",
                "id_lahan": reg["id_lahan"],
                "wilayah_kode": reg["wilayah_kode"],
                "block_index": block_index,
            }
        else:
            kuota_lama = int(tx.get("kuota_lama_kg", 0))

        if reg:
            reg["kuota_awal_kg"] = kuota_baru
            reg["block_index"] = block_index

        state.setdefault("riwayat_kuota", []).append(
            {
                "block_index": block_index,
                "period": period,
                "pub_key": farmer_pub,
                "nama_petani": tx.get("nama_petani") or (reg.get("nama") if reg else farmer_pub[:16]),
                "kuota_lama_kg": kuota_lama,
                "kuota_baru_kg": kuota_baru,
                "timestamp": ts,
                "oleh": val_id,
            }
        )
        state["erdkk_merkle_root"] = new_root
        return True, "OK", state

    @classmethod
    def _exec_update_farmer_key(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang memulihkan kunci petani.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator Dinas tidak aktif.", orig
        old_pub = tx.get("old_pub_key", "").strip()
        new_pub = tx.get("new_pub_key", "").strip()
        new_root = tx.get("new_merkle_root", "").strip()
        ts = tx.get("timestamp", 0)
        if not verify_signature_ecc(pub, f"RECOVER:{old_pub}:{new_pub}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan UPDATE_FARMER_KEY tidak valid.", orig
        state["erdkk_merkle_root"] = new_root
        period = state.get("current_period", 1)
        old_key = f"{period}:{old_pub}"
        new_key = f"{period}:{new_pub}"
        if old_key in state.get("petani", {}):
            rec = state["petani"].pop(old_key)
            rec["block_index"] = block_index
            state["petani"][new_key] = rec
        if old_pub in state.get("petani_registry", {}):
            reg = state["petani_registry"].pop(old_pub)
            reg["pub_key"] = new_pub
            reg["block_index"] = block_index
            state["petani_registry"][new_pub] = reg
        return True, "OK", state

    @classmethod
    def _exec_nonaktifkan_petani(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang menonaktifkan petani.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator Dinas tidak aktif.", orig
        farmer_pub = tx.get("pub_key", "").strip()
        new_root = tx.get("new_merkle_root", "").strip()
        ts = tx.get("timestamp", 0)
        if not verify_signature_ecc(pub, f"REVOKE_FARMER:{farmer_pub}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan NONAKTIFKAN_PETANI tidak valid.", orig
        state["erdkk_merkle_root"] = new_root
        period = state.get("current_period", 1)
        p_key = f"{period}:{farmer_pub}"
        if p_key in state.get("petani", {}):
            state["petani"][p_key]["status"] = "REVOKED"
            state["petani"][p_key]["block_index"] = block_index
        if farmer_pub in state.get("petani_registry", {}):
            state["petani_registry"][farmer_pub]["status"] = "REVOKED"
            state["petani_registry"][farmer_pub]["block_index"] = block_index
        return True, "OK", state

    @classmethod
    def _exec_register_kios(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mendaftarkan kios.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator Dinas tidak aktif.", orig
        kios_id = tx.get("kios_id", "").strip()
        kios_pub = tx.get("kios_pub_key", "").strip()
        wilayah_kode = tx.get("wilayah_kode", "PALU").strip().upper()
        ts = tx.get("timestamp", 0)
        if not kios_id or len(kios_pub) != 66:
            return False, "ID kios wajib diisi dan public key harus 66 karakter hex terkompresi.", orig
        if not verify_signature_ecc(pub, f"REG_KIOS:{kios_id}:{kios_pub}:{wilayah_kode}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan REGISTER_KIOS tidak valid.", orig
        state.setdefault("kios_terdaftar", {})[kios_id] = {
            "pub_key": kios_pub,
            "wilayah_kode": wilayah_kode,
            "status": "ACTIVE",
            "block_index": block_index,
        }
        return True, "OK", state

    @classmethod
    def _exec_revoke_kios(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
        if val_id != DINAS_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mencabut izin kios.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator Dinas tidak aktif.", orig
        kios_id = tx.get("kios_id", "").strip()
        ts = tx.get("timestamp", 0)
        if kios_id not in state.get("kios_terdaftar", {}):
            return False, f"Kios '{kios_id}' tidak ditemukan.", orig
        if not verify_signature_ecc(pub, f"REVOKE_KIOS:{kios_id}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan REVOKE_KIOS tidak valid.", orig
        state["kios_terdaftar"][kios_id]["status"] = "REVOKED"
        state["kios_terdaftar"][kios_id]["block_index"] = block_index
        return True, "OK", state

    @classmethod
    def _exec_distribusi_karung(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        val_id = tx.get("validator_produsen", PRODUSEN_VALIDATOR_ID).strip()
        if val_id != PRODUSEN_VALIDATOR_ID:
            return False, f"Akses ditolak: Hanya {PRODUSEN_VALIDATOR_ID} yang berwenang mendistribusikan karung.", orig
        pub = cls._get_active_validator_pub(state, val_id)
        if not pub:
            return False, "Validator PT Pupuk tidak aktif.", orig
        kode = tx.get("kode_karung", "").strip()
        berat = int(tx.get("berat_kg", 50))
        jenis = tx.get("jenis", "UREA").strip().upper()
        kios_id = tx.get("kios_id", "").strip()
        ts = tx.get("timestamp", 0)

        if not verify_signature_ecc(pub, f"KARUNG:{kode}:{berat}:{kios_id}:{ts}", tx.get("signature", "")):
            return False, "Tanda tangan DISTRIBUSI_KARUNG tidak valid.", orig

        kios_info = state.get("kios_terdaftar", {}).get(kios_id)
        if not kios_info or kios_info.get("status") != "ACTIVE":
            return False, f"Tujuan pengiriman '{kios_id}' bukan kios aktif terdaftar.", orig

        karung_state = state.setdefault("karung_pupuk", {})
        if kode in karung_state:
            return False, f"Kode karung {kode} sudah tercatat di blockchain (duplikat ditolak).", orig

        total_kuota = int(state.get("total_kuota_terdaftar_kg", 0))
        if total_kuota > 0:
            stok_aktif_kg = sum(
                int(k.get("berat_kg", 0))
                for k in karung_state.values()
                if k.get("status") in ("STOK_KIOS", "DIPRODUKSI_PABRIK")
            )
            batas_maks = int(total_kuota * REGIONAL_STOCK_BUFFER_RATIO) + 500
            if stok_aktif_kg + berat > batas_maks:
                return (
                    False,
                    f"Ditolak: Total stok aktif ({stok_aktif_kg + berat} kg) melebihi plafon kuota subsidi ({batas_maks} kg).",
                    orig,
                )

        karung_state[kode] = {
            "jenis": jenis,
            "berat_kg": berat,
            "kios_id": kios_id,
            "status": "STOK_KIOS",
            "pemilik_pub_key": None,
            "block_index": block_index,
        }
        return True, "OK", state

    @classmethod
    def _exec_vote_validator(cls, tx: dict, state: dict, orig: dict, eval_now: float, block_index: int | None):
        pengusul = tx.get("validator_pengusul", "").strip()
        aksi = tx.get("aksi", "").strip().upper()
        target_id = tx.get("target_validator_id", "").strip()
        target_pub = tx.get("target_pub_key", "").strip()
        ts = tx.get("timestamp", 0)

        pub_pengusul = cls._get_active_validator_pub(state, pengusul)
        if not pub_pengusul:
            return False, f"Pengusul '{pengusul}' bukan validator aktif.", orig
        if aksi not in ("TAMBAH", "CABUT"):
            return False, "Aksi voting harus TAMBAH atau CABUT.", orig
        if not target_id:
            return False, "ID target validator wajib diisi.", orig

        existing_target = state.get("validators", {}).get(target_id)
        if aksi == "TAMBAH":
            if len(target_pub) != 66:
                return False, "Public key validator baru harus 66 hex.", orig
            if existing_target and existing_target.get("status") == "ACTIVE":
                return False, f"Validator '{target_id}' sudah berstatus ACTIVE.", orig
        else:
            if not existing_target or existing_target.get("status") != "ACTIVE":
                return False, f"Validator '{target_id}' tidak ditemukan atau sudah nonaktif.", orig

        vote_msg = f"VOTE:{pengusul}:{aksi}:{target_id}:{target_pub}:{ts}"
        if not verify_signature_ecc(pub_pengusul, vote_msg, tx.get("signature", "")):
            return False, "Tanda tangan VOTE_VALIDATOR tidak valid.", orig

        active_vals = [v for v in state["validators"].values() if v.get("status") == "ACTIVE"]
        if aksi == "CABUT" and len(active_vals) <= 1:
            return False, "Ditolak: Minimal harus tersisa 1 validator aktif di jaringan.", orig

        quorum = (len(active_vals) // 2) + 1
        proposals = state.setdefault("proposal_validator", {})
        prop_key = f"{aksi}:{target_id}"
        prop = proposals.get(
            prop_key,
            {
                "aksi": aksi,
                "target_validator_id": target_id,
                "target_pub_key": target_pub,
                "voters": [],
            },
        )
        if pengusul not in prop["voters"]:
            prop["voters"].append(pengusul)

        if len(prop["voters"]) >= quorum:
            if aksi == "TAMBAH":
                state["validators"][target_id] = {"pub_key": target_pub, "status": "ACTIVE", "block_index": block_index}
            else:
                state["validators"][target_id]["status"] = "REVOKED"
                state["validators"][target_id]["block_index"] = block_index
            proposals.pop(prop_key, None)
        else:
            proposals[prop_key] = prop

        return True, "OK", state