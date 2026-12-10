# src/core/smart_contract.py
import copy
import hashlib
import os
import time

from core.crypto_utils import verify_signature_ecc

# Rasio maksimum stok pupuk wilayah dibanding total kuota petani terdaftar (default 1.25x buffer)
REGIONAL_STOCK_BUFFER_RATIO = float(os.environ.get("REGIONAL_STOCK_BUFFER_RATIO", "1.25"))

DINAS_VALIDATOR_ID = "VAL_DINAS_PERTANIAN"
PRODUSEN_VALIDATOR_ID = "VAL_PT_PUPUK"


class SmartContractERDK:
    """Mesin aturan dan transisi state deterministik untuk penyaluran pupuk bersubsidi."""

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
    def _get_active_validator_pub(state: dict, validator_id: str) -> str | None:
        val = state.get("validators", {}).get(validator_id)
        if not val or val.get("status") != "ACTIVE":
            return None
        return val.get("pub_key")

    @staticmethod
    def validasi_dan_eksekusi(
        tx: dict,
        current_state: dict,
        validation_time: float | None = None,
    ) -> tuple[bool, str, dict]:
        state = copy.deepcopy(current_state)
        tipe = tx.get("tipe", "")
        now = time.time() if validation_time is None else float(validation_time)

        # ------------------------------------------------------------------
        # 1. PENEBUSAN PUPUK DI KIOS (TEBUS_PUPUK)
        # ------------------------------------------------------------------
        if tipe == "TEBUS_PUPUK":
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
                return False, "Daftar karung kosong atau berat tidak valid.", current_state

            # Cek status & wilayah kios on-chain
            kios_reg = state.get("kios_terdaftar", {}).get(kios_id)
            if not kios_reg:
                return False, f"Kios '{kios_id}' belum terdaftar di jaringan blockchain.", current_state
            if kios_reg.get("status") != "ACTIVE":
                return False, f"Izin kios '{kios_id}' telah DICABUT ({kios_reg.get('status')}).", current_state
            kios_wilayah = kios_reg.get("wilayah_kode", "").strip().upper()
            if kios_wilayah and wilayah_kode and kios_wilayah != wilayah_kode:
                return (
                    False,
                    f"Wilayah tidak cocok: petani terdaftar di '{wilayah_kode}', sedangkan kios berada di '{kios_wilayah}'.",
                    current_state,
                )

            kios_pub = kios_reg.get("pub_key", "")
            if now > expires_at + 15.0:
                return False, "Tiket biometrik Oracle sudah kedaluwarsa.", current_state

            erdkk_root = state.get("erdkk_merkle_root", "")
            oracle_msg = f"ORACLE_OK:{pub_hex}:{kios_id}:{erdkk_root}:{ts}:{expires_at}"
            if not verify_signature_ecc(kios_pub, oracle_msg, oracle_sig):
                return False, "Tanda tangan tiket Oracle/Kios tidak valid.", current_state

            # Verifikasi keanggotaan petani di Merkle Whitelist e-RDKK
            leaf = SmartContractERDK.buat_leaf_erdkk(pub_hex, id_lahan, wilayah_kode, kuota_awal_kg)
            if not SmartContractERDK.verifikasi_merkle_proof(leaf, merkle_proof, erdkk_root):
                return False, "Merkle Proof e-RDKK tidak valid atau petani belum disetujui.", current_state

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
                },
            )

            if petani_rec.get("status") != "ACTIVE":
                return False, f"Akun petani berstatus {petani_rec.get('status')}.", current_state
            if nonce != petani_rec.get("nonce", 0):
                return False, f"Nonce tidak cocok (ekspektasi {petani_rec.get('nonce', 0)}, diterima {nonce}).", current_state
            if petani_rec["sisa_kuota_kg"] < jumlah_kg:
                return False, f"Sisa kuota ({petani_rec['sisa_kuota_kg']} kg) tidak mencukupi ({jumlah_kg} kg).", current_state

            # Verifikasi tanda tangan ECDSA non-kustodial dari petani
            karung_joined = ",".join(karung_list)
            farmer_msg = f"{pub_hex}:{jumlah_kg}:{kios_id}:{karung_joined}:{nonce}:{ts}"
            if not verify_signature_ecc(pub_hex, farmer_msg, sig_petani):
                return False, "Tanda tangan digital ECDSA petani tidak valid.", current_state

            # Validasi dan ubah status tiap karung
            total_berat_karung = 0
            karung_state = state.setdefault("karung_pupuk", {})
            for kode in karung_list:
                krg = karung_state.get(kode)
                if not krg:
                    return False, f"Karung {kode} tidak terdaftar di ledger.", current_state
                if krg.get("status") != "STOK_KIOS":
                    return False, f"Karung {kode} berstatus {krg.get('status')}, tidak dapat ditebus.", current_state
                if krg.get("kios_id") != kios_id:
                    return False, f"Karung {kode} terdaftar di {krg.get('kios_id')}, bukan {kios_id}.", current_state
                total_berat_karung += int(krg.get("berat_kg", 0))

            if total_berat_karung != jumlah_kg:
                return False, "Akumulasi berat karung tidak sesuai jumlah_kg.", current_state

            for kode in karung_list:
                karung_state[kode]["status"] = "TERPAKAI"
                karung_state[kode]["pemilik_pub_key"] = pub_hex
                karung_state[kode]["waktu_tebus"] = ts

            petani_rec["sisa_kuota_kg"] -= jumlah_kg
            petani_rec["nonce"] += 1
            state["petani"][p_key] = petani_rec
            return True, "OK", state

        # ------------------------------------------------------------------
        # 2. SINKRONISASI MERKLE ROOT (UPDATE_MERKLE_ROOT — Khusus Dinas)
        # ------------------------------------------------------------------
        if tipe == "UPDATE_MERKLE_ROOT":
            val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
            if val_id != DINAS_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang memperbarui Merkle Root.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator Dinas tidak aktif.", current_state
            new_root = tx.get("new_merkle_root", "").strip()
            ts = tx.get("timestamp", 0)
            if not verify_signature_ecc(pub, f"MERKLE:{new_root}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan UPDATE_MERKLE_ROOT tidak valid.", current_state
            state["erdkk_merkle_root"] = new_root
            if "total_kuota_terdaftar_kg" in tx:
                state["total_kuota_terdaftar_kg"] = int(tx["total_kuota_terdaftar_kg"])
            return True, "OK", state

        # ------------------------------------------------------------------
        # 3. PENGESAHAN PERIODE MUSIM TANAM BARU (SET_NEW_QUOTA_PERIOD — Khusus Dinas)
        # ------------------------------------------------------------------
        if tipe == "SET_NEW_QUOTA_PERIOD":
            val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
            if val_id != DINAS_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mengesahkan periode baru.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator Dinas tidak aktif.", current_state
            new_period = int(tx.get("new_period", 0))
            periode_label = tx.get("periode_label", f"PERIODE-{new_period}")
            new_root = tx.get("new_merkle_root", "").strip()
            ts = tx.get("timestamp", 0)
            if new_period <= int(state.get("current_period", 1)):
                return False, "Nomor periode baru harus lebih besar dari periode aktif.", current_state
            if not verify_signature_ecc(pub, f"PERIOD:{new_period}:{new_root}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan SET_NEW_QUOTA_PERIOD tidak valid.", current_state
            state["current_period"] = new_period
            state["periode_label"] = periode_label
            state["erdkk_merkle_root"] = new_root
            return True, "OK", state

        # ------------------------------------------------------------------
        # 4. PERUBAHAN KUOTA PETANI (UPDATE_KUOTA_PETANI — Khusus Dinas)
        # ------------------------------------------------------------------
        if tipe == "UPDATE_KUOTA_PETANI":
            val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
            if val_id != DINAS_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mengubah kuota petani.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator Dinas tidak aktif.", current_state
            farmer_pub = tx.get("pub_key", "").strip()
            kuota_baru = int(tx.get("kuota_baru_kg", 0))
            new_root = tx.get("new_merkle_root", "").strip()
            ts = tx.get("timestamp", 0)
            if not verify_signature_ecc(pub, f"KUOTA:{farmer_pub}:{kuota_baru}:{new_root}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan UPDATE_KUOTA_PETANI tidak valid.", current_state
            state["erdkk_merkle_root"] = new_root
            period = state.get("current_period", 1)
            p_key = f"{period}:{farmer_pub}"
            if p_key in state.get("petani", {}):
                state["petani"][p_key]["sisa_kuota_kg"] = kuota_baru
            return True, "OK", state

        # ------------------------------------------------------------------
        # 5. PEMULIHAN KUNCI / PIN PETANI (UPDATE_FARMER_KEY — Khusus Dinas)
        # ------------------------------------------------------------------
        if tipe == "UPDATE_FARMER_KEY":
            val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
            if val_id != DINAS_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang memulihkan kunci petani.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator Dinas tidak aktif.", current_state
            old_pub = tx.get("old_pub_key", "").strip()
            new_pub = tx.get("new_pub_key", "").strip()
            new_root = tx.get("new_merkle_root", "").strip()
            ts = tx.get("timestamp", 0)
            if not verify_signature_ecc(pub, f"RECOVER:{old_pub}:{new_pub}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan UPDATE_FARMER_KEY tidak valid.", current_state
            state["erdkk_merkle_root"] = new_root
            period = state.get("current_period", 1)
            old_key = f"{period}:{old_pub}"
            new_key = f"{period}:{new_pub}"
            if old_key in state.get("petani", {}):
                rec = state["petani"].pop(old_key)
                state["petani"][new_key] = rec
            return True, "OK", state

        # ------------------------------------------------------------------
        # 6. PENONAKTIFAN PETANI (NONAKTIFKAN_PETANI — Khusus Dinas)
        # ------------------------------------------------------------------
        if tipe == "NONAKTIFKAN_PETANI":
            val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
            if val_id != DINAS_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang menonaktifkan petani.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator Dinas tidak aktif.", current_state
            farmer_pub = tx.get("pub_key", "").strip()
            new_root = tx.get("new_merkle_root", "").strip()
            ts = tx.get("timestamp", 0)
            if not verify_signature_ecc(pub, f"REVOKE_FARMER:{farmer_pub}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan NONAKTIFKAN_PETANI tidak valid.", current_state
            state["erdkk_merkle_root"] = new_root
            period = state.get("current_period", 1)
            p_key = f"{period}:{farmer_pub}"
            if p_key in state.get("petani", {}):
                state["petani"][p_key]["status"] = "REVOKED"
            return True, "OK", state

        # ------------------------------------------------------------------
        # 7. MANAJEMEN KUNCI KIOS ON-CHAIN (REGISTER_KIOS / REVOKE_KIOS — Khusus Dinas)
        # ------------------------------------------------------------------
        if tipe == "REGISTER_KIOS":
            val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
            if val_id != DINAS_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mendaftarkan kios.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator Dinas tidak aktif.", current_state
            kios_id = tx.get("kios_id", "").strip()
            kios_pub = tx.get("kios_pub_key", "").strip()
            wilayah_kode = tx.get("wilayah_kode", "PALU").strip().upper()
            ts = tx.get("timestamp", 0)
            if not kios_id or len(kios_pub) != 66:
                return False, "ID kios wajib diisi dan public key harus 66 karakter hex terkompresi.", current_state
            if not verify_signature_ecc(pub, f"REG_KIOS:{kios_id}:{kios_pub}:{wilayah_kode}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan REGISTER_KIOS tidak valid.", current_state
            state.setdefault("kios_terdaftar", {})[kios_id] = {
                "pub_key": kios_pub,
                "wilayah_kode": wilayah_kode,
                "status": "ACTIVE",
            }
            return True, "OK", state

        if tipe == "REVOKE_KIOS":
            val_id = tx.get("validator_pengirim", DINAS_VALIDATOR_ID).strip()
            if val_id != DINAS_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {DINAS_VALIDATOR_ID} yang berwenang mencabut izin kios.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator Dinas tidak aktif.", current_state
            kios_id = tx.get("kios_id", "").strip()
            ts = tx.get("timestamp", 0)
            if kios_id not in state.get("kios_terdaftar", {}):
                return False, f"Kios '{kios_id}' tidak ditemukan.", current_state
            if not verify_signature_ecc(pub, f"REVOKE_KIOS:{kios_id}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan REVOKE_KIOS tidak valid.", current_state
            state["kios_terdaftar"][kios_id]["status"] = "REVOKED"
            return True, "OK", state

        # ------------------------------------------------------------------
        # 8. DISTRIBUSI KARUNG PABRIK + CEK PLAFON STOK WILAYAH (Khusus PT Pupuk)
        # ------------------------------------------------------------------
        if tipe == "DISTRIBUSI_KARUNG":
            val_id = tx.get("validator_produsen", PRODUSEN_VALIDATOR_ID).strip()
            if val_id != PRODUSEN_VALIDATOR_ID:
                return False, f"Akses ditolak: Hanya {PRODUSEN_VALIDATOR_ID} yang berwenang mendistribusikan karung.", current_state
            pub = SmartContractERDK._get_active_validator_pub(state, val_id)
            if not pub:
                return False, "Validator PT Pupuk tidak aktif.", current_state
            kode = tx.get("kode_karung", "").strip()
            berat = int(tx.get("berat_kg", 50))
            jenis = tx.get("jenis", "UREA").strip().upper()
            kios_id = tx.get("kios_id", "").strip()
            ts = tx.get("timestamp", 0)

            if not verify_signature_ecc(pub, f"KARUNG:{kode}:{berat}:{kios_id}:{ts}", tx.get("signature", "")):
                return False, "Tanda tangan DISTRIBUSI_KARUNG tidak valid.", current_state

            kios_info = state.get("kios_terdaftar", {}).get(kios_id)
            if not kios_info or kios_info.get("status") != "ACTIVE":
                return False, f"Tujuan pengiriman '{kios_id}' bukan kios aktif terdaftar.", current_state

            karung_state = state.setdefault("karung_pupuk", {})
            if kode in karung_state:
                return False, f"Kode karung {kode} sudah tercatat di blockchain (duplikat ditolak).", current_state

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
                        current_state,
                    )

            karung_state[kode] = {
                "jenis": jenis,
                "berat_kg": berat,
                "kios_id": kios_id,
                "status": "STOK_KIOS",
                "pemilik_pub_key": None,
            }
            return True, "OK", state

        # ------------------------------------------------------------------
        # 9. TATA KELOLA KONSONSIUM POA (VOTE_VALIDATOR)
        # ------------------------------------------------------------------
        if tipe == "VOTE_VALIDATOR":
            pengusul = tx.get("validator_pengusul", "").strip()
            aksi = tx.get("aksi", "").strip().upper()
            target_id = tx.get("target_validator_id", "").strip()
            target_pub = tx.get("target_pub_key", "").strip()
            ts = tx.get("timestamp", 0)

            pub_pengusul = SmartContractERDK._get_active_validator_pub(state, pengusul)
            if not pub_pengusul:
                return False, f"Pengusul '{pengusul}' bukan validator aktif.", current_state
            if aksi not in ("TAMBAH", "CABUT"):
                return False, "Aksi voting harus TAMBAH atau CABUT.", current_state
            if not target_id:
                return False, "ID target validator wajib diisi.", current_state

            existing_target = state.get("validators", {}).get(target_id)
            if aksi == "TAMBAH":
                if len(target_pub) != 66:
                    return False, "Public key validator baru harus 66 hex.", current_state
                if existing_target and existing_target.get("status") == "ACTIVE":
                    return False, f"Validator '{target_id}' sudah berstatus ACTIVE.", current_state
            else:
                if not existing_target or existing_target.get("status") != "ACTIVE":
                    return False, f"Validator '{target_id}' tidak ditemukan atau sudah nonaktif.", current_state

            vote_msg = f"VOTE:{pengusul}:{aksi}:{target_id}:{target_pub}:{ts}"
            if not verify_signature_ecc(pub_pengusul, vote_msg, tx.get("signature", "")):
                return False, "Tanda tangan VOTE_VALIDATOR tidak valid.", current_state

            active_vals = [v for v in state["validators"].values() if v.get("status") == "ACTIVE"]
            if aksi == "CABUT" and len(active_vals) <= 1:
                return False, "Ditolak: Minimal harus tersisa 1 validator aktif di jaringan.", current_state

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
                    state["validators"][target_id] = {"pub_key": target_pub, "status": "ACTIVE"}
                else:
                    state["validators"][target_id]["status"] = "REVOKED"
                proposals.pop(prop_key, None)
            else:
                proposals[prop_key] = prop

            return True, "OK", state

        return False, f"Tipe transaksi tidak dikenal: {tipe}", current_state