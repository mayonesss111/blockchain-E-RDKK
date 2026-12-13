# src/core/consensus.py
import copy
import os
import time

from core.block import Block, compute_merkle_root
from core.crypto_utils import get_public_key_from_hex, verify_signature_ecc
from core.smart_contract import SmartContractERDK
from core.state import compute_state_root, get_state_at_chain

DEFAULT_SLOT_DURATION = int(os.environ.get("SLOT_DURATION_SEC", "12"))


def get_expected_validator(
    chain_context: list[dict],
    block_index: int,
    prev_timestamp: float,
    slot_duration: int = DEFAULT_SLOT_DURATION,
    current_ts: float | None = None,
) -> str | None:
    """Menentukan giliran Round-Robin PoA dengan pengurutan alfabetis deterministik."""
    state_before = get_state_at_chain(chain_context)
    active_validators = sorted(SmartContractERDK.get_active_validators(state_before).keys())
    if not active_validators:
        return None

    now = current_ts if current_ts is not None else time.time()
    if prev_timestamp == 0:
        skip_slots = 0
    else:
        elapsed = max(0.0, now - prev_timestamp)
        skip_slots = int(elapsed // slot_duration)

    turn_idx = (block_index + skip_slots) % len(active_validators)
    return active_validators[turn_idx]


def is_chain_valid_detailed(
    chain_data: list[dict],
    slot_duration: int = DEFAULT_SLOT_DURATION,
) -> tuple[bool, str, int | None]:
    """Memverifikasi integritas rantai PoA secara lengkap dan mengembalikan pesan diagnostik."""
    if not chain_data:
        return False, "Chain kosong (tidak memiliki blok Genesis).", 0

    genesis = chain_data[0]
    if genesis.get("index") != 0 or genesis.get("previous_hash") != "0" * 64:
        return False, "Blok #0 (Genesis) rusak.", 0

    gen_block = Block(
        genesis["index"],
        genesis["transactions_data"],
        genesis["validator_id"],
        genesis["previous_hash"],
        timestamp=genesis["timestamp"],
    )
    gen_block.merkle_root = genesis["merkle_root"]
    gen_block.state_root = genesis["state_root"]
    if genesis.get("hash") and genesis["hash"] != gen_block.compute_hash():
        return False, "Hash Blok #0 (Genesis) tidak sesuai header blok.", 0

    for i in range(1, len(chain_data)):
        prev = chain_data[i - 1]
        curr = chain_data[i]

        if curr.get("index") != i:
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: indeks blok tidak berurutan.", i

        prev_block = Block(
            prev["index"],
            prev["transactions_data"],
            prev["validator_id"],
            prev["previous_hash"],
            timestamp=prev["timestamp"],
        )
        prev_block.merkle_root = prev["merkle_root"]
        prev_block.state_root = prev["state_root"]
        if curr.get("previous_hash") != prev_block.compute_hash():
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: previous_hash terputus.", i

        if curr.get("merkle_root") != compute_merkle_root(curr["transactions_data"]):
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: merkle_root transaksi tidak cocok.", i

        if curr.get("state_root") != compute_state_root(chain_data[: i + 1]):
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: state_root tidak konsisten.", i

        state_before = get_state_at_chain(chain_data[:i])
        active_vals = SmartContractERDK.get_active_validators(state_before)
        val_id = curr.get("validator_id")
        if val_id not in active_vals:
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: validator '{val_id}' tidak aktif/berwenang.", i

        if len(active_vals) > 1 and prev.get("validator_id") == val_id:
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: validator '{val_id}' menyegel 2 blok berturut-turut.", i

        expected_val = get_expected_validator(
            chain_data[:i], curr["index"], prev["timestamp"], slot_duration, current_ts=curr["timestamp"]
        )
        if val_id != expected_val:
            return (
                False,
                f"Chain INVALID! Kerusakan pada Blok #{i}: giliran validator tidak sesuai (ekspektasi {expected_val}, aktual {val_id}).",
                i,
            )

        curr_block = Block(
            curr["index"],
            curr["transactions_data"],
            curr["validator_id"],
            curr["previous_hash"],
            timestamp=curr["timestamp"],
        )
        curr_block.merkle_root = curr["merkle_root"]
        curr_block.state_root = curr["state_root"]

        recalc_hash = curr_block.compute_hash()
        if curr.get("hash") and curr["hash"] != recalc_hash:
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: hash blok telah berubah (tampered).", i

        sig_val = curr.get("signature_validator") or curr.get("signature") or ""
        try:
            val_pub = get_public_key_from_hex(active_vals[val_id])
            if not verify_signature_ecc(val_pub, recalc_hash, sig_val):
                return False, f"Chain INVALID! Kerusakan pada Blok #{i}: tanda tangan ECDSA validator PoA tidak sah.", i
        except Exception:
            return False, f"Chain INVALID! Kerusakan pada Blok #{i}: gagal memverifikasi kunci publik validator.", i

        rolling_state = copy.deepcopy(state_before)
        for tx in curr["transactions_data"]:
            ok, err = SmartContractERDK.validasi_aturan_bisnis(
                tx, rolling_state, reference_ts=curr["timestamp"]
            )
            if not ok:
                return False, f"Chain INVALID! Kerusakan pada Blok #{i}: transaksi tidak valid ({err}).", i
            rolling_state = SmartContractERDK.eksekusi_transaksi(
                tx, rolling_state, reference_ts=curr["timestamp"]
            )

    return (
        True,
        f"Chain VALID ({len(chain_data)} blok terverifikasi: Hash berantai, Merkle Root, State Root, Giliran PoA, & Tanda Tangan ECDSA).",
        None,
    )


def is_chain_valid(chain_data: list[dict], slot_duration: int = DEFAULT_SLOT_DURATION) -> bool:
    """Memverifikasi integritas rantai: Hash berantai, Merkle Root, State Root, Giliran PoA, dan Tanda Tangan ECDSA."""
    valid, _, _ = is_chain_valid_detailed(chain_data, slot_duration=slot_duration)
    return valid