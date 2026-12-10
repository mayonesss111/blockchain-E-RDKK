# src/core/consensus.py
import copy
import time

from core.block import Block, compute_merkle_root
from core.crypto_utils import get_public_key_from_hex, verify_signature_ecc
from core.smart_contract import SmartContractERDK
from core.state import compute_state_root, get_state_at_chain


def get_expected_validator(chain_context: list, block_index: int, prev_timestamp: float, slot_duration: int, current_ts: float = None):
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


def is_chain_valid(chain_data: list, slot_duration: int = 12) -> bool:
    """Memverifikasi integritas rantai: Hash berantai, Merkle Root, State Root, Giliran PoA, dan Tanda Tangan ECDSA."""
    if not chain_data:
        return False

    genesis = chain_data[0]
    if genesis.get("index") != 0 or genesis.get("previous_hash") != "0" * 64:
        return False

    for i in range(1, len(chain_data)):
        prev = chain_data[i - 1]
        curr = chain_data[i]

        prev_block = Block(
            prev["index"], prev["transactions_data"], prev["validator_id"],
            prev["previous_hash"], timestamp=prev["timestamp"]
        )
        prev_block.merkle_root = prev["merkle_root"]
        prev_block.state_root = prev["state_root"]
        if curr.get("previous_hash") != prev_block.compute_hash():
            return False

        if curr.get("merkle_root") != compute_merkle_root(curr["transactions_data"]):
            return False

        if curr.get("state_root") != compute_state_root(chain_data[:i + 1]):
            return False

        state_before = get_state_at_chain(chain_data[:i])
        active_vals = SmartContractERDK.get_active_validators(state_before)
        val_id = curr.get("validator_id")
        if val_id not in active_vals:
            return False

        if len(active_vals) > 1 and prev.get("validator_id") == val_id:
            return False

        expected_val = get_expected_validator(
            chain_data[:i], curr["index"], prev["timestamp"], slot_duration, current_ts=curr["timestamp"]
        )
        if val_id != expected_val:
            return False

        curr_block = Block(
            curr["index"], curr["transactions_data"], curr["validator_id"],
            curr["previous_hash"], timestamp=curr["timestamp"]
        )
        curr_block.merkle_root = curr["merkle_root"]
        curr_block.state_root = curr["state_root"]

        try:
            val_pub = get_public_key_from_hex(active_vals[val_id])
            if not verify_signature_ecc(val_pub, curr_block.compute_hash(), curr.get("signature_validator", "")):
                return False
        except Exception:
            return False

        rolling_state = copy.deepcopy(state_before)
        for tx in curr["transactions_data"]:
            ok, _ = SmartContractERDK.validasi_aturan_bisnis(tx, rolling_state)
            if not ok:
                return False
            rolling_state = SmartContractERDK.eksekusi_transaksi(tx, rolling_state)

    return True