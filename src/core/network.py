# src/core/network.py
import json
import os
import re
import socket
import threading
import time
from collections import defaultdict, deque

MAX_PAYLOAD_BYTES = int(os.environ.get("P2P_MAX_PAYLOAD_BYTES", "65536"))  # 64 KB
MAX_REQ_PER_MIN = int(os.environ.get("P2P_MAX_REQ_PER_MIN", "240"))
MAX_PEERS = int(os.environ.get("P2P_MAX_PEERS", "32"))
PEER_ADDR_RE = re.compile(r"^[a-zA-Z0-9\.\-]+:\d{2,5}$")


class PeerRateLimiter:
    """Sliding-window rate limiter per IP untuk mencegah mempool flood & DoS pada port P2P."""

    def __init__(self, max_per_min: int = MAX_REQ_PER_MIN):
        self.max_per_min = max_per_min
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, ip: str) -> bool:
        if ip in ("127.0.0.1", "::1"):
            return True
        now = time.time()
        cutoff = now - 60.0
        with self._lock:
            q = self._hits[ip]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_per_min:
                return False
            q.append(now)
            return True


def is_valid_peer_addr(addr: str) -> bool:
    addr = (addr or "").strip()
    if not PEER_ADDR_RE.match(addr):
        return False
    host, port_s = addr.rsplit(":", 1)
    if host in ("0.0.0.0", "::", ""):
        return False
    port = int(port_s)
    return 1 <= port <= 65535


def send_tcp_request(target_addr: str, payload: dict, timeout: float = 3.0) -> dict:
    """Mengirim JSON request melalui TCP socket dengan batas payload aman."""
    try:
        host, port_str = target_addr.strip().rsplit(":", 1)
        port = int(port_str)
        raw = json.dumps(payload).encode("utf-8")
        if len(raw) > MAX_PAYLOAD_BYTES:
            return {"status": "ERROR", "error": "Payload melebihi batas ukuran P2P."}

        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(raw)
            sock.shutdown(socket.SHUT_WR)

            chunks = []
            total = 0
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_PAYLOAD_BYTES * 8:
                    return {"status": "ERROR", "error": "Respons node melebihi batas ukuran."}
                chunks.append(chunk)

        if not chunks:
            return {"status": "ERROR", "error": "Respons kosong dari node."}
        return json.loads(b"".join(chunks).decode("utf-8"))
    except Exception as e:
        return {"status": "ERROR", "error": f"Koneksi ke {target_addr} gagal: {e}"}


def send_handshake_peers(target_addr: str, sender_addr: str, known_peers: list[str], timeout: float = 2.5) -> list[str]:
    """Mengirim pesan HANDSHAKE_PEERS ke node tujuan dan mengembalikan daftar alamat peer yang valid."""
    resp = send_tcp_request(
        target_addr,
        {
            "type": "HANDSHAKE_PEERS",
            "action": "HANDSHAKE_PEERS",
            "sender_addr": sender_addr,
            "known_peers": known_peers,
        },
        timeout=timeout,
    )
    if resp and isinstance(resp.get("peers"), list):
        return [p.strip() for p in resp["peers"] if is_valid_peer_addr(p)]
    return []