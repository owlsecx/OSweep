

from __future__ import annotations
from .deps import Optional, Tuple, random, re, select, socket, struct, subprocess, sys, time
from .capabilities import _which, dgram_icmp_available, raw_icmp_available

# ═══════════════════════════════════════════════════════════════
# ICMP ECHO — raw socket, unprivileged dgram, or system ping
# ═══════════════════════════════════════════════════════════════

def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF

def _icmp_packet(ident: int, seq: int) -> bytes:
    payload = b"OSWEEP" + struct.pack("!d", time.time())
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    csum = _icmp_checksum(hdr + payload)
    return struct.pack("!BBHHH", 8, 0, csum, ident, seq) + payload

def icmp_socket_ping(ip: str, timeout: float, raw: bool) -> Optional[float]:
    """Send one echo using a raw or dgram ICMP socket. Returns RTT ms or None."""
    kind = socket.SOCK_RAW if raw else socket.SOCK_DGRAM
    try:
        s = socket.socket(socket.AF_INET, kind, socket.getprotobyname("icmp"))
    except (PermissionError, OSError):
        return None
    ident = random.randint(1, 0xFFFF)
    seq = random.randint(1, 0xFFFF)
    try:
        s.settimeout(timeout)
        pkt = _icmp_packet(ident, seq)
        t0 = time.perf_counter()
        s.sendto(pkt, (ip, 0))
        deadline = t0 + timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return None
            r, _, _ = select.select([s], [], [], remaining)
            if not r:
                return None
            data, addr = s.recvfrom(2048)
            if addr[0] != ip:
                continue
            off = ((data[0] & 0x0F) * 4) if raw and data and (data[0] >> 4) == 4 else 0
            if len(data) < off + 8:
                continue
            itype, _code, _cs, rid, rseq = struct.unpack("!BBHHH", data[off:off + 8])
            # dgram sockets rewrite the id; match on seq only there
            if itype == 0 and rseq == seq and (not raw or rid == ident):
                return (time.perf_counter() - t0) * 1000
    except (OSError, socket.timeout):
        return None
    finally:
        try: s.close()
        except Exception: pass

def system_ping(ip: str, timeout: float) -> Optional[float]:
    """Fallback: system `ping`, one packet, hard timeout. Returns RTT or None."""
    binp = _which("ping")
    if not binp:
        return None
    wait = max(1, int(round(timeout + 0.49)))
    if sys.platform == "win32":
        cmd = [binp, "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif sys.platform == "darwin":
        cmd = [binp, "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = [binp, "-c", "1", "-W", str(wait), "-n", ip]
    t0 = time.perf_counter()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=wait + 2)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if r.returncode != 0:
        return None
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", r.stdout)
    if m:
        try:
            return float(m.group(1))
        except ValueError:
            pass
    return (time.perf_counter() - t0) * 1000

def icmp_method() -> str:
    if raw_icmp_available():
        return "raw"
    if dgram_icmp_available():
        return "dgram"
    if _which("ping"):
        return "ping"
    return "none"

def icmp_probe(ip: str, timeout: float, method: Optional[str] = None) -> Tuple[Optional[float], str]:
    m = method or icmp_method()
    if m == "raw":
        return icmp_socket_ping(ip, timeout, raw=True), m
    if m == "dgram":
        return icmp_socket_ping(ip, timeout, raw=False), m
    if m == "ping":
        return system_ping(ip, timeout), m
    return None, "none"
