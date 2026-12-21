

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, random, socket, struct, subprocess, threading
from .capabilities import _which
from .oui import normalize_mac

# ═══════════════════════════════════════════════════════════════
# NAME RESOLUTION — reverse DNS / NetBIOS NBSTAT / mDNS PTR
# ═══════════════════════════════════════════════════════════════

def reverse_dns(ip: str, timeout: float = 2.0) -> str:
    """PTR lookup in a worker thread so a slow resolver can't hang us."""
    box: List[str] = [""]

    def _do() -> None:
        try:
            box[0] = socket.gethostbyaddr(ip)[0]
        except Exception:
            box[0] = ""

    t = threading.Thread(target=_do, daemon=True)
    t.start()
    t.join(timeout)
    return box[0] if not t.is_alive() else ""

def forward_confirms(name: str, ip: str) -> bool:
    """Forward-confirmed reverse DNS (FCrDNS)."""
    try:
        return ip in {ai[4][0] for ai in socket.getaddrinfo(name, None, socket.AF_INET)}
    except Exception:
        return False

def _nb_encode_name(name: str) -> bytes:
    """NetBIOS first-level encoding of a 16-byte name (half-ASCII)."""
    raw = name.upper().ljust(15)[:15].encode("ascii", "replace") + b"\x00"
    if name == "*":
        raw = b"*" + b"\x00" * 15
    enc = bytearray()
    for b in raw:
        enc.append(0x41 + (b >> 4))
        enc.append(0x41 + (b & 0x0F))
    return bytes([32]) + bytes(enc) + b"\x00"

def _nbstat_request() -> Tuple[int, bytes]:
    tid = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0000, 1, 0, 0, 0)
    question = _nb_encode_name("*") + struct.pack("!HH", 0x0021, 0x0001)  # NBSTAT, IN
    return tid, header + question

def parse_nbstat(data: bytes, tid: int) -> Optional[Dict[str, Any]]:
    """Parse an NBSTAT response → {name, group, mac, names[]}."""
    if len(data) < 57:
        return None
    rtid = struct.unpack("!H", data[:2])[0]
    if rtid != tid:
        return None
    # header(12) + name(34) + type/class(4) + ttl(4) + rdlength(2) = 56
    off = 12
    # skip answer name (may be compressed or full)
    if data[off] & 0xC0 == 0xC0:
        off += 2
    else:
        while off < len(data) and data[off] != 0:
            off += data[off] + 1
        off += 1
    off += 10  # type, class, ttl, rdlength
    if off >= len(data):
        return None
    count = data[off]; off += 1
    names: List[Tuple[str, int, int]] = []
    for _ in range(count):
        if off + 18 > len(data):
            break
        nm = data[off:off + 15].decode("ascii", "replace").rstrip()
        suffix = data[off + 15]
        flags = struct.unpack("!H", data[off + 16:off + 18])[0]
        names.append((nm, suffix, flags))
        off += 18
    mac = None
    if off + 6 <= len(data):
        mac = normalize_mac(":".join(f"{b:02X}" for b in data[off:off + 6]))
    host = next((n for n, s, f in names if s == 0x00 and not f & 0x8000), "")
    if not host:
        host = next((n for n, s, f in names if s == 0x20), "")
    group = next((n for n, s, f in names if s == 0x00 and f & 0x8000), "")
    return {"name": host, "group": group, "mac": mac,
            "names": [{"name": n, "suffix": f"<{s:02X}>", "group": bool(f & 0x8000)} for n, s, f in names]}

def netbios_query(ip: str, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
    """Lightweight UDP/137 NBSTAT. Returns None silently on any failure."""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        tid, pkt = _nbstat_request()
        s.sendto(pkt, (ip, 137))
        data, addr = s.recvfrom(2048)
        if addr[0] != ip:
            return None
        return parse_nbstat(data, tid)
    except Exception:
        return None
    finally:
        if s:
            try: s.close()
            except Exception: pass

def _dns_name_encode(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        lb = label.encode("idna") if label else b""
        out += bytes([len(lb)]) + lb
    return out + b"\x00"

def _dns_read_name(data: bytes, off: int, depth: int = 0) -> Tuple[str, int]:
    labels: List[str] = []
    jumped_end = -1
    while off < len(data) and depth < 20:
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if jumped_end < 0:
                jumped_end = off + 2
            off = ptr
            depth += 1
            continue
        off += 1
        labels.append(data[off:off + ln].decode("utf-8", "replace"))
        off += ln
    return ".".join(labels), (jumped_end if jumped_end >= 0 else off)

def mdns_reverse(ip: str, timeout: float = 1.0) -> str:
    """Unicast mDNS PTR query (QU) to <ip>:5353 for x.x.x.x.in-addr.arpa."""
    try:
        rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    except Exception:
        return ""
    tid = 0  # mDNS uses id 0
    q = struct.pack("!HHHHHH", tid, 0, 1, 0, 0, 0) + _dns_name_encode(rev) + struct.pack("!HH", 12, 0x8001)
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(q, (ip, 5353))
        data, addr = s.recvfrom(4096)
        if addr[0] != ip or len(data) < 12:
            return ""
        _id, _fl, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            _, off = _dns_read_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_read_name(data, off)
            if off + 10 > len(data):
                break
            rtype, _rc, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:
                name, _ = _dns_read_name(data, off)
                return name.rstrip(".")
            off += rdlen
    except Exception:
        return ""
    finally:
        if s:
            try: s.close()
            except Exception: pass
    return ""

def avahi_reverse(ip: str, timeout: float = 2.0) -> str:
    binp = _which("avahi-resolve-address")
    if not binp:
        return ""
    try:
        r = subprocess.run([binp, ip], capture_output=True, text=True, timeout=timeout)
        parts = r.stdout.strip().split()
        return parts[1] if r.returncode == 0 and len(parts) >= 2 else ""
    except Exception:
        return ""
