

from __future__ import annotations
from .deps import Tuple, socket, time

# ═══════════════════════════════════════════════════════════════
# TCP CONNECT PROBE
# ═══════════════════════════════════════════════════════════════

def tcp_probe(ip: str, port: int, timeout: float) -> Tuple[str, float]:
    """
    Returns (state, rtt_ms). State is:
      open    – handshake completed      (host alive)
      refused – RST received             (host alive, port closed)
      timeout – no answer                (unknown)
      unreach – ICMP unreachable / error (likely dead / filtered)
    """
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        rc = s.connect_ex((ip, port))
        rtt = (time.perf_counter() - t0) * 1000
        if rc == 0:
            return "open", rtt
        if rc in (111, 10061, 61):           # ECONNREFUSED (linux/win/mac)
            return "refused", rtt
        if rc in (11, 115, 10035, 110, 60, 10060):  # EAGAIN/EINPROGRESS/ETIMEDOUT
            return "timeout", rtt
        return "unreach", rtt
    except socket.timeout:
        return "timeout", (time.perf_counter() - t0) * 1000
    except OSError:
        return "unreach", (time.perf_counter() - t0) * 1000
    finally:
        try: s.close()
        except Exception: pass
