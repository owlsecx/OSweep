

from __future__ import annotations
from .deps import Dict, List, Optional, ipaddress, re, socket, struct, subprocess
from .capabilities import _which

# ═══════════════════════════════════════════════════════════════
# LOCAL INTERFACE / NETWORK DISCOVERY
# ═══════════════════════════════════════════════════════════════

def primary_local_ip() -> Optional[str]:
    """Best-effort primary IPv4 (no packets are actually sent)."""
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        return ip if ip and not ip.startswith("0.") else None
    except Exception:
        return None
    finally:
        if s:
            try: s.close()
            except Exception: pass

def local_networks() -> List[Dict[str, str]]:
    """Enumerate IPv4 interfaces using `ip -o -4 addr`, falling back to a guess."""
    nets: List[Dict[str, str]] = []
    ipbin = _which("ip")
    if ipbin:
        try:
            out = subprocess.run([ipbin, "-o", "-4", "addr", "show"], capture_output=True,
                                 text=True, timeout=4).stdout
            for line in out.splitlines():
                m = re.search(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                if not m:
                    continue
                ifname, addr, plen = m.group(1), m.group(2), int(m.group(3))
                iface = ipaddress.ip_interface(f"{addr}/{plen}")
                nets.append({
                    "iface": ifname, "address": addr,
                    "network": str(iface.network), "loopback": str(iface.ip.is_loopback),
                })
        except Exception:
            pass
    if not nets:
        ip = primary_local_ip()
        if ip:
            nets.append({"iface": "?", "address": ip,
                         "network": str(ipaddress.ip_network(f"{ip}/24", strict=False)),
                         "loopback": "False"})
        nets.append({"iface": "lo", "address": "127.0.0.1", "network": "127.0.0.0/8", "loopback": "True"})
    return nets

def default_gateway() -> Optional[str]:
    """Read default gateway from /proc/net/route (Linux)."""
    try:
        with open("/proc/net/route", "r") as fh:
            for line in fh.readlines()[1:]:
                f = line.split()
                if len(f) >= 3 and f[1] == "00000000":
                    return socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
    except Exception:
        pass
    ipbin = _which("ip")
    if ipbin:
        try:
            out = subprocess.run([ipbin, "route", "show", "default"], capture_output=True,
                                 text=True, timeout=3).stdout
            m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        except Exception:
            pass
    return None
