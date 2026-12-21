

from __future__ import annotations
from .deps import Dict, List, Optional, ipaddress, re, subprocess
from .capabilities import _which
from .oui import normalize_mac

# ═══════════════════════════════════════════════════════════════
# ARP / NEIGHBOUR SIGNALS
# ═══════════════════════════════════════════════════════════════

def read_proc_arp() -> Dict[str, Dict[str, str]]:
    """Parse /proc/net/arp → {ip: {mac, iface, flags}} (complete entries only)."""
    table_: Dict[str, Dict[str, str]] = {}
    try:
        with open("/proc/net/arp", "r") as fh:
            lines = fh.readlines()[1:]
    except Exception:
        return table_
    for line in lines:
        f = line.split()
        if len(f) < 6:
            continue
        ip, _hw, flags, mac, _mask, dev = f[:6]
        try:
            complete = int(flags, 16) & 0x2
        except ValueError:
            complete = 0
        nmac = normalize_mac(mac)
        if complete and nmac:
            table_[ip] = {"mac": nmac, "iface": dev, "source": "proc-arp"}
    return table_

def read_ip_neigh() -> Dict[str, Dict[str, str]]:
    """Parse `ip neigh` output; includes REACHABLE / STALE / DELAY states."""
    table_: Dict[str, Dict[str, str]] = {}
    ipbin = _which("ip")
    if not ipbin:
        return table_
    try:
        out = subprocess.run([ipbin, "-4", "neigh", "show"], capture_output=True,
                             text=True, timeout=4).stdout
    except Exception:
        return table_
    for line in out.splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)(?:\s+lladdr\s+(\S+))?.*?\s(\w+)\s*$", line.strip())
        if not m:
            continue
        ip, dev, mac, state = m.groups()
        if state in ("FAILED", "INCOMPLETE"):
            continue
        nmac = normalize_mac(mac or "")
        if nmac:
            table_[ip] = {"mac": nmac, "iface": dev, "source": f"neigh:{state.lower()}"}
    return table_

def arp_snapshot() -> Dict[str, Dict[str, str]]:
    snap = read_proc_arp()
    for ip, rec in read_ip_neigh().items():
        snap.setdefault(ip, rec)
    return snap

def arping_probe(ip: str, iface: Optional[str], timeout: float) -> Optional[str]:
    """Use system arping (if present + permitted). Returns MAC or None."""
    binp = _which("arping")
    if not binp:
        return None
    cmd = [binp, "-c", "1", "-w", str(max(1, int(round(timeout + 0.5))))]
    if iface:
        cmd += ["-I", iface]
    cmd.append(ip)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
    except Exception:
        return None
    m = re.search(r"\[?(([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\]?", r.stdout)
    if r.returncode == 0 and m:
        return normalize_mac(m.group(1))
    return None

def iface_for_ip(ip: str, nets: List[Dict[str, str]]) -> Optional[str]:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for n in nets:
        try:
            if a in ipaddress.ip_network(n["network"], strict=False) and n["iface"] != "?":
                return n["iface"]
        except Exception:
            continue
    return None
