

from __future__ import annotations
from .deps import Any, Dict, Optional, Path, os, shutil, socket, sys

# ═══════════════════════════════════════════════════════════════
# CAPABILITY DETECTION  (what does this box let us do?)
# ═══════════════════════════════════════════════════════════════

def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False

def _which(name: str) -> Optional[str]:
    try:
        return shutil.which(name)
    except Exception:
        return None

_RAW_ICMP_CACHE: Dict[str, bool] = {}

def raw_icmp_available() -> bool:
    """True if we can open a raw ICMP socket (root / CAP_NET_RAW)."""
    if "raw" in _RAW_ICMP_CACHE:
        return _RAW_ICMP_CACHE["raw"]
    okv = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.getprotobyname("icmp"))
        s.close()
        okv = True
    except (PermissionError, OSError):
        okv = False
    _RAW_ICMP_CACHE["raw"] = okv
    return okv

def dgram_icmp_available() -> bool:
    """Linux unprivileged ICMP sockets (net.ipv4.ping_group_range)."""
    if "dgram" in _RAW_ICMP_CACHE:
        return _RAW_ICMP_CACHE["dgram"]
    okv = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.getprotobyname("icmp"))
        s.close()
        okv = True
    except (PermissionError, OSError):
        okv = False
    _RAW_ICMP_CACHE["dgram"] = okv
    return okv

def capabilities() -> Dict[str, Any]:
    return {
        "platform":   sys.platform,
        "python":     sys.version.split()[0],
        "root":       is_root(),
        "raw_icmp":   raw_icmp_available(),
        "dgram_icmp": dgram_icmp_available(),
        "ping":       _which("ping"),
        "arping":     _which("arping"),
        "ip":         _which("ip"),
        "arp_proc":   Path("/proc/net/arp").exists(),
        "avahi":      _which("avahi-resolve-address"),
        "clipboard":  next((t for t in ("xclip", "xsel", "wl-copy", "pbcopy") if _which(t)), None),
    }
