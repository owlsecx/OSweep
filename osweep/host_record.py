

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple
from .config import CONFIG
from .services import service_name

# ═══════════════════════════════════════════════════════════════
# HOST RECORD + LIVE SCORING
# ═══════════════════════════════════════════════════════════════

class Host:
    """Everything OSweep learned about one address."""
    __slots__ = ("ip", "icmp_rtt", "icmp_method", "tcp", "arp_mac", "arp_src", "iface",
                 "hostname", "netbios", "nb_group", "mdns", "vendor", "hint_ports",
                 "roles", "score", "signals", "first_seen", "last_seen", "is_self",
                 "is_gateway")

    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.icmp_rtt: Optional[float] = None
        self.icmp_method = ""
        self.tcp: Dict[int, Tuple[str, float]] = {}
        self.arp_mac: Optional[str] = None
        self.arp_src = ""
        self.iface = ""
        self.hostname = ""
        self.netbios = ""
        self.nb_group = ""
        self.mdns = ""
        self.vendor = "—"
        self.hint_ports: List[int] = []
        self.roles: List[str] = []
        self.score = 0
        self.signals: List[str] = []
        self.first_seen = ""
        self.last_seen = ""
        self.is_self = False
        self.is_gateway = False

    # ── derived ──────────────────────────────────────────────
    @property
    def alive(self) -> bool:
        return self.score >= int(CONFIG.get("live_threshold", 40))

    @property
    def best_rtt(self) -> Optional[float]:
        cands = [r for st, r in self.tcp.values() if st in ("open", "refused")]
        if self.icmp_rtt is not None:
            cands.append(self.icmp_rtt)
        return min(cands) if cands else None

    @property
    def name(self) -> str:
        return self.hostname or self.netbios or self.mdns or ""

    @property
    def open_tcp(self) -> List[int]:
        return sorted(p for p, (st, _) in self.tcp.items() if st == "open")

    def compute_score(self) -> int:
        """Fuse probe signals into a 0–100 confidence that the host is up."""
        score = 0
        sig: List[str] = []
        if self.is_self:
            score = 100; sig.append("local-address")
        if self.arp_mac:
            score += 60; sig.append(f"arp({self.arp_src})")
        if self.icmp_rtt is not None:
            score += 55; sig.append(f"icmp-{self.icmp_method}")
        opens = [p for p, (st, _) in self.tcp.items() if st == "open"]
        refused = [p for p, (st, _) in self.tcp.items() if st == "refused"]
        if opens:
            score += 60 + min(20, 5 * (len(opens) - 1)); sig.append(f"tcp-open×{len(opens)}")
        if refused:
            score += 45; sig.append(f"tcp-rst×{len(refused)}")
        if self.hint_ports and not opens:
            score += 50; sig.append("svc-hint")
        if self.netbios:
            score += 40; sig.append("netbios")
        if self.mdns:
            score += 35; sig.append("mdns")
        if self.hostname and score == 0:
            score += 5; sig.append("rdns-only")   # PTR alone ≠ alive
        self.score = min(100, score)
        self.signals = sig
        return self.score

    def chatty_level(self) -> str:
        """How many independent channels answered: chatty / normal / quiet / silent."""
        channels = 0
        channels += 1 if self.icmp_rtt is not None else 0
        channels += 1 if any(st in ("open", "refused") for st, _ in self.tcp.values()) else 0
        channels += 1 if self.arp_mac else 0
        channels += 1 if (self.netbios or self.mdns) else 0
        channels += 1 if len(set(self.open_tcp) | set(self.hint_ports)) >= 3 else 0
        if channels >= 4:
            return "chatty"
        if channels >= 2:
            return "normal"
        if channels == 1:
            return "quiet"
        return "silent"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "alive": self.alive,
            "score": self.score,
            "signals": self.signals,
            "hostname": self.hostname,
            "netbios": self.netbios,
            "netbios_group": self.nb_group,
            "mdns": self.mdns,
            "mac": self.arp_mac or "",
            "vendor": self.vendor,
            "iface": self.iface,
            "icmp_rtt_ms": round(self.icmp_rtt, 2) if self.icmp_rtt is not None else None,
            "tcp": {str(p): st for p, (st, _) in sorted(self.tcp.items())},
            "open_tcp": self.open_tcp,
            "service_hint": [{"port": p, "service": service_name(p)} for p in self.hint_ports],
            "roles": self.roles,
            "rtt_ms": round(self.best_rtt, 2) if self.best_rtt is not None else None,
            "activity": self.chatty_level(),
            "is_self": self.is_self,
            "is_gateway": self.is_gateway,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }
