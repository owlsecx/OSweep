

from __future__ import annotations
from .deps import List, Optional
from .engine import SweepResult
from .host_record import Host
from .oui import mac_is_local_admin
from .resolver import forward_confirms
from .services import service_name
from .targets import sort_ips
from .ui import C, color, hint, kv, score_bar, section, table, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING — host table, detail cards
# ═══════════════════════════════════════════════════════════════

def _fmt_rtt(v: Optional[float]) -> str:
    return f"{v:.1f}ms" if v is not None else "—"

def _short(s: str, n: int) -> str:
    s = s or ""
    return s if len(s) <= n else s[:n - 1] + "…"

def host_tags(h: Host) -> str:
    tags = []
    if h.is_self:    tags.append("self")
    if h.is_gateway: tags.append("gateway")
    if h.arp_mac and mac_is_local_admin(h.arp_mac): tags.append("rand-mac")
    tags.extend(h.roles)
    return ",".join(tags)

def render_hosts(res: SweepResult, show_all: bool = False) -> None:
    hosts = [res.hosts[ip] for ip in sort_ips(res.hosts)] if show_all else res.live
    if not hosts:
        warn("No live hosts found.")
        hint("Hosts may block ICMP and the probe ports. Try --ports with more ports, or ARP on-link.")
        return
    rows: List[List[str]] = []
    for h in hosts:
        clr_score = C.GREEN if h.score >= 70 else C.YELLOW if h.score >= 40 else C.RED
        svc = ",".join(f"{p}/{service_name(p)}" for p in (h.hint_ports or h.open_tcp)[:4])
        rows.append([
            h.ip,
            color(f"{h.score:>3}", clr_score) + " " + score_bar(h.score, 6),
            _short(h.name, 26) or color("—", C.DIM),
            h.arp_mac or color("—", C.DIM),
            _short(h.vendor, 18),
            _fmt_rtt(h.best_rtt),
            _short(svc, 30) or color("—", C.DIM),
            _short(host_tags(h), 22),
        ])
    table(["IP", "Score", "Name", "MAC", "Vendor", "RTT", "Hint", "Tags"], rows,
          [C.CYAN, C.WHITE, C.WHITE, C.DIM, C.MAGENTA, C.WHITE, C.GREEN, C.ORANGE])

def render_summary(res: SweepResult) -> None:
    section("Sweep Summary")
    kv("Targets", f"{len(res.targets):,}")
    kv("Live hosts", f"{len(res.live):,}", C.GREEN + C.BOLD)
    kv("Elapsed", f"{res.elapsed:.2f}s")
    kv("ICMP method", res.icmp_method)
    named = sum(1 for h in res.live if h.name)
    with_mac = sum(1 for h in res.live if h.arp_mac)
    kv("Named", f"{named}/{len(res.live)}")
    kv("With MAC", f"{with_mac}/{len(res.live)}")
    if res.errors:
        kv("Notes", f"{len(res.errors)} (first: {res.errors[0][:50]})", C.ORANGE)

def render_host_card(h: Host) -> None:
    section(f"Host {h.ip}")
    kv("Live score", f"{h.score}/100  {score_bar(h.score)}",
       C.GREEN if h.alive else C.RED)
    kv("Signals", ", ".join(h.signals) or "none")
    kv("Activity", h.chatty_level())
    kv("Reverse DNS", h.hostname or "—")
    if h.hostname:
        kv("FCrDNS", "confirmed" if forward_confirms(h.hostname, h.ip) else "not confirmed",
           C.GREEN if forward_confirms(h.hostname, h.ip) else C.ORANGE)
    kv("NetBIOS", (h.netbios + (f"  (group {h.nb_group})" if h.nb_group else "")) or "—")
    kv("mDNS", h.mdns or "—")
    kv("MAC", h.arp_mac or "—")
    kv("Vendor", h.vendor, C.MAGENTA)
    kv("Interface", h.iface or "—")
    kv("ICMP RTT", _fmt_rtt(h.icmp_rtt) + (f" via {h.icmp_method}" if h.icmp_method else ""))
    if h.tcp:
        kv("TCP probes", "  ".join(f"{p}:{st}" for p, (st, _) in sorted(h.tcp.items())))
    if h.hint_ports:
        kv("Service hint", ", ".join(f"{p}/{service_name(p)}" for p in h.hint_ports), C.GREEN)
    if h.roles:
        kv("Role guess", ", ".join(h.roles), C.ORANGE)
    flags = host_tags(h)
    if flags:
        kv("Tags", flags, C.ORANGE)
