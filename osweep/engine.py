

from __future__ import annotations
from .deps import Any, Callable, Dict, List, Optional, ThreadPoolExecutor, Tuple, as_completed, random, sys, time
from .arp import arp_snapshot, arping_probe, iface_for_ip
from .capabilities import _which
from .config import CONFIG
from .constants import __version__
from .host_record import Host
from .icmp import icmp_method, icmp_probe
from .interfaces import default_gateway, local_networks
from .oui import mac_vendor
from .resolver import avahi_reverse, mdns_reverse, netbios_query, reverse_dns
from .services import guess_roles
from .targets import sort_ips
from .tcp_probe import tcp_probe
from .ui import info, progress_bar, stamp, warn

# ═══════════════════════════════════════════════════════════════
# SWEEP ENGINE
# ═══════════════════════════════════════════════════════════════

class SweepOptions:
    """All knobs for one sweep, seeded from CONFIG and overridable by CLI."""

    def __init__(self, **kw: Any) -> None:
        self.tcp_ports: List[int]  = list(kw.get("tcp_ports", CONFIG["tcp_ports"]))
        self.hint_ports: List[int] = list(kw.get("hint_ports", CONFIG["hint_ports"]))
        self.timeout: float  = float(kw.get("timeout", CONFIG["timeout"]))
        self.workers: int    = int(kw.get("workers", CONFIG["workers"]))
        self.use_icmp: bool  = bool(kw.get("use_icmp", CONFIG["use_icmp"]))
        self.use_tcp: bool   = bool(kw.get("use_tcp", CONFIG["use_tcp"]))
        self.use_arp: bool   = bool(kw.get("use_arp", CONFIG["use_arp"]))
        self.use_arping: bool = bool(kw.get("use_arping", CONFIG["use_arping"]))
        self.resolve_dns: bool = bool(kw.get("resolve_dns", CONFIG["resolve_dns"]))
        self.netbios: bool   = bool(kw.get("netbios", CONFIG["netbios"]))
        self.mdns: bool      = bool(kw.get("mdns", CONFIG["mdns"]))
        self.service_hint: bool = bool(kw.get("service_hint", CONFIG["service_hint"]))
        self.arp_only: bool  = bool(kw.get("arp_only", False))
        self.jitter_ms: int  = int(kw.get("jitter_ms", CONFIG.get("jitter_ms", 0)))
        self.quiet: bool     = bool(kw.get("quiet", False))
        if self.arp_only:
            self.use_icmp = self.use_tcp = False
            self.service_hint = False
        self.workers = max(1, min(self.workers, 512))
        self.timeout = max(0.05, min(self.timeout, 10.0))

    def describe(self) -> List[Tuple[str, str]]:
        probes = []
        if self.use_arp:   probes.append("arp")
        if self.use_arping: probes.append("arping")
        if self.use_icmp:  probes.append(f"icmp({icmp_method()})")
        if self.use_tcp:   probes.append("tcp[" + ",".join(map(str, self.tcp_ports)) + "]")
        names = []
        if self.resolve_dns: names.append("rdns")
        if self.netbios:     names.append("netbios")
        if self.mdns:        names.append("mdns")
        return [
            ("Probes", " + ".join(probes) or "none"),
            ("Names", " + ".join(names) or "off"),
            ("Service hint", ",".join(map(str, self.hint_ports)) if self.service_hint else "off"),
            ("Timeout", f"{self.timeout:.2f}s"),
            ("Workers", str(self.workers)),
            ("Mode", "ARP-only (passive cache)" if self.arp_only else "active multi-probe"),
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in (
            "tcp_ports", "hint_ports", "timeout", "workers", "use_icmp", "use_tcp",
            "use_arp", "use_arping", "resolve_dns", "netbios", "mdns", "service_hint",
            "arp_only", "jitter_ms")}

class SweepResult:
    def __init__(self, targets: List[str], opts: SweepOptions) -> None:
        self.targets = targets
        self.opts = opts
        self.hosts: Dict[str, Host] = {}
        self.started = stamp(CONFIG.get("utc_timestamps", False))
        self.finished = ""
        self.elapsed = 0.0
        self.spec = ""
        self.icmp_method = icmp_method() if opts.use_icmp else "off"
        self.errors: List[str] = []

    @property
    def live(self) -> List[Host]:
        return [self.hosts[ip] for ip in sort_ips(self.hosts) if self.hosts[ip].alive]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "OSweep", "version": __version__, "spec": self.spec,
            "started": self.started, "finished": self.finished,
            "elapsed_s": round(self.elapsed, 2), "targets": len(self.targets),
            "live": len(self.live), "icmp_method": self.icmp_method,
            "options": self.opts.to_dict(),
            "hosts": [h.to_dict() for h in self.live],
            "errors": self.errors[:50],
        }

def _jitter(opts: SweepOptions) -> None:
    if opts.jitter_ms > 0:
        time.sleep(random.uniform(0, opts.jitter_ms / 1000.0))

def _probe_host(ip: str, opts: SweepOptions, method: str) -> Host:
    """Run the active probe set against one IP. Stops early once clearly alive."""
    h = Host(ip)
    _jitter(opts)
    if opts.use_icmp and method != "none":
        rtt, used = icmp_probe(ip, opts.timeout, method)
        h.icmp_rtt, h.icmp_method = rtt, used
    if opts.use_tcp:
        for port in opts.tcp_ports:
            st, rtt = tcp_probe(ip, port, opts.timeout)
            h.tcp[port] = (st, rtt)
            # One positive TCP answer is enough for discovery — be gentle.
            if st in ("open", "refused") and (h.icmp_rtt is not None or len(h.tcp) >= 2):
                break
    return h

def _enrich_host(h: Host, opts: SweepOptions) -> None:
    """Names + service hint for hosts already judged alive."""
    to = min(2.0, max(0.5, opts.timeout * 2))
    if opts.resolve_dns:
        h.hostname = reverse_dns(h.ip, to)
    if opts.netbios and ":" not in h.ip and not h.is_self:
        nb = netbios_query(h.ip, min(1.0, to))
        if nb:
            h.netbios = nb.get("name", "")
            h.nb_group = nb.get("group", "")
            if not h.arp_mac and nb.get("mac"):
                h.arp_mac, h.arp_src = nb["mac"], "netbios"
    if opts.mdns and ":" not in h.ip:
        h.mdns = mdns_reverse(h.ip, min(1.0, to)) or avahi_reverse(h.ip, to)
    if opts.service_hint:
        found: List[int] = []
        for port in opts.hint_ports:
            known = h.tcp.get(port)
            if known and known[0] == "open":
                found.append(port); continue
            if known:
                continue
            st, rtt = tcp_probe(h.ip, port, opts.timeout)
            h.tcp.setdefault(port, (st, rtt))
            if st == "open":
                found.append(port)
        h.hint_ports = sorted(set(found))
    h.roles = guess_roles(set(h.open_tcp) | set(h.hint_ports))

def _print_progress(done: int, total: int, live: int, quiet: bool) -> None:
    if quiet or not sys.stdout.isatty():
        return
    sys.stdout.write("\r" + progress_bar(done, total, 28, f"{done}/{total} probed · {live} live   "))
    sys.stdout.flush()

def run_sweep(targets: List[str], opts: SweepOptions,
              on_live: Optional[Callable[[Host], None]] = None) -> SweepResult:
    """Full discovery pipeline: ARP → active probes → score → enrich."""
    res = SweepResult(targets, opts)
    t0 = time.perf_counter()
    target_set = set(targets)
    nets = local_networks()
    local_ips = {n["address"] for n in nets}
    gw = default_gateway()
    now = stamp(CONFIG.get("utc_timestamps", False))
    method = icmp_method() if opts.use_icmp else "none"

    # 1) passive ARP / neighbour cache (free, no packets)
    arp: Dict[str, Dict[str, str]] = arp_snapshot() if opts.use_arp else {}

    # 2) active probes
    probed: Dict[str, Host] = {}
    if opts.arp_only:
        for ip in targets:
            probed[ip] = Host(ip)
    else:
        total = len(targets)
        done = 0
        live_count = 0
        try:
            with ThreadPoolExecutor(max_workers=min(opts.workers, max(1, total))) as pool:
                futs = {pool.submit(_probe_host, ip, opts, method): ip for ip in targets}
                for fut in as_completed(futs):
                    ip = futs[fut]
                    try:
                        h = fut.result()
                    except Exception as e:
                        h = Host(ip)
                        res.errors.append(f"{ip}: {e}")
                    probed[ip] = h
                    done += 1
                    if h.icmp_rtt is not None or any(st in ("open", "refused") for st, _ in h.tcp.values()):
                        live_count += 1
                    if done % 4 == 0 or done == total:
                        _print_progress(done, total, live_count, opts.quiet)
        except KeyboardInterrupt:
            res.errors.append("interrupted by user — partial results")
            if not opts.quiet:
                print()
                warn("Interrupted — keeping partial results.")
        if not opts.quiet and sys.stdout.isatty():
            print()

    # 3) after active probing the kernel ARP cache is warmer — re-read it
    if opts.use_arp and not opts.arp_only:
        for ip, rec in arp_snapshot().items():
            arp.setdefault(ip, rec)

    # 4) merge + optional arping for silent hosts on-link
    for ip, h in probed.items():
        rec = arp.get(ip)
        if rec:
            h.arp_mac, h.arp_src, h.iface = rec["mac"], rec["source"], rec["iface"]
        h.is_self = ip in local_ips
        h.is_gateway = (ip == gw)
    if opts.use_arping and _which("arping"):
        silent = [h for h in probed.values() if not h.arp_mac and not h.is_self
                  and iface_for_ip(h.ip, nets)][:256]
        if silent and not opts.quiet:
            info(f"arping {len(silent)} silent on-link host(s)…")
        with ThreadPoolExecutor(max_workers=min(32, max(1, len(silent)))) as pool:
            futs2 = {pool.submit(arping_probe, h.ip, iface_for_ip(h.ip, nets), opts.timeout): h
                     for h in silent}
            for fut in as_completed(futs2):
                h = futs2[fut]
                try:
                    mac = fut.result()
                except Exception:
                    mac = None
                if mac:
                    h.arp_mac, h.arp_src = mac, "arping"

    for h in probed.values():
        h.compute_score()

    # 5) enrichment for live hosts only
    live_hosts = [h for h in probed.values() if h.alive]
    if live_hosts and (opts.resolve_dns or opts.netbios or opts.mdns or opts.service_hint):
        try:
            with ThreadPoolExecutor(max_workers=min(32, len(live_hosts))) as pool:
                list(pool.map(lambda x: _enrich_host(x, opts), live_hosts))
        except KeyboardInterrupt:
            res.errors.append("enrichment interrupted")
        except Exception as e:
            res.errors.append(f"enrichment: {e}")

    for h in probed.values():
        h.vendor = mac_vendor(h.arp_mac)
        h.compute_score()
        h.first_seen = h.last_seen = now
        if h.alive and on_live:
            try:
                on_live(h)
            except Exception:
                pass
    # include ARP-known hosts that fall in range even if not probed (arp-only)
    res.hosts = {ip: h for ip, h in probed.items() if ip in target_set}
    res.elapsed = time.perf_counter() - t0
    res.finished = stamp(CONFIG.get("utc_timestamps", False))
    return res
