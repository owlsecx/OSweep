

from __future__ import annotations
from .deps import Dict, List, Optional, Path, ThreadPoolExecutor, Tuple, defaultdict, json
from .arp import arp_snapshot
from .capabilities import _which
from .config import CONFIG, log_result
from .delta import compute_delta, load_state, render_delta, save_state, snapshot_from_result, watch_loop
from .engine import SweepOptions, SweepResult, _enrich_host, run_sweep
from .export import export_menu
from .interfaces import default_gateway, local_networks
from .oui import _OUI, mac_is_local_admin, mac_is_multicast, mac_vendor, normalize_mac
from .render import _short, render_host_card, render_hosts, render_summary
from .resolver import avahi_reverse, forward_confirms, mdns_reverse, netbios_query, reverse_dns
from .save import offer_clipboard, offer_save
from .target_prompt import prompt_targets, resolve_spec, suggest_networks
from .targets import TargetError, expand_targets, ip_key, parse_ports, sort_ips, split_spec
from .topology import render_topology, topology
from .ui import C, ask, ask_float, ask_int, color, confirm, err, file_stamp, hint, info, kv, ok, print_header, section, spinner, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Optional[SweepResult]] = {"res": None}

def _execute(spec: str, targets: List[str], opts: SweepOptions, title: str) -> Optional[SweepResult]:
    section("Options")
    for k, v in opts.describe():
        kv(k, v)
    print()
    info(f"Sweeping {len(targets):,} address(es)…")
    try:
        res = run_sweep(targets, opts)
    except Exception as e:
        err(f"Sweep failed: {e}")
        return None
    res.spec = spec
    _LAST["res"] = res
    print_header(f"{title} — {len(res.live)} live")
    render_hosts(res)
    render_summary(res)
    prev = load_state()
    if prev and prev.get("spec") == spec:
        section(f"Change since last sweep ({prev.get('when', '?')})")
        cur = snapshot_from_result(res)
        render_delta(compute_delta(prev["hosts"], cur), cur, prev["hosts"])
    save_state(res)
    log_result(title, spec, f"{len(res.live)}/{len(targets)} live in {res.elapsed:.1f}s",
               {"live": [h.ip for h in res.live][:100]})
    export_menu(res)
    return res

def module_sweep() -> None:
    print_header("Live Sweep — multi-probe discovery")
    pt = prompt_targets()
    if not pt:
        return
    spec, targets = pt
    opts = SweepOptions()
    if confirm("Customise probes for this sweep?"):
        opts.use_icmp = confirm("Use ICMP echo?", opts.use_icmp)
        opts.use_tcp = confirm("Use TCP connect probes?", opts.use_tcp)
        if opts.use_tcp:
            raw = ask(f"  [»] TCP probe ports [{','.join(map(str, opts.tcp_ports))}]: ")
            if raw:
                try:
                    opts.tcp_ports = parse_ports(raw, 32)
                except ValueError as e:
                    warn(f"{e} — keeping defaults")
        opts.use_arping = confirm("Use arping for silent on-link hosts (if installed)?", opts.use_arping)
        opts.service_hint = confirm("Add light service hint for live hosts?", opts.service_hint)
        opts.timeout = ask_float(f"  [»] Timeout seconds [{opts.timeout}]: ", opts.timeout, 0.05, 10.0)
    _execute(spec, targets, opts, "Live Sweep")

def module_quick_local() -> None:
    print_header("Quick Local Sweep — your own subnet(s)")
    sugg = suggest_networks()
    if not sugg:
        err("No non-loopback IPv4 network detected."); return
    for s in sugg:
        kv("Network", s, C.CYAN)
    spec = ",".join(sugg)
    try:
        targets = resolve_spec(spec, interactive=True)
    except TargetError as e:
        err(str(e)); return
    if not targets:
        return
    _execute(spec, targets, SweepOptions(), "Quick Local Sweep")

def module_arp() -> None:
    print_header("ARP / Neighbour Table — passive, zero packets")
    snap = arp_snapshot()
    if not snap:
        warn("ARP cache is empty or unreadable (/proc/net/arp, ip neigh).")
        hint("Run a live sweep first to warm the cache, or check permissions.")
        return
    gw = default_gateway()
    local = {n["address"] for n in local_networks()}
    rows = []
    for ip in sort_ips(snap):
        r = snap[ip]
        tags = []
        if ip == gw: tags.append("gateway")
        if ip in local: tags.append("self")
        if mac_is_local_admin(r["mac"]): tags.append("rand-mac")
        rows.append([ip, r["mac"], _short(mac_vendor(r["mac"]), 24), r["iface"], r["source"], ",".join(tags)])
    table(["IP", "MAC", "Vendor", "Iface", "Source", "Tags"], rows,
          [C.CYAN, C.WHITE, C.MAGENTA, C.DIM, C.DIM, C.ORANGE])
    # duplicate-MAC check (possible proxy-ARP / spoofing / multi-IP host)
    by_mac: Dict[str, List[str]] = defaultdict(list)
    for ip, r in snap.items():
        by_mac[r["mac"]].append(ip)
    dups = {m: ips for m, ips in by_mac.items() if len(ips) > 1}
    if dups:
        section("MACs on multiple IPs")
        for m, ips in dups.items():
            warn(f"{m} → {', '.join(sort_ips(ips))}  (multi-homed, proxy-ARP, or worth a look)")
    ok(f"{len(snap)} neighbour(s), {len(by_mac)} distinct MAC(s)")
    text = "\n".join(f"{ip}\t{snap[ip]['mac']}\t{mac_vendor(snap[ip]['mac'])}" for ip in sort_ips(snap))
    offer_save(text + "\n", f"osweep_arp_{file_stamp()}.txt")
    offer_clipboard("\n".join(sort_ips(snap)), "IP list")

def module_names() -> None:
    print_header("Name Resolution — rDNS · NetBIOS · mDNS")
    raw = ask("  [»] IP(s) / range to resolve (≤256): ")
    if not raw:
        err("Nothing entered."); return
    try:
        ips = expand_targets(split_spec(raw), cap=256)
    except (TargetError, ValueError) as e:
        err(str(e)); return
    use_mdns = confirm("Also try mDNS (unicast 5353)?", True)
    rows = []

    def _one(ip: str) -> List[str]:
        ptr = reverse_dns(ip, 2.0)
        nb = netbios_query(ip, 1.0) or {}
        md = (mdns_reverse(ip, 1.0) or avahi_reverse(ip)) if use_mdns else ""
        fc = ("✔" if forward_confirms(ptr, ip) else "✘") if ptr else ""
        return [ip, ptr or "—", fc, nb.get("name") or "—", nb.get("group") or "—",
                nb.get("mac") or "—", md or "—"]

    with ThreadPoolExecutor(max_workers=min(32, len(ips))) as pool:
        rows = spinner(f"Resolving {len(ips)} address(es)…", lambda: list(pool.map(_one, ips)))
    named = [r for r in rows if any(x != "—" for x in (r[1], r[3], r[6]))]
    if not named:
        warn("No names found for any address."); return
    table(["IP", "Reverse DNS", "FC", "NetBIOS", "Workgroup", "NB MAC", "mDNS"], named,
          [C.CYAN, C.WHITE, C.GREEN, C.WHITE, C.DIM, C.DIM, C.MAGENTA])
    ok(f"{len(named)}/{len(ips)} address(es) have at least one name")
    offer_save("\n".join("\t".join(r) for r in named) + "\n", f"osweep_names_{file_stamp()}.tsv")

def module_vendor() -> None:
    print_header("MAC Vendor Lookup — embedded OUI table")
    info(f"Embedded table: {len(_OUI)} prefixes (compact, top vendors only).")
    raw = ask("  [»] MAC(s), or Enter for the current ARP table: ")
    macs: List[Tuple[str, str]] = []
    if raw:
        for m in split_spec(raw):
            macs.append(("", m))
    else:
        macs = [(ip, r["mac"]) for ip, r in sorted(arp_snapshot().items(), key=lambda x: ip_key(x[0]))]
    if not macs:
        warn("No MACs to look up."); return
    rows = []
    for ip, m in macs:
        n = normalize_mac(m)
        if not n:
            rows.append([ip or "—", m, color("invalid", C.RED), "", ""]); continue
        kind = "multicast" if mac_is_multicast(n) else ("local-admin" if mac_is_local_admin(n) else "global")
        rows.append([ip or "—", n, mac_vendor(n), n.replace(":", "")[:6], kind])
    table(["IP", "MAC", "Vendor", "OUI", "Type"], rows, [C.CYAN, C.WHITE, C.MAGENTA, C.DIM, C.DIM])
    unknown = sum(1 for r in rows if r[2] == "unknown")
    if unknown:
        hint(f"{unknown} unknown prefix(es) — the embedded table is compact by design.")

def module_topology() -> None:
    print_header("Topology Summary")
    res = _LAST["res"]
    if not res:
        warn("No sweep in this session yet — running one now.")
        pt = prompt_targets()
        if not pt:
            return
        spec, targets = pt
        res = run_sweep(targets, SweepOptions())
        res.spec = spec
        _LAST["res"] = res
    pfx = ask_int("  [»] Group prefix length [24]: ", 24, 8, 30)
    render_topology(res, pfx)
    gw = [h for h in res.live if h.is_gateway]
    if gw:
        hint(f"Default gateway {gw[0].ip} is live ({gw[0].vendor}).")
    offer_save(json.dumps(topology(res, pfx), indent=2, default=str), f"osweep_topology_{file_stamp()}.json")

def module_watch() -> None:
    print_header("Watch Mode — periodic re-sweep with deltas")
    pt = prompt_targets()
    if not pt:
        return
    spec, targets = pt
    interval = ask_int(f"  [»] Interval seconds [{CONFIG['watch_interval']}]: ",
                       int(CONFIG["watch_interval"]), 5, 86400)
    rounds = ask_int("  [»] Rounds (0 = until Ctrl+C) [0]: ", 0, 0, 100000)
    opts = SweepOptions(resolve_dns=confirm("Resolve names each round?", False), netbios=False)
    watch_loop(targets, opts, interval, spec, rounds)

def module_host_detail() -> None:
    print_header("Single Host Deep Look")
    ip = ask("  [»] Host IP or name: ")
    if not ip:
        err("Nothing entered."); return
    try:
        targets = expand_targets([ip], cap=1)
    except TargetError as e:
        err(str(e)); return
    opts = SweepOptions(service_hint=True, mdns=True, use_arping=bool(_which("arping")))
    res = spinner(f"Probing {targets[0]}…", run_sweep, targets, SweepOptions(**{**opts.to_dict(), "quiet": True}))
    h = res.hosts.get(targets[0])
    if not h:
        err("No result."); return
    if not h.alive:
        # enrich anyway so the card is informative
        _enrich_host(h, opts); h.vendor = mac_vendor(h.arp_mac); h.compute_score()
    render_host_card(h)
    if not h.alive:
        warn("Host did not meet the live threshold — it may be down or filtering everything.")
    offer_save(json.dumps(h.to_dict(), indent=2), f"osweep_host_{h.ip}_{file_stamp()}.json")

def module_compare() -> None:
    print_header("Compare Two Saved Sweeps (JSON)")
    a = ask("  [»] Older JSON export path: ").strip("'\"")
    b = ask("  [»] Newer JSON export path: ").strip("'\"")
    snaps = []
    for p in (a, b):
        try:
            d = json.loads(Path(p).expanduser().read_text(encoding="utf-8"))
            snaps.append({h["ip"]: {"mac": h.get("mac", ""),
                                    "name": h.get("hostname") or h.get("netbios") or h.get("mdns") or "",
                                    "vendor": h.get("vendor", ""),
                                    "hint": [s["port"] for s in h.get("service_hint", [])]}
                          for h in d.get("hosts", []) if isinstance(h, dict) and "ip" in h})
        except Exception as e:
            err(f"Cannot load {p or '(empty)'}: {e}"); return
    delta = compute_delta(snaps[0], snaps[1])
    section(f"{len(snaps[0])} → {len(snaps[1])} hosts")
    render_delta(delta, snaps[1], snaps[0])
    offer_save(json.dumps(delta, indent=2), f"osweep_delta_{file_stamp()}.json")

def module_last() -> None:
    print_header("Last Result — re-export / re-view")
    res = _LAST["res"]
    if not res:
        st = load_state()
        if st:
            info(f"No in-session result. Last saved state: {st.get('spec')} @ {st.get('when')} "
                 f"({len(st.get('hosts', {}))} hosts)")
            for ip in sort_ips(st.get("hosts", {})):
                v = st["hosts"][ip]
                print(f"  {color(ip, C.CYAN):<18} {v.get('mac') or '':<18} {v.get('name') or ''}")
        else:
            warn("Nothing yet — run a sweep first.")
        return
    render_hosts(res)
    render_summary(res)
    export_menu(res)
