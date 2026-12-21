

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, argparse, json, sys
from .capabilities import capabilities
from .config import CONFIG, log_result
from .constants import __edition__, __version__, __website__
from .delta import save_state, watch_loop
from .engine import SweepOptions, run_sweep
from .environment import module_environment
from .export import export_csv, export_ips, export_json, export_markdown, export_txt
from .icmp import icmp_method
from .interfaces import default_gateway, local_networks
from .oui import mac_vendor, normalize_mac
from .render import render_hosts, render_summary
from .save import copy_to_clipboard
from .target_prompt import resolve_spec, suggest_networks
from .targets import TargetError, parse_ports
from .topology import render_topology
from . import ui
from .ui import banner, info, print_header

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OSweep",
        description=f"OSweep v{__version__} — Network Host Discovery & Live Sweep "
                    f"(discovery/inventory, not a port scanner)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  OSweep -n 192.168.1.0/24
  OSweep -n 10.0.0.1-10.0.0.60 --ports 22,80,443 --hint
  OSweep -n 192.168.1.0/24 --arp-only
  OSweep -n 192.168.1.0/24 --watch 30
  OSweep -n @hosts.txt --exclude 10.0.0.1 --csv -o inventory.csv
  OSweep --local --json
  OSweep --vendor 00:0C:29:12:34:56

Scan only networks you are authorised to assess.
""")
    g = p.add_argument_group("targets")
    g.add_argument("-n", "--network", metavar="SPEC", help="CIDR, range, host(s), or @file")
    g.add_argument("--local", action="store_true", help="sweep the detected local subnet(s)")
    g.add_argument("--exclude", metavar="SPEC", default="", help="addresses to skip")
    g.add_argument("-y", "--yes", action="store_true", help="accept caps/public-space prompts (authorised use)")
    pr = p.add_argument_group("probes")
    pr.add_argument("--ports", metavar="LIST", help="TCP discovery probe ports, e.g. 22,80,443")
    pr.add_argument("--arp-only", action="store_true", help="passive: read ARP/neighbour cache only")
    pr.add_argument("--no-icmp", action="store_true", help="disable ICMP echo")
    pr.add_argument("--no-tcp", action="store_true", help="disable TCP connect probes")
    pr.add_argument("--arping", action="store_true", help="use system arping for silent on-link hosts")
    pr.add_argument("--hint", action="store_true", help="light service hint on live hosts")
    pr.add_argument("--hint-ports", metavar="LIST", help="ports used for --hint")
    pr.add_argument("--no-dns", action="store_true", help="skip reverse DNS")
    pr.add_argument("--no-netbios", action="store_true", help="skip NetBIOS NBSTAT")
    pr.add_argument("--mdns", action="store_true", help="try unicast mDNS reverse lookup")
    pr.add_argument("-t", "--timeout", type=float, metavar="SEC", help="per-probe timeout")
    pr.add_argument("-w", "--workers", type=int, metavar="N", help="concurrent probe workers")
    pr.add_argument("--threshold", type=int, metavar="N", help="live score threshold (1–100)")
    mo = p.add_argument_group("modes")
    mo.add_argument("--watch", type=int, metavar="SEC", help="re-sweep every SEC seconds and print deltas")
    mo.add_argument("--rounds", type=int, default=0, metavar="N", help="stop watch after N rounds")
    mo.add_argument("--topology", action="store_true", help="print subnet topology summary")
    mo.add_argument("--all", action="store_true", help="also list non-live targets")
    mo.add_argument("--vendor", metavar="MAC", nargs="+", help="look up MAC vendor(s) and exit")
    mo.add_argument("--env", action="store_true", help="show capabilities and exit")
    out = p.add_argument_group("output")
    fx = out.add_mutually_exclusive_group()
    fx.add_argument("--json", action="store_true", help="JSON output")
    fx.add_argument("--csv", action="store_true", help="CSV output")
    fx.add_argument("--md", action="store_true", help="Markdown inventory")
    fx.add_argument("--txt", action="store_true", help="plain-text report")
    fx.add_argument("--ips", action="store_true", help="live IPs only, one per line")
    out.add_argument("-o", "--output", metavar="FILE", help="write output to FILE")
    out.add_argument("--copy", action="store_true", help="copy live IPs to clipboard")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    out.add_argument("--version", action="version",
                     version=f"OSweep {__version__} — {__edition__} ({__website__})")
    return p

def _emit(text: str, path: Optional[str]) -> int:
    if path:
        try:
            tp = Path(path).expanduser()
            tp.parent.mkdir(parents=True, exist_ok=True)
            tp.write_text(text, encoding="utf-8")
            print(f"[+] wrote {tp.resolve()} ({tp.stat().st_size:,} bytes)", file=sys.stderr)
        except Exception as e:
            print(f"[ERROR] cannot write {path}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.no_color:
        ui._NO_COLOR = True
    machine = args.json or args.csv or args.ips or args.md or args.txt
    if args.env:
        if args.json:
            print(json.dumps({**capabilities(), "icmp_method": icmp_method(),
                              "networks": local_networks(), "gateway": default_gateway()}, indent=2))
        else:
            module_environment()
        return 0
    if args.vendor:
        rows = [{"mac": normalize_mac(m) or m, "vendor": mac_vendor(m)} for m in args.vendor]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for r in rows:
                print(f"{r['mac']:<20} {r['vendor']}")
        return 0
    spec = args.network
    if args.local:
        sugg = suggest_networks()
        if not sugg:
            print("[ERROR] no local IPv4 network detected", file=sys.stderr); return 2
        spec = ",".join(sugg) if not spec else spec + "," + ",".join(sugg)
    if not spec:
        parser.print_help()
        return 0
    if args.threshold:
        CONFIG["live_threshold"] = max(1, min(100, args.threshold))
    kw: Dict[str, Any] = {"arp_only": args.arp_only, "quiet": bool(machine)}
    try:
        if args.ports:
            kw["tcp_ports"] = parse_ports(args.ports, 32)
        if args.hint_ports:
            kw["hint_ports"] = parse_ports(args.hint_ports, 64)
    except ValueError as e:
        print(f"[ERROR] {e}", file=sys.stderr); return 2
    if args.no_icmp: kw["use_icmp"] = False
    if args.no_tcp:  kw["use_tcp"] = False
    if args.arping:  kw["use_arping"] = True
    if args.hint:    kw["service_hint"] = True
    if args.no_dns:  kw["resolve_dns"] = False
    if args.no_netbios: kw["netbios"] = False
    if args.mdns:    kw["mdns"] = True
    if args.timeout is not None: kw["timeout"] = args.timeout
    if args.workers is not None: kw["workers"] = args.workers
    opts = SweepOptions(**kw)
    if not (opts.use_icmp or opts.use_tcp or opts.use_arp):
        print("[ERROR] all probes disabled", file=sys.stderr); return 2
    try:
        targets = resolve_spec(spec, args.exclude, interactive=False, force=args.yes)
    except TargetError as e:
        print(f"[ERROR] {e}", file=sys.stderr); return 2
    except Exception as e:
        print(f"[ERROR] could not parse targets: {e}", file=sys.stderr); return 2
    if targets is None:
        return 3
    if args.watch:
        watch_loop(targets, opts, args.watch, spec, args.rounds, as_json=args.json)
        return 0
    if not machine:
        banner()
        info(f"Target {spec} → {len(targets):,} address(es) · ICMP {icmp_method() if opts.use_icmp else 'off'}")
    try:
        res = run_sweep(targets, opts)
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr); return 130
    res.spec = spec
    save_state(res)
    log_result("cli-sweep", spec, f"{len(res.live)}/{len(targets)} live", {"live": [h.ip for h in res.live][:100]})
    if args.copy:
        okc, msg = copy_to_clipboard(export_ips(res).strip())
        print(f"[{'+' if okc else '!'}] {msg}", file=sys.stderr)
    if args.json:
        return _emit(export_json(res), args.output)
    if args.csv:
        return _emit(export_csv(res), args.output)
    if args.md:
        return _emit(export_markdown(res), args.output)
    if args.txt:
        return _emit(export_txt(res), args.output)
    if args.ips:
        return _emit(export_ips(res), args.output)
    print_header(f"Results — {len(res.live)} live")
    render_hosts(res, show_all=args.all)
    render_summary(res)
    if args.topology:
        render_topology(res)
    if args.output:
        return _emit(export_txt(res), args.output)
    return 0
