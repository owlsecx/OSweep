

from __future__ import annotations
from .deps import Any, Counter, Dict, List, ipaddress
from .engine import SweepResult
from .render import _fmt_rtt
from .targets import ip_key
from .ui import C, color, hint, section, table, warn

# ═══════════════════════════════════════════════════════════════
# TOPOLOGY SUMMARY
# ═══════════════════════════════════════════════════════════════

def _subnet_of(ip: str, prefix: int = 24) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
    except ValueError:
        return "?"

def topology(res: SweepResult, prefix: int = 24) -> Dict[str, Any]:
    """Group by subnet; density, activity mix, vendor mix, RTT spread."""
    groups: Dict[str, Dict[str, Any]] = {}
    scanned_per: Counter = Counter(_subnet_of(ip, prefix) for ip in res.targets)
    for h in res.live:
        sn = _subnet_of(h.ip, prefix)
        g = groups.setdefault(sn, {"live": 0, "activity": Counter(), "vendors": Counter(),
                                    "rtts": [], "roles": Counter(), "named": 0, "hosts": []})
        g["live"] += 1
        g["activity"][h.chatty_level()] += 1
        g["vendors"][h.vendor if h.vendor not in ("—",) else "no-mac"] += 1
        if h.best_rtt is not None:
            g["rtts"].append(h.best_rtt)
        for r in h.roles:
            g["roles"][r] += 1
        if h.name:
            g["named"] += 1
        g["hosts"].append(h.ip)
    out: Dict[str, Any] = {}
    for sn in sorted(set(scanned_per) | set(groups), key=lambda s: ip_key(s.split("/")[0])):
        g = groups.get(sn, {"live": 0, "activity": Counter(), "vendors": Counter(),
                            "rtts": [], "roles": Counter(), "named": 0, "hosts": []})
        scanned = scanned_per.get(sn, 0)
        rtts = sorted(g["rtts"])
        out[sn] = {
            "scanned": scanned,
            "live": g["live"],
            "density_pct": round(100.0 * g["live"] / scanned, 1) if scanned else 0.0,
            "activity": dict(g["activity"]),
            "top_vendors": g["vendors"].most_common(5),
            "roles": dict(g["roles"]),
            "named": g["named"],
            "rtt_min": round(rtts[0], 2) if rtts else None,
            "rtt_median": round(rtts[len(rtts) // 2], 2) if rtts else None,
            "rtt_max": round(rtts[-1], 2) if rtts else None,
            "first": g["hosts"][0] if g["hosts"] else None,
            "last": g["hosts"][-1] if g["hosts"] else None,
        }
    return out

def _density_bar(pct: float, width: int = 20) -> str:
    filled = int(round(pct / 100 * width))
    clr = C.RED if pct >= 75 else C.YELLOW if pct >= 30 else C.GREEN
    return color("▇" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_topology(res: SweepResult, prefix: int = 24) -> None:
    topo = topology(res, prefix)
    section(f"Topology — grouped by /{prefix}")
    if not topo:
        warn("Nothing to summarise."); return
    rows: List[List[str]] = []
    for sn, t in topo.items():
        act = t["activity"]
        rows.append([
            sn, f"{t['live']}/{t['scanned']}",
            _density_bar(t["density_pct"], 14) + f" {t['density_pct']:>5.1f}%",
            str(act.get("chatty", 0)), str(act.get("normal", 0)),
            str(act.get("quiet", 0) + act.get("silent", 0)),
            _fmt_rtt(t["rtt_median"]),
        ])
    table(["Subnet", "Live", "Density", "Chatty", "Normal", "Quiet", "Med RTT"], rows,
          [C.CYAN, C.WHITE, C.WHITE, C.GREEN, C.WHITE, C.DIM, C.WHITE])
    for sn, t in topo.items():
        if not t["live"]:
            continue
        print()
        print(f"  {color('◆', C.CYAN)} {color(sn, C.BOLD)}")
        if t["top_vendors"]:
            print("    " + color("vendors: ", C.DIM) +
                  ", ".join(f"{v} ×{n}" for v, n in t["top_vendors"]))
        if t["roles"]:
            print("    " + color("roles:   ", C.DIM) +
                  ", ".join(f"{r} ×{n}" for r, n in sorted(t["roles"].items(), key=lambda x: -x[1])))
        print("    " + color("span:    ", C.DIM) + f"{t['first']} → {t['last']} · named {t['named']}/{t['live']}")
    # global activity mix
    mix = Counter(h.chatty_level() for h in res.live)
    print()
    section("Activity mix")
    for lvl, clr in (("chatty", C.GREEN), ("normal", C.WHITE), ("quiet", C.YELLOW), ("silent", C.DIM)):
        n = mix.get(lvl, 0)
        pct = 100.0 * n / max(1, len(res.live))
        print(f"  {color(f'{lvl:<7}', clr)} {_density_bar(pct, 24)} {n}")
    hint("chatty = answers on many channels · quiet = only one channel (e.g. ARP only)")
