

from __future__ import annotations
from .deps import List, json
from .config import HISTORY_FILE
from .constants import __author__, __edition__, __license__, __version__, __website__
from .render import _short
from .ui import C, _strip_ansi, color, confirm, err, info, ok, print_header, table, terminal_width

# ═══════════════════════════════════════════════════════════════
# HISTORY / HELP / ABOUT
# ═══════════════════════════════════════════════════════════════

def show_history() -> None:
    print_header("Sweep History")
    if not HISTORY_FILE.exists():
        info("No history yet."); return
    try:
        history = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
    except Exception:
        err("Could not read history."); return
    if not history:
        info("History is empty."); return
    rows = [[str(i), e.get("timestamp", "")[:19], _short(e.get("operation", ""), 18),
             _short(e.get("target", ""), 24), _short(e.get("summary", ""), 30)]
            for i, e in enumerate(history[-30:], 1)]
    table(["#", "Timestamp", "Operation", "Target", "Summary"], rows,
          [C.DIM, C.WHITE, C.CYAN, C.WHITE, C.DIM])
    print()
    if confirm("Clear history?"):
        try:
            HISTORY_FILE.write_text("[]", encoding="utf-8"); ok("History cleared.")
        except Exception as e:
            err(f"Could not clear: {e}")

def _box(lines: List[str], title: str) -> None:
    w = min(terminal_width(), 72) - 4
    print(color("  ╔" + "═" * w + "╗", C.CYAN))
    t = f" {title} "
    print(color("  ║", C.CYAN) + color(t.center(w), C.BOLD + C.WHITE) + color("║", C.CYAN))
    print(color("  ╠" + "═" * w + "╣", C.CYAN))
    for ln in lines:
        vis = len(_strip_ansi(ln))
        pad = max(0, w - vis - 1)
        print(color("  ║", C.CYAN) + " " + ln + " " * pad + color("║", C.CYAN))
    print(color("  ╚" + "═" * w + "╝", C.CYAN))

def show_help() -> None:
    print_header("Help")
    _box([
        color("Targets", C.YELLOW),
        "  192.168.1.0/24        CIDR (network/broadcast skipped)",
        "  10.0.0.5-10.0.0.40    dash range",
        "  10.0.1-3.1-254        per-octet ranges",
        "  host.lan, 10.0.0.9    names / single IPs, comma separated",
        "  @hosts.txt            file, one spec per line (# comments)",
        "",
        color("Live score (0–100)", C.YELLOW),
        "  ARP +60 · ICMP +55 · TCP open +60 · TCP RST +45",
        "  NetBIOS +40 · mDNS +35 · threshold set in Settings",
        "",
        color("Activity", C.YELLOW),
        "  chatty ≥4 channels · normal 2–3 · quiet 1 · silent 0",
        "",
        color("Keys", C.YELLOW),
        "  ?  this help   H  history   X  exit   Ctrl+C cancel",
    ], "OSweep Help")
    print()
    print(color("  CLI examples", C.YELLOW + C.BOLD))
    for ex in ("OSweep -n 192.168.1.0/24",
               "OSweep -n 10.0.0.0/24 --ports 22,80,443 --hint --json",
               "OSweep -n 192.168.1.0/24 --arp-only",
               "OSweep -n 192.168.1.0/24 --watch 30",
               "OSweep -n @lab.txt --exclude 10.0.0.1 --md -o inv.md",
               "OSweep --local --ips | xargs -n1 echo"):
        print("    " + color(ex, C.CYAN))

def module_about() -> None:
    print_header("About OSweep")
    _box([
        f"{color('OSweep', C.BOLD + C.CYAN)}  v{__version__} — {__edition__}",
        "Network Host Discovery & Live Sweep",
        "",
        f"Author   : {__author__}",
        f"Website  : {__website__}",
        f"License  : {__license__}",
        "Python   : 3.8+ · standard library only",
        "",
        "Finds which hosts are alive, names them (rDNS/NetBIOS/",
        "mDNS), identifies vendors from MACs, summarises subnet",
        "topology and watches for new / gone hosts.",
        "",
        color("Not a port scanner and not an nmap replacement.", C.ORANGE),
        "Service hints probe a handful of ports only; use OPortX",
        "for real port scanning.",
        "",
        color("ETHICS: scan only networks you own or are explicitly", C.RED + C.BOLD),
        color("authorised to assess. Unauthorised scanning may be", C.RED + C.BOLD),
        color("illegal in your jurisdiction.", C.RED + C.BOLD),
    ], "About")
