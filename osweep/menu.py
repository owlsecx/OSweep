

from __future__ import annotations
from .deps import Callable, Dict, Path, os, sys, time, traceback
from .config import CONFIG_FILE
from .constants import __website__
from .environment import module_environment
from .history import module_about, show_help, show_history
from .interactive import module_arp, module_compare, module_host_detail, module_last, module_names, module_quick_local, module_sweep, module_topology, module_vendor, module_watch
from .settings import module_settings
from .targets import TargetError
from .ui import C, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MAIN MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1", C.GREEN,   "Live Sweep",        "CIDR / range multi-probe discovery"),
    ("2", C.GREEN,   "Quick Local Sweep", "auto-detect your subnet"),
    ("3", C.CYAN,    "ARP Table",         "passive neighbour cache + vendors"),
    ("4", C.CYAN,    "Name Resolution",   "rDNS · NetBIOS · mDNS"),
    ("5", C.CYAN,    "MAC Vendor Lookup", "embedded OUI table"),
    ("6", C.CYAN,    "Single Host",       "deep look at one address"),
    ("7", C.MAGENTA, "Topology Summary",  "subnet density, chatty vs silent"),
    ("8", C.MAGENTA, "Watch Mode",        "periodic re-sweep, new/gone hosts"),
    ("9", C.MAGENTA, "Compare Sweeps",    "diff two JSON exports"),
    ("L", C.YELLOW,  "Last Result",       "re-view / export"),
    ("E", C.YELLOW,  "Environment",       "capabilities & interfaces"),
    ("S", C.YELLOW,  "Settings",          str(CONFIG_FILE).replace(str(Path.home()), "~")),
    ("H", C.YELLOW,  "History",           ""),
    ("?", C.BLUE,    "Help",              ""),
    ("A", C.BLUE,    "About",             "version, ethics"),
    ("X", C.RED,     "Exit",              ""),
]

_DISPATCH: Dict[str, Callable[[], None]] = {
    "1": module_sweep,
    "2": module_quick_local,
    "3": module_arp,
    "4": module_names,
    "5": module_vendor,
    "6": module_host_detail,
    "7": module_topology,
    "8": module_watch,
    "9": module_compare,
    "L": module_last,
    "E": module_environment,
    "S": module_settings,
    "H": show_history,
    "?": show_help,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr)}  {color(f'{label:<18}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                print(); warn("Operation cancelled.")
            except TargetError as e:
                err(str(e))
            except Exception as e:
                err(f"Unexpected error: {e}")
                if os.environ.get("OSWEEP_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'. Type ? for help.")
            time.sleep(1)
