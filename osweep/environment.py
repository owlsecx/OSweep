

from __future__ import annotations
from .deps import Any
from .capabilities import capabilities
from .icmp import icmp_method
from .interfaces import default_gateway, local_networks
from .ui import C, color, hint, kv, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# ENVIRONMENT / CAPABILITIES
# ═══════════════════════════════════════════════════════════════

def module_environment() -> None:
    print_header("Environment & Capabilities")
    cap = capabilities()
    section("What this box allows")
    def yn(v: Any) -> str:
        return color("yes", C.GREEN) if v else color("no", C.RED)
    kv("Platform", cap["platform"])
    kv("Python", cap["python"])
    kv("Root", yn(cap["root"]))
    kv("Raw ICMP", yn(cap["raw_icmp"]))
    kv("Dgram ICMP", yn(cap["dgram_icmp"]))
    kv("ICMP method", icmp_method(), C.CYAN)
    kv("ping", cap["ping"] or color("missing", C.ORANGE))
    kv("arping", cap["arping"] or color("missing (optional)", C.DIM))
    kv("ip (iproute2)", cap["ip"] or color("missing (optional)", C.DIM))
    kv("/proc/net/arp", yn(cap["arp_proc"]))
    kv("avahi", cap["avahi"] or color("missing (optional)", C.DIM))
    kv("Clipboard", cap["clipboard"] or color("none", C.DIM))
    section("Interfaces")
    rows = [[n["iface"], n["address"], n["network"], "loopback" if n["loopback"] == "True" else ""]
            for n in local_networks()]
    table(["Iface", "Address", "Network", ""], rows, [C.CYAN, C.WHITE, C.WHITE, C.DIM])
    gw = default_gateway()
    kv("Default gateway", gw or "—", C.CYAN)
    if not cap["raw_icmp"] and not cap["dgram_icmp"]:
        hint("No ICMP sockets — OSweep falls back to system ping (slower). Run as root for raw ICMP.")
