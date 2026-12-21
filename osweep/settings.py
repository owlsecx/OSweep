

from __future__ import annotations
from .deps import Path, time
from .config import CONFIG, CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .render import _short
from .targets import parse_ports
from .ui import C, ask, ask_float, ask_int, color, confirm, err, ok, print_header

# ═══════════════════════════════════════════════════════════════
# SETTINGS
# ═══════════════════════════════════════════════════════════════

_BOOL_KEYS = ["use_icmp", "use_tcp", "use_arp", "use_arping", "resolve_dns", "netbios",
              "mdns", "service_hint", "clipboard", "utc_timestamps"]

def module_settings() -> None:
    while True:
        print_header(f"Settings — {CONFIG_FILE}")
        keys = list(_DEFAULT_CONFIG.keys())
        for i, k in enumerate(keys, 1):
            v = CONFIG[k]
            vs = ",".join(map(str, v)) if isinstance(v, list) else str(v)
            clr = C.GREEN if v is True else C.RED if v is False else C.WHITE
            print(f"  {color(f'[{i:>2}]', C.GREEN)} {color(f'{k:<16}', C.DIM)} {color(_short(vs, 46), clr)}")
        print(f"  {color('[ R]', C.ORANGE)} {color('Reset to defaults', C.WHITE)}")
        print(f"  {color('[ X]', C.RED)} {color('Back', C.WHITE)}")
        print()
        ch = ask("  [»] Setting to change: ").upper()
        if ch in ("X", ""):
            return
        if ch == "R":
            if confirm("Reset all settings to defaults?"):
                CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
                if save_config(CONFIG):
                    ok("Defaults restored.")
                else:
                    err("Could not write config file.")
            continue
        try:
            key = keys[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice."); time.sleep(0.8); continue
        cur = CONFIG[key]
        try:
            if isinstance(cur, bool):
                CONFIG[key] = not cur
            elif isinstance(cur, list):
                raw = ask(f"  [»] {key} (comma list) [{','.join(map(str, cur))}]: ")
                if raw:
                    CONFIG[key] = parse_ports(raw, 64)
            elif isinstance(cur, float):
                CONFIG[key] = ask_float(f"  [»] {key} [{cur}]: ", cur, 0.05, 10.0)
            elif isinstance(cur, int):
                limits = {"workers": (1, 512), "max_hosts": (1, 65536), "confirm_above": (1, 65536),
                          "live_threshold": (1, 100), "watch_interval": (5, 86400),
                          "max_history": (10, 10000), "jitter_ms": (0, 5000)}
                lo, hi = limits.get(key, (0, 10**9))
                CONFIG[key] = ask_int(f"  [»] {key} [{cur}]: ", cur, lo, hi)
            else:
                raw = ask(f"  [»] {key} [{cur}]: ", str(cur))
                if key == "save_dir":
                    p = Path(raw).expanduser()
                    try:
                        p.mkdir(parents=True, exist_ok=True)
                        raw = str(p.resolve())
                        ok(f"Directory ready: {raw}")
                    except Exception as e:
                        err(f"Cannot create {p}: {e}"); time.sleep(1); continue
                CONFIG[key] = raw
        except ValueError as e:
            err(str(e)); time.sleep(1); continue
        if save_config(CONFIG):
            ok(f"{key} = {CONFIG[key]}")
        else:
            err("Could not write config file.")
        time.sleep(0.6)
