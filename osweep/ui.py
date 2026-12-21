

from __future__ import annotations
from .deps import Any, Dict, List, Optional, datetime, os, re, shutil, sys, threading, time, timezone
from .constants import __author__, __edition__, __version__, __website__

# ═══════════════════════════════════════════════════════════════
# ANSI COLOUR SYSTEM
# ═══════════════════════════════════════════════════════════════

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    UNDER   = "\033[4m"
    BLINK   = "\033[5m"
    BG_RED  = "\033[41m"
    BG_GRN  = "\033[42m"
    BG_BLU  = "\033[44m"

_NO_COLOR: bool = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()

def color(text: Any, *clrs: str) -> str:
    if _NO_COLOR:
        return str(text)
    return "".join(clrs) + str(text) + C.RESET

def _strip_ansi(s: str) -> str:
    """Strip ANSI escape codes to get printable length."""
    return re.sub(r"\033\[[0-9;]*m", "", s)

def clear() -> None:
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")

def pause() -> None:
    try:
        input(color("\n[↩] Press Enter to return...", C.YELLOW))
    except EOFError:
        pass

def terminal_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns

def ask(prompt: str, default: str = "") -> str:
    """input() wrapper that never raises EOFError."""
    try:
        val = input(color(prompt, C.CYAN))
    except EOFError:
        return default
    val = val.strip()
    return val if val else default

def confirm(prompt: str, default: bool = False) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    try:
        r = input(color(f"  [»] {prompt} {suffix}: ", C.YELLOW)).strip().lower()
    except EOFError:
        return default
    if not r:
        return default
    return r in ("y", "yes")

def ask_int(prompt: str, default: int, lo: int, hi: int) -> int:
    raw = ask(prompt, str(default))
    try:
        v = int(raw)
    except ValueError:
        warn(f"Not a number — using {default}.")
        return default
    if v < lo or v > hi:
        warn(f"Out of range {lo}–{hi} — using {default}.")
        return default
    return v

def ask_float(prompt: str, default: float, lo: float, hi: float) -> float:
    raw = ask(prompt, str(default))
    try:
        v = float(raw)
    except ValueError:
        warn(f"Not a number — using {default}.")
        return default
    if v < lo or v > hi:
        warn(f"Out of range {lo}–{hi} — using {default}.")
        return default
    return v

# ═══════════════════════════════════════════════════════════════
# UI PRIMITIVES
# ═══════════════════════════════════════════════════════════════

def banner() -> None:
    w = terminal_width()
    art = r"""
  ██████╗ ███████╗██╗    ██╗███████╗███████╗██████╗
 ██╔═══██╗██╔════╝██║    ██║██╔════╝██╔════╝██╔══██╗
 ██║   ██║███████╗██║ █╗ ██║█████╗  █████╗  ██████╔╝
 ██║   ██║╚════██║██║███╗██║██╔══╝  ██╔══╝  ██╔═══╝
 ╚██████╔╝███████║╚███╔███╔╝███████╗███████╗██║
  ╚═════╝ ╚══════╝ ╚══╝╚══╝ ╚══════╝╚══════╝╚═╝"""
    print(color(art, C.CYAN))
    print(color(f"  Network Host Discovery & Live Sweep  v{__version__} — {__edition__}", C.MAGENTA + C.BOLD))
    print(color("  Sweep │ Probe │ ARP │ Names │ Vendor │ Topology │ Watch", C.WHITE))
    print()
    print(
        color("  Author  : ", C.DIM) + color(__author__, C.CYAN) +
        color("   │   Website : ", C.DIM) + color(__website__, C.CYAN)
    )
    print(color("─" * min(w, 70), C.CYAN))
    print()

def print_header(title: str) -> None:
    w = min(terminal_width(), 70)
    print()
    print(color("─" * w, C.CYAN))
    print(color(f"  ◈  {title}", C.BOLD + C.CYAN))
    print(color("─" * w, C.CYAN))

def section(title: str) -> None:
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def ok(msg: str)   -> None: print(f"  {color('[✔]', C.GREEN)} {color(msg, C.WHITE)}")
def err(msg: str)  -> None: print(f"  {color('[✘]', C.RED + C.BOLD)} {color(msg, C.WHITE)}")
def warn(msg: str) -> None: print(f"  {color('[!]', C.ORANGE)} {color(msg, C.ORANGE)}")
def info(msg: str) -> None: print(f"  {color('[*]', C.YELLOW)} {color(msg, C.DIM)}")
def hint(msg: str) -> None: print(f"  {color('[→]', C.BLUE)} {color(msg, C.DIM)}")

def kv(key: str, value: Any, clr: str = C.WHITE, width: int = 18) -> None:
    print(f"  {color('│', C.DIM)}  {color(f'{key:<{width}}', C.DIM)} {color(value, clr)}")

def stamp(utc: bool = False) -> str:
    dt = datetime.now(timezone.utc) if utc else datetime.now()
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def file_stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def hr(char: str = "─", w: Optional[int] = None) -> str:
    return color(char * (w or min(terminal_width(), 70)), C.DIM)

def progress_bar(current: int, total: int, width: int = 30, label: str = "") -> str:
    pct   = current / max(total, 1)
    filled = int(pct * width)
    bar   = color("█" * filled, C.GREEN) + color("░" * (width - filled), C.DIM)
    return f"  {bar} {color(f'{pct*100:5.1f}%', C.WHITE)} {color(label, C.DIM)}"

def score_bar(score: int, width: int = 10) -> str:
    filled = max(0, min(width, int(round(score / 100 * width))))
    clr = C.GREEN if score >= 70 else C.YELLOW if score >= 40 else C.RED
    return color("■" * filled, clr) + color("·" * (width - filled), C.DIM)

def spinner(msg: str, func, *args, **kwargs):
    """Run func(*args) while showing a spinner; return its result."""
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    result_box: list = [None]
    err_box:    list = [None]

    def worker():
        try:
            result_box[0] = func(*args, **kwargs)
        except Exception as e:  # pragma: no cover - surfaced below
            err_box[0] = e

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    i = 0
    tty = sys.stdout.isatty()
    while t.is_alive():
        if tty:
            frame = color(frames[i % len(frames)], C.CYAN)
            sys.stdout.write(f"\r  {frame} {color(msg, C.DIM)}")
            sys.stdout.flush()
        time.sleep(0.1)
        i += 1
    if tty:
        sys.stdout.write("\r" + " " * (len(msg) + 10) + "\r")
        sys.stdout.flush()
    if err_box[0]:
        raise err_box[0]
    return result_box[0]

def table(headers: List[str], rows: List[List[str]], col_colors: Optional[List[str]] = None) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(_strip_ansi(str(cell))))
    sep = "  " + "─┼─".join("─" * w for w in widths)
    hdr = "  " + " │ ".join(
        color(f"{h:<{widths[i]}}", C.CYAN + C.BOLD) for i, h in enumerate(headers)
    )
    print(hdr)
    print(color(sep, C.DIM))
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            if i >= len(widths):
                break
            clr = (col_colors[i] if col_colors and i < len(col_colors) else C.WHITE)
            visible_len = len(_strip_ansi(str(cell)))
            padding = " " * (widths[i] - visible_len)
            cells.append(color(str(cell), clr) + padding)
        print("  " + " │ ".join(cells))

def menu_choice(options: Dict[str, str], prompt: str = "Choose") -> Optional[str]:
    """Display a menu and return the key chosen."""
    for k, v in options.items():
        print(f"  {color('['+k+']', C.GREEN)}  {color(v, C.WHITE)}")
    print()
    try:
        ch = input(color(f"  [»] {prompt}: ", C.CYAN)).strip().upper()
    except EOFError:
        return None
    if ch not in options:
        err("Invalid choice."); return None
    return ch
