

from __future__ import annotations
from .deps import Any, List, Path, Tuple, shutil, subprocess, sys
from .config import APP_DIR, CONFIG
from .ui import C, ask, color, confirm, err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# SAVE / CLIPBOARD HELPERS
# ═══════════════════════════════════════════════════════════════

def _write_target(target: Path, result: Any) -> None:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(result, (bytes, bytearray)):
            target.write_bytes(result)
        else:
            target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    except Exception as e:
        err(f"Save failed: {e}")

def offer_save(result: Any, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first and not confirm("Save to file?"):
        return

    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd = CONFIG.get("save_dir", str(APP_DIR))
    _cwd = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()

    loc_ch = ask("  [»] Choose location [1]: ", "1")

    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = ask("  [»] Full save path (file or directory): ").strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            if custom_p.exists() and not confirm(f"File exists: {custom_p}. Overwrite?"):
                info("Save cancelled."); return
            _write_target(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()

    fname = ask(f"  [»] Filename [{default_name}]: ", default_name)
    target = base_dir / fname
    if target.exists() and not confirm(f"File exists: {target}. Overwrite?"):
        info("Save cancelled.")
        return
    _write_target(target, result)

def copy_to_clipboard(text: str) -> Tuple[bool, str]:
    """Try the platform clipboard tools; return (success, message)."""
    data = text.encode("utf-8")
    cmds: List[List[str]] = []
    if sys.platform == "darwin":
        cmds = [["pbcopy"]]
    elif sys.platform == "win32":
        try:
            subprocess.run("clip", input=text.encode("utf-16-le"), check=True,
                           shell=True, capture_output=True, timeout=5)
            return True, "Copied to clipboard."
        except Exception as e:
            return False, f"Clipboard unavailable: {e}"
    else:
        cmds = [["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"], ["wl-copy"]]
    last = "no clipboard tool found (install xclip, xsel or wl-clipboard)"
    for cmd in cmds:
        if not shutil.which(cmd[0]):
            continue
        try:
            subprocess.run(cmd, input=data, check=True, capture_output=True, timeout=5)
            return True, "Copied to clipboard."
        except subprocess.TimeoutExpired:
            last = f"{cmd[0]} timed out"
        except Exception as e:
            last = f"{cmd[0]} failed: {e}"
    return False, f"Clipboard unavailable: {last}"

def offer_clipboard(result: Any, label: str = "result") -> None:
    if not CONFIG.get("clipboard", True):
        return
    if not confirm(f"Copy {label} to clipboard?"):
        return
    text = result if isinstance(result, str) else bytes(result).decode("utf-8", errors="replace")
    success, msg = copy_to_clipboard(text)
    (ok if success else err)(msg)
