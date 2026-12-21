

from __future__ import annotations
from .deps import Any, Dict, Optional, Path, json
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# CONFIG / PERSISTENCE  (~/OSweep/config.json)
# ═══════════════════════════════════════════════════════════════

APP_DIR      = Path.home() / "OSweep"
CONFIG_FILE  = APP_DIR / "config.json"
HISTORY_FILE = APP_DIR / "history.json"
STATE_FILE   = APP_DIR / "last_sweep.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "save_dir":        str(APP_DIR),
    "tcp_ports":       [22, 80, 443, 445, 3389, 139, 135, 53, 8080, 62078],
    "hint_ports":      [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389, 5900, 8080],
    "timeout":         0.8,
    "workers":         128,
    "use_icmp":        True,
    "use_tcp":         True,
    "use_arp":         True,
    "use_arping":      False,
    "resolve_dns":     True,
    "netbios":         True,
    "mdns":            False,
    "service_hint":    False,
    "max_hosts":       4096,
    "confirm_above":   1024,
    "live_threshold":  40,
    "watch_interval":  60,
    "clipboard":       True,
    "utc_timestamps":  False,
    "max_history":     200,
    "jitter_ms":       0,
}

def _ensure_app_dir() -> bool:
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        return True
    except Exception:
        return False

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in _DEFAULT_CONFIG and isinstance(v, type(_DEFAULT_CONFIG[k])):
                        cfg[k] = v
                    elif k in _DEFAULT_CONFIG and isinstance(_DEFAULT_CONFIG[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
        except Exception:
            pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    if not _ensure_app_dir():
        return False
    try:
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
        return True
    except Exception:
        return False

CONFIG = load_config()

def log_result(operation: str, target: str, summary: str, meta: Optional[Dict] = None) -> None:
    try:
        if not _ensure_app_dir():
            return
        history: list = []
        if HISTORY_FILE.exists():
            try:
                history = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
                if not isinstance(history, list):
                    history = []
            except Exception:
                history = []
        entry: Dict[str, Any] = {
            "timestamp": stamp(CONFIG.get("utc_timestamps", False)),
            "operation": operation,
            "target":    str(target)[:120],
            "summary":   str(summary)[:200],
        }
        if meta:
            entry.update(meta)
        history.append(entry)
        limit = int(CONFIG.get("max_history", 200))
        HISTORY_FILE.write_text(
            json.dumps(history[-limit:], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        pass
