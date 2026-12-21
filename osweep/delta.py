

from __future__ import annotations
from .deps import Any, Dict, List, Optional, json, time
from .config import CONFIG, STATE_FILE, _ensure_app_dir, log_result
from .engine import SweepOptions, SweepResult, run_sweep
from .targets import sort_ips
from .ui import C, color, info, ok, stamp

# ═══════════════════════════════════════════════════════════════
# DELTA / STATE (watch mode)
# ═══════════════════════════════════════════════════════════════

def snapshot_from_result(res: SweepResult) -> Dict[str, Dict[str, Any]]:
    return {h.ip: {"mac": h.arp_mac or "", "name": h.name, "vendor": h.vendor,
                   "hint": h.hint_ports, "score": h.score} for h in res.live}

def compute_delta(old: Dict[str, Dict[str, Any]], new: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    old_ips, new_ips = set(old), set(new)
    changed: List[Dict[str, Any]] = []
    for ip in sort_ips(old_ips & new_ips):
        a, b = old[ip], new[ip]
        diffs = []
        if a.get("mac") and b.get("mac") and a["mac"] != b["mac"]:
            diffs.append(f"MAC {a['mac']} → {b['mac']}")
        if (a.get("name") or "") != (b.get("name") or "") and b.get("name"):
            diffs.append(f"name '{a.get('name') or '—'}' → '{b['name']}'")
        if sorted(a.get("hint") or []) != sorted(b.get("hint") or []) and (a.get("hint") or b.get("hint")):
            diffs.append(f"hint {a.get('hint') or []} → {b.get('hint') or []}")
        if diffs:
            changed.append({"ip": ip, "changes": diffs})
    # Duplicate-IP / MAC-flip hint: same MAC now on a different IP
    mac_moves: List[str] = []
    old_by_mac = {v["mac"]: ip for ip, v in old.items() if v.get("mac")}
    for ip, v in new.items():
        m = v.get("mac")
        if m and m in old_by_mac and old_by_mac[m] != ip:
            mac_moves.append(f"{m} moved {old_by_mac[m]} → {ip}")
    return {
        "new": sort_ips(new_ips - old_ips),
        "gone": sort_ips(old_ips - new_ips),
        "stable": len(old_ips & new_ips),
        "changed": changed,
        "mac_moves": mac_moves,
    }

def render_delta(delta: Dict[str, Any], new: Dict[str, Dict[str, Any]],
                 old: Dict[str, Dict[str, Any]]) -> None:
    if not (delta["new"] or delta["gone"] or delta["changed"] or delta["mac_moves"]):
        ok(f"No change · {delta['stable']} stable host(s)")
        return
    for ip in delta["new"]:
        v = new.get(ip, {})
        print(f"  {color('[+] NEW ', C.GREEN + C.BOLD)} {color(ip, C.CYAN):<18} "
              f"{color(v.get('name') or '', C.WHITE)} {color(v.get('mac') or '', C.DIM)} "
              f"{color(v.get('vendor') or '', C.MAGENTA)}")
    for ip in delta["gone"]:
        v = old.get(ip, {})
        print(f"  {color('[-] GONE', C.RED + C.BOLD)} {color(ip, C.CYAN):<18} "
              f"{color(v.get('name') or '', C.DIM)} {color(v.get('mac') or '', C.DIM)}")
    for c in delta["changed"]:
        print(f"  {color('[~] CHG ', C.YELLOW + C.BOLD)} {color(c['ip'], C.CYAN):<18} "
              + color("; ".join(c["changes"]), C.WHITE))
    for m in delta["mac_moves"]:
        print(f"  {color('[!] MOVE', C.ORANGE + C.BOLD)} {color(m, C.ORANGE)}")
    info(f"{delta['stable']} stable host(s)")

def save_state(res: SweepResult) -> None:
    if not _ensure_app_dir():
        return
    try:
        STATE_FILE.write_text(json.dumps({
            "spec": res.spec, "when": res.finished,
            "hosts": snapshot_from_result(res)}, indent=2), encoding="utf-8")
    except Exception:
        pass

def load_state() -> Optional[Dict[str, Any]]:
    try:
        if STATE_FILE.exists():
            d = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("hosts"), dict):
                return d
    except Exception:
        pass
    return None

def watch_loop(targets: List[str], opts: SweepOptions, interval: int, spec: str,
               rounds: int = 0, as_json: bool = False) -> None:
    """Re-sweep every `interval` seconds and print deltas. Ctrl+C to stop."""
    interval = max(5, interval)
    prev: Optional[Dict[str, Dict[str, Any]]] = None
    seen_ever: Dict[str, str] = {}
    n = 0
    opts.quiet = True
    if not as_json:
        info(f"Watch mode: {len(targets)} target(s) every {interval}s — Ctrl+C to stop")
    try:
        while True:
            n += 1
            res = run_sweep(targets, opts)
            res.spec = spec
            cur = snapshot_from_result(res)
            ts = stamp(CONFIG.get("utc_timestamps", False))
            for ip in cur:
                seen_ever.setdefault(ip, ts)
            if as_json:
                payload: Dict[str, Any] = {"round": n, "time": ts, "live": sort_ips(cur)}
                if prev is not None:
                    payload["delta"] = compute_delta(prev, cur)
                print(json.dumps(payload), flush=True)
            else:
                print()
                print(color(f"  ── Round {n} · {ts} · {len(cur)} live · {res.elapsed:.1f}s ──", C.CYAN + C.BOLD))
                if prev is None:
                    for ip in sort_ips(cur):
                        v = cur[ip]
                        print(f"  {color('[=]', C.DIM)} {color(ip, C.CYAN):<18} "
                              f"{color(v.get('name') or '', C.WHITE)} {color(v.get('vendor') if v.get('mac') else '', C.MAGENTA)}")
                else:
                    render_delta(compute_delta(prev, cur), cur, prev)
            if prev is not None:
                d = compute_delta(prev, cur)
                if d["new"] or d["gone"]:
                    log_result("watch-delta", spec, f"+{len(d['new'])} -{len(d['gone'])}",
                               {"new": d["new"][:20], "gone": d["gone"][:20]})
            prev = cur
            save_state(res)
            if rounds and n >= rounds:
                break
            for _ in range(interval * 10):
                time.sleep(0.1)
    except KeyboardInterrupt:
        if not as_json:
            print()
            ok(f"Watch stopped after {n} round(s); {len(seen_ever)} distinct host(s) seen.")
