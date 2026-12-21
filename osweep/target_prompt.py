

from __future__ import annotations
from .deps import List, Optional, OrderedDict, Tuple, ipaddress, sys
from .config import CONFIG
from .interfaces import local_networks
from .targets import TargetError, describe_targets, estimate_targets, expand_targets, read_host_file, split_spec, targets_touch_public
from .ui import C, ask, confirm, err, hint, info, kv, section, warn

# ═══════════════════════════════════════════════════════════════
# TARGET PROMPTING + SAFETY CAPS
# ═══════════════════════════════════════════════════════════════

def suggest_networks() -> List[str]:
    out = []
    for n in local_networks():
        if n.get("loopback") == "True":
            continue
        net = ipaddress.ip_network(n["network"], strict=False)
        if net.prefixlen < 24:
            net = ipaddress.ip_network(f"{n['address']}/24", strict=False)
        out.append(str(net))
    return list(OrderedDict.fromkeys(out))

def resolve_spec(spec: str, exclude: str = "", interactive: bool = True,
                 force: bool = False) -> Optional[List[str]]:
    """Validate, size-check, confirm and expand a target spec."""
    tokens: List[str] = []
    for tok in split_spec(spec):
        if tok.startswith("@"):
            tokens.extend(read_host_file(tok[1:]))
        else:
            tokens.append(tok)
    if not tokens:
        raise TargetError("empty target spec")
    excl = split_spec(exclude) if exclude else []
    est = estimate_targets(tokens)
    cap = int(CONFIG.get("max_hosts", 4096))
    confirm_above = int(CONFIG.get("confirm_above", 1024))
    hard_cap = 65536
    if est > hard_cap:
        raise TargetError(f"{est:,} addresses exceeds hard limit {hard_cap:,} (/16). Split the range.")
    if interactive:
        section("Target plan")
        for t, d in describe_targets(tokens):
            kv(t, d)
        if excl:
            kv("Exclude", ", ".join(excl), C.ORANGE)
        kv("Estimated", f"{est:,} address(es)", C.CYAN)
    if targets_touch_public(tokens):
        if interactive:
            warn("Target includes PUBLIC address space. Only sweep networks you are authorised to test.")
            if not confirm("I am authorised to sweep these addresses — continue?"):
                return None
        elif not force:
            print("[!] public address space in target — re-run with --yes if you are authorised", file=sys.stderr)
            return None
    if est > cap:
        if interactive:
            warn(f"{est:,} addresses exceeds the configured cap of {cap:,}.")
            if confirm(f"Raise the cap for this sweep to {est:,}?"):
                cap = est
            else:
                info(f"Sweeping only the first {cap:,} addresses.")
        elif force:
            cap = est
        else:
            print(f"[!] {est:,} targets > cap {cap:,}; truncating (use --yes to sweep all)", file=sys.stderr)
    elif est > confirm_above and interactive:
        if not confirm(f"{est:,} addresses — this may take a while. Continue?", True):
            return None
    targets = expand_targets(tokens, excl, cap)
    if not targets:
        raise TargetError("no addresses left after exclusions")
    return targets

def prompt_targets() -> Optional[Tuple[str, List[str]]]:
    sugg = suggest_networks()
    if sugg:
        hint("Detected local network(s): " + ", ".join(sugg))
    hint("Formats: 192.168.1.0/24 · 10.0.0.1-10.0.0.50 · 10.0.1-3.1-254 · host · @file.txt")
    default = sugg[0] if sugg else ""
    spec = ask(f"  [»] Target(s) [{default or 'required'}]: ", default)
    if not spec:
        err("No target given."); return None
    exclude = ask("  [»] Exclude (optional): ")
    try:
        targets = resolve_spec(spec, exclude, interactive=True)
    except TargetError as e:
        err(str(e)); return None
    except Exception as e:
        err(f"Could not parse targets: {e}"); return None
    if targets is None:
        info("Cancelled."); return None
    return spec, targets
