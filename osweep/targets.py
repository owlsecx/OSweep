

from __future__ import annotations
from .deps import Iterable, List, OrderedDict, Path, Sequence, Set, Tuple, ipaddress, re, socket

# ═══════════════════════════════════════════════════════════════
# TARGET PARSER — CIDR / ranges / lists / hostnames / exclusions
# ═══════════════════════════════════════════════════════════════

class TargetError(ValueError):
    """Raised for unparseable or unsafe target specs."""

_OCTET_RANGE_RE = re.compile(
    r"^(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)\.(\d{1,3}(?:-\d{1,3})?)$"
)
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.?$")

def _octet_span(tok: str) -> Tuple[int, int]:
    if "-" in tok:
        a, b = tok.split("-", 1)
        lo, hi = int(a), int(b)
    else:
        lo = hi = int(tok)
    if not (0 <= lo <= 255 and 0 <= hi <= 255) or lo > hi:
        raise TargetError(f"bad octet range '{tok}'")
    return lo, hi

def _count_token(tok: str) -> int:
    """Count addresses a single token expands to, WITHOUT expanding."""
    tok = tok.strip()
    if "/" in tok:
        net = ipaddress.ip_network(tok, strict=False)
        if net.version != 4:
            raise TargetError("IPv6 networks are not swept (too large); give explicit IPv6 hosts")
        if net.prefixlen >= 31:
            return net.num_addresses
        return net.num_addresses - 2
    m = _OCTET_RANGE_RE.match(tok)
    if m and "-" in tok:
        total = 1
        for g in m.groups():
            lo, hi = _octet_span(g)
            total *= (hi - lo + 1)
        return total
    if "-" in tok and tok.count(".") >= 6:
        a, b = tok.split("-", 1)
        lo = int(ipaddress.IPv4Address(a.strip()))
        hi = int(ipaddress.IPv4Address(b.strip()))
        if hi < lo:
            raise TargetError(f"range end before start: {tok}")
        return hi - lo + 1
    return 1

def _expand_token(tok: str) -> Iterable[str]:
    tok = tok.strip()
    if not tok:
        return
    if "/" in tok:
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError as e:
            raise TargetError(f"bad CIDR '{tok}': {e}")
        if net.version != 4:
            raise TargetError("IPv6 networks are not swept; give explicit IPv6 hosts")
        if net.prefixlen >= 31:
            for a in net:
                yield str(a)
        else:
            for a in net.hosts():
                yield str(a)
        return
    m = _OCTET_RANGE_RE.match(tok)
    if m:
        spans = [_octet_span(g) for g in m.groups()]
        for a in range(spans[0][0], spans[0][1] + 1):
            for b in range(spans[1][0], spans[1][1] + 1):
                for c in range(spans[2][0], spans[2][1] + 1):
                    for d in range(spans[3][0], spans[3][1] + 1):
                        yield f"{a}.{b}.{c}.{d}"
        return
    if "-" in tok and tok.count(".") >= 6:
        a, b = tok.split("-", 1)
        try:
            lo = int(ipaddress.IPv4Address(a.strip()))
            hi = int(ipaddress.IPv4Address(b.strip()))
        except ValueError as e:
            raise TargetError(f"bad range '{tok}': {e}")
        if hi < lo:
            raise TargetError(f"range end before start: {tok}")
        for n in range(lo, hi + 1):
            yield str(ipaddress.IPv4Address(n))
        return
    try:
        ip = ipaddress.ip_address(tok)
        yield str(ip)
        return
    except ValueError:
        pass
    if _HOSTNAME_RE.match(tok):
        try:
            infos = socket.getaddrinfo(tok, None, socket.AF_INET)
        except socket.gaierror as e:
            raise TargetError(f"cannot resolve '{tok}': {e}")
        seen: Set[str] = set()
        for fam, _, _, _, sa in infos:
            if sa[0] not in seen:
                seen.add(sa[0])
                yield sa[0]
        return
    raise TargetError(f"unrecognised target '{tok}'")

def split_spec(spec: str) -> List[str]:
    """Split a free-form target spec on commas / whitespace / semicolons."""
    toks = re.split(r"[,\s;]+", spec.strip())
    return [t for t in toks if t and not t.startswith("#")]

def read_host_file(path: str) -> List[str]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise TargetError(f"host list not found: {path}")
    toks: List[str] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                toks.extend(split_spec(line))
    except OSError as e:
        raise TargetError(f"cannot read {path}: {e}")
    return toks

def estimate_targets(tokens: Sequence[str]) -> int:
    total = 0
    for t in tokens:
        try:
            total += _count_token(t)
        except (ValueError, TargetError) as e:
            raise TargetError(str(e))
    return total

def expand_targets(tokens: Sequence[str], exclude: Sequence[str] = (), cap: int = 4096) -> List[str]:
    """Expand tokens into a deduped, sorted IP list, honouring a hard cap."""
    excl: Set[str] = set()
    for t in exclude:
        for ip in _expand_token(t):
            excl.add(ip)
    out: "OrderedDict[str, None]" = OrderedDict()
    for t in tokens:
        for ip in _expand_token(t):
            if ip in excl:
                continue
            out[ip] = None
            if len(out) >= cap:
                break
        if len(out) >= cap:
            break
    return sort_ips(list(out.keys()))

def ip_key(ip: str) -> Tuple[int, int]:
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)

def sort_ips(ips: Iterable[str]) -> List[str]:
    return sorted(ips, key=ip_key)

def describe_targets(tokens: Sequence[str]) -> List[Tuple[str, str]]:
    """Human description rows for a target spec, used before confirm."""
    rows: List[Tuple[str, str]] = []
    for t in tokens:
        try:
            if "/" in t:
                net = ipaddress.ip_network(t, strict=False)
                scope = "private" if net.is_private else "PUBLIC"
                rows.append((t, f"{_count_token(t):,} hosts · {scope} · mask {net.netmask}"))
            else:
                rows.append((t, f"{_count_token(t):,} host(s)"))
        except Exception as e:
            rows.append((t, f"invalid: {e}"))
    return rows

def targets_touch_public(tokens: Sequence[str]) -> bool:
    for t in tokens:
        try:
            if "/" in t:
                if not ipaddress.ip_network(t, strict=False).is_private:
                    return True
            else:
                first = t.split("-", 1)[0]
                if _OCTET_RANGE_RE.match(t):
                    first = ".".join(g.split("-")[0] for g in _OCTET_RANGE_RE.match(t).groups())
                ip = ipaddress.ip_address(first)
                if not (ip.is_private or ip.is_loopback or ip.is_link_local):
                    return True
        except ValueError:
            continue
    return False

def parse_ports(spec: str, limit: int = 64) -> List[int]:
    """Parse '22,80,8000-8010' into a sorted, deduped list (capped)."""
    ports: Set[int] = set()
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if lo > hi:
                lo, hi = hi, lo
            for p in range(lo, hi + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if not 1 <= p <= 65535:
                raise ValueError(f"port out of range: {p}")
            ports.add(p)
        if len(ports) > limit:
            raise ValueError(f"too many ports (>{limit}); OSweep probes a few ports only — use OPortX for scanning")
    return sorted(ports)
