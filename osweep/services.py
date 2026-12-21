

from __future__ import annotations
from .deps import Dict, Iterable, List, Set, Tuple

# ═══════════════════════════════════════════════════════════════
# SERVICE HINT MAP  (shared vocabulary with OPortX — hint only)
# ═══════════════════════════════════════════════════════════════

_SERVICES: Dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http",
    110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 514: "syslog", 515: "printer", 548: "afp",
    554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps", 853: "dns-tls",
    873: "rsync", 902: "vmware", 993: "imaps", 995: "pop3s", 1080: "socks",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 1900: "upnp",
    2049: "nfs", 2375: "docker", 2376: "docker-ssl", 3000: "http-alt",
    3306: "mysql", 3389: "rdp", 5000: "upnp/http", 5060: "sip", 5353: "mdns",
    5432: "postgresql", 5900: "vnc", 5985: "winrm", 6379: "redis",
    6443: "kube-api", 7000: "airplay", 8000: "http-alt", 8008: "http-alt",
    8009: "ajp/cast", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9100: "jetdirect", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb", 32400: "plex", 49152: "upnp-dyn",
    62078: "iphone-sync",
}

def service_name(port: int) -> str:
    return _SERVICES.get(port, "unknown")

# Role guesses from open-port fingerprints (very coarse, hint only)
_ROLE_RULES: List[Tuple[Set[int], str]] = [
    ({9100, 631, 515},     "printer"),
    ({62078},              "apple-mobile"),
    ({548, 7000},          "apple-device"),
    ({3389, 445, 135},     "windows-host"),
    ({445, 139},           "smb-host"),
    ({53},                 "dns-server"),
    ({554},                "camera/streamer"),
    ({8009},               "cast-device"),
    ({1883},               "iot-broker"),
    ({32400},              "media-server"),
    ({2375, 2376, 6443},   "container-host"),
    ({3306, 5432, 1433, 27017, 6379}, "database"),
    ({22},                 "unix-like"),
    ({80, 443, 8080, 8443},"web"),
]

def guess_roles(open_ports: Iterable[int]) -> List[str]:
    ports = set(open_ports)
    roles: List[str] = []
    for needed, role in _ROLE_RULES:
        if ports & needed and role not in roles:
            roles.append(role)
    return roles[:3]
