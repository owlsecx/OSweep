

from __future__ import annotations
from .deps import Dict, Optional, re

# ═══════════════════════════════════════════════════════════════
# COMPACT OUI VENDOR TABLE  (top vendors, 24-bit prefixes)
# ═══════════════════════════════════════════════════════════════
# A deliberately compact table: common consumer / enterprise
# vendors seen on LANs. Unknown prefixes are reported as such.

_OUI_RAW = """
000C29 VMware|005056 VMware|000569 VMware|001C14 VMware|080027 VirtualBox
0A0027 VirtualBox|525400 QEMU/KVM|00163E Xen|00155D Microsoft Hyper-V
0003FF Microsoft|001DD8 Microsoft|7C1E52 Microsoft|281878 Microsoft
B827EB Raspberry Pi|DCA632 Raspberry Pi|E45F01 Raspberry Pi|28CDC1 Raspberry Pi
D83ADD Raspberry Pi|2CCF67 Raspberry Pi
0017F2 Apple|001B63 Apple|001EC2 Apple|002332 Apple|0025BC Apple|28CFE9 Apple
3C0754 Apple|40B395 Apple|542696 Apple|60F81D Apple|7CD1C3 Apple|843835 Apple
88E87F Apple|A45E60 Apple|AC87A3 Apple|B8E856 Apple|D0817A Apple|F0DBF8 Apple
F4F15A Apple|F8FFC2 Apple|BC926B Apple|A4B197 Apple|68A86D Apple|DC2B2A Apple
0000F0 Samsung|001599 Samsung|0021D1 Samsung|08D42B Samsung|5C0A5B Samsung
8425DB Samsung|A0821F Samsung|BC72B1 Samsung|CC07AB Samsung|F025B7 Samsung
94350A Samsung|E8508B Samsung|380A94 Samsung
00000C Cisco|000142 Cisco|0007EB Cisco|001795 Cisco|00259C Cisco|58AC78 Cisco
F866F2 Cisco|70DB98 Cisco|B0AA77 Cisco|001A2F Cisco|00E0F7 Cisco
00180A Cisco Meraki|0C8DDB Cisco Meraki|E0553D Cisco Meraki
000B86 Aruba|24DEC6 Aruba|94B40F Aruba|D8C7C8 Aruba
001132 Synology|0011D8 ASUSTek|001A92 ASUSTek|1C872C ASUSTek|2C56DC ASUSTek
50465D ASUSTek|AC220B ASUSTek|F832E4 ASUSTek|049226 ASUSTek
00146C Netgear|001B2F Netgear|204E7F Netgear|A040A0 Netgear|C03F0E Netgear
E0469A Netgear|9C3DCF Netgear
000AEB TP-Link|14CC20 TP-Link|50C7BF TP-Link|647002 TP-Link|98DAC4 TP-Link
C46E1F TP-Link|EC086B TP-Link|F4F26D TP-Link|B0BE76 TP-Link|D807B6 TP-Link
001E58 D-Link|00179A D-Link|1CAFF7 D-Link|28107B D-Link|C0A0BB D-Link
001018 Broadcom|00904C Epigram/Broadcom|000E8F Sercomm
00E04C Realtek|52540A Realtek|00E018 ASUSTek
001B21 Intel|0013E8 Intel|001500 Intel|3C970E Intel|7C7A91 Intel|A4C494 Intel
B4969F Intel|F8B156 Dell|001422 Dell|14FEB5 Dell|B083FE Dell
D4BED9 Dell|F48E38 Dell|180373 Dell|3417EB Dell
001A4B HP|0017A4 HP|001E0B HP|3C4A92 HP|9457A5 HP|A0D3C1 HP|B05ADA HP
EC8EB5 HP|FC15B4 HP|2C4138 HP|9CB654 HP
00215A HP Enterprise|9440C9 HP Enterprise
001EE5 Cisco-Linksys|00259E Huawei|001E10 Huawei|286ED4 Huawei|48DB50 Huawei
5C7D5E Huawei|ACE215 Huawei|E0247F Huawei|F4559C Huawei|00E0FC Huawei
04BD70 Huawei|0C37DC Huawei
286C07 Xiaomi|34CE00 Xiaomi|64B473 Xiaomi|7C1DD9 Xiaomi|F8A45F Xiaomi
50EC50 Xiaomi|ACC1EE Xiaomi
F0B429 Xiaomi|0C1DAF Xiaomi
001FE3 LG Electronics|10F96F LG Electronics|A8922C LG Electronics|C4366C LG Electronics
00248D Sony|0013A9 Sony|F8D0AC Sony|FC0FE6 Sony
18B430 Nest|64168D Nest|F4F5D8 Google|3C5AB4 Google|54600A Google|DA:A1:19 Google
F88FCA Google|A47733 Google|1C53F9 Google
44650D Amazon|68372E Amazon|747548 Amazon|84D6D0 Amazon|FCA667 Amazon
0C47C9 Amazon|A002DC Amazon|F0272D Amazon
5CAAFD Sonos|000E58 Sonos|B8E937 Sonos|949F3E Sonos
00118F Ubiquiti|0418D6 Ubiquiti|24A43C Ubiquiti|687251 Ubiquiti|788A20 Ubiquiti
802AA8 Ubiquiti|DC9FDB Ubiquiti|F09FC2 Ubiquiti|FCECDA Ubiquiti|E063DA Ubiquiti
000FB5 Netgear|C83A35 Tenda|D850E6 ASUSTek
4C5E0C MikroTik|6C3B6B MikroTik|B869F4 MikroTik|CC2DE0 MikroTik|D4CA6D MikroTik
E48D8C MikroTik|2CC81B MikroTik|DC2C6E MikroTik
000C42 MikroTik|00090F Fortinet|0809B7 Fortinet|906CAC Fortinet|E81CBA Fortinet
001B17 Palo Alto|B40C25 Palo Alto
00A0C9 Intel|001CC0 Intel|5CE0C5 Intel
18FE34 Espressif|240AC4 Espressif|2462AB Espressif|30AEA4 Espressif|3C71BF Espressif
5CCF7F Espressif|807D3A Espressif|A020A6 Espressif|BCDDC2 Espressif|ECFABC Espressif
84F3EB Espressif|C44F33 Espressif|ACD074 Espressif
0050C2 IEEE Reg.|001788 Philips Hue|ECB5FA Philips Hue
00408C Axis|ACCC8E Axis|B8A44F Axis
BCAD28 Hikvision|C056E3 Hikvision|4419B6 Hikvision|28576D Hikvision
3CEF8C Dahua|9002A9 Dahua|E0508B Dahua
00804F Brother|001BA9 Brother|008092 Brother
000085 Canon|00BBC1 Canon|2C9EFC Canon|F48139 Canon
00000E Fujitsu|000048 Epson|64EB8C Epson|A4EE57 Epson|381A52 Epson
00059A Cisco|0021A0 Cisco|C8D719 Cisco-Linksys|1CB72C ASUSTek
70B3D5 IEEE Reg.|E8DE27 TP-Link|30B5C2 TP-Link|A42BB0 TP-Link
00D861 Micro-Star|448A5B Micro-Star|D8CB8A Micro-Star
00248C ASUSTek|0026B9 Dell|002264 HP|0050B6 Good Way|3C2AF4 Brother
9C8E99 HP|E4E749 HP|D89EF3 Dell|00E0B8 AMD|0090A9 Western Digital
001D0F TP-Link|74DA38 Edimax|801F02 Edimax|00026F Senao
F09FC2 Ubiquiti|7483C2 Ubiquiti|B4FBE4 Ubiquiti
001E06 Wibrain|00C0CA Alfa|00C0EE Kyocera|0017C8 Kyocera
08EA40 Shenzhen Mercury|C8E7D8 Mercury|D46E0E TP-Link
1C1B0D Gigabyte|50E549 Gigabyte|E0D55E Gigabyte|94DE80 Gigabyte|74D435 Gigabyte
E8FCAF Netgear|BC0543 AVM|2C3AFD AVM|3810D5 AVM|C80E14 AVM|DC396F AVM
446EE5 Huawei|F8E903 D-Link|00E0E6 Lenovo|28D244 Lenovo|54EE75 Lenovo
6C0B84 Universal Global|98FA9B Lenovo|E89A8F Quanta|C8F750 Dell
"""

def _build_oui() -> Dict[str, str]:
    table_: Dict[str, str] = {}
    for chunk in _OUI_RAW.replace("\n", "|").split("|"):
        chunk = chunk.strip()
        if not chunk or " " not in chunk:
            continue
        prefix, vendor = chunk.split(" ", 1)
        prefix = re.sub(r"[^0-9A-Fa-f]", "", prefix).upper()
        if len(prefix) != 6:
            continue  # skip malformed lines safely
        table_.setdefault(prefix, vendor.strip())
    return table_

_OUI: Dict[str, str] = _build_oui()

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{1,2}[:\-]){5}[0-9A-Fa-f]{1,2}$")

def normalize_mac(mac: str) -> Optional[str]:
    """Return MAC as AA:BB:CC:DD:EE:FF, or None if invalid."""
    if not mac:
        return None
    m = mac.strip()
    if re.fullmatch(r"[0-9A-Fa-f]{12}", m):
        parts = [m[i:i+2] for i in range(0, 12, 2)]
    elif re.fullmatch(r"[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}", m):
        raw = m.replace(".", "")
        parts = [raw[i:i+2] for i in range(0, 12, 2)]
    elif _MAC_RE.match(m):
        parts = [p.zfill(2) for p in re.split(r"[:\-]", m)]
    else:
        return None
    out = ":".join(p.upper() for p in parts)
    if out == "00:00:00:00:00:00":
        return None
    return out

def mac_is_local_admin(mac: str) -> bool:
    """Locally-administered bit (randomised/private MACs)."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except Exception:
        return False

def mac_is_multicast(mac: str) -> bool:
    try:
        return bool(int(mac.split(":")[0], 16) & 0x01)
    except Exception:
        return False

def mac_vendor(mac: Optional[str]) -> str:
    if not mac:
        return "—"
    n = normalize_mac(mac)
    if not n:
        return "invalid"
    if mac_is_multicast(n):
        return "multicast"
    prefix = n.replace(":", "")[:6]
    v = _OUI.get(prefix)
    if v:
        return v
    if mac_is_local_admin(n):
        return "randomised (private MAC)"
    return "unknown"
