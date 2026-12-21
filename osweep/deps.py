

#!/usr/bin/env python3
# ============================================================
#              OSweep — Network Host Discovery & Live Sweep
#      Sweep | Probe | ARP | rDNS | NetBIOS | mDNS | Vendor
#         Service Hint | Topology | Watch | Inventory Export
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   OSweep is a host *discovery / inventory / watch* toolkit.
#   It is NOT a port scanner (use OPortX for that) and it does
#   not claim to replace nmap. It answers: "which hosts are
#   alive, what are they called, who made them, and what has
#   changed since the last sweep?"
#
#   Ethics: scan ONLY networks you own or are explicitly
#   authorised to assess.
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Target parser: CIDR, dash ranges, octet ranges,
#          hostnames, host-list files, exclusions, caps
#   [NEW]  Multi-probe engine: TCP connect, ICMP (raw or
#          system ping fallback), ARP cache, ip neigh, arping
#   [NEW]  Live-host scoring that fuses all probe signals
#   [NEW]  Name resolution: reverse DNS, NetBIOS NBSTAT,
#          mDNS reverse PTR query (all degrade gracefully)
#   [NEW]  Embedded compact OUI vendor table
#   [NEW]  Light service hint (small port set, not a scan)
#   [NEW]  Topology summary: per-subnet density, chatty vs
#          silent hosts, vendor mix
#   [NEW]  Watch mode with new/gone/changed host deltas
#   [NEW]  Export: TXT / CSV / JSON / Markdown inventory
#   [NEW]  Settings persisted to ~/OSweep/config.json
# ============================================================

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import random
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter, OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
