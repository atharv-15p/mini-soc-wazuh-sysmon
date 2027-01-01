"""Local exact-match intelligence. Only the fixed feed request uses the network."""
from functools import lru_cache
from http.client import HTTPSConnection, HTTPException
from ipaddress import ip_address
from pathlib import Path
import re
import subprocess
from tempfile import NamedTemporaryFile
import time

FEED = "/stamparm/ipsum/master/levels/3.txt"
DAY = 86400
# Windows filesystem timestamps may lead the process clock just after a write.
CLOCK_TOLERANCE = 1.0
LIMIT = 8_000_000
LAB = "intel.minisoc.test"


def normalize(value):
    if not isinstance(value, str):
        return None
    value = value.strip().lower().removesuffix(".")
    try:
        return str(ip_address(value))
    except ValueError:
        pass
    if re.fullmatch("[a-f0-9]{64}", value):
        return value
    labels = value.split(".")
    if (len(value) <= 253 and len(labels) > 1 and not labels[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels)):
        return value


def public_ip(value):
    try:
        addr = ip_address(value)
        if "%" not in value and addr.is_global and not addr.is_multicast and not addr.is_reserved:
            return str(addr)
    except ValueError:
        pass


def parse_feed(raw):
    if len(raw) > LIMIT:
        raise ValueError("Oversized feed")
    values = set()
    for line in raw.decode("ascii").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ip_address(line)
        if public_ip(line):
            values.add(line)
    if len(values) < 100:
        raise ValueError("Incomplete feed")
    return frozenset(values)


def download():
    client = HTTPSConnection("raw.githubusercontent.com", timeout=12)
    try:
        client.request("GET", FEED, headers={"User-Agent": "Mini-SOC/1.7"})
        response = client.getresponse()
        if response.status != 200:
            raise OSError(f"Feed returned HTTP {response.status}")
        raw = response.read(LIMIT + 1)
        if response.getheader("Content-Length") and int(response.getheader("Content-Length")) != len(raw):
            raise ValueError("Incomplete feed")
        return raw
    finally:
        client.close()


def refresh(folder):
    raw = download()
    count = len(parse_feed(raw))
    with NamedTemporaryFile(dir=folder, delete=False) as tmp:
        tmp.write(raw)
    try:
        Path(tmp.name).replace(folder / "ipsum.txt")
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    return count


@lru_cache(maxsize=1)
def cached(path, version):
    return parse_feed(path.read_bytes())


def snapshot(folder):
    local = set()
    path = folder / "watchlist.txt"
    status = "local watchlist"
    if path.exists():
        try:
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                item = normalize(line)
                if not item:
                    raise ValueError("Invalid indicator")
                local.add(item)
        except (OSError, ValueError):
            local.clear()
            status = "invalid watchlist"
    info = f"{status} ({len(local)})"
    feed = folder / "ipsum.txt"
    addresses = frozenset()
    state = "off"
    if feed.exists():
        try:
            stat = feed.stat()
            age = time.time() - stat.st_mtime
            if -CLOCK_TOLERANCE <= age < 2 * DAY:
                addresses = cached(feed, stat.st_mtime_ns)
                state = f"{len(addresses):,} IPs / {int(age / 3600)}h old"
            else:
                state = "expired"
        except (OSError, ValueError):
            state = "invalid"
    return local, addresses, f"{info} | IPsum {state}"


def match(value, intel):
    item = normalize(value)
    if item == LAB:
        return ("Lab exercise", item)
    if item in intel[0]:
        return ("Local watchlist", item)
    if item in intel[1]:
        return ("IPsum level 3", item)


def wazuh_hits(alert, intel):
    data = alert.get("data")
    data = data if isinstance(data, dict) else {}
    win = data.get("win")
    fields = win.get("eventdata") if isinstance(win, dict) else {}
    fields = fields if isinstance(fields, dict) else {}
    dns = data.get("dns")
    http = data.get("http")
    candidates = [fields.get("queryName"), fields.get("destinationIp"),
                  data.get("dest_ip"), data.get("src_ip"), fields.get("sha256")]
    if isinstance(dns, dict):
        candidates.append(dns.get("rrname"))
    if isinstance(http, dict):
        candidates.append(http.get("hostname"))
    for part in str(fields.get("hashes", "")).split(","):
        key, _, value = part.partition("=")
        if key.strip().upper() == "SHA256":
            candidates.append(value)
    return sorted({hit for value in candidates if (hit := match(value, intel))})


def peers():
    script = """$ErrorActionPreference='Stop'
[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections() |
Where-Object State -eq Established | ForEach-Object { $_.RemoteEndPoint.Address.ToString() }"""
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True, timeout=10, check=True,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return {ip for line in result.stdout.decode("ascii").splitlines() if (ip := public_ip(line))}


_next_attempt = 0


def maintain(folder):
    global _next_attempt
    if not (folder / "daily.enabled").exists() or time.time() < _next_attempt:
        return ""
    try:
        feed = folder / "ipsum.txt"
        if feed.exists() and -CLOCK_TOLERANCE <= time.time() - feed.stat().st_mtime < DAY:
            return ""
        _next_attempt = time.time() + 3600
        refresh(folder)
    except (HTTPException, OSError, ValueError):
        return " / refresh failed"
    return ""
