"""Read local, administrator-supplied inventory for explicitly mapped radios."""

import ipaddress
import json
import logging
import re
import stat
import time
from pathlib import Path

from .ragnar_devices import is_group, is_placeholder, norm_mac

ROOT = Path("/var/lib/heimdallr/inventory")
MAX_BYTES = 1024 * 1024
log = logging.getLogger(__name__)


def _client(value):
    mac = norm_mac(value)
    return mac if mac and not is_group(mac) and not is_placeholder(mac) else None


def _hostname(value):
    if not isinstance(value, str) or len(value) > 253 or value.lower() in ("unknown", "none", "localhost"):
        return None
    name = value[:-1] if value.endswith(".") else value
    if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
               for part in name.split(".")):
        return None
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    return None


def _read(path):
    """Bound input size and ignore missing optional files."""
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise ValueError
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError
        return data.decode("utf-8")
    except FileNotFoundError:
        return ""


def _leases(text, now):
    """dnsmasq IPv4 leases. Drop ambiguous names and retain no IP or client ID."""
    entries = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or not re.fullmatch("[0-9]{1,12}", fields[0]):
            continue
        expires = int(fields[0])
        if expires and expires <= now:
            continue
        try:
            ipaddress.IPv4Address(fields[2])
        except ValueError:
            continue
        mac, name = _client(fields[1]), _hostname(fields[3])
        if mac and name:
            if mac in entries and (not entries[mac] or entries[mac][0].lower() != name.lower()):
                entries[mac] = None
            else:
                entries[mac] = (name, "dhcp", None, expires or None)
    return entries


def _snapshot(text, now):
    rows = json.loads(text or "{}")
    if not isinstance(rows, dict):
        raise ValueError
    entries = {}
    for key, row in rows.items():
        mac = _client(key)
        if not mac or not isinstance(row, dict):
            continue
        name, source = _hostname(row.get("hostname")), row.get("source")
        seen = row.get("last_seen")
        if (name and source in ("router", "discovery") and type(seen) is int
                and now - 86400 < seen <= now):
            entries[mac] = (name, source, seen, seen + 86400)
    return entries


class LocalInventory:
    def __init__(self, mapping, root=None, clock=time.monotonic, *, managed=None):
        self.root = ROOT if root is None else root
        self.clock = clock
        self.scopes = {}
        self.cache = {}
        self.managed = set()
        if isinstance(managed, list):
            for radio in managed:
                ap = _client(radio)
                if ap:
                    self.managed.add(ap)
        if isinstance(mapping, dict):
            for radio, scope in mapping.items():
                ap = _client(radio)
                if ap and isinstance(scope, str) and re.fullmatch("[a-zA-Z0-9_-]{1,48}", scope):
                    self.scopes[ap] = scope

    def classification(self, radio, own):
        """Inventory permission only. Never modify the detector's trust list."""
        ap = _client(radio)
        if not ap or ap in own.distrusted:
            return "unmanaged"
        if own.is_trusted(ap):
            return "trusted"
        return "managed" if ap in self.managed else "unmanaged"

    def enrich(self, radio, value, identity, now):
        """Caller has checked inventory permission. Use only exact MAC matches."""
        scope = self.scopes.get(norm_mac(radio))
        mac = _client(value)
        if not scope or not mac:
            return identity
        tick = self.clock()
        if scope not in self.cache or tick - self.cache[scope][0] >= 60:
            tables = []
            for suffix, parse in ((".leases", _leases), (".json", _snapshot)):
                try:
                    tables.append(parse(_read(self.root / (scope + suffix)), now))
                except (OSError, ValueError, RecursionError):
                    log.warning("Ignoring unreadable or invalid local inventory %s file", suffix)
                    tables.append({})
            self.cache[scope] = (tick, tables)
        for table in self.cache[scope][1]:
            row = table.get(mac)
            if not row:
                continue
            name, source, seen, expires = row
            if expires and expires <= now:
                continue
            result = dict(identity or {"schema": 1, "user_defined": False,
                                       "vendor": None, "inventory_last_seen": None})
            if source == "discovery" and result.get("hostname"):
                return identity
            if not result["user_defined"]:
                result.update(display_name=name, source=source)
            result.update(hostname=name, hostname_source=source, hostname_last_seen=seen,
                          hostname_expires_at=expires)
            return result
        return identity
