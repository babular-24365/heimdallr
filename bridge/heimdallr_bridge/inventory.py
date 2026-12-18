"""Read local, administrator-supplied inventory for explicitly mapped radios."""

import ipaddress
import json
import logging
import re
import stat
import time
from bisect import bisect_right
from pathlib import Path

from .ragnar_devices import is_group, is_placeholder, norm_mac

ROOT = Path("/var/lib/heimdallr/inventory")
MAX_BYTES = 1024 * 1024
log = logging.getLogger(__name__)
DEFAULT_SETTINGS = {
    "enabled": True, "config": True, "ragnar_label": True, "ragnar_hostname": True,
    "dhcp": True, "router": True, "discovery": True,
    "snapshot_max_age_s": 86400, "refresh_s": 60,
}


def inventory_settings(raw):
    """Partial settings inherit defaults. Reject typos and truthy strings."""
    if not isinstance(raw, dict) or raw.keys() - DEFAULT_SETTINGS.keys():
        raise ValueError("Invalid inventory_settings keys")
    result = {**DEFAULT_SETTINGS, **raw}
    for key, default in DEFAULT_SETTINGS.items():
        if type(result[key]) is not type(default):
            raise ValueError("Invalid inventory_settings." + key)
    if not 10 <= result["refresh_s"] <= 3600:
        raise ValueError("Inventory refresh_s must be 10 to 3600 seconds")
    if not 60 <= result["snapshot_max_age_s"] <= 2592000:
        raise ValueError("Inventory snapshot_max_age_s must be 60 to 2592000 seconds")
    return result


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
        return None


def _leases(text, now, settings, warnings):
    """dnsmasq IPv4 leases. Drop ambiguous names and retain no IP or client ID."""
    entries = {}
    valid = False
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or not re.fullmatch("[0-9]{1,12}", fields[0]):
            continue
        expires = int(fields[0])
        try:
            ipaddress.IPv4Address(fields[2])
        except ValueError:
            continue
        valid = True
        mac, name = _client(fields[1]), _hostname(fields[3])
        if mac and name:
            if expires and expires <= now:
                warnings["expired_records"] += 1
                continue
            if mac in entries and (not entries[mac] or entries[mac][0].lower() != name.lower()):
                entries[mac] = None
            else:
                entries[mac] = (name, "dhcp", None, expires or None)
    if text.strip() and not valid:
        warnings["invalid_files"] += 1
    return entries


def _snapshot(text, now, settings, warnings):
    rows = json.loads(text)
    if not isinstance(rows, dict):
        raise ValueError
    entries = {}
    for key, row in rows.items():
        mac = _client(key)
        if not mac or not isinstance(row, dict):
            continue
        name, source = _hostname(row.get("hostname")), row.get("source")
        seen = row.get("last_seen")
        if (name and source in ("router", "discovery") and settings[source]
                and type(seen) is int and 0 < seen <= now):
            expires = seen + settings["snapshot_max_age_s"]
            if expires <= now:
                warnings["expired_records"] += 1
            else:
                entries[mac] = (name, source, seen, expires)
    return entries


class LocalInventory:
    def __init__(self, mapping, root=None, clock=time.monotonic, *, managed=None, settings=DEFAULT_SETTINGS):
        self.root = ROOT if root is None else root
        self.clock = clock
        self.settings = inventory_settings(settings)
        self.invalid = 0
        self.next_refresh = None
        self.last_refresh = None
        self.cleared = False
        self.scopes = {}
        self.cache = {}
        self.managed = set()
        if isinstance(managed, list):
            for radio in managed:
                ap = _client(radio)
                if ap:
                    self.managed.add(ap)
                else:
                    self.invalid += 1
        elif managed is not None:
            self.invalid += 1
        if isinstance(mapping, dict):
            for radio, scope in mapping.items():
                ap = _client(radio)
                if ap and isinstance(scope, str) and re.fullmatch("[a-zA-Z0-9_-]{1,48}", scope):
                    self.scopes[ap] = scope
                else:
                    self.invalid += 1
        elif mapping is not None:
            self.invalid += 1

    def classification(self, radio, own):
        """Inventory permission only. Never modify the detector's trust list."""
        ap = _client(radio)
        if not ap or ap in own.distrusted:
            return "unmanaged"
        if own.is_trusted(ap):
            return "trusted"
        return "managed" if ap in self.managed else "unmanaged"

    def _tables(self, scope, now):
        tick = self.clock()
        if scope not in self.cache or tick - self.cache[scope][0] >= self.settings["refresh_s"]:
            tables = []
            warnings = {"expired_records": 0, "invalid_files": 0, "missing_scopes": 0}
            sources = []
            if self.settings["dhcp"]:
                sources.append((".leases", _leases))
            if self.settings["router"] or self.settings["discovery"]:
                sources.append((".json", _snapshot))
            missing = 0
            for suffix, parse in sources:
                try:
                    text = _read(self.root / (scope + suffix))
                    if text is None:
                        missing += 1
                        continue
                    tables.append(parse(text, now, self.settings, warnings))
                except (OSError, ValueError, RecursionError):
                    log.warning("Ignoring unreadable or invalid local inventory %s file", suffix)
                    warnings["invalid_files"] += 1
            if sources and missing == len(sources):
                warnings["missing_scopes"] = 1
            expirations = sorted(row[3] for table in tables for row in table.values() if row and row[3])
            self.cache[scope] = (tick, tables, warnings, expirations)
        return self.cache[scope][1]

    def due(self):
        return self.next_refresh is None or self.clock() >= self.next_refresh

    def refresh(self, own, now, clear=False):
        """Check each authorized scope once, including scopes with no clients."""
        self.cache.clear()
        self.cleared = clear
        self.next_refresh = self.clock() + self.settings["refresh_s"]
        if clear or not self.settings["enabled"]:
            return
        for scope in {s for ap, s in self.scopes.items() if self.classification(ap, own) != "unmanaged"}:
            self._tables(scope, now)
        self.last_refresh = now

    def health(self, own, radios, clients, now):
        """Only aggregate counts go to status.json."""
        counts = dict(trusted=0, managed=0, unmanaged=0)
        for ap in radios:
            counts[self.classification(ap, own)] += 1
        eligible = identified = 0
        for client in clients.values():
            if client.get("inventory_class") in ("trusted", "managed"):
                eligible += 1
                if (client.get("identity") or {}).get("display_name"):
                    identified += 1
        warnings = {"invalid_mappings": self.invalid,
                    "unmapped_managed": sum(self.classification(ap, own) == "managed"
                                            for ap in self.managed - self.scopes.keys()),
                    "expired_records": 0, "invalid_files": 0, "missing_scopes": 0}
        for _, _, issues, expirations in self.cache.values():
            for key, count in issues.items():
                warnings[key] += count
            warnings["expired_records"] += bisect_right(expirations, now)
        return {"schema": 1, "settings": dict(self.settings), "radios": counts,
                "eligible": eligible, "identified": identified, "mac_only": eligible - identified,
                "coverage_pct": round(100 * identified / eligible, 1) if eligible else None,
                "last_refresh": self.last_refresh, "cleared": self.cleared, "warnings": warnings}

    def enrich(self, radio, value, identity, now):
        """Caller has checked inventory permission. Use only exact MAC matches."""
        if not self.settings["enabled"]:
            return None
        scope = self.scopes.get(norm_mac(radio))
        mac = _client(value)
        if self.cleared or not scope or not mac:
            return identity
        for table in self._tables(scope, now):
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
