"""Target list parsing.

Targets come from the command line ("host", "host:port", "ssh://host",
"tls://host:8443", "cert:/path/to/file.pem") or from a file:

- a .txt file with one target per line (same syntax, # comments allowed)
- a .csv file with a header row. Recognised columns (case-insensitive):
    target, port, protocol, asset_id, asset_class, label, business_function,
    location, owner, vendor, data_lifetime_years, internet_facing,
    vendor_controlled, notes
  Only "target" is required. The other columns are carried into the report
  and into the inventory CSV export, and feed the risk score.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from typing import Optional


@dataclass
class Target:
    host: str
    port: int
    protocol: str                   # tls | ssh | cert
    asset_id: str = ""
    asset_class: str = ""
    label: str = ""
    business_function: str = ""
    location: str = ""
    owner: str = ""
    vendor: str = ""
    data_lifetime_years: Optional[float] = None
    internet_facing: Optional[bool] = None
    vendor_controlled: Optional[bool] = None
    notes: str = ""
    sni: Optional[str] = None

    @property
    def display(self) -> str:
        if self.protocol == "cert":
            return self.host
        return f"{self.host}:{self.port}"


def _yes_no(v: str) -> Optional[bool]:
    s = (v or "").strip().lower()
    if s in ("y", "yes", "true", "1"):
        return True
    if s in ("n", "no", "false", "0"):
        return False
    return None


def parse_target_spec(spec: str, default_protocol: Optional[str] = None) -> Target:
    s = spec.strip()
    protocol = default_protocol
    if s.startswith("cert:"):
        return Target(host=s[5:], port=0, protocol="cert")
    for scheme in ("tls", "https", "ssh"):
        if s.lower().startswith(scheme + "://"):
            protocol = "ssh" if scheme == "ssh" else "tls"
            s = s[len(scheme) + 3:]
            break
    s = s.rstrip("/")
    host, port = s, None
    if s.startswith("["):                     # [ipv6]:port
        end = s.find("]")
        host = s[1:end]
        rest = s[end + 1:]
        if rest.startswith(":"):
            port = int(rest[1:])
    elif s.count(":") == 1:
        host, p = s.split(":")
        port = int(p)
    if port is None:
        port = 22 if protocol == "ssh" else 443
    if protocol is None:
        protocol = "ssh" if port == 22 else "tls"
    return Target(host=host, port=port, protocol=protocol)


def load_targets_file(path: str, default_protocol: Optional[str] = None) -> list[Target]:
    targets: list[Target] = []
    if path.lower().endswith(".csv"):
        with open(path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                row = {(k or "").strip().lower().replace(" ", "_"): (v or "").strip() for k, v in row.items()}
                spec = row.get("target") or row.get("host") or ""
                if not spec or spec.startswith("#"):
                    continue
                proto = (row.get("protocol") or default_protocol or "").lower() or None
                if proto == "https":
                    proto = "tls"
                t = parse_target_spec(spec, proto)
                if row.get("port"):
                    t.port = int(row["port"])
                if proto:
                    t.protocol = proto
                t.asset_id = row.get("asset_id", "")
                t.asset_class = row.get("asset_class", "")
                t.label = row.get("label") or row.get("asset_or_system") or row.get("name", "")
                t.business_function = row.get("business_function", "")
                t.location = row.get("location") or row.get("location_or_environment", "")
                t.owner = row.get("owner", "")
                t.vendor = row.get("vendor", "")
                lt = row.get("data_lifetime_years") or row.get("data_confidentiality_lifetime_(years)", "")
                try:
                    t.data_lifetime_years = float(lt) if lt else None
                except ValueError:
                    t.data_lifetime_years = None
                t.internet_facing = _yes_no(row.get("internet_facing") or row.get("internet-facing?", ""))
                t.vendor_controlled = _yes_no(row.get("vendor_controlled")
                                              or row.get("vendor-controlled_or_hard_to_update?", ""))
                t.notes = row.get("notes", "")
                t.sni = row.get("sni") or None
                targets.append(t)
        return targets
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            targets.append(parse_target_spec(line, default_protocol))
    return targets
