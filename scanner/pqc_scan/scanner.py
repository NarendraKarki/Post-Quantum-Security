"""Runs the right scan for each target and attaches the assessment."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .catalog import Finding
from .certs import CertInfo, assess_certificate, describe_certificate, load_certificates
from .scoring import Assessment, assess
from .ssh import SshScan, scan_ssh
from .targets import Target
from .tls import TlsScan, scan_tls


@dataclass
class Result:
    target: Target
    ok: bool
    error: str = ""
    protocol_detail: str = ""        # e.g. "TLS 1.3" / "SSH-2.0-OpenSSH_9.9"
    key_exchange: str = ""
    authentication: str = ""
    symmetric: str = ""
    certificate: Optional[CertInfo] = None
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    assessment: Assessment = field(default_factory=Assessment)
    raw: Optional[object] = None
    scanned_at: str = ""


def scan_target(t: Target, timeout: float = 6.0, legacy_checks: bool = True,
                run_probe: bool = True, verify: bool = True) -> list[Result]:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if t.protocol == "cert":
        out = []
        try:
            certs = load_certificates(t.host)
        except OSError as exc:
            r = Result(target=t, ok=False, error=str(exc), scanned_at=now)
            r.assessment = assess([], t, False)
            return [r]
        if not certs:
            r = Result(target=t, ok=False, error="no certificates found", scanned_at=now)
            r.assessment = assess([], t, False)
            return [r]
        for name, cert in certs:
            info = describe_certificate(cert)
            findings = assess_certificate(info)
            ct = Target(host=name, port=0, protocol="cert", asset_id=t.asset_id, asset_class=t.asset_class,
                        label=t.label or info.subject, business_function=t.business_function,
                        location=t.location, owner=t.owner, vendor=t.vendor,
                        data_lifetime_years=t.data_lifetime_years, internet_facing=t.internet_facing,
                        vendor_controlled=t.vendor_controlled, notes=t.notes)
            r = Result(target=ct, ok=True, protocol_detail="X.509 certificate", certificate=info,
                       authentication=findings[0].algorithm, findings=findings, scanned_at=now)
            r.assessment = assess(findings, ct, True)
            out.append(r)
        return out

    if t.protocol == "ssh":
        s: SshScan = scan_ssh(t.host, t.port, timeout=timeout)
        r = Result(target=t, ok=s.ok, error=s.error, protocol_detail=s.banner, raw=s,
                   findings=s.findings, notes=s.notes, scanned_at=now)
        if s.ok:
            classical = [k for k in s.kex_algorithms if not k.startswith(("ext-", "kex-strict"))]
            r.key_exchange = ", ".join(s.pq_kex_offered) if s.pq_kex_offered else ", ".join(classical[:3])
            r.authentication = ", ".join(dict.fromkeys(
                h.replace("-cert-v01@openssh.com", "") for h in s.host_key_algorithms))
            r.symmetric = ", ".join(c for c in s.ciphers if "gcm" in c or "chacha" in c) or ", ".join(s.ciphers)
        r.assessment = assess(s.findings, t, s.ok)
        return [r]

    x: TlsScan = scan_tls(t.host, t.port, timeout=timeout, sni=t.sni, legacy_checks=legacy_checks,
                          run_probe=run_probe, verify=verify)
    r = Result(target=t, ok=x.ok, error=x.error, protocol_detail=x.protocol, raw=x,
               key_exchange=x.key_exchange, authentication=x.authentication,
               certificate=x.certificate, findings=x.findings, notes=x.notes, scanned_at=now)
    if x.cipher_suite:
        from .catalog import parse_symmetric
        r.symmetric = parse_symmetric(x.cipher_suite.upper()) + f" ({x.cipher_suite})"
    r.assessment = assess(x.findings, t, x.ok)
    return [r]


def _safe_scan(t: Target, timeout, legacy_checks, run_probe, verify) -> list[Result]:
    """One target must never take the whole scan down: an unexpected error becomes a failed result."""
    try:
        return scan_target(t, timeout, legacy_checks, run_probe, verify)
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        r = Result(target=t, ok=False, error=f"internal error: {exc.__class__.__name__}: {exc}",
                   scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        r.assessment = assess([], t, False)
        return [r]


def scan_all(targets: list[Target], timeout: float = 6.0, legacy_checks: bool = True,
             run_probe: bool = True, workers: int = 8, progress=None, verify: bool = True) -> list[Result]:
    results: list[Result] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(_safe_scan, t, timeout, legacy_checks, run_probe, verify) for t in targets]
        for fut in futures:
            rs = fut.result()
            results.extend(rs)
            if progress:
                for r in rs:
                    progress(r)
    return results
