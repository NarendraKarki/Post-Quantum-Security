"""Assessment summary and risk score for one target.

The score mirrors the inventory template in the Post-Quantum-Security
checklist (github.com/NarendraKarki/Post-Quantum-Security):

    risk score = vulnerability points x data-lifetime band
                 + 1 if internet-facing + 1 if vendor-controlled or hard to update

    vulnerability points: Yes 3, Partly 2, No 0
    lifetime band: 10 years or more 3, 5 to 9 years 2, under 5 years 1
    priority: High 7 or more, Medium 4 to 6, Low 1 to 3

"Yes" means the key exchange is quantum-vulnerable (recorded traffic can be
opened later). "Partly" means the key exchange is already post-quantum but
authentication (certificates, host keys) still is not, or the key exchange
could not be determined. "No" is reserved for the day both are post-quantum.

When the target list does not give lifetime, internet exposure or vendor
control, the score uses the band for "unknown" (2) and adds nothing for the
two modifiers; the Notes column says so. This method is a starting
assumption of the template, not a regulator's rule.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .catalog import Finding
from .targets import Target


@dataclass
class Assessment:
    hndl_exposure: str = "UNKNOWN"      # YES | NO | UNKNOWN
    hndl_detail: str = ""
    signature_exposure: str = "UNKNOWN"  # YES | NO | UNKNOWN
    signature_detail: str = ""
    hygiene_issues: list[str] = field(default_factory=list)
    quantum_vulnerable: str = "Unknown"  # Yes | Partly | No | Unknown  (inventory column)
    vulnerability_points: int = 2
    lifetime_band: int = 2
    risk_score: int = 0
    priority: str = ""
    migration_path: str = ""
    headline: str = ""
    score_notes: list[str] = field(default_factory=list)


def assess(findings: list[Finding], target: Target, scan_ok: bool) -> Assessment:
    a = Assessment()
    if not scan_ok:
        a.headline = "scan failed"
        a.quantum_vulnerable = "Unknown"
        a.vulnerability_points = 2
    else:
        kex = [f for f in findings if f.component == "key_exchange"]
        auth = [f for f in findings if f.component in ("authentication", "signature")]
        hygiene = [f for f in findings if f.classical_status in ("weak", "disallowed")]

        # Harvest-now-decrypt-later: decided by the key exchange actually negotiated.
        primary_kex = kex[0] if kex else None
        if target.protocol == "cert":
            a.hndl_exposure = "N/A"
            a.hndl_detail = "certificate only: no key exchange to assess"
        elif primary_kex is None or primary_kex.hndl is None:
            a.hndl_exposure = "UNKNOWN"
            a.hndl_detail = "key exchange not determined"
        elif primary_kex.hndl:
            a.hndl_exposure = "YES"
            a.hndl_detail = primary_kex.algorithm
        else:
            a.hndl_exposure = "NO"
            a.hndl_detail = primary_kex.algorithm
        # Any accepted classical fallback (static RSA, classical SSH kex) keeps exposure at YES.
        if a.hndl_exposure == "NO" and any(f.hndl for f in kex[1:]):
            a.hndl_exposure = "YES"
            a.hndl_detail += "; classical fallback still accepted"

        vuln_auth = [f for f in auth if f.quantum_vulnerable]
        if not auth:
            a.signature_exposure = "UNKNOWN"
        elif vuln_auth:
            a.signature_exposure = "YES"
            a.signature_detail = ", ".join(dict.fromkeys(f.algorithm for f in vuln_auth))
        else:
            a.signature_exposure = "NO"
            a.signature_detail = ", ".join(dict.fromkeys(f.algorithm for f in auth))

        a.hygiene_issues = [f"{f.algorithm}: {f.note}".strip() for f in hygiene]

        if a.hndl_exposure == "YES":
            a.quantum_vulnerable, a.vulnerability_points = "Yes", 3
        elif a.hndl_exposure == "N/A":
            a.quantum_vulnerable = "Partly" if a.signature_exposure == "YES" else "No"
            a.vulnerability_points = 2 if a.signature_exposure == "YES" else 0
        elif a.hndl_exposure == "NO" and a.signature_exposure == "NO":
            a.quantum_vulnerable, a.vulnerability_points = "No", 0
        elif a.hndl_exposure == "NO":
            a.quantum_vulnerable, a.vulnerability_points = "Partly", 2
        else:
            a.quantum_vulnerable, a.vulnerability_points = "Unknown", 2

        a.migration_path = _migration_path(target, a, findings)
        a.headline = _headline(a)

    # Lifetime band
    lt = target.data_lifetime_years
    if lt is None:
        a.lifetime_band = 2
        a.score_notes.append("data lifetime not given; band 2 assumed")
    elif lt >= 10:
        a.lifetime_band = 3
    elif lt >= 5:
        a.lifetime_band = 2
    else:
        a.lifetime_band = 1
    score = a.vulnerability_points * a.lifetime_band
    if target.internet_facing:
        score += 1
    elif target.internet_facing is None:
        a.score_notes.append("internet-facing not given")
    if target.vendor_controlled:
        score += 1
    elif target.vendor_controlled is None:
        a.score_notes.append("vendor-controlled not given")
    a.risk_score = score
    a.priority = "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score >= 1 else "None"
    return a


def _headline(a: Assessment) -> str:
    if a.hndl_exposure == "N/A":
        return ("classical certificate: re-issue with a post-quantum signature when available"
                if a.signature_exposure == "YES" else "post-quantum certificate")
    if a.hndl_exposure == "YES":
        return "classical key exchange: recorded traffic exposed"
    if a.hndl_exposure == "NO" and a.signature_exposure == "YES":
        return "PQ key exchange in place; signatures still classical"
    if a.hndl_exposure == "NO" and a.signature_exposure == "NO":
        return "post-quantum key exchange and signatures"
    return "key exchange not determined"


def _migration_path(target: Target, a: Assessment, findings: list[Finding]) -> str:
    steps = []
    if target.protocol == "ssh":
        if a.hndl_exposure == "YES":
            steps.append("Enable mlkem768x25519-sha256 (OpenSSH 9.9+) and put it first; remove classical-only fallbacks once all clients support it")
        steps.append("Track OpenSSH for post-quantum host keys; keep RSA keys at 3072+ or use Ed25519 meanwhile")
    elif target.protocol == "cert":
        steps.append("Plan re-issuance with ML-DSA or SLH-DSA when the issuing CA and relying parties support it; shorten validity meanwhile")
    else:
        if a.hndl_exposure == "YES":
            steps.append("Enable TLS 1.3 with hybrid X25519MLKEM768 at the edge (load balancer, CDN, or server TLS stack: OpenSSL 3.5+, BoringSSL, Go 1.24+)")
        if a.signature_exposure == "YES":
            steps.append("Certificates stay classical until CAs issue ML-DSA; keep them in the inventory for the 2030/2035 schedule")
    if a.hygiene_issues:
        names = list(dict.fromkeys(h.split(":")[0] for h in a.hygiene_issues))
        steps.append("Fix now regardless of quantum: " + ", ".join(names))
    return "; ".join(steps)
