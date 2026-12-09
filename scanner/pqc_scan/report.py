"""Report writers: terminal table, JSON, CSV (inventory template columns), Markdown."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .catalog import NIST_REF
from .scanner import Result

INVENTORY_COLUMNS = [
    "Asset ID", "Asset class", "Asset or system", "Business function", "Location or environment",
    "Owner", "Vendor", "Protocol or use", "Key exchange or encryption algorithm today",
    "Signature or authentication algorithm today", "Symmetric cipher and key size",
    "Data confidentiality lifetime (years)", "Internet-facing?", "Vendor-controlled or hard to update?",
    "Quantum-vulnerable?", "Migration path", "Target date", "Risk score", "Priority", "Notes",
]

DISCLAIMER = ("Educational tool, not legal advice and not a compliance determination. "
              "Findings describe what the endpoint presented at scan time; verify before acting.")


def _yn(v):
    return "" if v is None else ("Yes" if v else "No")


def _fmt(v):
    return "" if v is None else str(v)


# --------------------------------------------------------------------------
# Terminal
# --------------------------------------------------------------------------

def _use_colour(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


def _c(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def render_table(results: list[Result], stream, verbose: bool = False) -> None:
    col = _use_colour(stream)
    w = stream.write
    w(f"pqc-scan {__version__}  -  {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n")
    w(f"Schedule reference: {NIST_REF}: quantum-vulnerable public-key algorithms deprecated after 2030, "
      f"disallowed after 2035.\n\n")
    for r in results:
        a = r.assessment
        name = r.target.display + (f"  [{r.target.label}]" if r.target.label else "")
        if not r.ok:
            w(_c(f"{name}\n  scan failed: {r.error}\n\n", "90", col))
            continue
        hndl_colour = {"YES": "31", "NO": "32", "N/A": "90"}.get(a.hndl_exposure, "33")
        w(_c(name, "1", col) + "\n")
        w(f"  {r.protocol_detail}")
        if r.key_exchange:
            w(f"  |  key exchange: {r.key_exchange}")
        if r.authentication:
            w(f"  |  authentication: {r.authentication}")
        if r.symmetric:
            w(f"  |  symmetric: {r.symmetric}")
        w("\n")
        w("  harvest-now-decrypt-later exposure: " + _c(a.hndl_exposure, hndl_colour, col)
          + (f"  ({a.hndl_detail})" if a.hndl_detail else "") + "\n")
        sig_colour = {"YES": "33", "NO": "32"}.get(a.signature_exposure, "90")
        w("  signature / authentication exposure: " + _c(a.signature_exposure, sig_colour, col)
          + (f"  ({a.signature_detail}; deprecated after 2030, disallowed after 2035)"
             if a.signature_exposure == "YES" else "") + "\n")
        if a.hygiene_issues:
            w("  fix regardless of quantum:\n")
            for h in a.hygiene_issues:
                w(_c(f"    - {h}\n", "33", col))
        pr_colour = {"High": "31", "Medium": "33", "Low": "32"}.get(a.priority, "90")
        w(f"  risk score: {a.risk_score}  priority: " + _c(a.priority, pr_colour, col)
          + (f"  ({'; '.join(a.score_notes)})" if a.score_notes else "") + "\n")
        if a.migration_path:
            w(f"  migration path: {a.migration_path}\n")
        if r.certificate:
            c = r.certificate
            trust = ""
            if getattr(r.raw, "chain_trusted", None) is True:
                trust = "  chain: trusted"
            elif getattr(r.raw, "chain_trusted", None) is False:
                trust = "  chain: NOT TRUSTED"
            w(f"  certificate: {c.subject}  issuer: {c.issuer}  expires {c.not_after}"
              + ("  EXPIRED" if c.expired else "") + trust + "\n")
        for n in r.notes:
            w(f"  note: {n}\n")
        if verbose:
            for f in r.findings:
                w(f"    [{f.component}] {f.algorithm}: qv={f.quantum_vulnerable} classical={f.classical_status}"
                  + (f" hndl={f.hndl}" if f.hndl is not None else "") + (f"  {f.note}" if f.note else "") + "\n")
        w("\n")
    tot = len(results)
    ok = sum(1 for r in results if r.ok)
    hndl = sum(1 for r in results if r.ok and r.assessment.hndl_exposure == "YES")
    pq = sum(1 for r in results if r.ok and r.assessment.hndl_exposure == "NO")
    w(f"{tot} targets, {ok} scanned, {hndl} with classical key exchange (recorded traffic exposed), "
      f"{pq} with post-quantum key exchange.\n")
    w(DISCLAIMER + "\n")


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------

def to_json(results: list[Result]) -> str:
    out = {
        "tool": "pqc-scan", "version": __version__,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "schedule_reference": NIST_REF, "disclaimer": DISCLAIMER,
        "results": [],
    }
    for r in results:
        d = {
            "target": asdict(r.target), "ok": r.ok, "error": r.error, "scanned_at": r.scanned_at,
            "protocol": r.protocol_detail, "key_exchange": r.key_exchange,
            "authentication": r.authentication, "symmetric": r.symmetric,
            "certificate": asdict(r.certificate) if r.certificate else None,
            "assessment": asdict(r.assessment),
            "findings": [f.to_dict() for f in r.findings],
            "notes": r.notes,
        }
        raw = r.raw
        if raw is not None and hasattr(raw, "probe") and raw.probe is not None:
            d["pq_probe"] = asdict(raw.probe)
            d["pq_probe"]["pq_hybrid"] = raw.probe.pq_hybrid
        if raw is not None and hasattr(raw, "legacy_tls10"):
            d["legacy"] = {"tls10": raw.legacy_tls10, "tls11": raw.legacy_tls11,
                           "static_rsa_key_exchange": raw.static_rsa_kex}
            d["chain"] = {"trusted": raw.chain_trusted, "error": raw.chain_error}
        if raw is not None and hasattr(raw, "kex_algorithms"):
            d["ssh"] = {"kex_algorithms": raw.kex_algorithms, "host_key_algorithms": raw.host_key_algorithms,
                        "ciphers": raw.ciphers, "macs": raw.macs, "pq_kex_offered": raw.pq_kex_offered,
                        "pq_kex_first": raw.pq_kex_first}
        out["results"].append(d)
    return json.dumps(out, indent=2)


# --------------------------------------------------------------------------
# CSV in the inventory template layout
# --------------------------------------------------------------------------

def inventory_row(r: Result) -> dict:
    t, a = r.target, r.assessment
    if t.protocol == "ssh":
        proto = f"SSH ({r.protocol_detail})" if r.protocol_detail else "SSH"
    elif t.protocol == "cert":
        proto = "X.509 certificate"
    else:
        proto = f"{r.protocol_detail} on port {t.port}" if r.protocol_detail else f"TLS on port {t.port}"
    notes = []
    if not r.ok:
        notes.append(f"scan failed: {r.error}")
    notes += a.score_notes
    notes += r.notes
    if a.hygiene_issues:
        notes.append("hygiene: " + " | ".join(h.split(":")[0] for h in a.hygiene_issues))
    if t.notes:
        notes.append(t.notes)
    return {
        "Asset ID": t.asset_id, "Asset class": t.asset_class,
        "Asset or system": t.label or t.display, "Business function": t.business_function,
        "Location or environment": t.location, "Owner": t.owner, "Vendor": t.vendor,
        "Protocol or use": proto,
        "Key exchange or encryption algorithm today": r.key_exchange,
        "Signature or authentication algorithm today": r.authentication,
        "Symmetric cipher and key size": r.symmetric,
        "Data confidentiality lifetime (years)": _fmt(t.data_lifetime_years),
        "Internet-facing?": _yn(t.internet_facing),
        "Vendor-controlled or hard to update?": _yn(t.vendor_controlled),
        "Quantum-vulnerable?": a.quantum_vulnerable,
        "Migration path": a.migration_path, "Target date": "",
        "Risk score": a.risk_score if r.ok else "", "Priority": a.priority if r.ok else "",
        "Notes": f"pqc-scan {r.scanned_at}; " + "; ".join(notes),
    }


def to_csv(results: list[Result]) -> str:
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=INVENTORY_COLUMNS)
    wr.writeheader()
    for r in results:
        wr.writerow(inventory_row(r))
    return buf.getvalue()


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------

def to_markdown(results: list[Result]) -> str:
    lines = ["# pqc-scan report", "",
             f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} with pqc-scan {__version__}. "
             f"Schedule reference: {NIST_REF}.", "",
             "| Target | Protocol | Key exchange | Authentication | HNDL exposure | Signature exposure | Score | Priority |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        a = r.assessment
        if not r.ok:
            lines.append(f"| {r.target.display} | scan failed: {r.error} | | | | | | |")
            continue
        lines.append(f"| {r.target.display} | {r.protocol_detail} | {r.key_exchange} | {r.authentication} | "
                     f"{a.hndl_exposure} | {a.signature_exposure} | {a.risk_score} | {a.priority} |")
    lines += ["", "## Details", ""]
    for r in results:
        a = r.assessment
        lines.append(f"### {r.target.display}" + (f" - {r.target.label}" if r.target.label else ""))
        if not r.ok:
            lines += [f"Scan failed: {r.error}", ""]
            continue
        lines.append(f"- Headline: {a.headline}")
        lines.append(f"- Harvest-now-decrypt-later exposure: {a.hndl_exposure} ({a.hndl_detail})")
        lines.append(f"- Signature / authentication exposure: {a.signature_exposure}"
                     + (f" ({a.signature_detail})" if a.signature_detail else ""))
        if r.symmetric:
            lines.append(f"- Symmetric: {r.symmetric}")
        for h in a.hygiene_issues:
            lines.append(f"- Fix regardless of quantum: {h}")
        if r.certificate:
            c = r.certificate
            lines.append(f"- Certificate: {c.subject}; issuer {c.issuer}; expires {c.not_after}"
                         + (" (EXPIRED)" if c.expired else ""))
        lines.append(f"- Risk score {a.risk_score}, priority {a.priority}"
                     + (f" ({'; '.join(a.score_notes)})" if a.score_notes else ""))
        if a.migration_path:
            lines.append(f"- Migration path: {a.migration_path}")
        for n in r.notes:
            lines.append(f"- Note: {n}")
        lines.append("")
    lines += ["---", "", DISCLAIMER, ""]
    return "\n".join(lines)
