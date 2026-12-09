"""Post-Quantum Readiness Assessment: a Word report generated from scan results.

Optional dependencies: python-docx (required for this format), matplotlib (charts;
skipped if absent). PDF output uses LibreOffice (soffice) when it is installed.

Structure: cover, document control, contents, 1 executive summary, 2 estate
overview, 3 findings by priority, 4 regulatory timeline, 5 recommended roadmap,
6 methodology and limitations, appendices (per-endpoint findings, sources,
glossary). Every page carries the educational disclaimer.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess  # nosec B404
import tempfile
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from . import __version__
from .catalog import NIST_REF
from .report import DISCLAIMER
from .scanner import Result

NAVY = "1F3864"
BLUE = "2E75B6"
LIGHT = "D9E2F3"
GREY = "595959"
RED = "C00000"
AMBER = "BF8F00"
GREEN = "548235"

REGULATORY_ROWS = [
    ("United States (NIST)", "NIST IR 8547 final, 27 Oct 2026",
     "Quantum-vulnerable public-key algorithms deprecated after 2030; disallowed after 2035 under NIST standards",
     "Standards body; binding on federal agencies through other instruments; referenced by vendors and supervisors"),
    ("United States (federal systems)", "EO 14412 and OMB M-26-15, Jun 2026",
     "High-value and high-impact systems: post-quantum key establishment by end 2030, signatures by end 2031; five-phase timeline to 2035",
     "Reported by secondary sources; open the primary texts before quoting"),
    ("United States (national security)", "NSA CNSA 2.0 advisory, 2022",
     "Software and firmware signing exclusively CNSA 2.0 by 2030; all national security systems by 2035",
     "Per secondary summary; confirm in the advisory"),
    ("United States (critical infrastructure)", "CISA, NSA and NIST factsheet, 17 Aug 2023",
     "Build a quantum-readiness roadmap, a cryptographic inventory and a risk assessment; ask vendors for roadmaps",
     "Non-binding guidance"),
    ("European Union", "NIS Cooperation Group and Commission roadmap, 23 Jun 2025",
     "Start by end 2026; high-risk use cases by end 2030; remaining by end 2035",
     "Coordinated roadmap addressed to Member States; check national implementation"),
    ("United Kingdom", "NCSC timelines, Mar 2025",
     "2028 discovery and plan; 2031 priority migration; 2035 complete", "Indicative guidance"),
    ("G7 (cross-border)", "G7 Cyber Expert Group statement, Jan 2026",
     "2035 overall target; most critical systems addressed in 2030-32", "Non-binding statement"),
    ("Switzerland", "FINMA Guidance 05/2026, 9 Jul 2026",
     "Governing-body-approved strategy; PQC roadmap by mid-2027", "Supervisory communication under existing rules"),
    ("Singapore", "MAS Circular MAS/TCRS/2024/01, 20 Feb 2024",
     "Inventory, prioritisation, vendor engagement, crypto-agility; no date", "Advisory"),
    ("Payments (global)", "PCI DSS v4.0.1 req. 12.3.3",
     "Annual review of cryptographic cipher suites and protocols", "Contractual and assessment requirement"),
]

SOURCES = [
    ("S01", "NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final), NIST, 27 Oct 2026", "B",
     "Deprecation after 2030 and disallowance after 2035 at every approved strength"),
    ("S02-S04", "FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST, 13 Aug 2024", "B",
     "Replacement algorithms; ML-KEM key-share format used by the probe"),
    ("S05", "FIPS 206 (FN-DSA), NIST, in development", "C", "Named as forthcoming; no date relied on"),
    ("S06", "G7 Cyber Expert Group roadmap, Jan 2026", "A", "2035 overall; most critical systems 2030-32"),
    ("S08", "FINMA Guidance 05/2026, 9 Jul 2026", "B", "Strategy and roadmap expectation"),
    ("S09", "NCSC migration timelines, Mar 2025", "B", "2028 / 2031 / 2035"),
    ("S10", "EU coordinated implementation roadmap, 23 Jun 2025", "B", "End 2026 / end 2030 / end 2035"),
    ("S12", "MAS advisory MAS/TCRS/2024/01, 20 Feb 2024", "C", "Inventory and crypto-agility expectations"),
    ("S15", "PCI DSS v4.0.1 req. 12.3.3", "C", "Annual cipher-suite review"),
    ("S16", "CISA, NSA and NIST quantum-readiness factsheet, 17 Aug 2023", "B",
     "Threat actors could be targeting data that needs long-term secrecy; roadmap and inventory as first steps"),
    ("S17", "NSA CNSA 2.0 advisory, 2022", "C", "2030 signing and 2035 system dates, per secondary summary"),
    ("-", "RFC 8996, Deprecating TLS 1.0 and TLS 1.1, IETF, Mar 2021", "carried", "Legacy protocol findings"),
    ("-", "NIST SP 800-131A rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths", "carried",
     "Classical status of RSA/DH below 2048 bits, SHA-1 signatures, 3DES"),
]

GLOSSARY = [
    ("Harvest now, decrypt later (HNDL)", "Recording encrypted traffic today in order to decrypt it once a quantum computer "
     "can break the key exchange that protected it. Only key establishment carries this retroactive exposure."),
    ("Cryptographically relevant quantum computer (CRQC)", "A quantum computer large and reliable enough to run Shor's "
     "algorithm against deployed key sizes. Not yet built; resource estimates have fallen sharply since 2025."),
    ("ML-KEM (FIPS 203)", "The NIST post-quantum key-encapsulation mechanism. Deployed in TLS as the hybrid group "
     "X25519MLKEM768 and in SSH as mlkem768x25519-sha256."),
    ("ML-DSA (FIPS 204), SLH-DSA (FIPS 205), FN-DSA (FIPS 206)", "The NIST post-quantum signature algorithms. "
     "Certificates and host keys using them are not yet issued by public authorities."),
    ("Hybrid key exchange", "A classical and a post-quantum key exchange combined so that the session is protected "
     "unless both are broken. The deployment pattern in TLS 1.3 and SSH today."),
    ("Crypto-agility", "The ability to change algorithms, key sizes and certificates without re-architecting the system."),
    ("Forward secrecy", "Each session uses a fresh key, so one compromised long-term key does not open past sessions. "
     "Static RSA key transport lacks it."),
]


def _need_docx():
    try:
        import docx  # noqa: F401
    except ImportError as exc:
        raise SystemExit("the docx report needs python-docx: python3 -m pip install python-docx") from exc


# --------------------------------------------------------------------------
# Low-level helpers
# --------------------------------------------------------------------------

def _shade(cell, hex_colour: str):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_colour)
    tc_pr.append(shd)


def _set_cell(cell, text: str, bold=False, colour: Optional[str] = None, size=9, align=None):
    from docx.shared import Pt, RGBColor
    cell.text = ""
    p = cell.paragraphs[0]
    run = p.add_run(str(text))
    run.font.size = Pt(size)
    run.bold = bold
    if colour:
        run.font.color.rgb = RGBColor.from_string(colour)
    if align:
        p.alignment = align
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.space_before = Pt(2)


def _keep_table_together(t):
    from docx.oxml import OxmlElement
    n = len(t.rows)
    for i, row in enumerate(t.rows):
        tr_pr = row._tr.get_or_add_trPr()
        cs = OxmlElement("w:cantSplit")
        tr_pr.append(cs)
        if i < n - 1:
            for cell in row.cells:
                for p in cell.paragraphs:
                    p.paragraph_format.keep_with_next = True


def _table(doc, headers, rows, widths_cm, header_fill=NAVY, font_size=9, zebra=True, keep_together=False):
    from docx.shared import Cm, Pt
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.autofit = False
    for i, h in enumerate(headers):
        c = t.rows[0].cells[i]
        _set_cell(c, h, bold=True, colour="FFFFFF", size=font_size)
        _shade(c, header_fill)
        c.width = Cm(widths_cm[i])
    for ri, row in enumerate(rows):
        cells = t.add_row().cells
        for i, v in enumerate(row):
            colour = None
            txt = v
            if isinstance(v, tuple):
                txt, colour = v
            _set_cell(cells[i], txt, size=font_size, colour=colour, bold=bool(colour))
            cells[i].width = Cm(widths_cm[i])
            if zebra and ri % 2 == 1:
                _shade(cells[i], "F2F2F2")
    if keep_together:
        _keep_table_together(t)
    doc.add_paragraph().paragraph_format.space_after = Pt(4)
    return t


def _para(doc, text, size=11, bold=False, colour=None, italic=False, after=6, style=None):
    from docx.shared import Pt, RGBColor
    p = doc.add_paragraph(style=style) if style else doc.add_paragraph()
    r = p.add_run(text)
    r.font.size = Pt(size)
    r.bold = bold
    r.italic = italic
    if colour:
        r.font.color.rgb = RGBColor.from_string(colour)
    p.paragraph_format.space_after = Pt(after)
    if bold and colour == NAVY:          # sub-headings stay with what follows
        p.paragraph_format.keep_with_next = True
    return p


def _bullets(doc, items):
    from docx.shared import Pt
    for it in items:
        p = doc.add_paragraph(style="List Bullet")
        if isinstance(it, tuple):
            r = p.add_run(it[0])
            r.bold = True
            r.font.size = Pt(10.5)
            r2 = p.add_run(it[1])
            r2.font.size = Pt(10.5)
        else:
            r = p.add_run(it)
            r.font.size = Pt(10.5)
        p.paragraph_format.space_after = Pt(3)


def _heading(doc, text, level=1, page_break=True):
    from docx.shared import Pt, RGBColor
    h = doc.add_heading(text, level=level)
    for r in h.runs:
        r.font.color.rgb = RGBColor.from_string(NAVY if level == 1 else BLUE)
        r.font.name = "Calibri"
        r.font.size = Pt({1: 18, 2: 14, 3: 12}.get(level, 11))
    h.paragraph_format.space_before = Pt(18 if level == 1 else 12)
    h.paragraph_format.space_after = Pt(6)
    h.paragraph_format.keep_with_next = True
    if level == 1 and page_break:
        h.paragraph_format.page_break_before = True
    return h


def _footer_with_page_numbers(section, left_text: str):
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor
    footer = section.footer
    p = footer.paragraphs[0]
    p.text = ""
    r = p.add_run(left_text + "    |    Page ")
    r.font.size = Pt(8)
    r.font.color.rgb = RGBColor.from_string(GREY)
    run = p.add_run()
    run.font.size = Pt(8)
    run.font.color.rgb = RGBColor.from_string(GREY)
    for tag, text in (("begin", None), (None, "PAGE"), ("end", None)):
        if tag:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), tag)
        else:
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = text
        run._r.append(el)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT


def _bottom_border(paragraph, hex_colour: str, size_eighths: int = 8):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    p_pr = paragraph._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    for k, v in (("w:val", "single"), ("w:sz", str(size_eighths)), ("w:space", "4"), ("w:color", hex_colour)):
        bottom.set(qn(k), v)
    borders.append(bottom)
    p_pr.append(borders)


def _chart_png(results: list[Result]) -> Optional[bytes]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return None
    ok = [r for r in results if r.ok]
    pr = Counter(r.assessment.priority for r in ok)
    kx = Counter(r.assessment.hndl_exposure for r in ok)
    fig, axes = plt.subplots(1, 2, figsize=(8.2, 3.0), dpi=160)
    labels = ["High", "Medium", "Low"]
    vals = [pr.get(k, 0) for k in labels]
    axes[0].bar(labels, vals, color=["#C00000", "#BF8F00", "#548235"])
    axes[0].set_title("Endpoints by priority", fontsize=10, color="#1F3864")
    for i, v in enumerate(vals):
        axes[0].text(i, v + 0.05, str(v), ha="center", fontsize=9)
    labels2 = ["Classical\n(exposed)", "Post-quantum", "Not determined"]
    vals2 = [kx.get("YES", 0), kx.get("NO", 0), kx.get("UNKNOWN", 0) + kx.get("N/A", 0)]
    axes[1].bar(labels2, vals2, color=["#C00000", "#548235", "#A6A6A6"])
    axes[1].set_title("Key exchange: recorded-traffic exposure", fontsize=10, color="#1F3864")
    for i, v in enumerate(vals2):
        axes[1].text(i, v + 0.05, str(v), ha="center", fontsize=9)
    for ax in axes:
        ax.spines[["top", "right"]].set_visible(False)
        ax.tick_params(labelsize=8)
        ax.set_ylim(0, max(1, max(vals + vals2)) * 1.25)
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png")
    plt.close(fig)
    return buf.getvalue()


def _priority_colour(p: str) -> Optional[str]:
    return {"High": RED, "Medium": AMBER, "Low": GREEN}.get(p)


def _exposure_colour(v: str) -> Optional[str]:
    return {"YES": RED, "NO": GREEN}.get(v)


def _suggested_target(priority: str) -> str:
    return {"High": "within 12 months", "Medium": "by end of 2028", "Low": "by end of 2030"}.get(priority, "")


def _why_it_matters(r: Result) -> str:
    a = r.assessment
    parts = []
    if a.hndl_exposure == "YES":
        parts.append("The key exchange is classical, so any traffic recorded today can be opened once a "
                     "cryptographically relevant quantum computer exists. ")
        if r.target.data_lifetime_years and r.target.data_lifetime_years >= 5:
            parts.append(f"The data carried needs {r.target.data_lifetime_years:g} years of confidentiality, "
                         "which is longer than credible estimates of that horizon. ")
    elif a.hndl_exposure == "NO":
        parts.append("The key exchange is already hybrid post-quantum, so recorded traffic is protected. ")
    elif a.hndl_exposure == "N/A":
        parts.append("A certificate carries no key exchange; the exposure is in the signature. ")
    if a.signature_exposure == "YES":
        parts.append("Authentication relies on classical signatures, which NIST deprecates after 2030 and disallows "
                     "after 2035; a future forgery would let an attacker impersonate the endpoint or sign malicious "
                     "updates. No retroactive exposure, but it must be on the migration plan. ")
    if a.hygiene_issues:
        parts.append("Separately, the endpoint accepts configurations that are already considered weak today, "
                     "independent of any quantum development.")
    return "".join(parts).strip()


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

def build_docx(results: list[Result], path: str, organisation: str = "Scanned estate",
               author: str = "pqc-scan", title: str = "Post-Quantum Readiness Assessment") -> str:
    _need_docx()
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
    from docx.shared import Cm, Pt, RGBColor

    now = datetime.now(timezone.utc)
    date_str = now.strftime("%d %B %Y")
    ok = [r for r in results if r.ok]
    failed = [r for r in results if not r.ok]
    n = len(ok)
    hndl_yes = [r for r in ok if r.assessment.hndl_exposure == "YES"]
    hndl_no = [r for r in ok if r.assessment.hndl_exposure == "NO"]
    sig_yes = [r for r in ok if r.assessment.signature_exposure == "YES"]
    hygiene = [r for r in ok if r.assessment.hygiene_issues]
    by_priority = Counter(r.assessment.priority for r in ok)
    ranked = sorted(ok, key=lambda r: (-r.assessment.risk_score, r.target.display))

    doc = Document()
    doc.core_properties.author = author
    doc.core_properties.title = f"{title} - {organisation}"
    doc.core_properties.subject = "Cryptographic inventory and post-quantum exposure"
    doc.core_properties.comments = DISCLAIMER

    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(11)
    for s in doc.sections:
        s.top_margin = s.bottom_margin = Cm(2.2)
        s.left_margin = s.right_margin = Cm(2.2)
    _footer_with_page_numbers(doc.sections[0], f"{title} - {organisation}    |    Educational, not legal advice")

    # ---- Cover
    for _ in range(6):
        doc.add_paragraph()
    p = doc.add_paragraph()
    r = p.add_run(title)
    r.font.size = Pt(30)
    r.bold = True
    r.font.color.rgb = RGBColor.from_string(NAVY)
    _bottom_border(p, BLUE, 18)
    p = doc.add_paragraph()
    r = p.add_run(organisation)
    r.font.size = Pt(18)
    r.font.color.rgb = RGBColor.from_string(BLUE)
    doc.add_paragraph()
    _para(doc, f"Cryptographic inventory and quantum exposure of {n} scanned endpoint{'s' if n != 1 else ''}", 12, colour=GREY)
    _para(doc, f"Assessment date: {date_str}", 11)
    _para(doc, f"Prepared by: {author}", 11)
    _para(doc, f"Tool: pqc-scan {__version__}    Schedule reference: {NIST_REF}", 10, colour=GREY)
    for _ in range(8):
        doc.add_paragraph()
    _para(doc, "Educational assessment. Not legal advice, not a compliance determination, not an audit opinion. "
               "Findings describe what each endpoint presented at scan time; verify before acting.", 9, italic=True, colour=GREY)
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    # ---- Document control and contents
    _heading(doc, "Document control", 1, page_break=True)
    _table(doc, ["Item", "Detail"], [
        ("Title", f"{title} - {organisation}"),
        ("Version", "1.0"),
        ("Date", date_str),
        ("Prepared by", author),
        ("Method", f"pqc-scan {__version__}: read-only TLS, SSH and certificate inspection; see section 6"),
        ("Schedule reference", NIST_REF),
        ("Classification", "Set by the recipient; contains hostnames and cryptographic configuration"),
        ("Status", "Educational assessment; not legal advice"),
    ], [4.5, 12.1])
    _heading(doc, "Contents", 1, page_break=False)
    for line in ("1. Executive summary", "2. Estate overview", "3. Findings by priority", "4. Regulatory timeline",
                 "5. Recommended roadmap", "6. Methodology, scoring and limitations",
                 "Appendix A. Detailed findings per endpoint", "Appendix B. Sources and verification status",
                 "Appendix C. Glossary"):
        _para(doc, line, 11, after=2)

    # ---- 1. Executive summary
    _heading(doc, "1. Executive summary", 1)

    def pct(k: int) -> str:
        return f"{100 * k / n:.0f}%" if n else "n/a"

    _para(doc, (
        f"{n} endpoint{'s were' if n != 1 else ' was'} inspected across {organisation}. "
        f"{len(hndl_yes)} ({pct(len(hndl_yes))}) negotiate a classical key exchange, which means traffic to them that is "
        f"recorded today can be decrypted once a cryptographically relevant quantum computer exists. "
        f"{len(hndl_no)} ({pct(len(hndl_no))}) already negotiate hybrid post-quantum key exchange and are protected against that "
        f"scenario. {len(sig_yes)} rely on classical certificates or host keys, which is the position of almost every "
        f"endpoint today and places them on the NIST schedule: deprecated after 2030, disallowed after 2035. "
        f"{len(hygiene)} endpoint{'s' if len(hygiene) != 1 else ''} also accept{'s' if len(hygiene) == 1 else ''} configurations "
        f"that are weak regardless of quantum developments and should be corrected now."
    ))
    _para(doc, "Headline figures", 12, bold=True, colour=NAVY, after=4)
    _table(doc, ["Measure", "Count", "Reading"], [
        ("Endpoints scanned", str(n), f"{len(failed)} unreachable or failed" if failed else "all reachable"),
        ("Classical key exchange (recorded traffic exposed)", (str(len(hndl_yes)), RED if hndl_yes else None),
         "Priority for migration: hybrid post-quantum key exchange"),
        ("Post-quantum key exchange in place", (str(len(hndl_no)), GREEN if hndl_no else None), "Recorded traffic protected"),
        ("Classical signatures or host keys", str(len(sig_yes)), "On the 2030/2035 schedule; no retroactive exposure"),
        ("Weak configuration regardless of quantum", (str(len(hygiene)), AMBER if hygiene else None),
         "TLS 1.0/1.1, static RSA, weak keys, SHA-1, CBC, 3DES"),
        ("Priority High / Medium / Low", f"{by_priority.get('High', 0)} / {by_priority.get('Medium', 0)} / {by_priority.get('Low', 0)}",
         "Checklist inventory scoring; see section 6"),
    ], [7.2, 2.0, 7.4])

    chart = _chart_png(results)
    if chart:
        doc.add_picture(io.BytesIO(chart), width=Cm(16.4))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER

    _para(doc, "What this means", 12, bold=True, colour=NAVY, after=4)
    _bullets(doc, [
        ("Key exchange is the urgent item. ", "It is the only part with retroactive exposure: what is recorded now is "
         "decided now. Hybrid post-quantum key exchange is available today in current TLS stacks, CDNs and OpenSSH, usually as a configuration or version change."),
        ("Signatures are a scheduled item. ", "No public certificate authority issues post-quantum certificates yet. "
         "The action is to hold every classical certificate and host key in the inventory with an owner and a renewal path, "
         "so the switch happens when issuers and relying parties support it, and before the 2030 deprecation."),
        ("Weak-today configurations are not a quantum problem. ", "They are findings any assessment would raise, and they "
         "are listed separately so that the quantum work does not absorb them or hide them."),
    ])
    _para(doc, "Immediate actions", 12, bold=True, colour=NAVY, after=4)
    top = [r for r in ranked if r.assessment.hndl_exposure == "YES"][:5] or ranked[:3]
    _bullets(doc, [f"{r.target.label or r.target.display}: {r.assessment.migration_path.split(';')[0]}"
                   + (f" (owner: {r.target.owner})" if r.target.owner else "") for r in top])

    # ---- 2. Estate overview
    _heading(doc, "2. Estate overview", 1)
    _para(doc, "One row per endpoint, ranked by risk score. HNDL is harvest-now-decrypt-later exposure, decided by the key "
               "exchange the endpoint actually negotiated when offered post-quantum groups. Sig. is whether authentication "
               "still relies on classical signatures.", 10, colour=GREY)
    rows = []
    for r in ranked:
        a = r.assessment
        kex = r.key_exchange or "-"
        auth = r.authentication or "-"
        if r.target.protocol == "ssh":
            kex = ", ".join(kex.split(", ")[:2])
            auth = ", ".join(auth.split(", ")[:2])
        rows.append((r.target.asset_id or "-", r.target.label or r.target.display,
                     r.protocol_detail or r.target.protocol.upper(), kex, auth,
                     (a.hndl_exposure, _exposure_colour(a.hndl_exposure)), a.signature_exposure,
                     str(a.risk_score), (a.priority, _priority_colour(a.priority))))
    _table(doc, ["ID", "Endpoint", "Protocol", "Key exchange", "Authentication", "HNDL", "Sig.", "Score", "Priority"],
           rows, [1.2, 3.4, 2.4, 3.0, 2.6, 1.0, 0.8, 0.9, 1.3], font_size=8)
    if failed:
        _para(doc, "Not assessed", 12, bold=True, colour=NAVY, after=4)
        _table(doc, ["Endpoint", "Reason"], [(r.target.display, r.error) for r in failed], [6, 10.6])

    # ---- 3. Findings by priority
    _heading(doc, "3. Findings by priority", 1)
    _para(doc, "Each finding states what was observed, why it matters, the recommended action, and a suggested target "
               "date derived from the priority. Organisations set their own dates; the suggestions keep every classical "
               "key exchange ahead of the NIST 2030 deprecation.", 10, colour=GREY)
    for prio in ("High", "Medium", "Low"):
        group = [r for r in ranked if r.assessment.priority == prio]
        if not group:
            continue
        _heading(doc, f"3.{['High', 'Medium', 'Low'].index(prio) + 1} {prio} priority ({len(group)})", 2)
        for r in group:
            a = r.assessment
            _heading(doc, f"{r.target.asset_id + ' - ' if r.target.asset_id else ''}{r.target.label or r.target.display}", 3)
            observed = (f"{r.protocol_detail}; key exchange {r.key_exchange or 'not determined'}; "
                        f"authentication {r.authentication or 'not determined'}"
                        + (f"; {r.symmetric}" if r.symmetric else ""))
            if r.certificate:
                observed += (f". Certificate {r.certificate.subject} issued by {r.certificate.issuer}, "
                             f"expires {r.certificate.not_after}")
            detail_rows = [
                ("Observed", observed),
                ("Recorded-traffic exposure", (f"{a.hndl_exposure}" + (f" ({a.hndl_detail})" if a.hndl_detail else ""),
                                               _exposure_colour(a.hndl_exposure))),
                ("Signature exposure", f"{a.signature_exposure}" + (f" ({a.signature_detail})" if a.signature_detail else "")),
                ("Why it matters", _why_it_matters(r)),
            ]
            if a.hygiene_issues:
                detail_rows.append(("Fix regardless of quantum", "; ".join(a.hygiene_issues)))
            detail_rows += [
                ("Recommended action", a.migration_path or "Keep in inventory; no action beyond the schedule"),
                ("Owner", r.target.owner or "to be assigned"),
                ("Suggested target", _suggested_target(prio)),
                ("Risk score", f"{a.risk_score} ({prio})" + (f"; {'; '.join(a.score_notes)}" if a.score_notes else "")),
            ]
            _table(doc, ["Item", "Detail"], detail_rows, [4.0, 12.6], zebra=False, keep_together=True)

    # ---- 4. Regulatory timeline
    _heading(doc, "4. Regulatory timeline", 1)
    _para(doc, "Dates that bound the migration. The status column says what kind of instrument each is; most are "
               "guidance or roadmaps rather than law, and the NIST dates reach organisations through supervisors, "
               "vendors and contracts.", 10, colour=GREY)
    _table(doc, ["Jurisdiction", "Instrument", "Expectation", "Status"],
           [(a, b, c, d) for a, b, c, d in REGULATORY_ROWS], [3.2, 4.0, 5.6, 3.8], font_size=8)

    # ---- 5. Roadmap
    _heading(doc, "5. Recommended roadmap", 1)
    _para(doc, "Sequenced from the findings. Control references are to the Post-Quantum-Security migration checklist "
               "(github.com/NarendraKarki/Post-Quantum-Security): governance (GOV), inventory (INV), risk (RSK), "
               "migration (MIG), network (NET), AI and data platforms (AIS), vendors (VND).", 10, colour=GREY)
    _heading(doc, "5.1 Now to 12 months", 2)
    _bullets(doc, [
        "Correct every weak-today configuration listed in section 3: disable TLS 1.0 and 1.1, remove static RSA cipher suites, "
        "replace keys below 2048 bits, retire SHA-1, CBC and 3DES, and remove ssh-rsa and SHA-1 key exchange from SSH servers.",
        f"Enable hybrid post-quantum key exchange on the {len(hndl_yes)} endpoint{'s' if len(hndl_yes) != 1 else ''} "
        "with classical key exchange, starting with internet-facing and long-lived data: TLS 1.3 with X25519MLKEM768 at the "
        "edge (CDN, load balancer or server TLS stack) and mlkem768x25519-sha256 on SSH servers (MIG, NET).",
        "Extend this inventory to the rest of the estate: certificates, HSM and KMS key wrapping, code and firmware signing, "
        "VPN and IPsec gateways, AI platform endpoints and model registries (INV-01 to INV-12, AIS).",
        "Assign an owner and a data-confidentiality lifetime to every row; the scoring in section 6 depends on both (GOV, RSK).",
        "Ask every vendor in the inventory for its post-quantum roadmap and dates in writing (VND).",
    ])
    _heading(doc, "5.2 12 to 36 months", 2)
    _bullets(doc, [
        "Make hybrid key exchange the default internally, not only at the edge; retire classical-only fallbacks once client support is confirmed.",
        "Upgrade key management, HSMs and internal PKI to issue and wrap with ML-KEM and ML-DSA as vendor support arrives.",
        "Re-sign long-lived artefacts (firmware, software, archived documents) with post-quantum signatures where the verifier ecosystem supports it.",
        "Re-run this scan on a schedule and track the two counts in section 1 as the programme measures.",
    ])
    _heading(doc, "5.3 Beyond 36 months", 2)
    _bullets(doc, [
        "Complete migration away from quantum-vulnerable public-key algorithms ahead of the NIST 2030 deprecation for anything "
        "carrying long-lived data, and the 2035 disallowance for everything else.",
        "Keep crypto-agility as an architectural requirement so the next algorithm change is a configuration change.",
    ])

    # ---- 6. Methodology
    _heading(doc, "6. Methodology, scoring and limitations", 1)
    _heading(doc, "6.1 What was done", 2)
    _bullets(doc, [
        "TLS endpoints: a standard handshake recorded the protocol version, cipher suite and leaf certificate (public key type "
        "and size, signature algorithm, validity, trust-store validation). A second, hand-built TLS 1.3 ClientHello offered the "
        "hybrid post-quantum groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 alongside classical groups and "
        "read which the server selected, including HelloRetryRequest. On TLS 1.2 the ServerKeyExchange message gave the curve or "
        "DHE prime size. Further handshakes tested whether TLS 1.0, TLS 1.1 and static RSA key transport are still accepted.",
        "SSH endpoints: the server banner and KEXINIT message were read, giving every key-exchange, host-key, cipher and MAC "
        "algorithm the server offers. No authentication was attempted.",
        "Certificate files were parsed directly.",
        "Everything is read-only: no application data was sent, no credentials used, and no post-quantum handshake completed "
        "(the probe's ML-KEM key share is a well-formed placeholder, not a key).",
    ])
    _heading(doc, "6.2 Scoring", 2)
    _para(doc, "The score reproduces the inventory method of the Post-Quantum-Security checklist so that scanned rows and "
               "hand-entered rows rank the same way:")
    _table(doc, ["Element", "Rule"], [
        ("Vulnerability points", "Yes 3 (classical key exchange); Partly 2 (post-quantum key exchange but classical signatures, or not determined); No 0"),
        ("Data-lifetime band", "10 years or more 3; 5 to 9 years 2; under 5 years 1; not given 2 (stated in the row)"),
        ("Modifiers", "+1 if internet-facing; +1 if vendor-controlled or hard to update"),
        ("Score", "points x band + modifiers"),
        ("Priority", "High 7 or more; Medium 4 to 6; Low 1 to 3"),
    ], [4.0, 12.6])
    _para(doc, "The method is a starting assumption, not a regulator's rule. Lifetime, exposure and vendor control come from "
               "the target list; where they were not given the row says so.", 10, colour=GREY)
    _heading(doc, "6.3 Limitations", 2)
    _bullets(doc, [
        "A server's answer depends on the client it sees; a CDN or TLS-terminating proxy answers for the origin behind it.",
        "The signature algorithm negotiated inside an encrypted TLS 1.3 handshake is not visible; it is inferred from the certificate's key type.",
        "Only the leaf certificate is inspected on Python versions before 3.13; chain validation uses the local trust store.",
        "SSH host-key sizes are not visible in KEXINIT.",
        "Nothing behind authentication, inside code, in HSMs or KMS, or on IKE/IPsec gateways was examined. Those need the checklist's inventory controls.",
        "Data lifetimes, business context and ownership are inputs, not observations.",
    ])

    # ---- Appendix A
    _heading(doc, "Appendix A. Detailed findings per endpoint", 1)
    for r in ranked:
        _heading(doc, f"{r.target.asset_id + ' - ' if r.target.asset_id else ''}{r.target.label or r.target.display} ({r.target.display})", 3)
        rows = []
        for f in r.findings:
            qv = "-" if f.quantum_vulnerable is None else ("Yes" if f.quantum_vulnerable else "No")
            sched = f"{f.nist_deprecated} / {f.nist_disallowed}" if f.nist_deprecated else "-"
            rows.append((f.component.replace("_", " "), f.algorithm, (qv, RED if f.quantum_vulnerable else None),
                         f.classical_status, sched, f.note))
        _table(doc, ["Component", "Algorithm", "Quantum-vulnerable", "Classical status", "NIST deprecated / disallowed", "Note"],
               rows, [2.2, 3.4, 1.6, 1.6, 2.2, 5.6], font_size=7.5)
        if r.notes:
            _para(doc, "Notes: " + " ".join(r.notes), 9, colour=GREY)

    # ---- Appendix B
    _heading(doc, "Appendix B. Sources and verification status", 1)
    _para(doc, "Grades follow the checklist's source register: A, primary text read in full; B, primary text located and the "
               "relied-on sections verified; C, confirmed through secondary sources only; carried, believed correct and not "
               "re-read for this report.", 10, colour=GREY)
    _table(doc, ["Ref", "Source", "Grade", "Relied on for"], [(a, b, c, d) for a, b, c, d in SOURCES],
           [1.3, 8.0, 1.5, 5.8], font_size=8)

    # ---- Appendix C
    _heading(doc, "Appendix C. Glossary", 1, page_break=False)
    _table(doc, ["Term", "Meaning"], GLOSSARY, [5.0, 11.6], font_size=9)
    _para(doc, DISCLAIMER, 9, italic=True, colour=GREY)

    doc.save(path)
    return path


def docx_to_pdf(docx_path: str, pdf_path: str) -> bool:
    """Convert with LibreOffice if available. Returns True on success."""
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice:
        return False
    outdir = tempfile.mkdtemp(prefix="pqcscan-pdf-")
    try:
        # Fixed argument list; the only variable parts are a path we just wrote and a temp dir.
        subprocess.run([soffice, "--headless", "--convert-to", "pdf", "--outdir", outdir, docx_path],  # noqa: S603  # nosec B603
                       check=True, capture_output=True, timeout=180)
        produced = os.path.join(outdir, os.path.splitext(os.path.basename(docx_path))[0] + ".pdf")
        if not os.path.exists(produced):
            return False
        shutil.move(produced, pdf_path)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False
    finally:
        shutil.rmtree(outdir, ignore_errors=True)
