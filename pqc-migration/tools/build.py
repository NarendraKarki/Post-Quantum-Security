"""Build CHECKLIST.md, SOURCES.md, REGULATORY_MAP.md and the Excel workbook
from the CSV files in ../data. Run: python3 tools/build.py (from pqc-migration)."""
import csv, os, sys
from collections import OrderedDict
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.worksheet.datavalidation import DataValidation
from openpyxl.formatting.rule import CellIsRule, FormulaRule
from openpyxl.utils import get_column_letter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def rd(n):
    with open(os.path.join(ROOT, "data", n), encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))
controls, sources, regmap, assets = rd("controls.csv"), rd("sources.csv"), rd("regulatory_map.csv"), rd("assets.csv")
VERSION, DATE = "1.1", "1 December 2026"
TIER = {"1": "Foundation", "2": "Core", "3": "Advanced"}
STATUSES = ["Not started", "In progress", "Complete", "Exception approved", "Not applicable"]
VER = {"A": "A - primary text read", "B": "B - primary located, key facts read from published text, corroborated",
       "C": "C - secondary only; open the primary before external publication"}
domains = OrderedDict()
for c in controls: domains.setdefault(c["Domain"], []).append(c)

# ---- Markdown
md = ["# Post-quantum cryptography migration checklist", "",
      f"Version {VERSION}, {DATE}. {len(controls)} controls in {len(domains)} domains.", "",
      "Tick a box only when the evidence named in the row exists and has been reviewed. "
      "Tier 1 is Foundation, 2 is Core, 3 is Advanced. Source IDs are explained in [SOURCES.md](SOURCES.md); "
      "`Practice` means good practice with no single regulator source.", "",
      "Covers the whole cryptographic estate: firewalls and VPNs, web and API channels, AI and data platforms, PKI, HSMs, signing, identity, backups, payments, third parties and custom code. "
      "Rows that do not apply to your sector can be marked Not applicable. Reference regulators are financial-sector. See [ASSET_CLASSES.md](ASSET_CLASSES.md).", "",
      "A planning aid, not legal or regulatory advice. See the [README](README.md).", ""]
for d, rows in domains.items():
    md += [f"## {d}", ""]
    for r in rows:
        md.append(f"- [ ] **{r['ID']}** (Tier {r['Tier']}, phase {r['G7 phase']}) {r['Control']}  ")
        md.append(f"  Evidence: {r['Evidence to collect']} Basis: {r['Basis']}")
    md.append("")
open(os.path.join(ROOT, "CHECKLIST.md"), "w", encoding="utf-8").write("\n".join(md))

am = ["# Asset classes and coverage", "",
      "Every class of technology that uses public-key cryptography, what is typically exposed, the migration direction and the controls that apply. "
      "The workbook has the same table with a coverage column to fill in.", "",
      "| Asset class | Examples | Typical cryptography today | Quantum-vulnerable part | Migration direction | Controls |", "|---|---|---|---|---|---|"]
for a in assets:
    am.append("| " + " | ".join(a[k] for k in ["Asset class","Examples","Typical cryptography today","Quantum-vulnerable part","Migration direction","Controls"]) + " |")
am.append("")
open(os.path.join(ROOT, "ASSET_CLASSES.md"), "w", encoding="utf-8").write("\n".join(am))

INV_HDR = ["Asset ID","Asset class","Asset or system","Business function","Location or environment","Owner","Vendor","Protocol or use",
           "Key exchange or encryption algorithm today","Signature or authentication algorithm today","Symmetric cipher and key size",
           "Data confidentiality lifetime (years)","Internet-facing?","Vendor-controlled or hard to update?","Quantum-vulnerable?",
           "Migration path","Target date","Risk score","Priority","Notes"]
INV_EX = ["EX-001","AI and data platforms","Hosted language model API used by the credit-analysis assistant","Credit memo drafting","Bank network to vendor cloud",
          "Head of Digital","Example AI vendor","TLS 1.3 over HTTPS","ECDHE P-256","ECDSA P-256 certificate","AES-256-GCM",10,"Yes","Yes","Yes",
          "Hybrid key exchange when the vendor supports it; limit sensitive data in prompts","2028-06-30","","","EXAMPLE ROW: overwrite or delete before use"]
import io
buf = io.StringIO(); cw = csv.writer(buf, lineterminator="\n"); cw.writerow(INV_HDR); cw.writerow(INV_EX)
open(os.path.join(ROOT, "INVENTORY_TEMPLATE.csv"), "w", encoding="utf-8").write(buf.getvalue())

sm = ["# Source register", "",
      "Every expectation in the checklist traces to a source below or is marked `Practice`.", "",
      "Verification grades:", ""] + [f"- **{k}**: {v}" for k, v in VER.items()] + ["",
      "| ID | Document | Issuer | Date | Grade | What this edition relies on |", "|---|---|---|---|---|---|"]
for s in sources:
    link = f"[{s['Document']}]({s['URL']})" if s["URL"] else f"{s['Document']} (primary URL to be added)"
    sm.append(f"| {s['ID']} | {link} | {s['Issuer']} | {s['Date']} | {s['Verification']} | {s['What this edition relies on']} |")
sm += ["", "Grades B and C mean dates and wording must be confirmed against the primary document before this checklist is published outside the author's organisation.", ""]
open(os.path.join(ROOT, "SOURCES.md"), "w", encoding="utf-8").write("\n".join(sm))

rm = ["# Regulatory map", "", "Dates and expectations by jurisdiction, as at " + DATE + ". Most instruments are guidance, not law. Confirm against the source and your own regulator.", "",
      "| Jurisdiction | Body | Document and date | Date or expectation | Status of the instrument | Source |", "|---|---|---|---|---|---|"]
for r in regmap:
    rm.append("| " + " | ".join(r[k] for k in ["Jurisdiction","Body","Document and date","Date or expectation","Status of the instrument","Source"]) + " |")
rm.append("")
open(os.path.join(ROOT, "REGULATORY_MAP.md"), "w", encoding="utf-8").write("\n".join(rm))

# ---- Excel
FONT = "Arial"
navy, teal, grey = "1F2A44", "1B7F8C", "F2F4F7"
hdr_font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
hdr_fill = PatternFill("solid", fgColor=navy)
body = Font(name=FONT, size=10)
thin = Side(style="thin", color="D0D5DD"); box = Border(left=thin, right=thin, top=thin, bottom=thin)
wrap = Alignment(wrap_text=True, vertical="top")
wb = Workbook()

ws = wb.active; ws.title = "Read me"
lines = [("Post-quantum cryptography migration checklist", Font(name=FONT, bold=True, size=16, color=navy)),
 (f"Version {VERSION}, {DATE}", body), ("", body),
 ("How to use", Font(name=FONT, bold=True, size=11, color=teal)),
 ("1. Go to the Checklist sheet. Fill the yellow columns: Owner, Status, Target date, Evidence link, Notes.", body),
 ("2. Status has a drop-down. Use Complete only when the evidence in column F exists and has been reviewed.", body),
 ("3. The Progress sheet recalculates from the Status column. Nothing there is typed by hand.", body),
 ("4. Section CLS (closure) is the test of migration complete. All CLS rows must be Complete before sign-off.", body),
 ("5. Source IDs (S01 and so on) are listed on the Sources sheet with a verification grade.", body),
 ("6. Asset classes lists every class of technology that uses public-key cryptography (firewalls and VPNs, AI platforms, PKI and more). Set the coverage column for each.", body),
 ("7. Inventory is a template for the cryptographic inventory. Fill the yellow columns, one row per use. Risk score and Priority calculate from your answers (method is stated on the sheet).", body), ("", body),
 ("Written for financial institutions; the controls apply to any organisation with a cryptographic estate. Mark rows that do not apply as Not applicable.", body),
 ("Tiers: 1 Foundation, 2 Core, 3 Advanced. Phases follow the G7 Cyber Expert Group roadmap (source S06).", body),
 ("This is a planning aid, not legal or regulatory advice. Most instruments cited are guidance. Confirm against your own regulator.", body), ("", body),
 ("Licence: Creative Commons Attribution 4.0 International (see the repository LICENSE.md).", body)]
for i, (t, f) in enumerate(lines, 1):
    c = ws.cell(row=i, column=1, value=t); c.font = f; c.alignment = Alignment(wrap_text=True, vertical="top")
ws.column_dimensions["A"].width = 120; ws.sheet_view.showGridLines = False

ck = wb.create_sheet("Checklist")
H = ["ID","Domain","Tier","G7 phase","Control","Evidence to collect","Basis","Owner","Status","Target date","Evidence link","Notes"]
for j, h in enumerate(H, 1):
    c = ck.cell(row=1, column=j, value=h); c.font = hdr_font; c.fill = hdr_fill; c.alignment = Alignment(wrap_text=True, vertical="center"); c.border = box
yellow = PatternFill("solid", fgColor="FFF8D6")
for i, r in enumerate(controls, 2):
    vals = [r["ID"], r["Domain"], int(r["Tier"]), r["G7 phase"], r["Control"], r["Evidence to collect"], r["Basis"], None, "Not started", None, None, None]
    for j, v in enumerate(vals, 1):
        c = ck.cell(row=i, column=j, value=v); c.font = Font(name=FONT, size=10, color="0000FF" if j == 9 else "000000"); c.alignment = wrap; c.border = box
        if j >= 8: c.fill = yellow
    ck.cell(row=i, column=10).number_format = "yyyy-mm-dd"
last = len(controls) + 1
for col, w in zip("ABCDEFGHIJKL", [9, 26, 6, 22, 60, 36, 16, 16, 18, 12, 24, 30]): ck.column_dimensions[col].width = w
ck.freeze_panes = "C2"; ck.auto_filter.ref = f"A1:L{last}"
dv = DataValidation(type="list", formula1='"' + ",".join(STATUSES) + '"', allow_blank=False); ck.add_data_validation(dv); dv.add(f"I2:I{last}")
dvd = DataValidation(type="date", operator="greaterThan", formula1="36526", allow_blank=True, error="Enter a valid date"); ck.add_data_validation(dvd); dvd.add(f"J2:J{last}")
ck.conditional_formatting.add(f"I2:I{last}", CellIsRule(operator="equal", formula=['"Complete"'], fill=PatternFill("solid", bgColor="C6EFCE")))
ck.conditional_formatting.add(f"I2:I{last}", CellIsRule(operator="equal", formula=['"In progress"'], fill=PatternFill("solid", bgColor="FFEB9C")))
ck.conditional_formatting.add(f"I2:I{last}", CellIsRule(operator="equal", formula=['"Exception approved"'], fill=PatternFill("solid", bgColor="F8CBAD")))
ck.conditional_formatting.add(f"J2:J{last}", FormulaRule(formula=[f'AND(J2<>"",J2<TODAY(),I2<>"Complete",I2<>"Not applicable")'], font=Font(color="C00000", bold=True)))
ck.page_setup.orientation = "landscape"; ck.page_setup.fitToWidth = 1; ck.page_setup.fitToHeight = 0; ck.sheet_properties.pageSetUpPr.fitToPage = True
ck.print_title_rows = "1:1"

yellow_in = PatternFill("solid", fgColor="FFF8D6")
grey_calc = PatternFill("solid", fgColor="EDEFF2")
ac = wb.create_sheet("Asset classes")
AH = ["Asset class","Examples","Typical cryptography today","Quantum-vulnerable part","Migration direction","Controls","Inventory coverage","Owner","Notes"]
for j, h in enumerate(AH, 1):
    c = ac.cell(row=1, column=j, value=h); c.font = hdr_font; c.fill = hdr_fill; c.alignment = Alignment(wrap_text=True, vertical="center"); c.border = box
for i, a in enumerate(assets, 2):
    vals = [a["Asset class"], a["Examples"], a["Typical cryptography today"], a["Quantum-vulnerable part"], a["Migration direction"], a["Controls"], "Not started", None, None]
    for j, v in enumerate(vals, 1):
        c = ac.cell(row=i, column=j, value=v); c.font = Font(name=FONT, size=10, bold=(j == 1), color="0000FF" if j == 7 else "000000"); c.alignment = wrap; c.border = box
        if j >= 7: c.fill = yellow_in
a_last = len(assets) + 1
for col, w in zip("ABCDEFGHI", [30, 44, 38, 34, 44, 26, 20, 16, 30]): ac.column_dimensions[col].width = w
ac.freeze_panes = "B2"
COV = ["Not started", "Partly inventoried", "Fully inventoried", "Not applicable"]
dva = DataValidation(type="list", formula1='"' + ",".join(COV) + '"', allow_blank=False); ac.add_data_validation(dva); dva.add(f"G2:G{a_last}")
ac.conditional_formatting.add(f"G2:G{a_last}", CellIsRule(operator="equal", formula=['"Fully inventoried"'], fill=PatternFill("solid", bgColor="C6EFCE")))
ac.conditional_formatting.add(f"G2:G{a_last}", CellIsRule(operator="equal", formula=['"Partly inventoried"'], fill=PatternFill("solid", bgColor="FFEB9C")))

inv = wb.create_sheet("Inventory")
inv.cell(row=1, column=1, value="Cryptographic inventory template").font = Font(name=FONT, bold=True, size=14, color=navy)
notes = ["One row per cryptographic use. Fill the yellow columns. Row 10 is an example: overwrite or delete it. Columns R and S calculate.",
         "Scoring method (an assumption of this template, adjust to your risk appetite; see control RSK-04): Risk score = vulnerability points x lifetime band, plus 1 if internet-facing, plus 1 if vendor-controlled or hard to update.",
         "Vulnerability points: Yes = 3, Partly = 2, No = 0 (score 0). Lifetime band: 10 years or more = 3, 5 to 9 years = 2, under 5 years = 1.",
         "Priority: High 7 or more, Medium 4 to 6, Low 1 to 3, Not vulnerable 0. This is good practice with no single regulator source. The summary is on the Progress sheet.",
         "Tip: AI assets belong here too. Use the class AI and data platforms for hosted model calls, vector stores, training data, model registries and agent connections."]
for k, t in enumerate(notes, 2):
    c = inv.cell(row=k, column=1, value=t); c.font = body
HR, EX, D0, D1 = 9, 10, 11, 210
for j, h in enumerate(INV_HDR, 1):
    c = inv.cell(row=HR, column=j, value=h); c.font = hdr_font; c.fill = hdr_fill; c.alignment = Alignment(wrap_text=True, vertical="center"); c.border = box
inv.row_dimensions[HR].height = 54
for r in range(EX, D1 + 1):
    for j in range(1, 21):
        v = None
        if r == EX and j <= 17 or (r == EX and j == 20):
            v = INV_EX[j - 1]
        if j == 17 and r == EX:
            import datetime; v = datetime.date(2028, 6, 30)
        c = inv.cell(row=r, column=j, value=v); c.font = body; c.border = box; c.alignment = wrap
        c.fill = grey_calc if j in (18, 19) else yellow_in
    inv.cell(row=r, column=18, value=f'=IF(OR(O{r}="",L{r}=""),"",IF(O{r}="No",0,IF(O{r}="Yes",3,2)*IF(L{r}>=10,3,IF(L{r}>=5,2,1))+IF(M{r}="Yes",1,0)+IF(N{r}="Yes",1,0)))')
    inv.cell(row=r, column=19, value=f'=IF(R{r}="","",IF(R{r}=0,"Not vulnerable",IF(R{r}>=7,"High",IF(R{r}>=4,"Medium","Low"))))')
    inv.cell(row=r, column=17).number_format = "yyyy-mm-dd"
for j, w in enumerate([10, 26, 34, 24, 24, 16, 18, 20, 24, 24, 18, 14, 12, 16, 14, 40, 12, 9, 15, 28], 1):
    inv.column_dimensions[get_column_letter(j)].width = w
inv.freeze_panes = f"C{EX}"
dv1 = DataValidation(type="list", formula1=f"'Asset classes'!$A$2:$A${a_last}", allow_blank=True); inv.add_data_validation(dv1); dv1.add(f"B{EX}:B{D1}")
dv2 = DataValidation(type="list", formula1='"Yes,No"', allow_blank=True); inv.add_data_validation(dv2); dv2.add(f"M{EX}:N{D1}")
dv3 = DataValidation(type="list", formula1='"Yes,Partly,No"', allow_blank=True); inv.add_data_validation(dv3); dv3.add(f"O{EX}:O{D1}")
dv4 = DataValidation(type="decimal", operator="greaterThanOrEqual", formula1="0", allow_blank=True, error="Enter a number of years, 0 or more"); inv.add_data_validation(dv4); dv4.add(f"L{EX}:L{D1}")
dv5 = DataValidation(type="date", operator="greaterThan", formula1="36526", allow_blank=True, error="Enter a valid date"); inv.add_data_validation(dv5); dv5.add(f"Q{EX}:Q{D1}")
inv.conditional_formatting.add(f"S{EX}:S{D1}", CellIsRule(operator="equal", formula=['"High"'], fill=PatternFill("solid", bgColor="F8CBAD")))
inv.conditional_formatting.add(f"S{EX}:S{D1}", CellIsRule(operator="equal", formula=['"Medium"'], fill=PatternFill("solid", bgColor="FFEB9C")))
inv.conditional_formatting.add(f"S{EX}:S{D1}", CellIsRule(operator="equal", formula=['"Low"'], fill=PatternFill("solid", bgColor="C6EFCE")))
inv.auto_filter.ref = f"A{HR}:T{D1}"
inv.page_setup.orientation = "landscape"; inv.page_setup.fitToWidth = 1; inv.page_setup.fitToHeight = 0; inv.sheet_properties.pageSetUpPr.fitToPage = True

pg = wb.create_sheet("Progress")
ph = ["Domain", "Controls", "Complete", "In progress", "Not started", "Exception approved", "Not applicable", "% complete (excl. N/A)"]
for j, h in enumerate(ph, 1):
    c = pg.cell(row=1, column=j, value=h); c.font = hdr_font; c.fill = hdr_fill; c.alignment = Alignment(wrap_text=True, vertical="center"); c.border = box
rng = lambda col: f"Checklist!${col}$2:${col}${last}"
for i, d in enumerate(domains, 2):
    pg.cell(row=i, column=1, value=d)
    pg.cell(row=i, column=2, value=f'=COUNTIF({rng("B")},A{i})')
    for j, s in enumerate(["Complete","In progress","Not started","Exception approved","Not applicable"], 3):
        pg.cell(row=i, column=j, value=f'=COUNTIFS({rng("B")},$A{i},{rng("I")},"{s}")')
    pg.cell(row=i, column=8, value=f'=IF(B{i}-G{i}=0,0,C{i}/(B{i}-G{i}))').number_format = "0%"
t = len(domains) + 2
pg.cell(row=t, column=1, value="Total")
for j in range(2, 8): pg.cell(row=t, column=j, value=f"=SUM({get_column_letter(j)}2:{get_column_letter(j)}{t-1})")
pg.cell(row=t, column=8, value=f"=IF(B{t}-G{t}=0,0,C{t}/(B{t}-G{t}))").number_format = "0%"
for row in pg.iter_rows(min_row=2, max_row=t):
    for c in row: c.font = Font(name=FONT, size=10, bold=(c.row == t)); c.border = box; c.alignment = Alignment(vertical="top", wrap_text=True)
pg.cell(row=t+2, column=1, value="Migration complete test").font = Font(name=FONT, bold=True, size=11, color=teal)
pg.cell(row=t+3, column=1, value="Closure controls (CLS) complete").font = body
pg.cell(row=t+3, column=2, value=f'=COUNTIFS({rng("B")},"Migration complete: closure and sign-off",{rng("I")},"Complete")')
pg.cell(row=t+4, column=1, value="Closure controls (CLS) total").font = body
pg.cell(row=t+4, column=2, value=f'=COUNTIF({rng("B")},"Migration complete: closure and sign-off")')
pg.cell(row=t+5, column=1, value="Ready for sign-off").font = Font(name=FONT, bold=True, size=10)
pg.cell(row=t+5, column=2, value=f'=IF(B{t+3}=B{t+4},"Yes","No")').font = Font(name=FONT, bold=True, size=10)
for r in (t+3, t+4): pg.cell(row=r, column=2).font = body
u = t + 7
pg.cell(row=u, column=1, value="Asset class coverage").font = Font(name=FONT, bold=True, size=11, color=teal)
pg.cell(row=u+1, column=1, value="Asset classes fully inventoried").font = body
pg.cell(row=u+1, column=2, value=f"=COUNTIF('Asset classes'!$G$2:$G${a_last},\"Fully inventoried\")").font = body
pg.cell(row=u+2, column=1, value="Asset classes applicable (excl. Not applicable)").font = body
pg.cell(row=u+2, column=2, value=f"=COUNTA('Asset classes'!$A$2:$A${a_last})-COUNTIF('Asset classes'!$G$2:$G${a_last},\"Not applicable\")").font = body
pg.cell(row=u+3, column=1, value="Inventory coverage").font = Font(name=FONT, bold=True, size=10)
c = pg.cell(row=u+3, column=2, value=f"=IF(B{u+2}=0,0,B{u+1}/B{u+2})"); c.font = Font(name=FONT, bold=True, size=10); c.number_format = "0%"
v = u + 5
pg.cell(row=v, column=1, value="Inventory risk summary (from the Inventory sheet)").font = Font(name=FONT, bold=True, size=11, color=teal)
for k, (lab, key) in enumerate([("High priority", "High"), ("Medium priority", "Medium"), ("Low priority", "Low"), ("Not vulnerable", "Not vulnerable")], 1):
    pg.cell(row=v+k, column=1, value=lab).font = body
    pg.cell(row=v+k, column=2, value=f'=COUNTIF(Inventory!$S${D0}:$S${D1},"{key}")').font = body
pg.cell(row=v+5, column=1, value="Rows with a score").font = Font(name=FONT, bold=True, size=10)
pg.cell(row=v+5, column=2, value=f"=SUM(B{v+1}:B{v+4})").font = Font(name=FONT, bold=True, size=10)
pg.column_dimensions["A"].width = 46
for col in "BCDEFGH": pg.column_dimensions[col].width = 16
pg.row_dimensions[1].height = 30

rg = wb.create_sheet("Regulatory map")
RH = ["Jurisdiction","Body","Document and date","Date or expectation","Status of the instrument","Source"]
for j, h in enumerate(RH, 1):
    c = rg.cell(row=1, column=j, value=h); c.font = hdr_font; c.fill = hdr_fill; c.border = box
for i, r in enumerate(regmap, 2):
    for j, h in enumerate(RH, 1):
        c = rg.cell(row=i, column=j, value=r[h]); c.font = body; c.alignment = wrap; c.border = box
for col, w in zip("ABCDEF", [24, 26, 34, 50, 46, 12]): rg.column_dimensions[col].width = w
rg.freeze_panes = "A2"

sg = wb.create_sheet("Sources")
SH = ["ID","Document","Issuer","Date","URL","Grade","What this edition relies on"]
for j, h in enumerate(SH, 1):
    c = sg.cell(row=1, column=j, value=h); c.font = hdr_font; c.fill = hdr_fill; c.border = box
for i, s in enumerate(sources, 2):
    for j, v in enumerate([s["ID"], s["Document"], s["Issuer"], s["Date"], s["URL"], s["Verification"], s["What this edition relies on"]], 1):
        c = sg.cell(row=i, column=j, value=v); c.font = body; c.alignment = wrap; c.border = box
n = len(sources) + 3
sg.cell(row=n, column=1, value="Grades").font = Font(name=FONT, bold=True, size=10)
for k, (g, txt) in enumerate(VER.items(), 1):
    sg.cell(row=n+k, column=1, value=g).font = body; sg.cell(row=n+k, column=2, value=txt).font = body
for col, w in zip("ABCDEFG", [6, 50, 26, 22, 50, 8, 70]): sg.column_dimensions[col].width = w
sg.freeze_panes = "A2"
for _ws in wb.worksheets:
    for _dv in _ws.data_validations.dataValidation:
        _dv.showErrorMessage = True
wb.save(os.path.join(ROOT, "PQC_Migration_Checklist.xlsx"))
print("built", len(controls), "controls")
