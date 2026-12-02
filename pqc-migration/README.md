# Post-quantum cryptography migration checklist

A working checklist to review where an organisation stands on migrating to post-quantum cryptography (PQC), and to decide when migration is actually complete. It covers the whole cryptographic estate: firewalls and VPNs, web and API channels, AI and data platforms, PKI, HSMs, signing, identity, backups, payments, third parties and custom code. Written for financial institutions (banks, insurers, asset managers, payment firms, market infrastructure); the controls apply to any organisation, and rows that do not apply can be marked Not applicable. The reference regulators are financial-sector.

Version 1.1, 1 December 2026. Licensed CC BY 4.0 (see the repository [LICENSE.md](../LICENSE.md)).

**Planning aid, not legal or regulatory advice.** Most instruments cited are guidance, not law. Confirm expectations with your own regulator and counsel.

## What is in this folder

| File | Use |
|---|---|
| [PQC_Migration_Checklist.xlsx](PQC_Migration_Checklist.xlsx) | The working version. Status drop-downs, owners, dates, an Asset classes coverage sheet, a cryptographic Inventory template with risk scoring, a Progress sheet that recalculates, and a sign-off test. |
| [CHECKLIST.md](CHECKLIST.md) | The same controls as tick boxes, readable on GitHub. |
| [ASSET_CLASSES.md](ASSET_CLASSES.md) | Every class of technology that uses public-key cryptography, what is exposed, the migration direction and the controls that apply. |
| [INVENTORY_TEMPLATE.csv](INVENTORY_TEMPLATE.csv) | Column layout for the cryptographic inventory, with one example row. The workbook version scores risk automatically. |
| [REGULATORY_MAP.md](REGULATORY_MAP.md) | Dates and expectations by jurisdiction, with the status of each instrument. |
| [SOURCES.md](SOURCES.md) | Source register with a verification grade for every source. |
| [data/](data) | CSV source of truth. Edit these, then rebuild. |
| [tools/build.py](tools/build.py) | Rebuilds the Markdown files and the workbook from the CSV files. |

## How the checklist is organised

108 controls in twelve domains, following the six transition phases of the G7 Cyber Expert Group roadmap (S06) and the five phases in the OSFI bulletin (S07).

1. Governance and accountability
2. Discovery and inventory
3. Data classification and risk assessment
4. Crypto-agility and architecture
5. Third parties and supply chain
6. Migration execution
7. Network and perimeter security (firewalls, VPNs, gateways, load balancers)
8. AI and data platforms (models, training data, vector stores, agents, signed artifacts)
9. Testing and validation
10. Monitoring, response and contingency
11. Regulatory alignment and assurance
12. Migration complete: closure and sign-off

Each control has a tier (1 Foundation, 2 Core, 3 Advanced), the evidence an assessor should be able to see, and the basis: a source ID, or `Practice` where the control is good practice without a single regulator source.

## How to tell migration is complete

Migration is complete when every closure control (CLS-01 to CLS-07) is Complete. The core tests are:

- every in-scope asset in the inventory is migrated to an approved quantum-resistant or hybrid mechanism, or carries a time-bound approved exception;
- an independent rescan finds no quantum-vulnerable public-key algorithm on in-scope assets beyond those exceptions;
- critical third parties have attested to PQC support in production;
- the institution has rehearsed a controlled algorithm change, and the board has signed off with a residual risk statement.

The Progress sheet in the workbook shows "Ready for sign-off" only when all closure controls are Complete.

## Dates that matter

| Source | Date | What it says |
|---|---|---|
| FINMA Guidance 05/2026 | mid-2027 | PQC roadmap recommended, under a strategy approved by the governing body |
| EU roadmap | end 2026 / end 2030 / end 2035 | start; high-risk use cases; the rest |
| UK NCSC | 2028 / 2031 / 2035 | plan; priority migration; complete |
| G7 Cyber Expert Group | 2030-32 / 2035 | most critical systems; overall target |
| NIST IR 8547 (final, Oct 2026) | after 2030 / after 2035 | quantum-vulnerable public-key algorithms deprecated; disallowed |

NIST IR 8547 changed between draft and final. The 2024 draft deprecated only the 112-bit parameter sets after 2030. The final text deprecates all approved quantum-vulnerable public-key algorithms after 2030 regardless of key size. Earlier material that says RSA-3072 or P-256 stays acceptable until 2035 is out of date.

## Verification status

Every source carries a grade in [SOURCES.md](SOURCES.md). Two sources (G7 roadmap, OSFI bulletin) were read in full. Most others were confirmed from the primary publisher's page and corroborated by independent summaries, including the CISA, NSA and NIST factsheet (S16) and the joint AI data security guidance (S18). Several (FIPS 203 to 206 pages, MAS circular, PCI DSS text, NSA CNSA 2.0 dates) rest on secondary reporting and are graded C. Open those primaries and confirm wording and dates before this checklist is shared outside your organisation.

## Rebuilding

```
python3 tools/build.py
```

Requires Python 3 and openpyxl. Edit `data/*.csv` first. The workbook formulas are plain COUNTIF and COUNTIFS, so it opens in Excel and LibreOffice without macros.

## Changes

See [CHANGELOG.md](CHANGELOG.md).
