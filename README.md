# Post-Quantum Security

A free, public post-quantum cryptography migration checklist and resource set - 108 controls across 12 domains, covering the full cryptographic estate.

**Narendra Karki - CISSP | CISM | CISA | CAISP | CMCPSE**

---

## Why this exists

Quantum computers will break the public-key cryptography that secures almost everything: firewalls, VPNs, websites, AI platforms, digital signatures, payments, certificates, and cloud infrastructure. The threat is not theoretical - NIST has set hard deadlines, and adversaries may already be recording encrypted traffic to decrypt later.

Most organisations have no line item for quantum readiness on their risk register. No cryptographic inventory. No migration timeline.

This repository provides the starting point.

---

## What is here

### Post-quantum migration checklist (v1.1)

108 controls in 12 domains, built for any organisation that depends on public-key cryptography.

| Domain | Controls | Covers |
|---|---|---|
| Governance and strategy | GOV-01 to GOV-10 | Board mandate, risk ownership, budget, policy, reporting |
| Cryptographic inventory | INV-01 to INV-12 | Discovery, classification, dependency mapping, coverage matrix |
| Risk assessment | RSK-01 to RSK-08 | Data lifetime analysis, harvest-now exposure, threat modelling |
| Migration planning | MIG-01 to MIG-13 | Prioritisation, algorithm selection, crypto-agility, roadmap |
| Implementation | IMP-01 to IMP-10 | Hybrid mode, testing, performance, rollback, interoperability |
| Key management | KEY-01 to KEY-08 | KMS and HSM upgrades, key lifecycle, ceremony updates |
| PKI and certificates | PKI-01 to PKI-08 | CA hierarchy, certificate migration, revocation, automation |
| Network and perimeter | NET-01 to NET-10 | Firewalls, VPNs, TLS inspection, firmware, hardware limits |
| AI and data platforms | AIS-01 to AIS-11 | AI inventory, model traffic, harvest exposure, signed artifacts |
| Vendor and supply chain | VEN-01 to VEN-08 | Vendor roadmaps, contract clauses, SLA updates |
| Monitoring and operations | MON-01 to MON-06 | Algorithm enforcement, downgrade detection, incident response |
| Assurance and compliance | ASR-01 to ASR-04 | Audit, regulatory alignment, sign-off |

### Supporting files

- **PQC_Migration_Checklist.xlsx** - the working checklist with status drop-downs, a progress sheet, sign-off test, and risk scoring
- **CHECKLIST.md** - the same 108 controls as tick boxes
- **ASSET_CLASSES.md** - 14 asset classes with coverage status
- **INVENTORY_TEMPLATE.csv** - cryptographic inventory column layout with risk scoring
- **REGULATORY_MAP.md** - migration deadlines by jurisdiction (US, EU, UK, G7, Switzerland, Australia)
- **SOURCES.md** - source register with verification grades

---

## Regulatory timeline (summary)

| Jurisdiction | Key dates |
|---|---|
| US (NIST IR 8547) | Quantum-vulnerable algorithms deprecated after 2030, disallowed after 2035 |
| US (EO 14412 / OMB M-26-15) | Federal high-value systems to PQC by 2030/2031; five-phase timeline to 2035 |
| US (NSA CNSA 2.0) | New NSS acquisitions support CNSA 2.0 from January 2027 |
| EU | Start transition by end of 2026; high-risk by 2030; complete by 2035 |
| UK (NCSC) | Discovery and planning by 2028; priority migration by 2031; complete by 2035 |
| G7 Cyber Expert Group | Most critical systems by 2030-32; overall by 2035 |
| Switzerland (FINMA) | Board-approved strategy; roadmap recommended by mid-2027 |
| Australia (ASD/ACSC) | Transition plans by end of 2026; no new classical asymmetric by end of 2030 |

---

## How to use this

1. Start with the **CHECKLIST.md** or the **Excel workbook** - pick whichever fits your workflow.
2. Run a **cryptographic inventory** using the inventory template. Score each asset for risk.
3. Map your exposure against the **regulatory deadlines** for your jurisdiction.
4. Build a **migration roadmap** using the checklist domains as your structure.
5. Track progress in the workbook's progress sheet and use the sign-off test when ready.

The risk scoring method in the inventory template is a starting framework, not a regulatory requirement. Adjust it to your organisation's risk appetite.

---

## Accuracy and verification

Every control traces to a source in the source register. Sources are graded:

- **Grade A** - primary text read in full (enacted legislation, NIST standard, official advisory)
- **Grade B** - primary text located and key sections verified
- **Grade C** - confirmed through secondary sources only; primary text not yet read in full

Where a source is grade C, the register says so. Do not strengthen claims beyond what the source grade supports.

The accuracy register in the concept document records corrections made during the build, including two lines softened on 2 December 2026 to match what the agencies actually state.

---

## What this is not

- **Not legal advice.** Have your legal counsel, CISO, or compliance team review before adopting.
- **Not a product.** Free and public, no paywall, no sign-up.
- **Not a certification.** This is a practical tool, not an exam or accreditation.

---

## Related

- [AI Governance Series](https://github.com/NarendraKarki/ai-governance) - an eight-part AI governance library covering acceptable use policies, risk registers, bias and fairness testing, vendor assessment, incident response, and human oversight across 13 jurisdictions.

---

## License

This work is licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE.md).

You are free to share and adapt this material for any purpose, including commercial, as long as you give appropriate credit.

---

*Narendra Karki - CISSP | CISM | CISA | CAISP | CMCPSE*
*ORCID: 0009-0002-5757-8615*
*Free and public - educational, not legal advice*

## PQC Scanner

`scanner/` holds the PQC Scanner (`pqc-scan`): a read-only, deterministic scanner for TLS and SSH endpoints. It reports key-exchange, certificate and host-key exposure against the NIST IR 8547 schedule, and writes an inventory CSV in the columns of `pqc-migration/INVENTORY_TEMPLATE.csv` plus a Word or PDF assessment report. See [scanner/README.md](scanner/README.md). Educational, not legal advice.
