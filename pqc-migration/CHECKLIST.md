# Post-quantum cryptography migration checklist

Version 1.1, 1 December 2026. 108 controls in 12 domains.

Tick a box only when the evidence named in the row exists and has been reviewed. Tier 1 is Foundation, 2 is Core, 3 is Advanced. Source IDs are explained in [SOURCES.md](SOURCES.md); `Practice` means good practice with no single regulator source.

Covers the whole cryptographic estate: firewalls and VPNs, web and API channels, AI and data platforms, PKI, HSMs, signing, identity, backups, payments, third parties and custom code. Rows that do not apply to your sector can be marked Not applicable. Reference regulators are financial-sector. See [ASSET_CLASSES.md](ASSET_CLASSES.md).

A planning aid, not legal or regulatory advice. See the [README](README.md).

## Governance and accountability

- [ ] **GOV-01** (Tier 1, phase 1 Awareness and preparation) The board, or the equivalent governing body, has approved a post-quantum cryptography (PQC) strategy.  
  Evidence: Board or committee minute; approved strategy document. Basis: S08 S06
- [ ] **GOV-02** (Tier 1, phase 1 Awareness and preparation) A named executive owns the programme, with a cross-functional team (security, architecture, infrastructure, applications, procurement, risk, legal) and defined roles.  
  Evidence: Programme charter; RACI. Basis: S07 S06
- [ ] **GOV-03** (Tier 1, phase 1 Awareness and preparation) The programme is funded, with budget lines for inventory tooling, vendor upgrades, testing and hardware refresh.  
  Evidence: Approved budget; resourcing plan. Basis: Practice
- [ ] **GOV-04** (Tier 1, phase Continuous) Quantum-related cryptographic risk is recorded in the enterprise risk register and technology risk framework, with risk appetite stated.  
  Evidence: Risk register entry; risk appetite statement. Basis: S06 S08
- [ ] **GOV-05** (Tier 1, phase 1 Awareness and preparation) Policies, standards and procedures are updated for PQC: cryptography standard, key management, approved algorithm list, procurement.  
  Evidence: Versioned policy set with approval dates. Basis: S07
- [ ] **GOV-06** (Tier 2, phase 1 Awareness and preparation) Executives and technical teams are trained on quantum threats and quantum-safe solutions.  
  Evidence: Training content; attendance records. Basis: S07 S11
- [ ] **GOV-07** (Tier 1, phase 3 Risk assessment and planning) A migration roadmap exists with measurable milestones, dates and owners, and is reviewed at least once a year.  
  Evidence: Roadmap; review minutes. Basis: S07 S08 S09
- [ ] **GOV-08** (Tier 2, phase Continuous) Management and the board receive regular progress reports with metrics (inventory coverage, share of critical assets migrated, vendor readiness, open exceptions).  
  Evidence: Report pack; metric definitions. Basis: S11
- [ ] **GOV-09** (Tier 1, phase 1 Awareness and preparation) Every jurisdiction of operation is mapped to its quantum-related expectations, dates and owner (see REGULATORY_MAP).  
  Evidence: Completed regulator map. Basis: S06 S07 S08 S09 S10 S11
- [ ] **GOV-10** (Tier 3, phase 6 Validation and monitoring) Internal audit has planned coverage of the PQC programme.  
  Evidence: Audit plan entry; audit report. Basis: Practice

## Discovery and inventory

- [ ] **INV-01** (Tier 1, phase 2 Discovery and inventory) The inventory scope is defined and covers applications, infrastructure, network, cloud, endpoints, branch, ATM and POS estate, operational technology, and third-party services.  
  Evidence: Scope statement approved by the programme owner. Basis: S07 S14
- [ ] **INV-02** (Tier 1, phase 2 Discovery and inventory) A central inventory of cryptographic assets exists: algorithms, key sizes, protocols, keys, certificates, secrets, libraries and hardware modules.  
  Evidence: Inventory extract with asset owner for each row. Basis: S07 S15
- [ ] **INV-03** (Tier 1, phase 2 Discovery and inventory) Each inventory row records the purpose of the cryptographic use and where it is used.  
  Evidence: Inventory fields for purpose and location, populated. Basis: S15
- [ ] **INV-04** (Tier 2, phase 2 Discovery and inventory) Automated discovery supplements manual attestation: network scans of TLS, SSH and IPsec, code and binary scans, certificate and key management systems, cloud key services, HSM listings.  
  Evidence: Tool outputs; coverage report against scope. Basis: Practice
- [ ] **INV-05** (Tier 2, phase 2 Discovery and inventory) The inventory is held in a machine-readable form, such as a cryptographic bill of materials (CBOM), and is kept current through change management.  
  Evidence: CBOM or equivalent export; change-management linkage. Basis: S11 Practice
- [ ] **INV-06** (Tier 1, phase 2 Discovery and inventory) Quantum-vulnerable public-key use (RSA, Diffie-Hellman, ECDH, ECDSA, EdDSA, DSA) is flagged separately from symmetric and hash use that needs only parameter review.  
  Evidence: Inventory filter showing vulnerable and non-vulnerable counts. Basis: S01 S02
- [ ] **INV-07** (Tier 1, phase 2 Discovery and inventory) Sensitive data flows and communication paths are mapped: internet-facing, internal, interbank, partner, remote access.  
  Evidence: Data flow diagrams tied to inventory rows. Basis: S06 S07
- [ ] **INV-08** (Tier 2, phase 2 Discovery and inventory) Embedded and hard-to-update cryptography is identified: HSMs, firmware, payment terminals, ATMs, smart cards, mainframe, legacy applications.  
  Evidence: Register of constrained assets with upgrade path. Basis: S14 Practice
- [ ] **INV-09** (Tier 1, phase 2 Discovery and inventory) Third-party cryptographic dependencies are inventoried and linked to the vendor register.  
  Evidence: Dependency list cross-referenced to VND controls. Basis: S06 S07
- [ ] **INV-10** (Tier 1, phase Continuous) The inventory has a named owner and is reviewed at least every 12 months and after significant change.  
  Evidence: Review log; owner assignment. Basis: S15
- [ ] **INV-11** (Tier 2, phase 2 Discovery and inventory) Capability gaps are identified: skills, tooling, and products that do not yet support standardised PQC algorithms.  
  Evidence: Gap register with remediation owner. Basis: S06
- [ ] **INV-12** (Tier 2, phase 2 Discovery and inventory) A coverage matrix (the Asset classes sheet) shows, for every asset class, whether it is fully inventoried, partly inventoried or not started, and the gaps have owners and dates.  
  Evidence: Completed Asset classes sheet; gap list. Basis: S16 Practice

## Data classification and risk assessment

- [ ] **RSK-01** (Tier 1, phase 3 Risk assessment and planning) Data is classified by how long it must stay confidential, including regulatory retention periods.  
  Evidence: Classification scheme with confidentiality lifetime field. Basis: S07 S13 S14
- [ ] **RSK-02** (Tier 1, phase 3 Risk assessment and planning) Harvest-now, decrypt-later exposure is assessed for each channel: data in transit over public networks, backups and archives, stored encrypted data, third-party transfers.  
  Evidence: Exposure assessment per data flow. Basis: S07 S08 S13
- [ ] **RSK-03** (Tier 1, phase 3 Risk assessment and planning) Systems and functions are rated for criticality and systemic importance, and the most critical are identified for earliest migration.  
  Evidence: Criticality ratings; list of priority systems. Basis: S06
- [ ] **RSK-04** (Tier 2, phase 3 Risk assessment and planning) A documented scoring method (for example data lifetime, exposure, criticality, migration complexity, vendor dependency) is applied to each inventoried asset.  
  Evidence: Scoring method; scored inventory. Basis: Practice
- [ ] **RSK-05** (Tier 1, phase 3 Risk assessment and planning) A migration priority list is approved and linked to the roadmap.  
  Evidence: Approved priority list; roadmap cross-reference. Basis: S06 S07
- [ ] **RSK-06** (Tier 2, phase 3 Risk assessment and planning) Assets that cannot be migrated have documented compensating controls and risk acceptance.  
  Evidence: Exception register entries. Basis: S12
- [ ] **RSK-07** (Tier 2, phase 3 Risk assessment and planning) Signature and authentication risk is assessed separately from confidentiality risk: long-lived signatures, certificates, code signing, firmware roots of trust, legal documents.  
  Evidence: Signature and trust-anchor risk assessment. Basis: S08 S14
- [ ] **RSK-08** (Tier 2, phase 3 Risk assessment and planning) Scenarios in which a cryptographically relevant quantum computer arrives earlier than expected are defined, with the triggers that would accelerate the plan.  
  Evidence: Scenario paper; trigger list. Basis: S07 S12

## Crypto-agility and architecture

- [ ] **ARC-01** (Tier 1, phase 3 Risk assessment and planning) An architecture standard requires cryptographic agility: algorithms, key sizes and parameters can change without redesigning the application.  
  Evidence: Architecture standard; design review checklist. Basis: S07 S08 S12 S14
- [ ] **ARC-02** (Tier 2, phase 3 Risk assessment and planning) Cryptography is provided through approved libraries, key management services and HSMs, not embedded ad hoc in applications.  
  Evidence: Reference architecture; exceptions list. Basis: S14
- [ ] **ARC-03** (Tier 1, phase 3 Risk assessment and planning) An approved algorithm list shows permitted, transitional, deprecated and prohibited algorithms with dates, aligned to FIPS 203, 204 and 205 and to NIST IR 8547.  
  Evidence: Approved algorithm list with owner and version. Basis: S01 S02 S03 S04
- [ ] **ARC-04** (Tier 2, phase 3 Risk assessment and planning) The decision on hybrid key establishment (classical plus PQC) is documented for each use case where assurance or interoperability requires it.  
  Evidence: Decision record per use case. Basis: S14 S01
- [ ] **ARC-05** (Tier 3, phase 3 Risk assessment and planning) FN-DSA (FIPS 206) and HQC are tracked and are not used in production until their standards are final and implementations are validated.  
  Evidence: Standards watch log; position statement. Basis: S05 S01
- [ ] **ARC-06** (Tier 2, phase 3 Risk assessment and planning) The effect of larger keys and signatures is assessed: message size limits, latency, HSM throughput, certificate chain length, payment message formats.  
  Evidence: Performance and compatibility assessment. Basis: S14
- [ ] **ARC-07** (Tier 2, phase 3 Risk assessment and planning) Cryptographic modules and libraries come from validated implementations wherever your regulator or policy requires validation.  
  Evidence: Module list with validation status. Basis: Practice
- [ ] **ARC-08** (Tier 2, phase 3 Risk assessment and planning) Downgrade protection and safe rollback are designed so a PQC rollout cannot be forced back to classical-only without detection.  
  Evidence: Design notes; test results. Basis: Practice

## Third parties and supply chain

- [ ] **VND-01** (Tier 1, phase 2 Discovery and inventory) All vendors, service providers and partners that supply cryptographic functions are identified and ranked by criticality.  
  Evidence: Vendor register with criticality rating. Basis: S06 S07
- [ ] **VND-02** (Tier 1, phase 3 Risk assessment and planning) Each critical vendor has been asked for its PQC roadmap: product versions, dates, algorithms, hybrid support.  
  Evidence: Vendor responses on file. Basis: S12 S08
- [ ] **VND-03** (Tier 2, phase 3 Risk assessment and planning) Contracts require cryptographic agility, notice of cryptographic changes, support for standardised PQC algorithms, and migration support within set timeframes.  
  Evidence: Clause library; contracts updated or scheduled. Basis: Practice
- [ ] **VND-04** (Tier 1, phase 3 Risk assessment and planning) Cloud, CDN, payment processor, card scheme, interbank messaging, market infrastructure, core banking and HSM providers each have a documented migration date and an assessed dependency.  
  Evidence: Dependency map with vendor dates. Basis: S06
- [ ] **VND-05** (Tier 2, phase 3 Risk assessment and planning) Vendor timelines are compared with your roadmap, gaps are escalated, and an exit or alternative exists for vendors without a credible plan.  
  Evidence: Gap analysis; escalation record. Basis: Practice
- [ ] **VND-06** (Tier 3, phase 6 Validation and monitoring) Vendor migration status is reassessed at least annually and at contract renewal.  
  Evidence: Reassessment log. Basis: Practice
- [ ] **VND-07** (Tier 3, phase Continuous) The institution takes part in sector forums and supervisory working groups to share practice and vendor intelligence.  
  Evidence: Membership and participation record. Basis: S13 S06

## Migration execution

- [ ] **MIG-01** (Tier 1, phase 4 Migration execution) Migration sequencing is approved: priority systems first, including data that must stay confidential for years and internet-facing key exchange.  
  Evidence: Approved sequence; milestone dates. Basis: S06 S07
- [ ] **MIG-02** (Tier 1, phase 4 Migration execution) Internet-facing services (web, API, mobile, remote access, VPN) offer PQC or hybrid key establishment where the client and server stack allow.  
  Evidence: Configuration evidence; scan showing negotiated groups. Basis: S01 S02 S14
- [ ] **MIG-03** (Tier 2, phase 4 Migration execution) Internal service-to-service, data-centre and administrative links (TLS, mTLS, IPsec, SSH) use PQC or hybrid mechanisms according to priority tier.  
  Evidence: Configuration baselines; scan results. Basis: S01
- [ ] **MIG-04** (Tier 2, phase 4 Migration execution) Interbank, partner and market-infrastructure connections have an agreed PQC capability and timetable with each counterparty.  
  Evidence: Counterparty agreements or exchange records. Basis: S06
- [ ] **MIG-05** (Tier 1, phase 4 Migration execution) The PKI hierarchy has a plan for PQC signature algorithms (ML-DSA, SLH-DSA, and FN-DSA once final), and certificate rotation at scale has been proven.  
  Evidence: PKI migration plan; rotation test record. Basis: S03 S04 S01
- [ ] **MIG-06** (Tier 1, phase 4 Migration execution) Code-signing and firmware-signing roots of trust are migrated or scheduled early, because deployed devices and software stay in service for years.  
  Evidence: Signing roadmap; key ceremony plan. Basis: Practice
- [ ] **MIG-07** (Tier 2, phase 4 Migration execution) The HSM fleet and key management service support PQC algorithms through upgrade or replacement.  
  Evidence: HSM capability matrix; upgrade schedule. Basis: S14 Practice
- [ ] **MIG-08** (Tier 2, phase 4 Migration execution) Long-term stored data and archives have a re-protection strategy using quantum-resistant key establishment, and symmetric key sizes are reviewed.  
  Evidence: Archive protection plan. Basis: S12 S07
- [ ] **MIG-09** (Tier 2, phase 4 Migration execution) Card and payment channels (processing, PIN and key distribution, POS, ATM, tokenisation, wallets) are assessed with schemes and processors, and PCI DSS inventory feeds the plan.  
  Evidence: Payment channel assessment. Basis: S15
- [ ] **MIG-10** (Tier 3, phase 4 Migration execution) Customer-facing and legal signatures (e-signature, statements, contracts, notarised records) have a long-term validation or re-signing approach.  
  Evidence: Approach paper; pilot result. Basis: Practice
- [ ] **MIG-11** (Tier 2, phase 4 Migration execution) Authentication is addressed: single sign-on, token signing keys, assertion and JWT signing, FIDO and identity providers.  
  Evidence: Identity cryptography plan. Basis: Practice
- [ ] **MIG-12** (Tier 2, phase 4 Migration execution) Custom applications have updated libraries, no hard-coded algorithms, and published developer guidance.  
  Evidence: Code scan results; developer guide. Basis: S07
- [ ] **MIG-13** (Tier 3, phase 4 Migration execution) AI and data platforms (model registries, signed artifacts, training data, vector stores, pipelines) are in migration scope and are tracked through the AIS controls.  
  Evidence: Scope confirmation; AIS control status. Basis: S18 Practice
- [ ] **MIG-14** (Tier 1, phase 4 Migration execution) Quantum-vulnerable algorithms are retired on the dates in the approved list, and any legacy exception is registered.  
  Evidence: Decommission schedule; exception register. Basis: S01
- [ ] **MIG-15** (Tier 3, phase 4 Migration execution) Each migration change follows standard change, rollback and communication procedures, including notice to affected customers and partners.  
  Evidence: Change records. Basis: Practice

## Network and perimeter security

- [ ] **NET-01** (Tier 1, phase 2 Discovery and inventory) Every firewall, VPN gateway, load balancer, reverse proxy, web application firewall, secure web and email gateway, SD-WAN and proxy that terminates, inspects or originates encrypted traffic is in the inventory, with its cryptographic functions, software version and vendor.  
  Evidence: Inventory rows per device; export from network management or configuration tools. Basis: S16 S07
- [ ] **NET-02** (Tier 1, phase 2 Discovery and inventory) Site-to-site and remote-access VPNs (IPsec, TLS VPN, zero-trust access) are inventoried with their key exchange, authentication and certificate algorithms and the confidentiality lifetime of the traffic they carry.  
  Evidence: VPN inventory with algorithm fields and data-lifetime rating. Basis: S16 Practice
- [ ] **NET-03** (Tier 1, phase 3 Risk assessment and planning) Each firewall, VPN, load balancer and network vendor has stated in writing the product version and date from which it supports hybrid or PQC key exchange, PQC-capable certificates and signed firmware.  
  Evidence: Vendor responses held in the vendor register. Basis: S16 S07
- [ ] **NET-04** (Tier 1, phase 4 Migration execution) Where a device decrypts, inspects or proxies TLS, it is confirmed to pass PQC and hybrid key exchange end to end, or the gap is documented, because an inspection point can force traffic back to classical-only.  
  Evidence: Test results per inspection point; documented exceptions. Basis: Practice
- [ ] **NET-05** (Tier 2, phase 4 Migration execution) VPNs and links that carry data with a long confidentiality lifetime use a PQC or hybrid key exchange, or an interim measure such as mixing pre-shared symmetric keys into the key exchange, until the gateway supports PQC natively.  
  Evidence: Configuration evidence; interim-measure register with end dates. Basis: Practice
- [ ] **NET-06** (Tier 2, phase 3 Risk assessment and planning) Network device firmware signing, secure boot and device identity certificates (for example 802.1X and device PKI) are identified and covered by the roadmap, with vendor confirmation of PQC-capable signing.  
  Evidence: Inventory rows; vendor confirmations. Basis: S17 Practice
- [ ] **NET-07** (Tier 2, phase 3 Risk assessment and planning) Network hardware that cannot be upgraded to PQC is identified with end-of-life dates, replacement budget and compensating controls (segmentation, shorter data retention, a PQC overlay).  
  Evidence: Hardware refresh plan; risk acceptances under RSK-06. Basis: Practice
- [ ] **NET-08** (Tier 3, phase 2 Discovery and inventory) Other network-borne cryptography is inventoried and assessed: wireless authentication, DNSSEC, email signing and encryption (S/MIME, DKIM), and time or timestamp signing.  
  Evidence: Inventory rows for each service. Basis: Practice
- [ ] **NET-09** (Tier 2, phase 5 Migration testing) Network devices are tested under PQC handshakes: larger handshake messages, packet fragmentation and MTU, session set-up rate, CPU load and throughput.  
  Evidence: Capacity and performance test report. Basis: S14
- [ ] **NET-10** (Tier 3, phase 6 Validation and monitoring) Network telemetry reports the share of sessions using classical-only, hybrid and PQC key exchange, legacy protocol versions and unexpected downgrades, and feeds the MON-06 metrics.  
  Evidence: Dashboard or report; trend over time. Basis: Practice

## AI and data platforms

- [ ] **AIS-01** (Tier 1, phase 2 Discovery and inventory) An AI inventory covers hosted and in-house models, AI-enabled applications, agents and tools, vector stores, training and fine-tuning datasets, prompt and response logs and pipelines, and each entry links to its rows in the cryptographic inventory.  
  Evidence: AI register with cryptography columns; link to INV rows. Basis: S18 Practice
- [ ] **AIS-02** (Tier 1, phase 2 Discovery and inventory) Calls to hosted AI services (APIs, copilots, software with AI features) are mapped with the vendor, transport protocol, key exchange and certificate algorithms, and the sensitivity and confidentiality lifetime of the data in prompts and responses.  
  Evidence: AI traffic map; data-lifetime rating per use case. Basis: Practice
- [ ] **AIS-03** (Tier 1, phase 3 Risk assessment and planning) Harvest-now, decrypt-later exposure is assessed for AI channels and stores: prompts and responses in transit, prompt and response logs, embeddings, training and fine-tuning data, and backups.  
  Evidence: Exposure assessment per AI channel and store. Basis: S16 S07
- [ ] **AIS-04** (Tier 1, phase 3 Risk assessment and planning) A policy states which classes of data may go to which AI services, based on confidentiality lifetime (RSK-01), and unapproved AI use is detected through proxy, DNS or similar logs and reported.  
  Evidence: Approved-use policy; detection report. Basis: Practice
- [ ] **AIS-05** (Tier 1, phase 3 Risk assessment and planning) Vendors of hosted models and AI platforms have been asked for their PQC roadmap: hybrid key exchange on API endpoints, key custody for stored data, and signing of model artifacts. Answers are held in the vendor register.  
  Evidence: Vendor responses; gaps escalated under VND-05. Basis: S16 S07
- [ ] **AIS-06** (Tier 2, phase 4 Migration execution) Encryption at rest is confirmed for training and fine-tuning data, embeddings, vector stores, prompt logs and model weights. Key custody (customer or provider managed) and the algorithm that protects the data keys are recorded, and symmetric key sizes are reviewed.  
  Evidence: Per-store record: encryption, key custody, key-wrapping algorithm. Basis: S18 Practice
- [ ] **AIS-07** (Tier 2, phase 4 Migration execution) Models, datasets, container images and pipeline steps are digitally signed, and the signature algorithms are on the PQC roadmap with a plan for provenance records that must stay verifiable for years.  
  Evidence: Signing inventory; roadmap entry for each signature scheme. Basis: S18 S03 S04
- [ ] **AIS-08** (Tier 2, phase 4 Migration execution) Agent, tool and plugin connections, including tool servers, OAuth tokens, signed JWTs and API keys, are inventoried, and their transport and signing keys are assessed for quantum-vulnerable algorithms.  
  Evidence: Inventory of agent and tool connections with algorithm fields. Basis: Practice
- [ ] **AIS-09** (Tier 3, phase 3 Risk assessment and planning) Where confidential computing or hardware enclaves protect AI workloads, the attestation signature chains and the hardware vendor roadmaps are assessed.  
  Evidence: Assessment note per platform. Basis: Practice
- [ ] **AIS-10** (Tier 2, phase 3 Risk assessment and planning) Records of AI-assisted decisions that must be kept and verified for years (for example credit, fraud or surveillance decisions) have a long-term signature and timestamp validation or re-signing plan.  
  Evidence: Retention schedule; validation or re-signing plan. Basis: Practice
- [ ] **AIS-11** (Tier 2, phase 3 Risk assessment and planning) Prompt and response logs, embeddings and copies of training data have retention limits and secure deletion, because data already captured cannot be protected later.  
  Evidence: Retention rules; deletion evidence. Basis: S18

## Testing and validation

- [ ] **TST-01** (Tier 1, phase 5 Migration testing) Each migrated function has a test plan: functional, interoperability with counterparties, latency, and capacity under larger keys and signatures.  
  Evidence: Test plans and results. Basis: S06 S07
- [ ] **TST-02** (Tier 2, phase 5 Migration testing) Cryptographic correctness is tested: validated implementations, known-answer tests, negotiation and downgrade tests.  
  Evidence: Test evidence. Basis: Practice
- [ ] **TST-03** (Tier 2, phase 5 Migration testing) Failure and recovery are tested: rotation of keys and certificates at scale, rollback, HSM failover.  
  Evidence: Exercise records. Basis: Practice
- [ ] **TST-04** (Tier 2, phase 5 Migration testing) Pilots on representative workloads (web, API, signatures, cloud key management, CDN) are complete.  
  Evidence: Pilot reports. Basis: S11
- [ ] **TST-05** (Tier 3, phase 5 Migration testing) Independent verification (internal audit, external assessor or red team) covers the migrated high-priority functions.  
  Evidence: Assessment report. Basis: Practice
- [ ] **TST-06** (Tier 2, phase 5 Migration testing) Resilience and crisis exercises include a quantum scenario.  
  Evidence: Exercise scenario and after-action report. Basis: S06 S07
- [ ] **TST-07** (Tier 1, phase 5 Migration testing) A rescan after migration shows no quantum-vulnerable algorithm on in-scope assets, compared against the baseline inventory.  
  Evidence: Baseline and rescan reports. Basis: Practice

## Monitoring, response and contingency

- [ ] **MON-01** (Tier 1, phase 6 Validation and monitoring) Quantum computing progress, standards changes, cryptanalysis results and regulator guidance are monitored by a named owner on a set cadence.  
  Evidence: Watch log; owner assignment. Basis: S06 S12 S15
- [ ] **MON-02** (Tier 2, phase 6 Validation and monitoring) Triggers that accelerate the roadmap are defined (for example a new standard, a cryptanalytic result, a vendor deprecation).  
  Evidence: Trigger list; escalation path. Basis: S12
- [ ] **MON-03** (Tier 1, phase 6 Validation and monitoring) The incident response plan covers cryptographic compromise: emergency algorithm and key replacement, revocation and reissue, customer communication.  
  Evidence: Playbook; rehearsal record. Basis: S07
- [ ] **MON-04** (Tier 2, phase 6 Validation and monitoring) Disaster recovery covers cryptographic infrastructure (CA, HSM, key management) and has been tested.  
  Evidence: DR test report. Basis: S07
- [ ] **MON-05** (Tier 2, phase 6 Validation and monitoring) New deployments are gated on the approved algorithm list, and the inventory is reconciled with change management.  
  Evidence: Pipeline policy; reconciliation log. Basis: Practice
- [ ] **MON-06** (Tier 2, phase 6 Validation and monitoring) Metrics are tracked and reported: inventory coverage, share of assets with vulnerable cryptography, share of critical assets migrated, vendor readiness, exception ageing.  
  Evidence: Dashboard or report. Basis: S11

## Regulatory alignment and assurance

- [ ] **REG-01** (Tier 1, phase Continuous) Applicable regulators and expectations are identified for every jurisdiction, each with an owner and next date.  
  Evidence: Regulator map. Basis: S06 S07 S08 S09 S10 S11
- [ ] **REG-02** (Tier 1, phase Continuous) An evidence pack is maintained for supervisory engagement: strategy approval, roadmap, inventory summary, vendor register, test results.  
  Evidence: Evidence pack index. Basis: S08
- [ ] **REG-03** (Tier 1, phase 3 Risk assessment and planning) Roadmap dates are aligned to the earliest applicable jurisdictional milestone.  
  Evidence: Date alignment table. Basis: S08 S09 S10 S11
- [ ] **REG-04** (Tier 1, phase 2 Discovery and inventory) Where cardholder data is handled, PCI DSS 12.3.3 documentation and annual review are in place and linked to the PQC inventory.  
  Evidence: PCI inventory; review sign-off. Basis: S15
- [ ] **REG-05** (Tier 3, phase Continuous) Where a sector index is offered (for example the HKMA Quantum Preparedness Index), a self-assessment has been completed and the score recorded.  
  Evidence: Self-assessment record. Basis: S11
- [ ] **REG-06** (Tier 2, phase Continuous) Group entities follow a consistent approach, and local deviations are documented.  
  Evidence: Group standard; deviation register. Basis: S06
- [ ] **REG-07** (Tier 3, phase Continuous) Contract and customer statements about encryption and quantum readiness are reviewed by legal so that claims are accurate.  
  Evidence: Legal review record. Basis: Practice

## Migration complete: closure and sign-off

- [ ] **CLS-01** (Tier 1, phase 6 Validation and monitoring) Every in-scope asset is migrated to an approved quantum-resistant or hybrid mechanism, or carries a time-bound approved exception.  
  Evidence: Inventory report showing migrated status. Basis: S01 S06
- [ ] **CLS-02** (Tier 1, phase 6 Validation and monitoring) No quantum-vulnerable public-key algorithm remains in production on in-scope assets other than approved exceptions, confirmed by an independent rescan.  
  Evidence: Independent rescan report. Basis: S01
- [ ] **CLS-03** (Tier 1, phase 6 Validation and monitoring) Each exception has an owner, compensating controls, an expiry date and risk committee approval, and none runs past the NIST disallowance date without a recorded decision.  
  Evidence: Exception register. Basis: S01 S12
- [ ] **CLS-04** (Tier 1, phase 6 Validation and monitoring) Attestations are held from all critical third parties confirming PQC support in production.  
  Evidence: Vendor attestations. Basis: S06 S08
- [ ] **CLS-05** (Tier 2, phase 6 Validation and monitoring) Cryptographic agility is demonstrated by a rehearsed controlled change of algorithm or parameter without redesign.  
  Evidence: Rehearsal record. Basis: S07 S14
- [ ] **CLS-06** (Tier 1, phase 6 Validation and monitoring) The board or equivalent receives a completion report with a residual risk statement and signs off.  
  Evidence: Report and sign-off minute. Basis: S08
- [ ] **CLS-07** (Tier 1, phase 6 Validation and monitoring) Ongoing monitoring and an annual review cycle are in place, with the next review dated.  
  Evidence: Review calendar. Basis: S15 S06
