# Source register

What this tool relies on, at what grade, and what it does not hold and therefore does not assert. Grades: **A** primary text read in full; **B** primary text located and the relied-on sections verified; **C** confirmed through secondary sources only; **carried** believed correct, not re-read for this release. Checklist references (S01 to S18) are to the source register of the Post-Quantum-Security repository, which this register extends rather than repeats.

Last reviewed: 8 December 2026.

| Ref | Document | Issuer and date | Grade | Relied on for |
|---|---|---|---|---|
| S01 | NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final) | NIST, 27 Oct 2026 | B | Deprecation after 2030 and disallowance after 2035 for every quantum-vulnerable public-key algorithm at every approved strength; symmetric algorithms not affected |
| S02 | FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM) | NIST, 13 Aug 2024 | B | ML-KEM-768 encapsulation-key size (1184 bytes), 12-bit coefficient packing, modulus check on input (section 7.2) |
| S03 | FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA) | NIST, 13 Aug 2024 | B | Named as the signature replacement |
| S04 | FIPS 205, Stateless Hash-Based Digital Signature Standard (SLH-DSA) | NIST, 13 Aug 2024 | B | Named as the signature replacement |
| S05 | FIPS 206, FN-DSA (Falcon) | NIST, in development | C | Named as forthcoming only |
| T01 | draft-ietf-tls-ecdhe-mlkem, Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3 | IETF TLS working group, current draft | B | Group codepoints 0x11EB, 0x11EC, 0x11ED; client key-share layout (ML-KEM ek then X25519); confirmed against a live OpenSSL 3.5.9 server |
| T02 | IANA TLS Supported Groups registry | IANA | B | Classical group codepoints; pure ML-KEM codepoints 0x0200 to 0x0202 |
| T03 | RFC 8446, TLS 1.3 | IETF, Aug 2018 | B | ClientHello and ServerHello layout; HelloRetryRequest random value; supported_versions and key_share extensions |
| T04 | RFC 5246, TLS 1.2 | IETF, Aug 2008 | B | ServerKeyExchange layout for ECDHE (RFC 8422) and DHE |
| T05 | RFC 8996, Deprecating TLS 1.0 and TLS 1.1 | IETF, Mar 2021 | carried | Legacy protocol findings |
| T06 | RFC 4253, SSH Transport Layer Protocol | IETF, Jan 2006 | B | Identification string, binary packet format, KEXINIT name-lists |
| T07 | OpenSSH release notes 8.5, 8.8, 9.0, 9.9, 10.0 | OpenSSH project | carried | sntrup761 and ML-KEM key-exchange availability and defaults; ssh-rsa disabled by default from 8.8 |
| N01 | NIST SP 800-131A rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths | NIST, Mar 2019 | carried | RSA and DH below 2048 bits, SHA-1 signatures and 3DES disallowed; HMAC with SHA-1 still acceptable |
| N02 | FIPS 186-5, Digital Signature Standard | NIST, Feb 2023 | carried | DSA no longer approved for signature generation |
| S06 | G7 Cyber Expert Group, coordinated roadmap for the financial sector | G7 CEG, Jan 2026 | A | Report section 4 |
| S08 | FINMA Guidance 05/2026, Quantum Computing | FINMA, 9 Jul 2026 | B | Report section 4 |
| S09 | Timelines for migration to post-quantum cryptography | NCSC, Mar 2025 | B | Report section 4 |
| S10 | Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography | EU NIS Cooperation Group and Commission, 23 Jun 2025 | B | Report section 4 |
| S12 | Advisory MAS/TCRS/2024/01 | MAS, 20 Feb 2024 | C | Report section 4 |
| S15 | PCI DSS v4.0.1 requirement 12.3.3 | PCI SSC | C | Report section 4 |
| S16 | Quantum-Readiness: Migration to Post-Quantum Cryptography (joint factsheet) | CISA, NSA and NIST, 17 Aug 2023 | B | Report section 4; the wording "could be targeting" long-lived data |
| S17 | CNSA 2.0 advisory and FAQ | NSA, 2022 | C | Report section 4; dates from a secondary summary |
| - | Executive Order 14412 and OMB Memorandum M-26-15 | White House and OMB, Jun 2026 | C | Report section 4; secondary sources only |

## Not held, therefore not asserted

- Primary texts of EO 14412, OMB M-26-15 and the NSA CNSA 2.0 advisory. The report names them with "secondary sources" in the status column and the tool does not cite them in findings.
- Any vendor's post-quantum roadmap or product configuration guidance. The tool names replacement algorithms, not vendor steps.
- Any estimate of when a cryptographically relevant quantum computer will exist. The tool reports the NIST schedule and the harvest-now-decrypt-later logic, not a date.
- Any regulator's view of this tool or of the scoring method. The scoring is the checklist's own template assumption.

## Web content

Web content was used only to confirm that a document exists and which version is current (for example the final publication of IR 8547 on 27 October 2026). It is never the authority for a claim; the primary document is.

---

*Narendra Karki - CISSP | CISM | CISA | CAISP | CMCPSE*
*Educational, not legal advice*
