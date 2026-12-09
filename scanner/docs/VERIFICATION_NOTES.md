# Verification notes

Every factual claim the tool and the report make, where it comes from, and how far it has been checked. Corrections made during the build are recorded here rather than removed, in line with the standard used across the Post-Quantum-Security and AI Governance repositories.

Grades follow the checklist's source register: **A** primary text read in full; **B** primary text located and the relied-on sections verified; **C** confirmed through secondary sources only; **carried** believed correct, not re-read for this release.

Last reviewed: 8 December 2026.

---

## 1. Claims and their basis

| # | Claim made by the tool or report | Where it appears | Basis | Grade |
|---|---|---|---|---|
| 1 | Every approved quantum-vulnerable public-key algorithm (RSA, DH, ECDH, ECDSA, EdDSA, at every approved strength) is deprecated after 2030 and disallowed under NIST standards after 2035 | Every finding; report cover and section 4 | NIST IR 8547, Transition to Post-Quantum Cryptography Standards, final, 27 October 2026 | B |
| 2 | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) published 13 August 2024; FN-DSA (FIPS 206) in development | Replacement column; glossary | NIST CSRC PQC standardisation page | B |
| 3 | FIPS 203 requires the encapsulating party to check that every coefficient of the encapsulation key is below q = 3329 | METHODOLOGY 1.2; probe design | FIPS 203 section 7.2 (input validation for ML-KEM.Encaps); confirmed in practice: an OpenSSL 3.5.9 server answered the well-formed placeholder and the tool's tests depend on it | B |
| 4 | X25519MLKEM768 = 0x11EC, SecP256r1MLKEM768 = 0x11EB, SecP384r1MLKEM1024 = 0x11ED; client key share = ML-KEM ek (1184 bytes) followed by X25519 (32 bytes) | tls_probe.py | draft-ietf-tls-ecdhe-mlkem and the IANA TLS Supported Groups registry; codepoint and share layout confirmed by a live OpenSSL 3.5.9 server selecting 0x11EC in the test suite, and by cloudflare.com and www.google.com selecting it on 8 December 2026 | B |
| 5 | Symmetric ciphers (AES, ChaCha20) and hashes are not broken by Shor; Grover halves the effective key length in theory; AES-128 remains approved | Symmetric findings | NIST IR 8547 (symmetric algorithms section); general cryptographic literature | B / carried |
| 6 | TLS 1.0 and 1.1 are deprecated | Legacy findings | RFC 8996 (March 2021) | carried |
| 7 | RSA and DH below 2048 bits, SHA-1 signatures and 3DES are disallowed classically; DSA is no longer approved for signature generation | Hygiene findings | NIST SP 800-131A rev. 2; FIPS 186-5 | carried |
| 8 | OpenSSH: sntrup761x25519-sha512 from 8.5 (default 9.0); mlkem768x25519-sha256 from 9.9 (default 10.0); ssh-rsa (SHA-1) disabled by default from 8.8 | SSH findings and replacement text | OpenSSH release notes | carried |
| 9 | No post-quantum SSH host-key algorithm ships in mainstream implementations as of December 2026 | SSH replacement text | Absence claim based on OpenSSH release notes to date; re-check before each release of this tool | carried |
| 10 | No public certificate authority issues post-quantum (ML-DSA) certificates as of December 2026 | Report, executive summary | Absence claim; re-check before each release | carried |
| 11 | EU: start by end 2026, high-risk by end 2030, rest by end 2035 | Report section 4 | EU coordinated implementation roadmap, 23 June 2025 (checklist S10) | B |
| 12 | UK NCSC: 2028 / 2031 / 2035 | Report section 4 | NCSC migration timelines, March 2025 (S09) | B |
| 13 | G7 CEG: 2035 overall, most critical systems 2030-32 | Report section 4 | G7 Cyber Expert Group roadmap, January 2026 (S06) | A |
| 14 | FINMA Guidance 05/2026: governing-body strategy, roadmap by mid-2027 | Report section 4 | FINMA, 9 July 2026 (S08) | B |
| 15 | EO 14412 and OMB M-26-15: federal high-value systems, key establishment by end 2030, signatures by end 2031 | Report section 4 | Secondary sources only; the report's status column says so | C |
| 16 | NSA CNSA 2.0: signing exclusively CNSA 2.0 by 2030, all NSS by 2035 | Report section 4 | Secondary summary (S17); status column says so | C |
| 17 | CISA, NSA and NIST factsheet: roadmap, inventory, risk assessment, vendor engagement; threat actors could be targeting long-lived data | Report section 4 and glossary wording | Factsheet of 17 August 2023 (S16) | B |
| 18 | Risk-score method | Scoring everywhere | Post-Quantum-Security checklist, INVENTORY_TEMPLATE and README; the method is the template's own assumption | A (own document) |

---

## 2. Corrections recorded during the build (8 December 2026)

| Found | Problem | Correction |
|---|---|---|
| Unit test | `"group1" in name` also matched diffie-hellman-group16-sha512, flagging a sound key exchange as weak | Match `"group1-"` |
| Scan of github.com:22 | rsa-sha2-512 host keys were flagged as a hygiene issue because the key size is not visible in KEXINIT and "size unknown" fell into the "below 2048" branch | Unknown size is reported as "RSA (size not visible)" with status ok |
| Scan of github.com:22 | ssh-rsa (SHA-1) was hidden by de-duplication of the RSA family | ssh-rsa reported separately whenever offered |
| Scan of cloudflare.com from macOS | Report read "TLSv1.2 with X25519MLKEM768": the local LibreSSL handshake reached only TLS 1.2 while the raw probe reached TLS 1.3 | The probe's result is reported as the server's capability, with a note naming the local library |
| Unit test | ServerKeyExchange for DHE begins with the prime length, whose high byte can equal the ECDHE curve_type value | Parser dispatches on the negotiated cipher suite |
| Unit test | HMAC-SHA-1 MACs were flagged as weak; HMAC with SHA-1 remains approved | Only MD5 and 96-bit truncated MACs are flagged |
| Lab estate | A server offering no post-quantum key exchange crashed the SSH summary (misplaced slice); the unit tests called the SSH scanner directly and missed the path through the orchestrator | Fixed; regression test through the orchestrator added; any unexpected error in one target now becomes a failed row instead of stopping the scan |
| Review | Certificate validation was disabled outright | Validation runs first; a failure is recorded as a finding and the scan repeats unverified |
| Review | A certificate file reported "harvest-now-decrypt-later exposure: UNKNOWN" | Certificates report N/A: no key exchange to assess |
| Lab estate | OpenSSL refused to load a 1024-bit test key at the default security level | The lab lowers the level before loading, as the real-world endpoint it imitates would |

---

## 3. Live checks performed

| Date | Target | Result | Consistent with |
|---|---|---|---|
| 8 Dec 2026 | cloudflare.com:443 | TLS 1.3, X25519MLKEM768, ECDSA P-256 certificate (Google Trust Services WE1), chain trusted | Cloudflare's published post-quantum deployment |
| 8 Dec 2026 | www.google.com:443 | TLS 1.3, X25519MLKEM768, ECDSA P-256 (Google Trust Services WE2), chain trusted | Google's published deployment |
| 8 Dec 2026 | github.com:22 | mlkem768x25519-sha256 offered first, sntrup761x25519 also offered; host keys ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512/256, ssh-rsa | GitHub's published SSH configuration |
| 8 Dec 2026 | nukesnroses.com:443 | TLS 1.3, X25519MLKEM768, RSA-2048 Let's Encrypt certificate, chain trusted | Expected for a CDN-fronted site |
| 8 Dec 2026 | Local lab (OpenSSL 3.5.9 servers) | PQ server selected 0x11EC; P-256-only server answered HelloRetryRequest for secp256r1; TLS 1.2 server gave X25519 in ServerKeyExchange; static-RSA server gave ServerHelloDone without ServerKeyExchange; TLS 1.0/1.1 acceptance detected | Expected by construction |

The sample report in `examples/` was generated from the lab estate, labelled synthetic on its cover. No real organisation has been assessed for publication.

---

## 4. Open items

- Items graded C or carried above are to be re-read against the primary text before any public statement that goes beyond what the README and report already say.
- Claims 9 and 10 are absence claims with a date; they will become false and must be re-checked at every release.
- FIPS 206 publication date: track; the tool names it only as "in development".

---

*Narendra Karki - CISSP | CISM | CISA | CAISP | CMCPSE*
*Educational, not legal advice*
