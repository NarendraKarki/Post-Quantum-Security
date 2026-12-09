# Changelog

## 0.1.0 - 8 December 2026

First release.

- TLS scan: protocol, cipher suite, leaf certificate (key, signature algorithm, validity), legacy TLS 1.0/1.1 and static-RSA acceptance checks.
- Raw TLS 1.3 ClientHello probe offering X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024; reports the group the server selects, HelloRetryRequest included; parses ServerKeyExchange on TLS 1.2 for the curve or DHE prime size.
- SSH scan: banner and KEXINIT (key exchange, host key, ciphers, MACs); post-quantum key exchange detection.
- Certificate files (PEM or DER, single file or directory).
- Assessment split into harvest-now-decrypt-later exposure (key exchange) and signature exposure (authentication), plus hygiene issues to fix regardless of quantum.
- Risk score and priority using the Post-Quantum-Security checklist's inventory method.
- Output: terminal table, JSON, CSV in the inventory template layout, Markdown.
- Post-Quantum Readiness Assessment report (--format docx / pdf): executive summary, charts, findings by priority, regulatory timeline, roadmap, methodology, appendices.
- Lab estate (tests/lab.py): seven local endpoints in different cryptographic states, with a synthetic targets CSV.
- Certificate chains validated first; a validation failure is recorded as a finding and the scan continues unverified.
- Schedule reference: NIST IR 8547 final (27 October 2026).
