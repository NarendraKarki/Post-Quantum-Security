# pqc-scan

A read-only scanner that tells you which cryptography an endpoint relies on today, whether each piece is quantum-vulnerable, and what NIST's transition schedule says about it. Output drops straight into the inventory template of the [Post-Quantum-Security](https://github.com/NarendraKarki/Post-Quantum-Security) migration checklist.

**Narendra Karki - CISSP | CISM | CISA | CAISP | CMCPSE**

Educational tool. Not legal advice, not a compliance determination, not a product.

---

## What it answers, per endpoint

| Question | How it is answered |
|---|---|
| Is recorded traffic exposed to harvest-now-decrypt-later? | By the key exchange the server actually selects. A raw TLS 1.3 ClientHello offers the hybrid post-quantum groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) alongside classical ones and reads which the server picks. For SSH, the server's KEXINIT list is read for mlkem768x25519-sha256 or sntrup761x25519. |
| Are signatures and authentication still classical? | From the certificate's public key and signature algorithm (TLS), or the host-key algorithms (SSH). As of December 2026 these are classical almost everywhere; the scanner records them so they sit in the inventory for the 2030/2035 schedule. |
| Is anything wrong regardless of quantum? | TLS 1.0/1.1 still accepted, static RSA key exchange still accepted (no forward secrecy), RSA below 2048 bits, SHA-1 signatures, 3DES/RC4/CBC, ssh-rsa with SHA-1, weak MACs, expired certificates. |
| What is the risk score and priority? | The checklist's inventory method (see Scoring). |
| What is the migration path? | Concrete next step for that endpoint type. |

The distinction between the first two rows is the point of the tool. Key exchange is the urgent part: traffic recorded today can be opened once a quantum computer exists. Signatures have no retroactive exposure; a forgery needs the quantum computer at the time of the attack. Both are on NIST's schedule, but they are not the same risk and the scanner reports them separately.

---

## How it fits with the checklist

The [Post-Quantum-Security](https://github.com/NarendraKarki/Post-Quantum-Security) repository holds a 108-control migration checklist, an inventory template and a regulatory map. This tool does the first practical step of that checklist for TLS, SSH and certificate endpoints: discover what is in use, classify it, score it, and write the result in the inventory's own columns. The report then turns a scan into something a risk committee can read. The checklist covers the rest of the estate (HSMs, KMS, code signing, VPN gateways, vendors) that no network scan can see.

---

## Install

Python 3.9 or later. One dependency.

```bash
git clone <this repository>
cd pqc-scanner
python3 -m pip install -r requirements.txt     # cryptography
python3 pqc_scan.py --version
```

No root, no raw sockets, no external services. The scanner opens ordinary TCP connections to the ports you name.

---

## Use

```bash
# One or more endpoints. A bare host means TLS on 443 and nothing else.
# Port 22 (or ssh://) means SSH; any other port is TLS on that port.
# One target is one port: there is no port sweep. List a host twice to scan two services.
python3 pqc_scan.py example.com api.example.com:8443 ssh://bastion.example.com

# A certificate file or a directory of them (PEM or DER)
python3 pqc_scan.py cert:/etc/ssl/certs/server.pem

# A targets file: .txt (one per line) or .csv (with the inventory columns)
python3 pqc_scan.py -f examples/targets.csv

# Output formats: table (default), json, csv (inventory layout), md, docx, pdf
python3 pqc_scan.py -f examples/targets.csv --format csv -o inventory.csv
python3 pqc_scan.py -f examples/targets.csv --format json -o scan.json

# The assessment report (Word, and PDF if LibreOffice is installed)
python3 -m pip install python-docx matplotlib
python3 pqc_scan.py -f targets.csv --format pdf -o PQ_Readiness --org "Example Bank" --author "Your name"

# Every finding, not just the summary
python3 pqc_scan.py example.com -v
```

Options: `--timeout` (seconds per connection, default 6), `--workers` (parallel scans, default 8), `--no-legacy` (skip the TLS 1.0 / 1.1 / static-RSA acceptance checks), `--no-probe` (skip the raw ClientHello probe), `--no-verify` (skip certificate-chain validation), `--ssh` (treat bare targets as SSH).

Certificate chains are validated against the local trust store first. If validation fails, the scan repeats without validation so the endpoint is still inventoried, and the failure is recorded as a finding (`certificate chain not trusted`). Expected for internal CAs and self-signed endpoints; worth a look anywhere else.

### Targets CSV

Only `target` is required. The other columns are carried into the report and the inventory export, and three of them feed the risk score.

```
target,port,protocol,asset_id,asset_class,label,business_function,location,owner,vendor,data_lifetime_years,internet_facing,vendor_controlled,notes
api.example.com,443,tls,A-014,Web API and mobile channels,Public API,Payments,DMZ,Head of Platform,,10,yes,no,
bastion.example.com,22,ssh,A-022,Interbank partner and third-party links,Partner SFTP bastion,File exchange,DMZ,Infrastructure,,7,yes,no,
```

`protocol` is `tls`, `ssh` or `cert`. `internet_facing` and `vendor_controlled` take yes/no.

### Reading the table

```
api.example.com:443  [Public API]
  TLSv1.3  |  key exchange: secp256r1  |  authentication: RSA-2048  |  symmetric: AES-256-GCM (TLS_AES_256_GCM_SHA384)
  harvest-now-decrypt-later exposure: YES  (secp256r1)
  signature / authentication exposure: YES  (RSA-2048, RSA PKCS#1 v1.5 with SHA-256; deprecated after 2030, disallowed after 2035)
  risk score: 10  priority: High
  migration path: Enable TLS 1.3 with hybrid X25519MLKEM768 at the edge ...
  note: Server answered with HelloRetryRequest asking for secp256r1.
```

That server was offered X25519MLKEM768 first and asked for P-256 instead: it does not do post-quantum key exchange yet. A server that does will show `key exchange: X25519MLKEM768` and `harvest-now-decrypt-later exposure: NO`.

### The assessment report

`--format docx` (or `pdf`) writes a Post-Quantum Readiness Assessment from the scan: cover and document control; executive summary with headline figures and charts; estate overview ranked by score; one finding per endpoint with what was observed, why it matters, the recommended action, owner and suggested target date; the regulatory timeline; a sequenced roadmap tied to the checklist's control domains; methodology, scoring and limitations; and appendices with every raw finding, the source register with verification grades, and a glossary. The disclaimer is on every page. `--org` names the organisation on the cover and `--author` sets "Prepared by" and the file metadata. Needs `python-docx`; charts need `matplotlib`; PDF needs LibreOffice, otherwise open the .docx and export.

### A lab estate to test against

`python3 tests/lab.py` starts seven endpoints on 127.0.0.1 in different states (post-quantum edge, classical TLS 1.3, TLS 1.2-only, an ATM console with RSA-1024 and TLS 1.0, a static-RSA file portal, a current OpenSSH bastion, a legacy SFTP server) and writes `lab_targets.csv` describing them as a synthetic bank. Scan it with `python3 pqc_scan.py -f lab_targets.csv`. The post-quantum TLS profile needs Python on OpenSSL 3.5 or later; the script says if it had to skip it.

### CSV export

`--format csv` writes one row per target with the exact column headings of `INVENTORY_TEMPLATE.csv` in the checklist repository, so the file can be pasted into the Inventory sheet of the workbook. Columns the scanner cannot know (asset ID, owner, business function, target date) come from your targets CSV or stay blank for you to fill in.

---

## Scoring

The score is the inventory template's method, reproduced so that scanner output and hand-filled rows rank the same way:

```
risk score = vulnerability points x data-lifetime band
             + 1 if internet-facing
             + 1 if vendor-controlled or hard to update

vulnerability points   Yes 3 (classical key exchange)
                       Partly 2 (post-quantum key exchange, classical signatures; or not determined)
                       No 0
data-lifetime band     10 years or more 3, 5 to 9 years 2, under 5 years 1, not given 2
priority               High 7 or more, Medium 4 to 6, Low 1 to 3
```

Missing inputs are stated in the Notes column rather than guessed. The method is a starting assumption of the template, not a regulator's rule; the headline line above the score carries the nuance the number cannot.

---

## What it does not do

- It does not complete a post-quantum handshake. The ML-KEM key share in the probe is a well-formed placeholder (coefficients below q, as FIPS 203 requires the server to check), not a real key, so the connection ends after ServerHello. Nothing is decrypted.
- It records whether the chain validated against the local trust store, but a trust decision is yours: the scan continues unverified after a failure so that internal and self-signed endpoints are inventoried too.
- It does not see inside encrypted TLS 1.3 handshakes, so the signature algorithm actually negotiated is inferred from the certificate's key type.
- It only sees the leaf certificate on Python versions before 3.13.
- It does not scan code, HSMs, KMS, VPN appliances' IKE configuration, or anything behind authentication. Those need the checklist's other controls (INV-01 to INV-12).
- It does not know your data lifetimes or business context. Give them in the targets CSV.
- A server's answer depends on the client it sees. The probe imitates a modern browser; a TLS-terminating proxy or CDN in front of the origin answers for it.

---

## Sources and verification

| Source | Used for | Status |
|---|---|---|
| NIST IR 8547, Transition to Post-Quantum Cryptography Standards, final, 27 October 2026 | Deprecation after 2030 and disallowance after 2035 for all quantum-vulnerable public-key algorithms, regardless of key size; symmetric algorithms unaffected | Located at the NIST publication page; dates verified 2 December 2026 |
| FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), 13 August 2024 | Replacement algorithms; the encapsulation-key format and modulus check used by the probe | Located at csrc.nist.gov |
| FIPS 206 (FN-DSA) | Named as in development | Not yet published; do not cite a date |
| NIST SP 800-131A rev. 2 | Classical status of RSA/DH below 2048, SHA-1 signatures, 3DES | Carried from general knowledge; confirm before quoting |
| RFC 8996 | TLS 1.0 and 1.1 deprecated | Carried |
| draft-ietf-tls-ecdhe-mlkem and IANA TLS Supported Groups registry | Codepoints 0x11EB, 0x11EC, 0x11ED | Codepoints verified against a live OpenSSL 3.5 server in the test suite; confirm the draft's status before quoting |
| OpenSSH release notes | mlkem768x25519-sha256 (9.9, default in 10.0), sntrup761x25519 (8.5, default in 9.0) | Carried; confirm against the release notes before quoting |

Where a row says "carried", the statement is believed correct but has not been re-read against the primary text for this release. The scanner's output cites the schedule reference on every run so the reader knows what it was checked against.

---

## Tests and checks

```bash
python3 -m unittest discover -s tests -v
ruff check .
bandit -q -r pqc_scan pqc_scan.py
semgrep scan --config p/python --config p/security-audit --config p/secrets
```

`.github/workflows/ci.yml` runs the same four steps on Python 3.9 and 3.12. The two unverified-TLS lines in `pqc_scan/tls.py` carry `nosemgrep` markers with the reason in the docstring above them: the unverified handshake is taken only after a verified one has failed and been recorded, or for capability checks that carry no data.

Twenty-four tests: catalogue rules, ClientHello construction, ML-KEM key-share format, ServerHello and HelloRetryRequest parsing, ServerKeyExchange parsing, SSH KEXINIT parsing against a fake OpenSSH server (modern and legacy lists), target parsing, scoring bands, and live handshakes against three local TLS servers (post-quantum default, classical-only, TLS 1.2-only). The live tests need Python linked against OpenSSL 3.5 or later and skip otherwise.

---

## Documentation

- [docs/METHODOLOGY.md](docs/METHODOLOGY.md): exactly what each probe sends and reads, how observations become findings, the scoring, the limitations, and how to reproduce a result with openssl and ssh.
- [docs/VERIFICATION_NOTES.md](docs/VERIFICATION_NOTES.md): every factual claim the tool makes with its basis and grade, the corrections recorded during the build, and the live checks performed.
- [docs/SOURCE_REGISTER.md](docs/SOURCE_REGISTER.md): the documents relied on, at what grade, and what is not held and therefore not asserted.
- [SECURITY.md](SECURITY.md): responsible use, what the tool sends and collects, static-analysis status.
- [CHANGELOG.md](CHANGELOG.md).

## Layout

```
pqc_scan.py              entry point
pqc_scan/
  catalog.py             algorithm rules and NIST schedule
  docx_report.py         the Word/PDF assessment report
  tls_probe.py           raw TLS 1.3 ClientHello probe for post-quantum groups
  tls.py                 TLS scan (ssl module + probe + legacy checks)
  ssh.py                 SSH banner and KEXINIT scan
  certs.py               certificate parsing (live or from files)
  targets.py             target list parsing
  scoring.py             assessment and risk score (checklist method)
  report.py              table, JSON, CSV (inventory layout), Markdown
  scanner.py             orchestration
  cli.py                 command line
data/algorithm_map.csv   the catalogue rules as a table
docs/                    methodology, verification notes, source register
examples/                sample target files and the sample report (synthetic lab estate)
tests/                   unit tests, local test servers, lab estate (lab.py)
```

---

## License

[Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE.md). Share and adapt freely, with attribution.

---

*Narendra Karki - CISSP | CISM | CISA | CAISP | CMCPSE*
*ORCID: 0009-0002-5757-8615*
*Educational, not legal advice*
