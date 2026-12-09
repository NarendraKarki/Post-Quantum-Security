# Security and responsible use

## Scan only what you are allowed to scan

pqc-scan opens ordinary TLS and SSH connections and reads what the server offers. That is the same thing a browser or an SSH client does before it connects, and nothing is exploited, but the usual rule still applies: scan systems you own or have written authorisation to assess. Scanning a third party's systems without permission may breach their terms of use or the law where you are. The lab in `tests/lab.py` exists so that you can see every behaviour of the tool without pointing it at anyone.

## What the tool sends

- TLS: standard ClientHello messages, including one hand-built ClientHello that offers post-quantum key-exchange groups. The post-quantum key share is a placeholder with the correct format; the handshake does not complete and no application data is sent.
- SSH: the client identification string `SSH-2.0-pqc_scan_0.1` and nothing else. The server's KEXINIT is read; no key exchange or authentication takes place.
- Nothing is written to any server, no credentials are used, and no vulnerability is exercised.

## What the tool collects

Hostnames, ports, negotiated algorithms, certificate details (subject, issuer, serial, validity, public key) and the labels you put in the targets file. A scan of a real estate is sensitive information about that estate: treat `scan.json`, the inventory CSV and the report accordingly. The tool does not send results anywhere.

## Certificate validation

The first handshake validates the chain against the local trust store. If that fails, the tool records the failure as a finding and repeats the handshake without validation so that internal and self-signed endpoints can still be inventoried. The tool is not a trust decision; it tells you what it saw. `--no-verify` skips the validated attempt.

## Dependencies

One runtime dependency (`cryptography`) and two optional ones for the report (`python-docx`, `matplotlib`). Pin them in your environment if you run the tool in a pipeline. The code uses no `eval`, no shell, and one `subprocess` call with a fixed argument list, used only to ask LibreOffice to convert the report to PDF when `--format pdf` is requested.

## Static analysis

The repository is checked with ruff (rules E, F, W, I, B, UP, S) and bandit; both pass clean. The two lines that set `verify_mode = CERT_NONE` carry `nosemgrep` markers with the justification above them. If your pipeline reports anything, open an issue with the rule ID.

## Reporting a problem

Open an issue describing the target type (TLS, SSH or certificate file), the command used, the output, and what you expected. If the problem concerns a specific third-party host, anonymise it. Hand checks with `openssl s_client` or `ssh -vv` (see docs/METHODOLOGY.md section 5) are the quickest way to show a disagreement.

---

*Educational tool. Not legal advice, not a compliance determination.*
