"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime

from . import __version__
from .report import render_table, to_csv, to_json, to_markdown
from .scanner import scan_all
from .targets import load_targets_file, parse_target_spec

EPILOG = """
examples:
  pqc_scan.py example.com                      scan one HTTPS endpoint
  pqc_scan.py example.com:8443 ssh://host.internal
  pqc_scan.py -f targets.csv --format csv -o inventory.csv
  pqc_scan.py cert:/etc/ssl/certs/server.pem   assess a certificate file
  pqc_scan.py -f targets.txt --format json -o scan.json

Read-only: the scanner opens TLS or SSH handshakes and reads what the
server offers. It sends no application data, attempts no authentication
and never completes a post-quantum key exchange (its ML-KEM key share is
a well-formed placeholder, not a real key).

Educational tool. Not legal advice, not a compliance determination.
"""


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="pqc_scan", description="Report which cryptography an endpoint relies on and whether it is "
        "quantum-vulnerable, against the NIST IR 8547 transition schedule.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("targets", nargs="*", help="host, host:port, tls://host:port, ssh://host[:port], cert:PATH")
    p.add_argument("-f", "--file", action="append", default=[],
                   help="targets file: .txt (one per line) or .csv (header row; see README)")
    p.add_argument("--ssh", action="store_true", help="treat bare targets as SSH (default port 22)")
    p.add_argument("--format", choices=("table", "json", "csv", "md", "docx", "pdf"), default="table",
                   help="docx and pdf produce the Post-Quantum Readiness Assessment report "
                        "(python-docx required; pdf also needs LibreOffice)")
    p.add_argument("--org", default="Scanned estate", help="organisation name on the report cover")
    p.add_argument("--author", default="pqc-scan", help="'Prepared by' on the report cover and file metadata")
    p.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    p.add_argument("--timeout", type=float, default=6.0, help="seconds per connection (default 6)")
    p.add_argument("--workers", type=int, default=8, help="parallel scans (default 8)")
    p.add_argument("--no-legacy", action="store_true",
                   help="skip the extra TLS 1.0 / 1.1 / static-RSA acceptance checks")
    p.add_argument("--no-probe", action="store_true",
                   help="skip the raw ClientHello probe for post-quantum groups")
    p.add_argument("--no-verify", action="store_true",
                   help="skip certificate-chain validation (default: validate first, and record a "
                        "failure as a finding before retrying unverified)")
    p.add_argument("-v", "--verbose", action="store_true", help="list every finding in the table output")
    p.add_argument("--version", action="version", version=f"pqc-scan {__version__}")
    args = p.parse_args(argv)

    default_proto = "ssh" if args.ssh else None
    targets = []
    for f in args.file:
        targets.extend(load_targets_file(f, default_proto))
    for spec in args.targets:
        targets.append(parse_target_spec(spec, default_proto))
    if not targets:
        p.print_usage(sys.stderr)
        print("error: give at least one target or a targets file", file=sys.stderr)
        return 2

    def progress(r):
        if args.format != "table" or args.output:
            status = "ok" if r.ok else f"failed ({r.error})"
            print(f"scanned {r.target.display}: {status}", file=sys.stderr)

    results = scan_all(targets, timeout=args.timeout, legacy_checks=not args.no_legacy,
                       run_probe=not args.no_probe, workers=args.workers, progress=progress,
                       verify=not args.no_verify)

    if args.format in ("docx", "pdf"):
        from .docx_report import build_docx, docx_to_pdf
        base = args.output or f"pqc_readiness_{datetime.now().strftime('%Y%m%d')}"
        base = base[:-5] if base.lower().endswith(".docx") else base[:-4] if base.lower().endswith(".pdf") else base
        docx_path = build_docx(results, base + ".docx", organisation=args.org, author=args.author)
        print(f"wrote {docx_path}", file=sys.stderr)
        if args.format == "pdf":
            if docx_to_pdf(docx_path, base + ".pdf"):
                print(f"wrote {base}.pdf", file=sys.stderr)
            else:
                print("PDF conversion needs LibreOffice (soffice); open the .docx and export to PDF instead",
                      file=sys.stderr)
    elif args.format == "table":
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                render_table(results, fh, verbose=args.verbose)
        else:
            render_table(results, sys.stdout, verbose=args.verbose)
    else:
        text = {"json": to_json, "csv": to_csv, "md": to_markdown}[args.format](results)
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            print(f"wrote {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(text)

    failed = sum(1 for r in results if not r.ok)
    return 1 if failed == len(results) else 0


if __name__ == "__main__":
    sys.exit(main())
