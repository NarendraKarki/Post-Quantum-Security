#!/usr/bin/env python3
"""Entry point: python3 pqc_scan.py <targets>  (see pqc_scan/cli.py)."""
import sys

from pqc_scan.cli import main

if __name__ == "__main__":
    sys.exit(main())
