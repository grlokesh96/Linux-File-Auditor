#!/usr/bin/env python3
"""Compatibility entry point for the Linux file auditor."""
from linux_file_auditor.cli import main as main
from linux_file_auditor.scanner import scan as scan, inspect as inspect
from linux_file_auditor.reporting import reports as reports, display_text as display_text, safe_cell as safe_cell
from linux_file_auditor.notifications import notify as notify

if __name__ == "__main__":
    raise SystemExit(main())
