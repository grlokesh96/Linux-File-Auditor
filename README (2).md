# Linux File Discovery & Security Auditor
Read-only metadata scanner for Linux, Python 3.10+. Run only on authorized systems.

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python file_discovery.py /var/log --output audit-logs
```
## Options
```bash
python file_discovery.py /home --large-mib 500 --stale-days 180 --output audit-home --fail-on High
python file_discovery.py /etc --formats html csv --output audit-etc --notify
```
Set SLACK_WEBHOOK_URL and/or DISCORD_WEBHOOK_URL securely in the environment before using --notify. Never commit webhook secrets. Notifications send aggregate counts only, not report attachments or sensitive paths. Full reports remain local. Output must be a new directory. Exit codes: 0 success, 2 incomplete scan/report or notification failure, 3 configured severity threshold reached.

## Limitations
Regular files only; symlinks skipped; /proc, /sys, /dev and other filesystems skipped by default (cross-mounts optionally enabled). Sensitive file detection is filename/path based, not content scanning. MIME is extension-based. Access timestamps are not reliable proof of disuse. POSIX mode checks do not evaluate ACLs or effective access. Scan is not an atomic snapshot; files can change during scanning. Reports contain sensitive paths and are created with restrictive permissions. Large inventories consume memory and can produce very large reports; select CSV for large scans. Webhook delivery was not live-tested. No automatic remediation.
