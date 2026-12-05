# Linux File Auditor

![Platform](https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black) ![Language](https://img.shields.io/badge/language-Python-3776AB?logo=python&logoColor=white) ![License](https://img.shields.io/badge/license-Apache%202.0-blue)

Read-only Linux file discovery and metadata security auditing with multi-format reports and optional Slack and Discord alerts.

[Quick start](#quick-start) · [Interactive walkthrough](#interactive-walkthrough) · [CLI reference](#cli-reference) · [Security](#security-and-limitations)

## Features

- Discover large and potentially inactive regular files.
- Review ownership, permissions, size, modification and access age, and inferred MIME type.
- Flag sensitive filenames, unsafe permissions, SUID/SGID bits and unresolved identities.
- Generate HTML, PDF, Excel, CSV, Word and JSON summary reports.
- Send aggregate severity counts to Slack and Discord.
- Use severity-based exit codes for automation.

## How it works

```mermaid
flowchart LR
 A[Linux directory] --> B[Metadata scan]
 B --> C[Risk classification]
 C --> D[Local reports]
 C --> E[Optional summary alerts]
```

## Repository structure

```text
Linux-File-Auditor/
├── file_discovery.py  # CLI, scanner, reporting and notifications
├── requirements.txt  # Report generation dependencies
├── README.md         # Setup and usage guide
├── SECURITY.md       # Vulnerability reporting policy
├── LICENSE           # License terms
└── .gitignore        # Local artifacts and environments
```

## Quick start

Use Linux or WSL on Windows. Python 3.11+ is recommended; the scanner uses Linux/POSIX ownership APIs. Git and pip are required.

<details open>
<summary><b>1. Install prerequisites (Ubuntu/Debian)</b></summary>

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip
```

</details>

<details open>
<summary><b>2. Clone and install dependencies</b></summary>

```bash
git clone https://github.com/grlokesh96/Linux-File-Auditor.git
cd Linux-File-Auditor
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python file_discovery.py --help
```

</details>

<details open>
<summary><b>3. Run your first audit</b></summary>

```bash
umask 077
mkdir -p reports
python file_discovery.py "$HOME" --output "reports/audit-$(date +%s)" --formats html csv
```

Open the generated audit.html in a local browser. Start with a small directory if your home directory is large. Each output directory must be new.

</details>

## Interactive walkthrough

The following collapsible examples are copy-and-run commands, not a hosted interactive application.

<details>
<summary><b>Try a safe sample scan</b></summary>

```bash
demo=$(mktemp -d)
printf 'demo only\n' > "$demo/.env"
chmod 644 "$demo/.env"
truncate -s 110M "$demo/large.bin"
python file_discovery.py "$demo" --output "reports/demo-$(date +%s)" --formats html csv
```

Expected findings: the dummy .env is High because it is readable by group/others; the large file is Low. The sparse sample file has a logical size of 110 MiB.

</details>

<details>
<summary><b>Customize thresholds and exclusions</b></summary>

```bash
python file_discovery.py "$HOME" --large-mib 50 --stale-days 30 \
  --exclude "$HOME/.cache" --exclude "$HOME/.local/share/Trash" \
  --output "reports/custom-$(date +%s)" --formats html xlsx
```

Exclusions match full paths using shell-style patterns. Quote patterns to avoid shell expansion.

</details>

<details>
<summary><b>Generate all report formats</b></summary>

```bash
python file_discovery.py "$HOME/Documents" --output "reports/full-$(date +%s)"
```

Use an existing directory in place of Documents if needed.

</details>

<details>
<summary><b>Configure Slack or Discord alerts</b></summary>

Create an incoming webhook in your authorized workspace/channel. Enter the URL without echoing it or placing it in shell history:

```bash
read -rsp 'Slack webhook URL: ' SLACK_WEBHOOK_URL; echo
export SLACK_WEBHOOK_URL
# Optional: configure Discord instead of or alongside Slack.
# read -rsp 'Discord webhook URL: ' DISCORD_WEBHOOK_URL; echo
# export DISCORD_WEBHOOK_URL
python file_discovery.py "$HOME/Documents" --notify \
  --output "reports/notify-$(date +%s)" --formats html
unset SLACK_WEBHOOK_URL DISCORD_WEBHOOK_URL
```

At least one valid webhook must be configured when --notify is used. Redirects are rejected. Only aggregate counts are sent, not report attachments or file paths. The code accepts HTTPS endpoints on hooks.slack.com and discord.com. Never commit webhook URLs.

</details>

<details>
<summary><b>Use a severity gate in CI or scheduled jobs</b></summary>

```bash
python file_discovery.py . --formats csv --fail-on High \
  --output "reports/gate-$(date +%s)"
echo "Exit code: $?"
```

Exit 3 means a finding meets or exceeds the configured severity. Exit 2 takes precedence for scan or notification errors.

</details>

## CLI reference

| Option | Purpose | Default |
|---|---|---|
| root | Directory to scan (required) | — |
| --output | New output directory | UTC timestamped audit directory |
| --large-mib | Large-file threshold | 100 |
| --stale-days | Modification and access age threshold | 90 |
| --exclude | Repeatable path glob | None |
| --cross-mounts | Include other filesystems | Off |
| --formats | html pdf xlsx csv docx | All five |
| --notify | Send configured webhook summaries | Off |
| --fail-on | Low, Medium, High or Critical | Disabled |

| Exit code | Meaning |
|---|---|
| 0 | Completed without scan errors or triggered gate |
| 2 | Invalid arguments, scan/report errors or notification failure |
| 3 | Severity gate triggered |

## Report outputs

| File | Purpose |
|---|---|
| summary.json | Counts by severity and scan errors (always generated) |
| audit.html | Browser-readable inventory |
| audit.csv | Data analysis and automation |
| audit.xlsx | Filterable inventory and summary |
| audit.pdf | Printable audit |
| audit.docx | Editable audit |

## Troubleshooting

| Problem | Resolution |
|---|---|
| Permission denied | Scan an authorized directory; review errors in summary.json. |
| Output already exists | Choose a fresh output directory. |
| Missing Python module | Activate .venv and reinstall requirements.txt. |
| Webhook failure | Check HTTPS URL, allowed host and network connectivity. |
| Slow or memory-heavy scan | Narrow the root, exclude large trees and choose fewer formats. |

## Security and limitations

- Run with least privilege; do not use sudo for routine audits.
- Scans regular-file metadata, not file contents; sensitive-file detection is heuristic, not a secret scanner.
- Access times may be unreliable with noatime/relatime mounts. Inactive does not mean safe to delete.
- Symlinks encountered during traversal are skipped; the supplied root is resolved. Explicit roots under /proc, /sys and /dev are rejected. Other filesystems are skipped by default.
- Reports contain sensitive paths and identities. Store them securely under the ignored reports/ directory; default audit-* directories are ignored. Output must be new and cannot traverse symlinked directory components. Use a trusted parent directory.
- No automatic deletion or permission remediation. Findings require human review.
- Large scans accumulate rows in memory. Automated tests and CI are provided.

See [SECURITY.md](SECURITY.md) for responsible disclosure and [LICENSE](LICENSE) for license terms.

## Development and CI

The implementation is split into `linux_file_auditor/scanner.py`, `reporting.py`, `notifications.py`, `models.py` and `cli.py`. The original script remains supported. Install the package with `python -m pip install .` for the `linux-file-auditor` command.

```bash
python -m pip install -r requirements.txt -r requirements-dev.txt
ruff check .
python -m pytest --cov=linux_file_auditor
bandit -r linux_file_auditor -ll
pip-audit -r requirements.txt
```

CI runs on Linux across Python 3.11, 3.12 and 3.14. Ruff initially gates syntax and Pyflakes checks; formatting and broader lint rules are deferred. Bandit gates medium/high severity findings. Tests use synthetic data and do not send real notifications.

## Slack Block Kit and report links

Incoming webhooks send structured messages only; they cannot upload PDF attachments. Set `AUDIT_REPORT_URL` optionally to an existing HTTPS report portal protected by authentication and authorization. The auditor does not upload, host, or verify access controls on reports. Do not use public buckets, presigned URLs, or URLs containing credentials or tokens. The link is visible to the Slack channel. Leave it unset for local-only reports.

Each report is staged privately and atomically published on success. A failed format does not prevent other formats from being attempted; `summary.json` records per-format outcomes and the CLI returns 2 on partial failure. Notifications are skipped on report failure. Webhook HTTP 429 and selected 5xx responses receive bounded retries; duplicates remain possible. Ambiguous transport failures are not retried.

### Python security baseline

Python 3.11 or newer is required because Pillow 13.0.0 (the security-fixed release for the reported Pillow 12.3.0 advisories) does not support Python 3.10. Upgrade the interpreter before installing dependencies. CI retains pip-audit without advisory exclusions.
