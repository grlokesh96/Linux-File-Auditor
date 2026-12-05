# Security Policy

## Supported Versions

Security fixes are provided for the latest version on the `main` branch. Older commits and forks are not guaranteed to receive updates.

| Version | Supported |
| --- | --- |
| Latest `main` | Yes |
| Older versions | No |

## Reporting a Vulnerability

**Do not disclose suspected vulnerabilities in public GitHub issues, discussions, or pull requests.**

Please report security vulnerabilities privately using [GitHub's private vulnerability reporting](https://github.com/grlokesh96/Linux-File-Auditor/security/advisories/new), if enabled. If that option is unavailable, contact the repository maintainer through their [GitHub profile](https://github.com/grlokesh96) to arrange a private reporting channel. Do not include exploit details in a public message.

Include, where possible:

- A concise description and potential impact
- Affected version or commit, environment, and reproduction steps
- A minimal proof of concept with **redacted** paths, names, credentials, and file contents
- Suggested mitigations, if known

The maintainer will review reports as availability permits. No fixed response or remediation timeline is guaranteed. Please coordinate disclosure after a fix or mitigation is available.

## Security Considerations

Linux File Auditor examines filesystem metadata and can identify potentially sensitive files. When using it:

- Scan only directories and systems you are authorized to inspect.
- Run with the least privileges required; avoid root unless explicitly necessary.
- Treat generated reports as sensitive: file paths, permissions, ownership, and findings may expose internal system details.
- Keep reports in restricted locations and review their contents before sharing or sending notifications.
- Never commit credentials, `.env` files, tokens, or generated reports containing sensitive data.
- Store Slack and Discord webhook URLs in environment variables or a secret manager, never in source code.
- Review the code before running it against production systems.

## Scope

Relevant reports include unauthorized file access, symlink or path traversal problems, command execution, exposed secrets, unsafe report handling, and notification credential leaks.

Thank you for helping keep this project secure.
