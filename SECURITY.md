# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
(**Security → Report a vulnerability** on this repository). Include affected component/version, impact, and repro
steps. We aim to acknowledge within 3 business days and to ship a fix or mitigation for high-severity issues within
30 days, coordinating disclosure with you. Good-faith research is welcome; please avoid privacy violations, data
destruction and service degradation.

## Scope highlights
- Redaction bypasses (a secret format we should catch but don't) — please include a *fake* sample.
- Prompt-injection techniques that escape the untrusted-data fence on receive.
- Authorization flaws in the team server (cross-org access, privilege escalation, link abuse).
- Integrity bypasses (accepting a tampered or mis-signed packet).

## Supported versions
The latest minor release receives security fixes.

See [docs/security/threat-model.md](docs/security/threat-model.md) for the threat model.
