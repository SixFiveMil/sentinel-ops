# Security & Privacy Policy

## Core Tenet: Zero PII & Telemetry Isolation

`sentinel-ops` is built as an environment-agnostic security toolkit intended for public sharing, community contribution, and enterprise auditing. 

### Data Protection Guardrails
1. **No Live Data Dumps**: The schema assessment tool inspects table metadata and column schemas using KQL `getschema` and Log Analytics metadata APIs. It intentionally **does not** dump sample rows of raw customer logs, preventing the accidental leakage of IPs, usernames, hostnames, or authentication tokens.
2. **Built-in Sanitization**: The toolkit includes an automated sanitizer (`--sanitize`) that masks Azure Subscription IDs, Tenant IDs, Workspace IDs, and internal domains before generating reports.
3. **Strict Ignore Rules**: All generated output directories (`output/`, `results/`, `reports/`, `data/`) and credential files (`.env`) are excluded from Git via [.gitignore](.gitignore).

## Reporting a Security Vulnerability

If you discover a security issue, sensitive data leak, or vulnerability in this project, please **do not open a public GitHub issue**. Instead, please report it privately via GitHub Security Advisories or by contacting the repository maintainers.
