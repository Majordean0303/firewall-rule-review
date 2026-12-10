# Changelog

Changes for Firewall Rule Review are tracked independently from the other network applications.

## [2.1.0] - 2026-12-10

### Added
- Refreshed desktop shell that matches the rest of the suite: compact title bar, collapsible navigation with direct links to Rules, Compliance, Evidence Guide, Review Alerts and Reports, and a status strip with the current import summary.
- **Settings** page with System, Dark (default) and Light themes, interface scale presets from 75% to 125%, and default site label and import vendor.
- **About & System** page with version and build details, an inline update check with release notes and download progress, developer and support links, a **Buy Me a Coffee** button, the release history and a capability summary.
- Automatic background update check on startup. When a newer release exists, an **Update vX.Y.Z** button appears in the title bar and opens the update review in **About & System**.
- Live zoom from the title bar or with <kbd>Ctrl</kbd> + <kbd>+</kbd>, <kbd>Ctrl</kbd> + <kbd>-</kbd> and <kbd>Ctrl</kbd> + <kbd>0</kbd>, with automatic scaling on 150% and 175% laptop displays.
- Two new review alert checks: disabled rules retained in the rulebase, and missing hit counters. Review alerts now cover 20 checks in seven alert types.

### Security & Reliability
- In-app updates download only from this repository's GitHub Releases over HTTPS, require a SHA-256 checksum in the release manifest, verify the installer before running it, and upgrade silently before relaunching the app.
- Recognised secrets (pre-shared keys, SNMP communities and SNMPv3 keys, password hashes, server keys, private keys and API tokens) are redacted from evidence panes, copied evidence and report exports.
- The Windows installer is per-user and needs no administrator rights.

### Changed
- PDF and Word reports share one severity-ordered findings register (top 60 rules); the Excel workbook keeps the full inventory. Coverage notes now appear earlier in both reports.
- An empty filtered CSV export now contains the column headers only.

## [2.0.0] - 2026-11-23

### Review Engine & Scorecard
- **Security scorecard:** A–F grade and 0–100 posture score across six domains: Least Privilege & Access Control (30%), Threat Prevention & Encryption (25%), Policy Hygiene & Optimization (15%), Logging & Forensic Visibility (15%), Device Control-Plane Hardening (15%), and Evidence Confidence.
- **Critical risk cap:** The overall score is capped at 58 (grade D or F) while active, uninspected any-to-any permit rules exist.
- **Review alerts:** Automated checks covering any-to-any rules, lateral movement and database exposure (SMB, RPC, LDAP, SQL, Redis, NFS), zone wildcards, negated selectors, broad networks, application bypass, cleartext protocols, administrative ports, shadowed, bi-directional and zero-hit rules, log forwarding and device hardening.
- **Compliance mapping:** Policy and configuration findings mapped to CIS Controls v8.1, NIST CSF 2.0, NIST SP 800-53 Rev. 5, NIST SP 800-41 Rev. 1, ISO/IEC 27001:2022, PCI DSS v4.0.1, SOC 2, the HIPAA Security Rule and GDPR Article 32.
- **Rule inspector:** Risk triggers, remediation steps and audit findings shown next to each selected policy.
- **Shadowing:** Redundant shadowing (same action) is separated from conflict shadowing (opposite action, rated High).

### Reports
- **PDF report:** Executive A4 summary with scorecard, domain bars, review alerts, compliance matrix and a priority risk register.
- **Word report (`.docx`):** Editable headings, tables, remediation sections and verification commands. Microsoft Office is not required.
- **Excel workbook (`.xlsx`):** Dashboard, policy category sheets, security alerts, compliance summary and evidence, command requirements and required evidence.
- **Other formats:** JSON, Markdown and filtered CSV.

### Parsing
- Palo Alto PAN-OS brace-format configuration and Fortinet FortiOS `.conf` parsing now extracts hostname, serial, firmware, HA status, NTP, SNMPv3, syslog forwarding, administrator lockout, trusted hosts and interface cleartext access.
- FortiOS imports keep VDOMs separate, keep unknown hit counters as unknown, and validate configuration structure.

## [1.x] - Earlier releases

- Initial firewall policy review with Palo Alto and Fortinet CSV import, risky port and cleartext detection, NIST and CIS tables, bi-directional and unused rule detection, and Excel export.
