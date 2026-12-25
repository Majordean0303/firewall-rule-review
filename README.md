<img src="assets/logo.png" alt="Firewall Rule Review" width="80">

# Firewall Rule Review

[![Release Version](https://img.shields.io/badge/version-2.3.1-blue.svg)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/platform-Windows%20|%20macOS%20|%20Linux-lightgrey.svg)](#downloads)
[![Vendors](https://img.shields.io/badge/vendors-Palo%20Alto%20|%20Fortinet-red.svg)](#what-to-capture)
[![License](https://img.shields.io/badge/license-Freeware%20EULA-green.svg)](EULA.txt)
[![Author](https://img.shields.io/badge/developer-Yash%20Nalawde-orange.svg)](#author)

---

Review a Palo Alto Networks or Fortinet firewall rulebase from an exported file, without connecting to the firewall. Open a PAN-OS configuration backup, a FortiOS configuration, or a CSV/XLSX policy export. The app lists every rule in evaluation order, flags risky access, unused and shadowed rules, scores the policy across five security domains with an evidence confidence figure, maps the results to nine compliance frameworks and writes a handover report. **Missing evidence is reported as a gap, never as a pass**, so you can see what the review could not check.

[Downloads](#downloads) · [First review](#quick-start) · [Feature guide](#feature-guide) · [What to capture](#what-to-capture) · [Review alerts](#review-alerts) · [Compliance](#compliance) · [Reports](#reports) · [Support](#support)

![Policy review in dark mode with the rule list, risk markers and the selected rule's captured fields](assets/screenshots/policy-review-dark.png)

*Rules in v2.3.1 with the bundled eight-rule synthetic Palo Alto sample. The strip shows the review score and risk counts; the inspector on the right shows the findings and captured fields for the selected rule.*

> [!NOTE]
> **What's New in v2.3.1** (25 December 2026)
> - **Secrets in rule comments**: a password or key that follows its name, such as "password is" or "PSK is", is hidden in the app and in every report. Earlier versions could show it, so check reports you made before.
> - **New terms for third-party parts and Microsoft .NET**: they are in every package. The ZIP replaces the single program file.
> - **New logo**.
>
> **New in v2.3.0**, the same day
> - **No pass without proof**: the service alerts and the usage alerts show **Needs evidence** when the file cannot answer them, and port ranges and services for every TCP or UDP port are counted. The same file can score lower than in 2.2.0.
> - **FortiGate captures**: paged output, quotes that are never closed and repeated captures are handled, and lines that cannot be read are named.
> - **FortiGate settings**: an administrator open to every address, a disabled DoS policy or an SSL profile alone no longer counts as protection.
> - **Menu button**: opens and closes the side menu from the title bar.
> - **Linux**: installs for your own user without root, and the Linux and macOS archives keep the program executable.
>
> See the full [Changelog](CHANGELOG.md) for complete release details.

<a id="feature-guide"></a>

## Feature guide

| If you want to… | Open this part of the app | What to look for |
| --- | --- | --- |
| Know which commands or exports to collect | **Evidence guide** | [Collection commands and CSV templates](#what-to-capture) |
| Review every rule in order with its risk | **Rules** | [Rule views, search and the rule inspector](#read-the-rule-list) |
| See what the scan flagged and why | **Review alerts** | [20 checks with observation, impact, remediation and verification commands](#review-alerts) |
| Map findings to a standard for an audit | **Compliance** | [Nine frameworks with finding, evidence gap and manual review states](#compliance) |
| Hand the result to a customer or auditor | **Reports** | [PDF, Word, Excel, Markdown, JSON and filtered CSV](#reports) |
| Open or close the side menu, change theme or scale | Title bar | [Appearance and scaling](#appearance-and-scaling) |
| Check what an upgrade changes | **About** | [Release history and incoming release notes](#updates) |

<a id="downloads"></a>

## Download and install

Choose the package for the computer **running the review**. Each package includes everything needed to run the app; no separate runtime, Python environment or web server is required. The firewall itself is never contacted.

By downloading or using Firewall Rule Review you agree to its [terms](EULA.txt).

| Platform | Package from the v2.3.1 release | How to start |
| --- | --- | --- |
| Windows x64 | [Setup wizard](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v2.3.1/FirewallRuleReview_Setup.exe) | Run the installer, then open **Firewall Rule Review** from Start. No administrator rights are needed. |
| Windows x64, portable | [ZIP](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v2.3.1/FirewallRuleReview-win-x64.zip) | Extract the ZIP and run `FirewallRuleReview.exe`. |
| macOS | [Apple Silicon](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v2.3.1/FirewallRuleReview-osx-arm64.tar.gz) · [Intel](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v2.3.1/FirewallRuleReview-osx-x64.tar.gz) | Extract the archive and move `FirewallRuleReview.app` into Applications. |
| Linux | [x64](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v2.3.1/FirewallRuleReview-linux-x64.tar.gz) · [ARM64](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v2.3.1/FirewallRuleReview-linux-arm64.tar.gz) | Extract the archive and run `./install.sh`, or run `./FirewallRuleReview` in place. See [Install on Linux](#install-on-linux). |

[All release packages and checksums](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases)

<a id="install-on-linux"></a>

### Install on Linux

1. Download the archive for your computer. Substitute `linux-arm64` below on ARM64.
2. Extract it and run the installer. No `sudo` is needed:

   ```sh
   tar -xzf FirewallRuleReview-linux-x64.tar.gz
   cd linux-x64
   ./install.sh
   ```

3. Start **Firewall Rule Review** from your applications menu, or run `firewallrulereview` (`~/.local/bin/firewallrulereview` if `~/.local/bin` is not in your `PATH`).

The program goes to `~/.local/share/firewall-rule-review`; the installer empties that folder before copying, so keep nothing of your own there. Settings and logs are kept in `~/.config/FirewallRuleReview`.

- **Update:** extract the newer archive and run `./install.sh` again. Your settings stay. Close and reopen the app to use the new version.
- **Uninstall:** run `~/.local/share/firewall-rule-review/uninstall.sh`. Your settings and logs stay.
- **For all users:** `sudo ./install.sh --system` installs under `/opt/firewallrulereview`, and `sudo ./uninstall.sh --system` removes it. Version 2.2.0 installed there, so update such an installation this way.

<details>
<summary>macOS first launch</summary>

The macOS packages are not notarized. On first launch, Control-click **FirewallRuleReview.app**, choose **Open**, then confirm. Later launches open normally.

</details>

### System requirements

| | Minimum |
| --- | --- |
| Windows | Windows 10 or 11, x64 |
| macOS | macOS 14 or later (the versions Microsoft supports for .NET 10), Apple Silicon or Intel |
| Linux | x64 or ARM64 distribution with an X11 or Wayland desktop |
| Display | 1280 × 720 or larger; 150% and 175% scaling are compensated automatically |
| Network | None for the review. Update checks use HTTPS to GitHub Releases. |

<a id="quick-start"></a>

## Run your first review

1. Open **Evidence guide** and collect the commands for your vendor ([what to capture](#what-to-capture)). To review a spreadsheet instead, choose **Save CSV template…** for the expected column headers.
2. In the header, enter a **site name** for the report, leave the vendor on **Auto-detect** (or choose **Palo Alto** or **Fortinet**), and choose **Open evidence…**.
3. Select the backup or export: `.txt`, `.conf`, `.cfg`, `.csv` or `.xlsx`. The review runs locally; the status strip at the bottom shows the vendor, active, disabled, zero-hit, shadowed and quad-any counts.
4. Work through **Rules**, **Review alerts** and **Compliance**. Each list has a detail pane with the evidence and a **Copy** button.
5. Open **Reports** and export the formats you need.

<a id="read-the-rule-list"></a>

### Read the rule list

**Rules** opens on **All rules**, which holds every imported rule in evaluation order. Use **Rule view** to switch to a focused list such as Any source, destination and service, Administrative services, Database and file-sharing services, Cleartext services, Shadowed, Reverse-direction duplicates, Zero hits or Disabled, and **Search rule fields** to filter by any value. **Export view…** saves exactly the rules on screen as CSV.

The inspector shows the selected rule's findings and every captured field. On the **Compliance** page, **Device configuration checks** lists the control-plane settings found in a full configuration backup (management timeout, banner, password policy, management ACLs, NTP, SNMP, log forwarding and zone protection).

> [!TIP]
> Shadowing is reported in two forms. **Redundant** shadowing means an earlier rule with the same action already covers the traffic. **Conflict** shadowing means an earlier rule with the opposite action wins, which is rated High because the later rule never takes effect.

<a id="what-to-capture"></a>

## What to capture

The app accepts a configuration backup, operational command output, or a tabular policy export. A full configuration gives the most complete review: policy-only exports cannot show device hardening, so those checks are marked **Needs evidence**.

| Vendor | Input | What the review reads |
| --- | --- | --- |
| **Palo Alto Networks (PAN-OS)** | Brace-format configuration (`.txt`), or the **Policies → Security** CSV/XLSX export | Security rules in order, zones, addresses, applications, services, profiles, log forwarding, hit counts, plus system version, HA, NTP, management settings, password complexity, zone protection, SNMP and syslog. |
| **Fortinet (FortiOS)** | Configuration backup (`.conf`/`.cfg`), or the policy CSV/XLSX export | Policies per VDOM, interfaces, addresses, services, security profiles, logging, hit counters, plus firmware, HA, admin timeout, banners, password policy, trusted hosts, interface management access, NTP, SNMP, syslog/FortiAnalyzer, DoS and local-in policies. |

<details>
<summary>Palo Alto Networks CLI collection script</summary>

Set unpaginated brace output, collect operational status, then show the running configuration:

```text
set cli pager off
set cli config-output-format default
show system info
show high-availability state
show ntp
show rule-hit-count vsys vsys-name vsys1 rule-base security rules all
configure
show
exit
```

</details>

<details>
<summary>Fortinet FortiOS CLI collection script</summary>

```text
config system console
set output standard
end
get system status
get system ha status
show full-configuration system global
show full-configuration system password-policy
show full-configuration system admin
show full-configuration system interface
show full-configuration system ntp
show full-configuration system snmp sysinfo
show full-configuration system snmp community
show full-configuration system snmp user
show full-configuration log syslogd setting
show full-configuration log fortianalyzer setting
show full-configuration firewall DoS-policy
show full-configuration firewall local-in-policy
show full-configuration firewall policy
diagnose firewall iprope show 100004
```

The first three lines turn paging off, so no line is lost at a `--More--` prompt. FortiOS stores this setting for all administrators; `set output more` brings paging back. With VDOMs, enter them in `config global`. If you may not change the setting, page through to the end and compare the policy count.

</details>

<details>
<summary>CSV column headers</summary>

| Vendor | Expected header row |
| --- | --- |
| Palo Alto | `Name,Disabled,Source Zone,Source Address,Destination Zone,Destination Address,Application,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count,Description,Negate Source,Negate Destination,Schedule,Source User,VSYS` |
| Fortinet | `Policy,Name,Status,From,Source,To,Destination,Service,Action,Security Profiles,Log,Hit Count,Description,VDOM,Schedule` |

</details>

> [!IMPORTANT]
> - Keep the configuration structure intact: braces (`{ … }`) for PAN-OS and `config … edit … next … end` blocks for FortiOS.
> - Keep error responses such as `% Unknown command` in the capture. They tell the review that a check could not be evaluated instead of treating it as clean.
> - You may mask passwords and keys before import. Do not change addresses, masks, ports, zone names or rule actions.
> - A missing hit counter stays **unknown**; it is never counted as zero hits.

## Score and grade

Each review produces a 0–100 score and an A–F grade. With a full configuration the score is weighted across five domains; with a policy-only export the device-hardening share is redistributed.

| Domain | Full configuration | Policy export only |
| --- | :---: | :---: |
| Least privilege & access control | 30% | 35% |
| Threat prevention & encryption | 25% | 30% |
| Policy hygiene & optimization | 15% | 18% |
| Logging & forensic visibility | 15% | 17% |
| Device control-plane hardening | 15% | — |

Evidence confidence is reported alongside the score. While an active, uninspected any-to-any permit rule exists, the score is capped at **58**.

| Grade | Score | Rating |
| :---: | :---: | --- |
| **A** | 90–100 | Enterprise hardened |
| **B** | 80–89 | Good security posture |
| **C** | 65–79 | Moderate risk exposure |
| **D** | 50–64 | High risk exposure |
| **F** | 0–49 | Critical risk exposure |

<a id="review-alerts"></a>

## Review alerts

**Review alerts** runs 20 checks. Each one is **Triggered**, **Needs evidence** or **Pass**, and filters for type, severity and status can be combined. The detail pane gives the observation, affected rules, impact, recommended action, verification commands and the evidence the check needs.

![Review alerts in light mode with the alert list and the detail pane for the critical any-to-any check](assets/screenshots/review-alerts-light.png)

| ID | Severity | Alert type | Check |
| --- | :---: | --- | --- |
| ALT-NET-001 | Critical | Access scope | Permit rule with broad source, destination and service |
| ALT-NET-002 | High | Access scope | Any source address |
| ALT-NET-003 | High | Access scope | Any destination address |
| ALT-NET-004 | High | Access scope | Broad service selector |
| ALT-NET-005 | High | Service exposure | Administrative service permitted (SSH, RDP, VNC, WinRM) |
| ALT-NET-006 | High | Service exposure | Database or infrastructure service permitted (SMB, RPC, LDAP, SQL, Redis, NFS) |
| ALT-NET-007 | High | Access scope | Wildcard zone or interface |
| ALT-NET-008 | High | Access scope | Negated address match |
| ALT-THR-001 | High | Traffic inspection | Inspection profile missing or excluded |
| ALT-THR-002 | High | Service exposure | Potential cleartext service (HTTP, Telnet, FTP, TFTP, SNMP, POP3, IMAP) |
| ALT-THR-003 | Medium | Traffic inspection | Broad application or service match |
| ALT-HYG-001 | Medium | Rule lifecycle | Possible rule shadowing |
| ALT-HYG-002 | Medium | Rule lifecycle | Zero-hit reverse-direction candidate |
| ALT-HYG-003 | Medium | Rule lifecycle | Active rule with zero recorded hits |
| ALT-HYG-004 | Medium | Rule lifecycle | Rule documentation missing |
| ALT-HYG-005 | Low | Access scope | Broad network prefix |
| ALT-HYG-006 | Low | Rule lifecycle | Disabled rule retained in configuration |
| ALT-LOG-001 | Medium | Logging | Limited policy logging evidence |
| ALT-DEV-001 | High | Device hardening | Device configuration baseline |
| ALT-EVD-001 | Medium | Evidence quality | Rule usage counter unavailable |

<a id="compliance"></a>

## Compliance

**Compliance** maps the technical checks to nine frameworks. Every row is a **Finding**, **No finding**, **Needs evidence** or **Manual review**, and the detail pane lists the evidence, affected policies, next steps, required evidence and the framework source. **Framework totals** summarises each standard.

![Compliance in light mode with framework and status filters, the mapped checks and the control evidence pane](assets/screenshots/compliance-light.png)

| Framework | Version | Areas covered |
| --- | --- | --- |
| CIS Controls | v8.1 | Controls 3, 4, 8, 12 and 13 |
| NIST Cybersecurity Framework | 2.0 | Protect, Detect and Govern outcomes |
| NIST SP 800-53 | Rev. 5 | AC-4, SC-7, AU-2, AU-12, CM-3, CM-7, CA-7, SC-8, SC-13 |
| NIST SP 800-41 | Rev. 1 | Firewall policy, logging and management guidance |
| ISO/IEC 27001 | 2022 | Annex A network security, logging, monitoring, configuration and change |
| PCI DSS | v4.0.1 | Requirements 1, 2, 4, 10 and 12 |
| SOC 2 | Trust Services Criteria | CC6 logical access, CC7 operations, CC8 change management |
| HIPAA Security Rule | 45 CFR 164.312 | Access control, audit controls, transmission security |
| GDPR | Article 32 | Security of processing |

> [!NOTE]
> Framework mappings are advisory. A firewall export cannot prove organisation-wide compliance; applicability and compensating controls need an assessor's review. **No finding** means only that the check found no issue in the supplied evidence.

<a id="reports"></a>

## Reports

Open **Reports** to export the review. All formats are generated on your computer; Microsoft Office is not required. Recognised secrets are redacted from every format.

| Report | Format | Contents |
| --- | :---: | --- |
| PDF summary | `.pdf` | Scorecard, domain scores, review alerts, framework totals, the top 60 high and medium risk rules, and coverage notes. |
| Editable Word report | `.docx` | Findings, supporting evidence, collection guidance and coverage notes, with editable headings and tables. |
| Excel workbook | `.xlsx` | Full rule inventory, category sheets, security alerts, compliance summary and evidence, command requirements and required evidence. |
| Markdown | `.md` | The technical report as text, also shown in the **Word and Markdown preview** with **Copy Markdown**. |
| JSON | `.json` | Structured results for further processing. |
| Filtered CSV | `.csv` | The rules matching the current category and search; an empty view exports the headers only. |

<details>
<summary>Excel workbook sheets</summary>

| Sheet | Contents |
| --- | --- |
| `Dashboard` | Grade, score, domain scores, coverage notes and device checks |
| Category sheets | `Master Sheet`, risk levels, Quad-Any, Admin Ports, Lateral & DB Ports, Cleartext Protocols, Shadowed Rules, Bi-Directional Duplicates, Zero Hit Rules and other review categories |
| `Security Alerts` | All 20 checks with status, affected rules, impact and verification commands |
| `Compliance Summary` | Findings, evidence gaps and manual reviews per framework |
| `Compliance Evidence` | Each mapped check with its evidence and affected policies |
| `Command Requirements` | The vendor commands, mode and purpose from the Evidence guide |
| `Required Evidence` | Collection guide, CSV headers and parsing notes |

</details>

<a id="appearance-and-scaling"></a>

## Appearance and scaling

The menu button at the left of the title bar opens and closes the side menu. The theme button cycles **Dark** (default), **Light** and **System**, which follows the system theme. Zoom at any time with the title bar control or <kbd>Ctrl</kbd> + <kbd>+</kbd>, <kbd>Ctrl</kbd> + <kbd>-</kbd> and <kbd>Ctrl</kbd> + <kbd>0</kbd>; the default is automatic scaling for the display. The theme, zoom, site name and import vendor are remembered between launches.

## Screenshots

All screenshots use the bundled synthetic eight-rule Palo Alto sample.

| | Dark | Light |
| --- | --- | --- |
| Start page | ![Start page, dark](assets/screenshots/start-dark.png) | ![Start page, light](assets/screenshots/start-light.png) |
| Rules | ![Rules, dark](assets/screenshots/policy-review-dark.png) | ![Policy review, light](assets/screenshots/policy-review-light.png) |
| Review alerts | ![Review alerts, dark](assets/screenshots/review-alerts-dark.png) | ![Review alerts, light](assets/screenshots/review-alerts-light.png) |
| Compliance | ![Compliance, dark](assets/screenshots/compliance-dark.png) | ![Compliance, light](assets/screenshots/compliance-light.png) |
| Reports | ![Reports, dark](assets/screenshots/reports-dark.png) | ![Reports, light](assets/screenshots/reports-light.png) |
| About | ![About, dark](assets/screenshots/about-dark.png) | ![About, light](assets/screenshots/about-light.png) |

<a id="updates"></a>

## Review changes before upgrading

The app checks for a new release a few seconds after it starts. If one exists, an **Update vX.Y.Z** button appears in the title bar. Open **About** to read the release notes, or choose **Check for updates** at any time. **Release history** shows the installed release notes offline.

On Windows, **Review update** opens a confirmation step; **Download and install** downloads the installer from this repository's releases, checks its SHA-256 checksum and Windows executable header, closes the app and upgrades silently before relaunching it. Downloads from any other address are refused. On macOS and Linux, use **Open release page** to get the matching package.

## Privacy and safety

- The review is offline and read-only. The app never connects to a firewall and never changes the imported file.
- The app sends no imported file and no report anywhere. It goes online only for the update check to GitHub Releases and for an update you choose to download. If a program crashes, Windows itself may send Microsoft a report that can include part of what the program had open; your Windows settings decide that.
- Pre-shared keys, SNMP communities and SNMPv3 keys, password hashes, server keys, private keys and API tokens are redacted from evidence panes, copied evidence and exports. In a rule comment they are found by their names: a secret without one, or used as a rule name, stays readable. Check reports for such secrets, internal addresses and names before sharing them outside your organisation.

<a id="support"></a>

## Get help

For a bug report, include the app version and platform from **About**, the vendor and input type, and a sanitized sample that reproduces the problem. **About → Open logs folder** opens the local logs. Remove internal addresses and names before posting. [Public issue tracker](https://github.com/LazyAutomatar/Firewall-Rule-Review/issues)

<a id="author"></a>

## Author, contributing, and license

Designed and engineered by **Yash Nalawde**, independent developer. Firewall Rule Review is distributed as closed-source freeware for personal and commercial use under its EULA. Redistribution of unmodified binary packages requires the accompanying EULA and attribution.

> [!TIP]
> **Want to contribute or access the source code?** Connect with Yash on [LinkedIn](https://www.linkedin.com/in/yash-nalawde) to request repository access or collaborator authorization.
>
> **Support the project:** [Buy Me a Coffee](https://buymeacoffee.com/yashn0303)

[License agreement](EULA.txt) · [License terms](LICENSE.md) · [Releases](https://github.com/LazyAutomatar/Firewall-Rule-Review/releases) · [LinkedIn](https://www.linkedin.com/in/yash-nalawde) · [Buy Me a Coffee](https://buymeacoffee.com/yashn0303)

Palo Alto Networks, PAN-OS, Fortinet and FortiOS are trademarks of their respective owners. This independent project has no affiliation with either vendor. Review findings support, but do not replace, a security assessor's judgement.
