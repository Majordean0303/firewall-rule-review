# Firewall policy review and reporting

The desktop application reviews a supplied policy export or configuration offline. The importers preserve rule fields for inspection. The analysis engine produces rule groups, findings, a heuristic scorecard and framework mappings. Desktop and CLI exports consume the resulting review. The workbook is the full rule inventory for the handover.

## Report contents

| Format | Contents and scope |
| --- | --- |
| PDF | Site and vendor, active and total policy counts, overall grade, six-domain scorecard, alert checks with remediation, framework totals, priority rules when present, and evidence coverage. |
| Editable Word | Site, vendor and assessment time, review summary, scorecard, inventory, captured device checks when available, alert summary and detail for triggered checks and evidence gaps, framework totals, priority rules, vendor-specific collection guidance and coverage notes. Headings, tables and text are editable in Word. |
| Markdown | The technical report text used to build Word. Also available as the desktop report preview. |
| Excel | Dashboard, full master inventory, category sheets, alert details, compliance evidence and command requirements. |
| JSON | Structured review with source fields, positions, metric counts, category membership, findings, scores, checks and coverage. Alert IDs identify checks across exports. The Category property contains the alert type. |
| CSV | Desktop exports the current category and search results with source headers. A view with no matches produces a header-only file. The CLI exports the imported rule inventory. |

Both document registers show up to 60 high and medium risk rules. High risk comes first and imported position breaks ties. Each populated register gives the number shown and the number eligible. Other report formats and the full workbook inventory are independent of desktop filters, except for the desktop CSV.

## Alert types

| Type | Checks |
| --- | --- |
| Access scope | Broad source, destination and service combinations, individual wildcards, wildcard zones or interfaces, negated addresses and broad prefixes. |
| Service exposure | Administrative, database, infrastructure and potentially cleartext services. |
| Traffic inspection | Missing or excluded inspection profiles and broad application or service matches. |
| Rule lifecycle | Possible shadowing, reverse-direction candidates, zero recorded hits, retained disabled rules and missing documentation. |
| Logging | Limited policy logging evidence. |
| Evidence quality | Active rules with unavailable or invalid usage counters. The detail identifies which policies need counters. |
| Device hardening | Captured management and device baseline checks. |

Triggered checks appear first, followed by checks needing evidence, then passed checks. Within each status group, higher severity comes first.

Severity describes the importance assigned to a check. Status records its result for this import. The affected count represents matching rules for policy checks and matching settings for the device baseline.

## Engineering priorities

1. **Preserve policy identity across PAN-OS contexts.** The brace parser collects security rules in a dictionary keyed by name and retains the last occurrence. Captured hit counts are also keyed by name. Carry VSYS or device group, rulebase stage and the rule identifier through import and matching. Verify with two same-named rules in different contexts and independently supplied hit counters.
2. **Evaluate the explicit cleanup rule per FortiOS VDOM.** The configuration parser uses the last active policy across all imported VDOMs, and checks deny action and address selectors. A last rule for one VDOM can therefore influence the device-wide result. Report the observed cleanup rule per VDOM, verify interfaces, service, schedule and logging, and distinguish implicit behavior from captured explicit policy.
3. **Derive risk and finding text from the same checks.** The rule risk calculation and the per-rule findings builder use separate predicates. A conflict with an earlier rule can produce a high-severity shadowing finding while the row keeps a lower risk. Emit structured findings once and define explicitly how they affect risk, alert severity and report inclusion.
4. **Benchmark large imports.** The reader accepts up to 100,000 tabular rules. Shadow analysis can compare each rule with every earlier rule and repeatedly split selectors. Measure a representative scoped rulebase and one with few matches. Precompute normalized selectors and partition by rulebase before introducing an index. Verify identical covering-rule positions and cancellation behavior.
5. **Add recurring review and sign-off.** Compare two captures using stable vendor policy identities. Show added, removed, reordered and changed rules. Allow an analyst to record an owner, disposition, due date and justification. Keep analyst annotations separate from captured fields and carry both into the Word handover.
