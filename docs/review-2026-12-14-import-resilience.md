# Review: improve/import-resilience (2026-12-14)

**Verdict: FAIL** at `a59af3f`. Nine defects were reproduced with failing probes. Six of them lose rules, attach evidence to the wrong rule, or turn missing evidence into a pass, which breaks the project rule that missing evidence is never a pass. Fixes follow in this branch; see the re-review section below.

- Range: `release/halvonia-ui-parity` (`428598b`) .. `a59af3f`, four commits: `d1f9a05` imports, `54ab054` findings and accuracy, `d97c235` local beta build, `a59af3f` navigation and About.
- Merge check: `git merge-tree` reports no conflicts with the base.
- Tests on Windows 11, .NET SDK 10.0.402:
  - Base: 59 core and 30 UI tests pass.
  - Target: 92 core and 40 UI tests pass.
- Method: each area was reviewed in a disposable `git archive` export. Every finding has a probe test that fails on `a59af3f`. Mutants were planted one at a time and each file's bytes were restored afterwards.

## Findings, by impact

### 1. CSV: one stray quote loses every row after it (new)
- **Where:** `PolicyReader.cs`, the `MalformedLineException` handler.
- **Cause:** `TextFieldParser` reads to the end of the file looking for the closing quote. The handler then records one skipped line.
- **Probe:** 10 rules with an opening quote in row 3 gave 2 rules and the warning "Skipped 1 row(s)".
- **Fix:** detect when the parser skipped more than the bad line and refuse the import, naming the line.

### 2. PAN-OS hit counters cross vsys boundaries (new)
- **Where:** `HitCounterMerge.cs` (a single counter with that name is returned without checking its scope) and `PanosParser.cs` (`show rule-hit-count` lines in a single-rulebase capture).
- **Probes:**
  - A `vsys1` counter filled the same-named `vsys2` rule (`hits=5` on both).
  - In a `vsys1`-only config, a `vsys2` line set the `vsys1` rule to 42.
- **Fix:** when both the counter and the rule have a scope, the scopes must match; otherwise the rule stays `unknown`.

### 3. PAN-OS CSV counters with repeated names take the last row (new)
- **Where:** `HitCounterMerge.cs`, the `byName[^1]` fallback.
- **Probe:** counter rows `allow-web,0` and `allow-web,9000` set both rules to 9000. A zero-hit rule was reported as used.
- **Fix:** when several counters share a name and none matches by scope, leave the rule `unknown` and name the clash.

### 4. FortiOS counters ignore the VDOM (new)
- **Where:** `HitCounterMerge.cs`, matching by ID.
- **Probe:** policy 1 in VDOMs `customer-a` and `customer-b`, counter `1,web,500`. Both policies got 500.
- **Fix:**
  - Read a VDOM column when the counter file has one.
  - Without one, leave an ID or name that appears in more than one VDOM `unknown`.

### 5. FortiOS counters fall back to the name when the ID disagrees (new)
- **Probe:** rule `7/web` with counter `8,web,10` gave the rule 10 hits.
- **Fix:** when both sides have an ID, the ID decides. Use the name only when the counter row has no ID.

### 6. Palo Alto without an Application column passes the service checks (new)
- **Where:** `ReviewEngine.ServiceText` drops `Application = unknown`. ENC-01, NET-05 and NET-06 never list Application as required evidence.
- **Probe:** a CSV with no Application column and Service `application-default` gave:
  - ALT-NET-005, ALT-NET-006 and ALT-THR-002: Pass
  - NET-05, NET-06 and ENC-01: No finding
- **Fix:** for Palo Alto, an unknown Application makes these checks Needs evidence.

### 7. An unknown Application or URL Category hides the any/any checks (already in base)
- **Where:** `ReviewEngine.cs`, the destination-any, service-any and quad-any checks, which require `Application == any`.
- **Probe:** an any/any/any allow rule with no Application column gave ALT-NET-001/003/004 Pass while NET-02 reported a Finding.
- **Fix:** an unknown value is Needs evidence, not "restricted".

### 8. A failed or cancelled open relabels the review on screen (new)
- **Where:** `MainViewModel.LoadAsync` sets `_lastPath` and clears `_hitCounterPath` before the import succeeds.
- **Probes:**
  - Open A, fail to open B, then add counters: the header shows B over A's data.
  - Open A with counters, fail to open B, then F5: Reload retries B, and A's counters are gone after reopening.
- **Fix:** commit the path and clear the counters only after the new report is applied.

### 9. FortiOS: a value ending in an escaped backslash swallows the rest of the file (new)
- **Where:** `FortiConfigParser.HasOpenQuote` treats the closing quote in `\\"` as escaped.
- **Probe:** policy 1 with `set comments "share \\\\srv\\"`, then policy 2. The import failed with "capture ends inside edit 1".
- **Fix:** count the run of backslashes before the quote; an even count means the quote is real.

### Lower impact
- **ANSI (Latin-1) CSV text is read as UTF-8 with no warning.** `Zürich` becomes `Z�rich`, which can break name matching for hit counters.
- **Semicolon CSV with a blank first line.** The delimiter is guessed from the first physical line, so the file fails with a misleading vendor message.
- **Redactor fast path skips the Kelvin sign (U+212A) used as `k`.** The regexes catch it but the ordinal hint check does not. Contrived; no action.
- **`SettingsStore` writes on every keystroke in the Site box,** and keeps an out-of-range scale index (harmless: the scale falls back to 100%).

## Weak tests (would pass with the code wrong)

| Test | Defect that could escape | Stronger assertion |
| --- | --- | --- |
| `Hit_counters_from_a_policy_list_fill_in_a_FortiOS_configuration` | Name-only matching (finding 5) | A row with a different ID and the same name leaves the rule `unknown` |
| `PAN_OS_rule_hit_count_output_is_matched_by_vsys` | Cross-scope fallbacks (findings 2 and 3) | A counter only for `vsys1` leaves `vsys2` `unknown`; duplicate names stay `unknown` |
| `Rows_with_the_wrong_field_count_are_skipped_and_reported` | Malformed-quote path (finding 1) | A stray quote never loses rows silently |
| `Multi_line_quoted_FortiOS_values_do_not_break_the_structure` | Escape handling (finding 9) | Values with `\"` inside and ending in `\\"` |
| Shadow tests (2–3 rules) | Wrong covering rule from merge order | Two earlier covering rules; the earliest is chosen |
| `Redacts_cisco_fortios_and_panos_secrets` | A keyword missing from the fast-path hints | One input per pattern |
| `Csv_export_neutralises_spreadsheet_formulas` | `+` and tab escaping | Add `+`, a tab-prefixed header and `-1+1` |
| LOG-01 | `log-end no` clause | LOG-01 lists the `log-end no` rule |
| `Hit_counters_can_be_added_..._survive_reload` | Counters leaking to another file; state after a failed open (finding 8) | Probes P1 and P2 |
| `Start_page_offers_one_way_in...` | Alert-type filter not reset on re-import | Set a type, re-import, expect `All types` |
| `Score_strip_and_covering_rule_jump...` | Stale search hides the covering rule | Search first, jump, expect the search cleared |

## Mutants

| # | Mutant | Result |
| --- | --- | --- |
| 1 | `HitCounterMerge` `byName[^1]` changed to `byName[0]` | Survived |
| 2 | FortiOS ID matching off (name only) | Survived |
| 3 | Malformed CSV line dropped without a warning | Survived |
| 4 | `FortiConfigParser` escape check removed | Survived |
| 5 | `MergeAscending` `<` changed to `>` | Survived; the randomized probe kills it |
| 6 | Index driver ignores wildcard rules | Killed (`Native_metrics_match_reviewed_security_expectations`) |
| 7 | `"key"` removed from the redactor hints | Survived |
| 8 | `+` removed from the CSV formula characters | Survived |
| 9 | LOG-01 `log-end no` clause removed | Survived |
| 10 | `_hitCounterPath` no longer cleared on a new file | Survived |
| 11 | Alert-type reset removed from `ApplyReport` | Survived |
| 12 | Nav sync on `ActiveWorkbenchTabIndex` removed | Killed (`Side_navigation_is_the_only_page_selector`) |
| 13 | Search clear removed from `ShowCategory` | Survived |

## Checked and found fine
- **Shadow analysis:** the new index matched the base commit's O(n²) algorithm on 15,000 random rulebases, including 46,250 shadow pairs, with the same shadowed set and covering rule every time.
- **Alert and compliance positions:** `AffectedPositions` agree with the affected counts.
- **CSV export escaping:** correct for `=`, `@`, `-cmd` and numeric negatives.
- **Local beta build:** `LOCAL_BETA` is appended to the defined constants and skips only the official update manifest.
- **Navigation:**
  - No re-entrancy loop between the side pane and the page index.
  - Compiled bindings build clean, and nothing refers to the removed Settings page.
- **Settings file:** corrupt or `null` JSON falls back to defaults, and saves are atomic.
- **XLSX import:**
  - Blank mid-row cells keep their columns.
  - Sheet choice and the damaged or protected workbook messages work.
- **Imported values:** secrets are redacted in every field.

## Still owed
- Real Windows desktop checks of drag and drop and of Explorer "Show in folder" with unusual paths.
- Testing against real firewall captures (FortiOS backslash escaping is inferred, not confirmed on a device).

## Re-review after fixes (same day)

**Verdict: PASS**, with the items under "Still owed" left for testing on a real desktop.

Each finding now has a regression test:
- Core findings are in `FirewallReview.Tests/ReviewRegressionTests.cs`.
- The desktop finding is in `FirewallReview.UiTests/UiRegressionTests.cs`.

Run against the unfixed `a59af3f` in a disposable export:
- The core regression tests failed 12 of 18. The other six are guards for behaviour that was already correct.
- The desktop failed-open test failed.

With the fixes, 128 core and 44 UI tests pass, and a clean rebuild reports 0 warnings.

| Finding | Fix | Test |
| --- | --- | --- |
| 1 Stray quote | `PolicyReader` refuses the file and names the line when the parser skipped more than the bad line. A one-line quote error is still skipped and reported. | `An_unclosed_quote_refuses_the_import_and_names_the_line`, `A_quote_problem_on_one_line_still_skips_only_that_line` |
| 2–5 Hit counters | `HitCounterMerge.ScopesAgree`, matching by ID first, a VDOM or Virtual System column, and refusal when a counter cannot be told apart. `PanosParser` records a `Scope` field and never uses another vsys's line. | `A_vsys1_counter_…`, `A_hit_count_line_from_another_vsys_…`, `Counters_with_repeated_names_…`, `A_scope_column_…`, `The_same_policy_id_in_two_vdoms_…`, `FortiOS_counters_match_by_policy_id_first` (3 cases), `A_counter_from_another_vsys_…_unique_name` |
| 6–7 Application evidence | ALT-NET-001/003/004/005/006 and ALT-THR-002 report Needs evidence when Application or URL Category is unknown and could widen the rule. ENC-01, NET-05 and NET-06 require Application for Palo Alto. | `Palo_Alto_without_an_application_column_…`, `Any_rules_without_application_evidence_…`, `Known_restricted_applications_still_pass_…` |
| 8 Failed open | `_shownPath` is set only after a review is applied. Reload still retries the file last tried, which is how a vendor choice is retried (an existing smoke test depends on this). | `A_failed_open_keeps_the_shown_file_…`, `Counters_added_for_one_file_are_not_applied_to_another` |
| 9 FortiOS escapes | The run of backslashes before a quote is counted. | `A_FortiOS_value_ending_in_a_backslash_…`, `An_escaped_quote_on_one_line_…` |
| Blank first line; Latin-1 text | The delimiter is guessed from the first non-blank line. Invalid UTF-8 falls back to Latin-1, with an import note. | `A_semicolon_export_…`, `A_Latin1_export_…`, `A_UTF8_export_gets_no_encoding_note` |

Correction to the first pass: finding 8 originally said F5 should not retry the failed file. That was wrong for the vendor-detection case, where retrying the failed file is the point. The fix keeps Reload on the last file tried and fixes only the mislabelling and the lost counters.

### Mutants replayed on the fixed tree (baseline 128 core / 44 UI, all green)

| Mutant | Result |
| --- | --- |
| `"key"` removed from the redactor hints | Killed (`Each_secret_form_is_redacted_on_its_own`) |
| `+` not escaped in CSV | Killed (`Csv_export_neutralises_every_formula_lead_…`) |
| LOG-01 `log-end no` clause removed | Killed (`LOG_01_lists_a_rule_that_does_not_log_at_session_end`) |
| `MergeAscending` order flipped | Killed (`A_shadowed_rule_points_at_the_earliest_cover_when_a_wildcard_rule_comes_later`) |
| FortiOS escape check removed | Killed (`An_escaped_quote_on_one_line_does_not_open_the_value`) |
| Unclosed-quote guard removed | Killed |
| Counter scope check off | Killed |
| ID no longer decides | Killed |
| Application gap ignored | Killed |
| Shown path set on failure | Killed (two UI tests) |
| Alert-type reset removed | Killed (`A_new_import_resets_the_alert_filter_…`) |

### Not changed
- **Redactor fast path with the Kelvin sign:** contrived, left as is.
- **SettingsStore writing on every keystroke:** works correctly, so it was left as is; a later polish item.
- **Unchanged since the first pass:** the "Still owed" items above.
