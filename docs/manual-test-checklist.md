# Manual test checklist (post-2.1.0 improvements)

Automated tests cover the import, logic and view-model behaviour (92 core, 40 UI). This list covers what only a person on a real Windows desktop, with real firewall captures, can check. Run it against a Release build of `FirewallReview.Desktop`.

Sample files: `FirewallReview.Tests/Fixtures/palo.csv`, `forti.csv` and `panos.txt`. For "edited copy" steps, copy a sample to a test folder and change it in a text editor.

Tick each box; note anything that looks wrong next to it.

## 1. Opening files

- [ ] **Open evidence** opens the picker; the filter lists CSV, XLSX, TXT, CONF, CFG, LOG and XML, and **All files** shows everything.
- [ ] **Ctrl+O** opens the picker from Rules, Compliance and About.
- [ ] Drag `palo.csv` from File Explorer onto any review page (or the start page): a dashed "Drop to review this file" overlay appears, and dropping imports the file.
- [ ] Drag two files at once: the first is reviewed and the status line says the other was ignored.
- [ ] Drag a file away without dropping: the overlay disappears.
- [ ] Drag an attachment straight from Outlook or a file from a browser download bar: you get a clear "drop a file saved on this computer" message, not a crash.
- [ ] Open `palo.csv` while it is open in Excel: it imports without asking you to close Excel.
- [ ] After a successful import the green bar shows the rule count, file name and "Palo Alto (detected)", and closes with ×.

## 2. Imperfect files

- [ ] Edited copy of `palo.csv` with one row missing two commas: an amber bar says 1 row was skipped and gives its line number; the other rules are reviewed.
- [ ] Same file, **Reports** tab → **Score breakdown and evidence coverage** lists the skipped row. Export Word and PDF: the coverage section lists it too.
- [ ] Edited copy with the **Tags** column deleted: imports with a note; **Review alerts** shows the tag-related checks as **Needs evidence**, not Pass.
- [ ] Edited copy with the **Action** column deleted: red bar "Missing required columns: Action" with an **Open evidence guide** button that switches to Evidence guide.
- [ ] Save `palo.csv` from Excel as "CSV (semicolon)" (or replace commas with semicolons): imports normally.
- [ ] A CSV whose header fits neither vendor: red bar says to choose the vendor. Choose **Palo Alto**, press **Reload** (or F5): it imports.
- [ ] With a review loaded, open an empty `.txt`: red bar says the file is empty and "The previous review is still shown"; the rules are still there.
- [ ] Open a PAN-OS XML backup (`running-config.xml`): the message explains the brace-format capture steps.
- [ ] Open PAN-OS `set`-format output: the message explains `set cli config-output-format default`.
- [ ] Open an old `.xls` workbook and a password-protected `.xlsx`: each gives a clear save-as instruction.
- [ ] FortiOS config cut off partway through a policy: the complete policies are reviewed, with a note naming the incomplete one.
- [ ] FortiOS config containing a multi-line `set buffer` (disclaimer) or certificate: imports without structure warnings.

## 3. Moving between findings and rules

- [ ] Click **High risk** in the figures above the tabs: the Rules tab shows only high-risk rules; repeat for Medium, Low and Imported rules.
- [ ] Click **Review score**: a panel lists six domains with bars; Device hardening shows "—" for a CSV import. Click elsewhere to close it.
- [ ] The rule view list shows plain names with counts ("All rules (8)", "No inspection profile (…)"); choosing one filters the grid.
- [ ] **Review alerts** → select "Any source address" → **Show these rules**: the Rules tab shows only those rules, with a bar "Showing rules for ALT-NET-002 · …".
- [ ] Type in the search box while that bar shows: the search filters within those rules. **Show all rules** removes the bar.
- [ ] Choosing another rule view from the list also removes the bar.
- [ ] **Compliance** → select "Policy shadowing" → **Show these rules** works the same way. The detail panel shows framework, status badge and sections, and **Copy control evidence** still copies text.
- [ ] Select a shadowed rule ("zero" in `palo.csv`): its findings show as coloured severity badges, and **Go to covering rule #1 broad** selects rule 1 and scrolls it into view.
- [ ] Click inner tabs (Rules, Compliance, Evidence guide, Review alerts, Reports): the matching item in the left navigation is highlighted.

## 4. Hit counters

- [ ] Import a FortiOS configuration (no counters): the bar says how many rules have no hit counter and offers **Add hit counters…**; the same button sits next to **Export view…**.
- [ ] Add a CSV with `ID,Hit Count` (FortiGate policy list export): rules get their counts, zero-hit rules appear under "Zero hits", and the bar reports how many matched.
- [ ] Include a row for a policy that is not in the config: the bar names it as unmatched.
- [ ] Press **Reload**: the counters are still applied.
- [ ] Open a different file: the counters are not carried over.
- [ ] PAN-OS: add the saved output of `show rule-hit-count vsys vsys-name vsys1 rule-base security rules all` (as .txt): counts are applied.

## 5. Saving reports

- [ ] Set the site name to "DC Edge FW1" and export PDF: the suggested name is `DC-Edge-FW1-YYYY-MM-DD.pdf` (today's date).
- [ ] With the "High risk" view selected, **Export view…** suggests `…-high-risk-YYYY-MM-DD.csv`.
- [ ] After saving, a green bar shows the path with **Open file** and **Show in folder**; both work (Explorer opens with the file selected).
- [ ] Open the exported CSV in Excel: a rule named `=1+1` (edit a copy of `palo.csv`) shows as text, not as 2.
- [ ] Save a report over a file that is open in Word: a red bar says to close it or choose another name.

## 6. Saved preferences

- [ ] Change theme to Light, zoom to 110% with the + button, site name to "Branch FW" and vendor to Fortinet. Close and reopen the app: all four are restored.
- [ ] Delete `%APPDATA%\FirewallRuleReview\settings.json`: the app starts with defaults (Dark, auto scale, "Firewall review", Auto-detect).
- [ ] Replace that file's contents with `{ not json`: the app still starts with defaults.

## 7. Logic on real captures (most important)

These need real exports from your firewalls; the fixtures are synthetic.

- [ ] **PAN-OS device checks:** on a real brace-format capture, Compliance › Device configuration checks shows the login banner and idle timeout you have configured (stored under `deviceconfig system` and `deviceconfig setting management`). A firewall with no idle timeout set shows "Not set (PAN-OS default 60 mins)".
- [ ] **Palo Alto applications:** a rule allowing `ms-rdp`, `ssh`, `web-browsing`, `mssql-db` or `ms-ds-smb` on `application-default` appears under Administrative, Cleartext or Database services.
- [ ] **Multi-vsys or Panorama:** every rule appears, the captured fields show a **Rulebase** value (vsys or device group, plus pre/post), rules with the same name in two vsys are both listed, and no shadow finding points to a rule in another rulebase.
- [ ] **Logging wording:** a Palo Alto rule without a log forwarding profile says "No Log Forwarding Profile"; a FortiGate rule with `logtraffic utm` says "Security-Event Logging Only". Check that these match how you would describe the rule.
- [ ] **Secrets:** a rule description containing `password=…` or `psk=…` shows `[REDACTED]` in the inspector, in Copy evidence and in every export.
- [ ] **Large rulebase:** import your largest export (thousands of rules); the review completes in seconds and the window stays responsive. Cancel in the footer works during a long import.
- [ ] Compare the High/Medium/Low counts and shadowed rules with your own knowledge of one rulebase; flag any rule that looks misclassified.

## 8. Look and feel

- [ ] Check every changed screen in Dark, Light and System themes: notice bar (green, amber, red), drop overlay, score breakdown, focus bar, severity badges, compliance detail.
- [ ] Check at 75% and 125% interface scale and on a 150% DPI laptop: nothing is clipped, and the notice bar text wraps.
- [ ] Keyboard only: Tab reaches Reload, Open evidence, the notice bar buttons, Show these rules and Go to covering rule; Enter activates them.
- [ ] With Narrator on, the Reload button and the Rule view list read sensible names.

## 9. Installer

- [ ] Build an installer with the release script and install over v2.1.0: the upgrade succeeds and saved preferences start working from the first launch.
- [ ] The installed app imports and exports as above (not only the build output folder).

## 10. Navigation and start page

- [ ] On first launch the app opens on **Rules** with a single start panel: **Open evidence…** and **What to collect**. No grids, filters or empty dropdowns are shown before a file is open.
- [ ] **Review alerts**, **Compliance** and **Reports** show the same start panel until a file is reviewed; **Evidence guide** shows its commands straight away.
- [ ] The side pane is the only page selector: there is no second tab strip under the score row, and the page title (Rules, Review alerts, Compliance, Reports, Evidence guide) matches the selected entry.
- [ ] **Show these rules** on an alert or compliance check moves the side pane selection to **Rules**.
- [ ] There is no Settings entry. Change the theme and zoom from the title bar, the site name and vendor next to **Open evidence…**, then restart: all four are kept.
- [ ] **About** sits centred at a readable width at full screen and at 1024 px wide; **Check for updates**, **Releases**, **Open logs folder** and the release history toggle all work.
- [ ] Every dropdown lists options: rule views, framework, check status, alert type, severity and status.

## 11. Fixes from the code review

- [ ] Open a CSV where one cell starts with a quote that is never closed: the import is refused and names the line; nothing is half-imported.
- [ ] Save a policy export from Excel as plain "CSV" (not UTF-8) with an accented rule name: the name reads correctly and the notice says it was read as Western European text.
- [ ] Multi-vsys PAN-OS capture: add `show rule-hit-count` output for vsys1 only; rules in other vsys stay without a counter.
- [ ] FortiOS backup with VDOMs that reuse policy IDs: a counter file without a VDOM column is refused and asks for one; with a VDOM column each policy gets its own counter.
- [ ] Palo Alto CSV without an Application column: the administrative, database and cleartext alerts show Needs evidence, not Pass.
- [ ] Open a review, then try a file that does not exist: the header still names the first file, and **Add hit counters…** applies to the review on screen.
