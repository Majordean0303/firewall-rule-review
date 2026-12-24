# Sample files for the faults

Every name and address is invented. Import `.conf` files as FortiGate and `.txt` files as Palo Alto.
None of these files was run through the app when written; they were checked by reading the parsers.

**Real** says what the firewall does with a matching connection. **Review** says what the app should report. "Rule 1" is the first rule in the file. "Shadowed" is ALT-HYG-001 on the later rule. "Gap" means "Needs evidence". **Unclear** means the vendor documentation read did not settle it: do not write a test that depends on it. Source marks such as [S1] are listed at the end.

The sample rules have logging, profiles and a comment so that they add little other noise. Their names are not in the alert patterns, apart from the services under test.

## FortiGate: names and services (fault 6, X2)

| File | What the firewall really does, per rule | What the review should say |
|---|---|---|
| `forti-f6-nested-groups.conf` | 1: permits HTTPS from three hosts, reached through three levels of groups, to SRV-WEB. | 1: narrow source. No access-scope alert, ALT-HYG-005 passes because the names resolve to /32. |
| `forti-f6-broad-behind-name.conf` | 1: permits from 10.0.0.0/8 (two group levels). 2: permits from every IPv4 address (`0.0.0.0/0` behind a group). 3: permits from the range 10.0.0.1-10.255.255.254. | 1: ALT-HYG-005. 2: ALT-NET-002, and ALT-HYG-005. 3: ALT-HYG-005 is the honest answer, since the range is wider than a /16; how the app treats ranges is a design choice. |
| `forti-f6-group-circle.conf` | FortiOS should refuse a group that contains itself through others, so this can only come from a damaged or hand-edited file. **Unclear** (no source found). | Must finish without hanging. 1: gap for its source. 2: must not be called shadowed on the strength of the circle. |
| `forti-f6-undefined-name.conf` | A real configuration cannot refer to a missing object. This stands for a cut-off or partial capture. 1: source unknown. 2: H-PC1 plus an unknown member. 3: H-PC1 only. | 1 and 2: gap (ALT-HYG-005 and any check that needs the addresses). 3: not shadowed by rule 1. No false "passed" anywhere for rules 1 and 2. |
| `forti-f6-shadow-by-names.conf` | 1: permits H-PC1 and H-PC2. 2: deny for H-ADMIN-LAPTOP, which is the same address as H-PC1: never matches. 3: permits another host. | 2: shadowed by rule 1, conflicting action. 3: not shadowed. |
| `forti-f6-service-ranges.conf` | 1: TCP 440-450 (holds 445). 2: TCP 3380-3400 (holds 3389). 3: TCP 20-23 (FTP, SSH, Telnet). 4: group of HTTPS and 3380-3400. 5: TCP 9000-9100. 6: destination 9443, source port 1024-65535 (`dst:src` form). | 1: ALT-NET-006. 2 and 4: ALT-NET-005. 3: ALT-NET-005 and ALT-THR-002. 5 and 6: none of the three; the numbers after `:` are source ports. |
| `forti-f6-service-predefined.conf` | Service definitions are written in the file. 1: MS-SQL = TCP 1433, 1434. 2: SAMBA = TCP 139. 3: Web Access = DNS, HTTP, HTTPS. 4: Windows AD = RPC, DNS, Kerberos, LDAP, SAMBA, SMB. 5: custom `payroll-app` = TCP 1521. 6: custom `tcp-22-reports` = TCP 9100, despite its name. | 1: ALT-NET-006. 2: ALT-NET-006. 3: ALT-THR-002 (HTTP). 4: ALT-NET-006. 5: ALT-NET-006. 6: no admin finding; the definition wins over the name. |

The port numbers and group members above are the usual FortiOS defaults **from memory**: no vendor page listing them was found. The file defines them itself, so a test does not depend on the defaults. A test for a file that only names `SAMBA` without defining it would.

## FortiGate: backup and full capture (fault 7)

`forti-f7-backup.conf` and `forti-f7-full.conf` are one firewall. The backup leaves defaults out; the full capture writes them.

| Rule | Real | Review (the same for both files) |
|---|---|---|
| 1 `pc-web` | Enabled, permits HTTPS, no UTM profile, logs security events only (`logtraffic utm`). | ALT-THR-001 and ALT-LOG-001. |
| 2 `pc-dns-inspected` | Permits DNS with an antivirus profile, logs all. | No inspection or logging finding. |
| 3 `old-ftp` | Disabled. | Only ALT-HYG-006. |
| 4 `cleanup` | Denies all (action left out in the backup). | A deny rule: no access alert. |

All four rules have no comment: ALT-HYG-004 for the active ones, in both files.

Both: admin timeout 5 (default), pre and post login banners off (default), password policy off (default). G2: the two files must give the same alerts.

- Defaults confirmed by the CLI reference [S1]: `action deny`, `logtraffic utm`, `inspection-mode flow`, `match-vip enable`, `nat disable`, both address negations `disable`, `internet-service disable`, `logtraffic-start disable`.
- Defaults from memory, **not** confirmed: `status enable`, `utm-status disable`, `service-negate disable`, `admintimeout 5`, banners and password policy `disable`, and that the full capture writes an empty comment as `set comments ''`. `match-vip` on an accept rule is **unclear** (see fault 8).
- The full capture has `set comments ''` on every rule. The parser only strips double quotes, so it reads the two characters `''` as a description, and ALT-HYG-004 sees the rules as documented. The review should treat `''` as empty.

## FortiGate: virtual IP and ZTNA (fault 8)

| File | Real | Review |
|---|---|---|
| `forti-f8-vip-after-accept-all.conf` | 1: accept, destination `all`: does not match traffic to the virtual IP [S2]. 2: permits it. | 2 is **not** shadowed. 1: any source and destination (ALT-NET-002, 003). |
| `forti-f8-vip-after-deny-all.conf` | 1: deny all with `match-vip enable`: also drops VIP traffic [S2]. 2 never matches. | 2: shadowed by rule 1, conflicting action. |
| `forti-f8-vip-after-deny-all-no-match.conf` | 1: deny all with `match-vip disable`: VIP traffic passes it. 2 permits it. | 2 is not shadowed. |
| `forti-f8-ztna-first.conf` | 1: permits NET-LAN only for devices with the tag. 2: denies the rest. That traffic without the tag falls through to rule 2 is how match conditions work, but no vendor sentence was found for this case [S3]. | 2 is not shadowed. |
| `forti-f8-ztna-later.conf` | 1: permits NET-LAN to SRV-WEB. 2: the same with a tag condition: never matches. | 2: shadowed by rule 1 (redundant). |

## FortiGate: `ipsec` action (fault 9)

| File | Real | Review |
|---|---|---|
| `forti-f9-ipsec.conf` | 1: policy-based VPN rule that permits everything, in both directions of tunnel start (`inbound`, `outbound`) [S4]. | A permit: ALT-NET-001, 002, 003 and 004. |

## FortiGate: IPv4 and IPv6 in one rule (fault 4)

| File | Real | Review |
|---|---|---|
| `forti-f4-narrow-v4-all-v6.conf` | 1: IPv4 only from H-PC1; IPv6 from anywhere to SRV6-WEB. 2: IPv4 from H-PC2. | 2 is **not** shadowed. Rule 1's IPv6 source is "all": ALT-NET-002 is right for it. |
| `forti-f4-all-v4-narrow-v6.conf` | 1: IPv4 from anywhere; IPv6 only from H6-PC1. 2: IPv4 from H-PC2 and IPv6 from H6-PC2. | 2 is **not** shadowed: its IPv6 source is not covered. ALT-NET-002 for rule 1. |

How FortiOS pairs the two address families in one policy was taken from the file format; a mixed narrow and `all` pair was not confirmed in vendor documentation.

## FortiGate: users make "any" restricted (`any-rule.md`)

Source address is `all` in every rule.

| File | Real | Review |
|---|---|---|
| `forti-any-users.conf` | 1: only the user alice.lab. | No ALT-NET-002. Say the rule was left out because of its user. |
| `forti-any-groups.conf` | 1: only members of GRP-Finance. | The same. |
| `forti-any-fsso-groups.conf` | 1: only members of the FSSO group. | The same. The parser does not read `fsso-groups` today. |
| `forti-any-guest.conf` | 1: `SSO_Guest_Users`: traffic with no signed-in FSSO user [S5]. 2: GRP-Finance or guests. | ALT-NET-002 for both. |

The group objects are not defined in these files; only the policy is under test. Whether current FortiOS accepts `users` or `groups` without an identity configuration was not checked.

## FortiGate: lists, names, users and schedules (faults 3, 5, 12)

| File | Real | Review |
|---|---|---|
| `forti-f3-any-beside.conf` | Rules 1-4 have `all`, `ALL` or `any` beside another member in source, destination, service, incoming interface. Whether FortiOS accepts this is **unclear** (a tip says the CLI `append` command allows `all` beside others in a group). If present, "all" wins. | 1: ALT-NET-002. 2: ALT-NET-003. 3: ALT-NET-004. 4: ALT-NET-007. No ALT-NET-001. |
| `forti-f5-punctuation.conf` | Three pairs of different networks: `HQ, Floor 2` and `Floor 2`; `Lab;Build` and `Build`; `[Kiosk]` and `Kiosk`. Whether FortiOS accepts each character in a name is **unclear**. | No rule is shadowed. The names are shown unchanged. |
| `forti-f5-reserved-names.conf` | `any`, `unknown` and `All` are objects with one host each. `All` differs from the built-in `all` only in case; whether FortiOS allows these three names is **unclear**. | Rules 1, 3, 5 are narrow: no ALT-NET-002, no gap. Rules 2, 4, 6 are not shadowed. |
| `forti-f12-users.conf` | 1: any user. 2: GRP-Finance, same selectors: rule 1 takes its traffic first. | 2: shadowed by rule 1. |
| `forti-f12-schedules.conf` | 1: always. 2: business hours: never matches. 3: business hours. 4: always: still matches outside business hours. | 2: shadowed by rule 1. 3 and 4 not shadowed. |

## Palo Alto: profiles and actions (fault 10)

| File | Real | Review |
|---|---|---|
| `palo-f10-empty-profile-group.txt` | 1: permits with a profile group that holds no profile: nothing is inspected. 2: a full group. | 1: ALT-THR-001. 2: none. |
| `palo-f10-empty-profile-setting.txt` | Three permits whose profile setting names nothing. Whether PAN-OS ever prints these three forms is **unclear**. | ALT-THR-001 for all three; a gap would also be honest, "passed" is not. |
| `palo-f10-missing-action.txt` | 1: any to any with no `action` line. PAN-OS shows the action of a saved rule; what a rule without one does is **unclear**. | Not a deny. Gap for the action, and check the rule as a possible permit. |

## Palo Alto: Panorama rulebases (fault 11)

Order on the firewall: pre-rules, local rules, post-rules, then default rules [S6].

`palo-f11-pre-local-post.txt` has the Panorama rules in one `panorama` block and the local rules under `vsys1`. `palo-f11-written-out-of-order.txt` has the same rules in the text order local, post, pre. That the firewall prints pushed rules in this shape is **unclear** (it was not checked against a real capture).

| Rule | Real | Review (both files) |
|---|---|---|
| pre `pano-pre-web` | Permits 10.10.0.0/16 to 10.20.0.10, `ssl`. | Not shadowed. |
| local `local-block-web-pc` | Deny for 10.10.1.11 to the same destination: never matches. | Shadowed by `pano-pre-web`, conflicting action. This is the one finding that needs the lists compared. |
| local `local-mail` | Permits SMTP. | Not shadowed. It comes before the post clean-up rule. |
| post `pano-post-dns` | Permits DNS. | Not shadowed. |
| post `pano-post-cleanup` | Denies the rest. | Not shadowed. |

The parser merges blocks with the same name and walks them in the order of the merged tree, not in evaluation order. In the first file that gives pre, post, local; in the second local, post, pre. A fix must order by rulebase, or `local-mail` is wrongly shadowed by the clean-up rule.

## Palo Alto: what makes "any" restricted (`any-rule.md`)

| File and rule | Real | Review |
|---|---|---|
| `palo-any-source-user.txt` `named-user` | One user [S7]. | No ALT-NET-002. |
| `known-user` | Any signed-in user [S7]. | No ALT-NET-002; say "any signed-in user". |
| `pre-logon` | GlobalProtect machines before a user signs in [S7]. | No ALT-NET-002. |
| `unknown-user` | Every address not mapped to a user [S7]. | ALT-NET-002. |
| `named-or-unknown` | Alice or any unmapped address [S7]. | ALT-NET-002. |
| `palo-any-url-category.txt` `one-category` | Destination any, only sites of one category. | No ALT-NET-003; say it was left out because of the category. |
| `not-resolved` | Sites the firewall could not look up. | ALT-NET-003. |
| `all-risk-levels` | The three risk categories. | ALT-NET-003 by `any-rule.md`. See the note below. |
| `two-risk-levels` | High and medium only. | No ALT-NET-003. |
| `category-or-not-resolved` | A named category or unresolved sites. | ALT-NET-003. |
| `no-category` | Any destination. | ALT-NET-003. |
| `palo-any-named-application.txt` `app-to-anywhere` | `ssl` to any address. The application limits the service, not the destination. | ALT-NET-003; no ALT-NET-004. |

Note on the risk levels: `any-rule.md` says every site has one of the three. The current documentation says PAN-DB assigns up to four categories "including risk categories when applicable", and gives a risk category to URLs "that have not previously been classified as malicious or observed displaying characteristics associated with known threats" [S8]. So sites in the malicious categories may have none. The three together are still very broad.

## Palo Alto: lists, names, users and schedules (faults 3, 5, 12)

| File | Real | Review |
|---|---|---|
| `palo-f3-any-beside.txt` | `any` beside another member in source, destination, service, application. Whether PAN-OS can hold or print such a list is **unclear** (not looked up). | 1: ALT-NET-002. 2: ALT-NET-003 (application is `ssl`, see `any-rule.md`). 3: ALT-NET-004. 4: ALT-THR-003. |
| `palo-f5-user-dn.txt` | Users written as distinguished names, which contain commas. 1 and 2 name different groups; 3 names both. | Each name stays one user. No rule is shadowed. No ALT-NET-002. |
| `palo-f5-punctuation.txt` | Address names with comma, semicolon, brackets. The documentation allows only letters, numbers, spaces, hyphens and underscores [S9], so a firewall would refuse these: this tests the reader only. | No rule is shadowed. |
| `palo-f5-reserved-names.txt` | Objects `all`, `unknown`, `Any` with one host each. Names are case-sensitive [S9]; whether PAN-OS accepts these three is **unclear**. | `object-*` rules are narrow: no ALT-NET-002, no gap. The `pc-to-srv*` rules are not shadowed. |
| `palo-f12-users.txt` | 1: any user. 2: one group, same selectors: never matches. | 2: shadowed by rule 1. |
| `palo-f12-schedules.txt` | 1: no schedule (always). 2: office hours: never matches. 3: office hours. 4: always. | 2: shadowed by rule 1. 3 and 4 not shadowed. |

## Sources

- S1 FortiOS 7.4.1 CLI reference, `config firewall policy`: https://docs.fortinet.com/document/fortigate/7.4.1/cli-reference/293620
- S2 FortiOS 7.4 best practices (match-vip in deny policies): https://docs2.fortinet.com/document/fortigate/7.4.0/best-practices/862226 and https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-VIP-traffic-not-matching-the-firewall-policy/ta-p/266101 (read as search summaries, not the pages themselves)
- S3 ZTNA IP/MAC based access control: https://docs.fortinet.com/document/fortigate/7.4.6/administration-guide/477578
- S4 Policy-based IPsec tunnel: https://docs.fortinet.com/document/fortigate/6.2.3/cookbook/991625 (search summary)
- S5 FSSO guest users: https://community.fortinet.com/t5/FortiGate/Technical-Tip-FortiGate-Reason-of-populating-guest-FSSO-user/ta-p/359324 (search summary)
- S6 Panorama device group policies: https://docs.paloaltonetworks.com/panorama/11-1/panorama-admin/panorama-overview/centralized-firewall-configuration-and-update-management/device-groups/device-group-policies (search summary)
- S7 PAN-OS 11.1 security rule building blocks, source user: https://docs.paloaltonetworks.com/ngfw/help/11-1/policies/policies-security/building-blocks-in-a-security-policy-rule
- S8 PAN-DB URL categories: https://docs.paloaltonetworks.com/advanced-url-filtering/administration/url-filtering-basics/url-categories
- S9 Address object fields: https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/addresses/address-objects-fields (search summary)
