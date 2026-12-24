namespace FirewallReview.Core;

public static class EvidenceGuide
{
    public static string Headers(FirewallVendor vendor) => vendor == FirewallVendor.Fortinet
        ? "Policy,Name,Status,From,Source,To,Destination,Service,Action,Security Profiles,Log,Hit Count,Description,VDOM,Schedule"
        : "Name,Disabled,Source Zone,Source Address,Destination Zone,Destination Address,Application,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count,Description,Negate Source,Negate Destination,Schedule,Source User,VSYS";

    public const string PanosAuditScript = """
        set cli pager off
        set cli config-output-format default
        show system info
        show high-availability state
        show ntp
        show rule-hit-count vsys vsys-name vsys1 rule-base security rules all
        configure
        show
        exit
        """;

    public const string FortiAuditScript = """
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
        """;

    private const string PanosLabel = "Palo Alto (PAN-OS)";
    private const string FortiosLabel = "Fortinet (FortiOS)";

    public static IEnumerable<CommandRequirement> CommandsFor(FirewallVendor vendor) =>
        CommandRequirements.Where(command => command.Vendor == (vendor == FirewallVendor.PaloAlto ? PanosLabel : FortiosLabel));

    public static IReadOnlyList<CommandRequirement> CommandRequirements { get; } =
    [
        new(PanosLabel, "Session Setup", "set cli pager off && set cli config-output-format default", "Operational CLI", "Unpaginated brace-format configuration stream", "Deterministic config parsing & rule order integrity"),
        new(PanosLabel, "System & Threat DB", "show system info", "Operational CLI", "sw-version, model, hostname, serial, app-version, threat-version, wildfire-version", "Firmware baseline, content currency & asset identification"),
        new(PanosLabel, "Policy Usage Telemetry", "show rule-hit-count vsys vsys-name vsys1 rule-base security rules all", "Operational CLI", "Rule hit counts, last hit timestamps, unused status per VSYS", "Zero-hit policy retirement (REV-01), bi-directional duplicate detection"),
        new(PanosLabel, "High Availability", "show high-availability state", "Operational CLI", "HA mode (Active-Passive/Active-Active), peer sync, link/path monitor", "Resilience & failover readiness audit"),
        new(PanosLabel, "Time Synchronization", "show ntp", "Operational CLI", "Primary/secondary NTP servers, synchronization state", "Forensic log timestamp accuracy (PCI-DSS Req 10 / NIST AU-8)"),
        new(PanosLabel, "Complete Running Backup", "configure -> show -> exit", "Config Mode CLI", "rulebase security/nat/decryption, mgt-config, interface-management-profile, zone, log-settings, snmp-setting, high-availability", "Full policy security scan, CIS/NIST control-plane hardening, SNMPv3, Syslog, Zone protection"),
        new(PanosLabel, "Tabular Policy Export", "Policies > Security > Export to CSV / PDF", "Web UI / Panorama", "Ordered rules, zones, addresses, applications, services, URL categories, profiles, log forwarding, tags, hit counts", "Offline policy table analysis & Panorama effective rulebase audit"),

        new(FortiosLabel, "Session Setup", "config system console -> set output standard -> end", "Global Config", "Unpaged output without --More-- prompts", "Complete capture: no policy or setting lost between pages"),
        new(FortiosLabel, "System & Firmware", "get system status", "Operational CLI", "FortiOS version, model, serial number, VDOM mode, operation mode", "Firmware baseline & VDOM boundary verification"),
        new(FortiosLabel, "High Availability", "get system ha status && show full-configuration system ha", "Global / Operational", "HA mode (a-p/a-a), heartbeat interfaces (hbdev), session-pickup, encryption", "Cluster resilience & HA control-plane encryption"),
        new(FortiosLabel, "Global Management", "show full-configuration system global", "Global Config", "admintimeout, pre-login-banner, post-login-banner, admin-lockout-threshold, admin-lockout-duration, admin-ssh-v1, admin-https-ssl-versions", "Admin idle timeout, login banner, brute-force lockout & weak SSH/TLS check"),
        new(FortiosLabel, "Password Policy", "show full-configuration system password-policy", "Global Config", "status (enable/disable), minimum-length (>=12), character complexity, expire-days", "Local administrator password baseline (CFG-pwd_complexity)"),
        new(FortiosLabel, "Admin Trusthosts & MFA", "show full-configuration system admin", "Global Config", "Admin accounts, trusthost1..10 IP restrictions, accprofile, two-factor", "Management IP ACL enforcement (CFG-mgmt_acls) & privileged access audit"),
        new(FortiosLabel, "Interface Access", "show full-configuration system interface", "Global / VDOM Config", "Interface allowaccess protocols (https, ssh, http, telnet, snmp, ping)", "Insecure cleartext management detection (HTTP/Telnet on interfaces)"),
        new(FortiosLabel, "NTP Time Sync", "show full-configuration system ntp", "Global Config", "ntpsync status, ntpserver entries, authentication", "Cryptographic time sync for audit trail correlation"),
        new(FortiosLabel, "SNMP Hardening", "show full-configuration system snmp sysinfo / community / user", "Global Config", "SNMPv1/v2c communities vs SNMPv3 auth-priv users", "Cleartext SNMP community exposure detection"),
        new(FortiosLabel, "SIEM & Log Forwarding", "show full-configuration log syslogd setting / fortianalyzer setting", "Global / VDOM Config", "Syslog / FortiAnalyzer status, target server IP, enc-algorithm", "Centralized log forwarding & retention evidence (LOG-01)"),
        new(FortiosLabel, "DoS & Control Plane", "show full-configuration firewall DoS-policy / local-in-policy", "VDOM Config", "L3/L4 anomaly flood thresholds (syn/udp/icmp), control-plane local-in ACLs", "Untrust zone flood protection (CFG-zone_protection) & local-in hardening"),
        new(FortiosLabel, "Security Rulebase", "show full-configuration firewall policy", "VDOM Config", "Ordered policies, srcintf, dstintf, srcaddr, dstaddr, service, action, utm-status, av/ips/webfilter/app/ssl-ssh profiles, logtraffic, schedule, comments", "Full rulebase risk grading, shadowing, lateral movement & UTM inspection"),
        new(FortiosLabel, "Policy Hit Counters", "diagnose firewall iprope show 100004 (or GUI CSV Export)", "VDOM CLI / Web UI", "Per-policy packet/byte hit counters and active usage timestamps", "Stale / zero-hit policy retirement (REV-01)")
    ];

    public const string Text = """
    START HERE
    Import one device / effective rulebase at a time, in firewall evaluation order.
    CSV/XLSX: first row must contain headers; quote cells containing commas.
    Use Open evidence to scan, then inspect Compliance for findings and missing evidence.
    CSV template saves the headers for the vendor selected above. Auto-detect defaults to Palo Alto.

    PALO ALTO — supported CSV/XLSX or brace-format CLI text
    Required columns: Name, Source Zone, Source Address, Destination Zone,
    Destination Address, Application, Service, URL Category, Action, Profile,
    Options, Tags, and Rule Usage Hit Count (or Rule Usage Rule Usage).
    Include Disabled, Description, Source User, Schedule, Negate Source,
    Negate Destination and VSYS when available. Unknown hit counters may be blank.
    CLI collection: capture the complete running configuration in brace format
    Set CLI display to brace format: set cli config-output-format default
    then use configure / show / exit. Capture show system info in operational mode.
    Also capture show high-availability state and show ntp for device resilience/time evidence.
    The configuration-mode show is candidate configuration: confirm no pending changes
    before using it to assess running policy. If collecting show config running,
    ensure the captured output uses braces; this importer rejects XML.
    Optional counters: show rule-hit-count vsys vsys-name vsys1 rule-base security rules all
    Replace vsys1 with the reviewed scope. Command syntax/output varies by PAN-OS version.
    Save the full brace configuration and optional status/counter output into one .txt file.
    Backup data points extracted: security/nat/decryption rules, sw-version, hostname, model,
    app/threat/wildfire versions, mgt-config (idle-timeout, login-banner, password-complexity,
    admin lockout), interface-management-profile (HTTP/Telnet/SSH/HTTPS/SNMP & permitted-ip),
    zone protection profiles, high-availability, ntp-servers, syslog forwarding, and snmp-setting.
    XML and set-format configuration are not supported. Counter tables that cannot be
    matched remain unknown. Supply a CSV with hit counters when needed.
    The brace importer does not reconstruct Panorama hierarchy; use a scoped effective
    rule export for inherited policies and review the coverage notes.

    FORTIGATE — CSV/XLSX or FortiOS configuration text (.txt/.conf/.cfg)
    Required CSV columns: Name or Policy, Status, From, Source, To, Destination,
    Service, Action, Security Profiles, Log, Hit Count. Include VDOM, Schedule,
    Description and source/destination negation when available.
    Turn paging off before the capture, or lines can be lost at the --More-- prompts:
    config system console / set output standard / end (with VDOMs: in config global).
    This setting is stored for all administrators; set output more brings paging back.
    Not allowed to change it: page through to the end and compare the policy count.
    With VDOMs, capture the complete configuration, or one file per VDOM.
    CLI: show full-configuration (in the authorized scope) captures policies and
    explicit defaults. Also collect get system status and get system ha status for model/FortiOS/HA context.
    For a focused policy scan: show full-configuration firewall policy
    For management & device hardening evidence:
    - show full-configuration system global (admintimeout, banners, lockout, ssh-v1, tls versions)
    - show full-configuration system password-policy (status, minimum-length)
    - show full-configuration system admin (trusthost ACLs, two-factor MFA)
    - show full-configuration system interface (allowaccess HTTP/Telnet/SNMP exposure)
    - show full-configuration system ntp (ntpsync, ntpserver)
    - show full-configuration system snmp sysinfo / community / user (SNMPv1/v2c vs SNMPv3)
    - show full-configuration log syslogd setting / fortianalyzer setting (SIEM log forwarding)
    - show full-configuration firewall DoS-policy / local-in-policy (flood & control-plane protection)
    Preserve config/edit/next/end boundaries and VDOM names in one text file.
    Raw configuration has no hit telemetry; use the policy CSV export with Hit Count
    or diagnose firewall iprope show 100004 for stale-rule review. Address and service groups remain named references.
    Missing configuration sections are Needs evidence, not a successful check.

    ADDITIONAL AUDIT EVIDENCE
    Rule owners and business justification; approvals and review dates; complete
    address/service definitions; network/data-flow diagrams and regulated-data scope;
    segmentation test results; traffic/session logs, delivery and retention evidence;
    authentication/MFA and administrator permissions; approved exceptions.
    These records need assessor review and are not parsed as policy CSVs.

    COLLECTION QUALITY
    Preserve order, names, selectors and configuration structure. Remove credentials,
    private keys and secret values from collected files. Do not replace missing
    evidence with zero, none or a passing value. No device changes are required,
    apart from the optional FortiOS paging setting above.
    Findings apply to captured evidence, not an attestation of organizational compliance.
    """;
}
