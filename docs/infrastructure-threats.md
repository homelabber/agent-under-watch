# AI-assisted attacks against infrastructure — PREVIEW

**Evidence reviewed November 30, 2026.** This extension covers observable victim-side behaviors reported in AI-assisted intrusions. It is not an ARTEX detector, an AI-use classifier or a replacement for Defender, WAF, identity protection or secret-management controls. The original six native agent rules and two optional session correlations retain their identities and default deployment selections.

## Evidence and attribution

| Primary report | What the source reports | Treatment in this pack |
|---|---|---|
| Microsoft, [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), November 25, 2026 | State-sponsored and financially motivated actors abuse an agentic penetration-testing framework for reconnaissance, credential attacks, web exploitation and follow-on compromise. Rapid varied requests and retries are useful behaviors; static user agents can be changed. Selected web-server parents spawning shells and outbound activity are investigation opportunities. | Two separately selected native infrastructure analytics implement bounded behavior signals. They do not prove that AI, ARTEX or a named actor produced an event. |
| Microsoft, [Threat actors use agentic AI tooling to find and abuse exposed secrets](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/), November 5, 2026; current page re-reviewed November 30 | Public-repository secrets were followed by application authentication, resource enumeration, credential-returning operations and access to Key Vault/other resources. The current page includes Storm-0940 follow-on context. Removing a leaked secret does not revoke it. | Existing inventoried-agent identity rules provide limited context, not this full chain. No arbitrary compromised-application discovery, secret scanner, Key Vault adapter or cloud resource-use analytic is added. Current-page additions are not assumed to have appeared on the original publication date. |

See `catalog\threats.json` for machine-readable provenance. The source's named-actor associations are its assessments. Individual tools, capabilities and listed behaviors are not asserted for every actor. This pack does not copy transient IP addresses or `artex-enrich/*` / `norma/*` user agents into attribution rules: indicators can change, be spoofed, or be shared with authorized testing and unrelated activity.

## Deployment separation

The catalog now has ten rules: **six native agent**, **two native infrastructure (opt-in)**, and **two optional custom-event correlations**. All remain disabled by default.

- `-Component Rules`: the original six native agent rules only.
- `-Component OptionalRules`: the original two custom-event correlations only.
- `-Component InfrastructureRules`: only the two new infrastructure analytics.
- `-RuleKey`: select one rule within its component when only its prerequisites are available.

Infrastructure rules do not query remote agent watchlists or require enabled agent inventory. The helper still validates its four local CSV contracts as a package check, so retain the shipped disabled seeds if you do not use agent mappings. `AgentId` is deliberately empty in infrastructure findings; no attacker-controlled external agent is invented or attributed to a tenant agent. Alerts keep the existing `AI Agent |` display prefix so the pack's workbook includes them; names explicitly say `Infrastructure:`.

```powershell
# Review/sign the helper through your approved process where required.
# Preview the operation without contacting Azure:
.\scripts\deploy.ps1 -ResourceGroup 'rg-security' -WorkspaceName 'law-security' -Component InfrastructureRules -WhatIf

# Select only the WAF rule if endpoint data is unavailable; deploy disabled:
.\scripts\deploy.ps1 -ResourceGroup 'rg-security' -WorkspaceName 'law-security' -Component InfrastructureRules -RuleKey 'infrastructure-waf-probing-burst'

# Or deploy both disabled after onboarding and validating both data paths:
.\scripts\deploy.ps1 -ResourceGroup 'rg-security' -WorkspaceName 'law-security' -Component InfrastructureRules
```

Enabling still requires `-EnableRules -AcknowledgeTenantValidation`, following the [tenant acceptance gate](validation.md#tenant-acceptance-gate). Query-only tenant checks compiled both actual-source queries and passed 39 synthetic Kusto-engine scenarios (18 WAF, 21 endpoint), with no ingestion, deployment or enabled rules. The WAF table had no records in the checked seven-day window; endpoint sources had recent data. Collection-to-alert testing has not been performed. See [validation details](validation.md#infrastructure-tenant-checks--november-30-2026). The unsigned helper's runtime remains untested on this device; no signing-policy bypass is recommended.

## infrastructure-waf-probing-burst

**Source:** resource-specific [AGWFirewallLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/agwfirewalllogs). Configure Application Gateway WAF diagnostics to the intended Sentinel workspace using resource-specific tables. Use an Analytics-plan table supported by these scheduled queries, not a Basic/Auxiliary table. This query does not translate legacy `AzureDiagnostics`, Front Door, third-party WAF or arbitrary access-log schemas.

**Behavior:** over a one-hour evaluation, group by gateway resource, client IP and fixed five-minute event-time bucket. Require at least **20 distinct transactions**, **three distinct rule IDs** and **five distinct request paths**. These are initial tuning values, not Microsoft-published ARTEX thresholds. Include `Matched`, `Detected` and `Blocked` records. Exclude custom `Allowed` records and incomplete resource/IP/transaction/rule/path identifiers. Deduplicate transaction/rule records before counting so many violations or duplicates for one transaction do not become many requests. Strip query strings and fragments before path counting. Counts use Kusto `dcount(..., 2)`; very large cardinalities may be approximate.

**Evidence:** resource ID, source IP, window times, counts and bounded rule/action sets. No raw URI, query string, body, detailed matched data or credential material is emitted. Three rule IDs do not prove three distinct exploitation techniques. Blocked requests remain attempted traffic, not successful exploitation. No WAF-to-endpoint causal link is asserted.

**Limits/tuning:** fixed bucket boundaries can split a burst; a rolling burst, low-and-slow, distributed sources or a successful request that triggers no WAF rule can be missed. NAT/proxies can aggregate unrelated clients and application traffic can trip multiple rules. Coordinate scanner windows, resource scope and existing WAF/Defender alert ownership before enabling. Do not blanket-allow an IP solely because a scanner once used it. Investigation should use the original protected source records when authorized.

## infrastructure-web-shell-network

**Sources:** raw [DeviceProcessEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents) and [DeviceNetworkEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicenetworkevents) streamed from Defender for Endpoint into Sentinel. Alerts-only ingestion is insufficient. Verify OS support and actual event delivery; naming Linux binaries does not guarantee their devices are onboarded or streaming.

**Behavior:** a `ProcessCreated` event must have an exact case-insensitive web-server parent filename (`w3wp.exe`, `php-cgi.exe`, `php-fpm`, `httpd`, `httpd.exe`, `apache2`) and a selected direct child (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `sh`, `bash`, `sh.exe`, `bash.exe`). Require a nonempty DeviceId, positive PID and nonnull child creation time. Join a `ConnectionSuccess` by **DeviceId + child PID + exact process creation time**, at or after child creation-event time and within ten minutes. Return the first qualifying network event per process report/instance, not one row per connection.

**Evidence:** process/network report IDs, device, selected filenames, process identity and remote IP/port. No command line, file contents or full remote URL is copied. Execution is the only tactic asserted. This is a suspicious lineage/connection correlation, not proof of a web shell, reverse shell, data theft or AI use. Parent filenames are not executable-integrity attestations.

**Limits/tuning:** legitimate web helpers may spawn shells and connect. Version-suffixed binaries, Java/shared application runtimes, indirect children, detached jobs, in-process code, missing creation times and unmonitored/PaaS hosts are not covered. Review Defender's existing web-shell and suspicious-process alerts before creating duplicate incident work. Tune reviewed host/path/application scope rather than treating every administrator action as an attack.

## Remaining infrastructure detection holes

1. **Secret exposure and revocation:** no GitHub/Azure DevOps secret scanning, leaked credential inventory, rotation verification or arbitrary AI API-key detection.
2. **Cloud credential-to-resource chain:** no general app credential/federated-trust changes, risky permission interpretation, managed-identity sign-ins, Graph resource-use, Key Vault reads or storage-download correlation. Azure Activity control-plane records are not a substitute for resource-specific data-plane audit.
3. **Successful web exploitation:** WAF matches do not establish execution. No script-write/upload detector, signed-in API authorization/IDOR analysis, database extraction or asset-accurate WAF-to-host join is bundled.
4. **Coverage breadth:** no Front Door/other WAF adapter, east-west network discovery/password-spray analytic, shared-runtime lineage, deep descendants, container/Kubernetes control-plane or PaaS execution coverage.
5. **AI provenance:** neither speed nor a user agent proves AI involvement. Attribution needs independently corroborated evidence; prompt injection, poisoned tools, RAG and multi-agent session lineage remain separate gaps.
6. **Operational evidence:** late ingestion, overlapping evaluations, source outages, protected evidence access and thresholds still require tenant replay, latency/cost review and analyst acceptance. There is no persistent cross-run deduplication.

Prioritize native controls: reduce exposed attack surface, tune WAF prevention and rate limits, rotate exposed secrets, prefer managed identities and least privilege, restrict egress/lateral movement, and validate Defender automatic attack disruption prerequisites. Detection content does not enable any of those controls automatically.
