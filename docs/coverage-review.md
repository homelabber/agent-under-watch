# Coverage review and companion content

**Reviewed: November 18, 2026. Status: reference refresh, not expanded detection coverage.**

Agent Under Watch still ships six native analytics and two optional custom-event correlations, all disabled by default. The content below is an adoption and investigation shortlist, not additional installed rules. A repository, connector, workbook, hunting query and scheduled detection are different things. Neither a link nor Content Hub installation proves that relevant events are ingested or a detection is enabled.

## Current homelabber projects

Names and scope were checked against the public [homelabber repositories](https://github.com/homelabber?tab=repositories) and their READMEs. These are independent community projects, not Microsoft Content Hub solutions or bundled dependencies. Recheck their validation disclaimers before use.

| Current project | Why it belongs alongside Agent Under Watch | Coverage ownership / boundary |
|---|---|---|
| [The Threat Coverage Atlas](https://homelabber.github.io/threat-detection-catalog/) ([source](https://github.com/homelabber/threat-detection-catalog)) | Portfolio-wide comparison of official and community content; use it to decide who owns a detection before adding another alert. | Reference catalog, not a detection engine. Its repository slug remains `threat-detection-catalog`. This refresh changes Agent Under Watch only, not the Atlas site. |
| [Pivot Point](https://github.com/homelabber/pivot-point) | Read-only cross-domain investigation, source/linkage readiness, OAuth consent followed by previously unseen application activity, optional email and Purview context. | Workbook/hunts, not scheduled analytics. Complements an agent identity investigation; application-ID correlation is not proof of a particular AI session or data theft. |
| [Cloudy With a Chance of Tokens](https://github.com/homelabber/cloudy-with-a-chance-of-tokens) | Defender XDR-first cloud-app visibility, OAuth context, fourteen configured hunting views and two optional custom detections. | No Sentinel dependency. App governance and token/app evidence can inform an agent investigation; there is no automatic AgentId or session mapping into this pack. |
| [Entra and Consequences](https://github.com/homelabber/entra-and-consequences) | Identity attack-chain context and a hunting-only service-principal credential-change to new-origin sign-in sequence. | Several user-identity correlations do not apply to nonhuman agents. Its service-principal hunt complements, but does not replace, this pack's permission-audit and sign-in rules. Review overlap before enabling alternatives. |
| [Phish & Chats](https://github.com/homelabber/Phish-and-Chats) | Email/Teams delivery, impersonation and downstream attack-sequence context for the human behind an agent. | Formerly **MDO-Anomalies**; use the current repository link. Existing `MDO-` detection IDs remain intentional. LLM-classified mail is not proof of attacker AI use, and Teams/deepfake signals are not prompt-injection detections. |
| [Content on the Radar](https://github.com/homelabber/content-on-the-radar) | Track Content Hub package arrivals, published-version changes, installed-version gaps and deprecation in the actual tenant catalog. | First successful run establishes a baseline; later runs detect change. Does not install, update or enable content. This is the appropriate future monitoring path, not a claim that this repository has queried your tenant. |

Other portfolio projects, such as MDI Freshness, supplier impersonation monitoring and the general SOC dashboard, can support a broader investigation. They are not listed as AI-agent detections merely because an attacker might also use AI. Deployment/troubleshooting utilities and unrelated infrastructure connectors are deliberately excluded from the AI shortlist.

## Content Hub review status

**Pending verification.** This refresh has not completed a source-verified Content Hub comparison. No new official solution, rule or package-version change is claimed here, and no earlier tenant catalog snapshot exists to establish what appeared since the original build. The companion-project review above is complete; the Content Hub review is not.

Use [Content on the Radar](https://github.com/homelabber/content-on-the-radar) to establish a tenant-specific baseline and track subsequent package changes. Confirm candidates against the [official Azure-Sentinel solutions repository](https://github.com/Azure/Azure-Sentinel/tree/master/Solutions) and your workspace's actual Content Hub catalog before adoption. Source publication alone does not establish tenant availability or installation.

## How to adopt complementary content

1. Start with the native alert and incident already raised by Defender, Entra or the relevant AI security product. Preserve its original evidence and severity; do not turn an alert-title keyword into an injection classifier.
2. Compare actual rule queries, source tables, identifiers, schedules and alert ownership before enabling another rule. Similar names do not establish equivalent coverage; different names do not establish a gap.
3. Install reviewed Content Hub packages separately in a test workspace, select their connectors and templates explicitly, and confirm ingestion, licensing, cost, region and permissions. This repository installs none of them.
4. Keep an analyst-verifiable mapping between native agent identity, app ID, service-principal object ID, runtime and session. Do not silently join friendly names, IP addresses or user identity as if they identified an agent session.
5. Re-run the [tenant acceptance gate](validation.md#tenant-acceptance-gate). No integration, adapter, additional KQL behavioral test or tenant deployment is implied by this reference refresh.

## Outstanding detection holes

These are **Agent Under Watch residual gaps**, not assertions that Microsoft or every complementary vendor lacks a capability. Priorities express suggested engineering order, not evidence that a particular attack is happening in a tenant.

| Priority | Hole | Current boundary | Evidence/control needed to close or narrow it |
|---|---|---|---|
| P0 | Indirect prompt injection and MCP tool poisoning | Native rules see neither malicious instructions nor trusted tool-metadata changes. The optional rule only associates a supplied signal with later activity. | Trusted prompt/tool inspection, versioned MCP metadata and tool-response provenance, native prevention alerts and safe positive/negative replay. |
| P0 | Sensitive read to actual exfiltrated bytes | A successful connection or sign-in is not data access; even shared custom correlation IDs do not prove the same content left. | Authorized resource-access telemetry, trusted sensitivity labels, explicit tool-submission evidence and redacted data-flow linkage/DLP verdicts. |
| P0 | Unknown agents, SaaS agents and shared runtimes | Only the narrow create/publish rule includes unregistered agents; identity/runtime rules otherwise require exact inventory. Cloud-hosted execution is not MDE endpoint execution. | Supported agent discovery and lifecycle inventory, ownership attestation, workload identity/agent-ID mapping and cloud runtime traces. |
| P0 | Agent 365 / Entra agent identities and managed identities | Current identity queries use `AuditLogs` and `AADServicePrincipalSignInLogs`; managed-identity sign-ins and agent-specific schema/identity semantics are not implemented. | Verify available native agent controls and actual schemas; add tested source-specific mappings and authentication/resource-use correlations. Do not alias a new table into an old schema by assumption. |
| P1 | Broader malicious creation and configuration drift | Rapid publishing requires the same UPN/environment within 30 minutes and recognized object-shaped BotId payloads. Auth changes do not classify old/new risk. | Validated alternate payloads and actor identities, different creator/publisher and delayed activation cases, connector/tool/knowledge-source changes, trustworthy configuration diffs. |
| P1 | Credential theft, consent abuse and actual permission use | Audit target-role ambiguity remains. No risky-scope classifier, stolen API-key inventory, credential/federated-trust change detector or post-authentication resource-use proof is shipped. | Confirm grantee/resource/scope semantics, credential and trust changes, Graph/resource access and Key Vault/API-key audit. Use companion hunts/native alerts first. |
| P1 | Endpoint evasion and non-hostname egress | Only selected direct child shells and direct mapped runtime connections are covered. Indirect descendants, in-process execution, IP-only destinations and first-day runtimes can be missed. | Tested deeper process lineage and application traces, appropriate egress/DNS/proxy telemetry, destination policies and explicit cold-start handling. |
| P1 | Memory/RAG poisoning, malicious packages and agent-to-agent delegation | No ingestion-integrity, retrieval provenance, dependency attestation or delegated multi-agent action-chain detector is implemented. | Versioned knowledge/tool artifacts, source trust, dependency integrity and authenticated cross-agent traces with stable identities. |
| P1 | Telemetry or producer tampering | No cadence-aware silence alert, mapping-change audit or producer-compromise detector is shipped. A trusted custom writer could forge semantic events. | Source-specific expected cadence, connector/DCR/RBAC health, inventory change control and authenticated immutable provenance with access monitoring. |
| P2 | Late events, repeat alerts and operational fidelity | Overlapping windows may repeat results; late events, clock skew, incomplete baseline and untested payloads can cause misses. | Measured ingestion lag, retention and cost, tested incident grouping/deduplication, KQL positive/negative replay and controlled end-to-end scenarios. |

**Next implementation gate:** prioritize inventory/identity mapping and trusted session/tool telemetry before adding more temporal rules. The preview's original limited query-compilation check is not a substitute for behavioral detection validation.
