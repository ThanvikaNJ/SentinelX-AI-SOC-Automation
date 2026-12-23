# AI-Agent Offensive Framework Activity: SOC Detection & Response Playbook

**Last reviewed:** 23 December 2026  
**Purpose:** Defensive analyst guidance for identifying and responding to suspicious activity involving AI-enabled offensive automation.

## Why this matters

CISA's 30 November 2026 alert, updated 15 December 2026, describes threat actors using agentic offensive frameworks to increase the speed and scale of intrusion activity. CISA recommends defence-in-depth, reducing unnecessary internet exposure and prioritising security updates.

Reference: [CISA — Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)

## SOC objectives

- Identify unusual automation and high-rate activity across endpoints and network telemetry.
- Correlate identity, endpoint, DNS, proxy, firewall and cloud audit events.
- Prioritise exposed assets and suspicious authentication activity.
- Preserve evidence and require analyst validation before containment.

## Telemetry to review

| Source | Useful defensive evidence |
|---|---|
| EDR | Unusual process ancestry, unexpected scripting activity, unsigned binaries, persistence alerts |
| Identity provider | MFA failures, unusual service-account use, new sessions, privilege changes |
| DNS / proxy | Unexpected destinations, unusual request volume, newly observed domains |
| Firewall | Unexpected outbound connections and access to sensitive internal segments |
| Cloud audit | New access keys, role changes, unusual API activity |
| Vulnerability management | Internet-facing assets with overdue critical fixes |

## Investigation workflow

1. **Validate the alert:** confirm timestamps, host identity, user/service account and event source.
2. **Establish baseline:** compare process, network and identity activity with normal behaviour for that asset.
3. **Correlate evidence:** review adjacent endpoint, DNS, proxy, firewall and identity events.
4. **Assess exposure:** identify whether the affected host is internet-facing and whether known critical updates are missing.
5. **Scope impact:** look for related hosts, accounts, token use and suspicious privilege changes.
6. **Preserve evidence:** record event IDs, timestamps, hashes, relevant log excerpts and collection source.
7. **Escalate:** follow the organisation's incident-response process; containment must be approved by an authorised responder.
8. **Recover and monitor:** patch, rotate potentially exposed credentials where evidence supports it, validate integrity and increase monitoring.

## Analyst decision record

- Alert ID:
- Host / asset:
- User or service identity:
- First and last observed timestamps:
- Relevant process / network / identity evidence:
- Baseline comparison:
- Exposure and patch status:
- Related assets or accounts:
- False-positive checks completed:
- Analyst disposition: True Positive / Benign Positive / False Positive / Inconclusive
- Escalation and approval reference:

## False-positive checks

- Approved vulnerability scanners, red-team exercises and automation jobs
- Software deployment and endpoint-management tools
- CI/CD agents and scheduled administrative scripts
- Shared NAT egress and proxy aggregation
- Clock skew, duplicate events and incomplete telemetry

## Defensive controls

- Enforce MFA and least privilege, especially for privileged and service identities.
- Reduce unnecessary internet exposure and restrict administrative interfaces.
- Patch internet-facing assets according to risk and verified vendor guidance.
- Monitor endpoint, identity and network telemetry centrally.
- Protect API keys and agent credentials; rotate secrets when exposure is suspected or confirmed.
- Restrict where AI agents and automation tools can read or write sensitive data.
- Maintain tested backups and an incident-response process.

## Safety and limitations

This playbook is a generic defensive checklist, not a vendor-specific detection signature. It does not claim that a single process name or network event proves malicious activity. Use only authorised telemetry, minimise personal data, preserve chain of custody where required, and validate findings with multiple sources before response.
