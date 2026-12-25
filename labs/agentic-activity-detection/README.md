# Agentic Activity Detection – Defensive SOC Lab

A vendor-neutral starter detection pack for investigating unusually automated endpoint and identity activity. The examples are defensive hypotheses, not signatures that prove compromise.

## Included detections
- Burst of failed authentication followed by success.
- Security tooling/service disabled unexpectedly.
- Unusual outbound connections from uncommon processes.
- Analyst checklist for triage, evidence preservation and escalation.

## Analyst workflow
1. Validate host, user, time range and asset criticality.
2. Correlate endpoint, identity, DNS, proxy and firewall logs.
3. Compare with approved automation and maintenance windows.
4. Preserve original event IDs and timestamps.
5. Escalate confirmed suspicious activity under the organisation's IR process.

## Safety and limitations
Tune thresholds to local baselines. These rules are illustrative and require field mapping and testing in a lab before production use. Do not isolate systems or disable accounts automatically from these detections. CISA's 30 Nov 2026 alert recommends centralised protected logging and monitoring for high-volume bursts, disabled security tools and unusual outbound activity: https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
