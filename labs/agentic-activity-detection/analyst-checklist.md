# Agentic / Automated Activity – SOC Triage Checklist

- [ ] Confirm alert source, event IDs, host, user and timezone.
- [ ] Check whether the host/user is an approved scanner, automation account or test system.
- [ ] Review authentication failures and successes for the same identity.
- [ ] Review EDR tamper, service-stop and policy-change events.
- [ ] Review DNS, proxy and firewall logs for unusual destinations or traffic bursts.
- [ ] Correlate process ancestry, command-line metadata and parent process.
- [ ] Preserve raw logs and hashes; record collection time and analyst.
- [ ] Determine scope: other hosts, identities, cloud/API credentials and exposed secrets.
- [ ] Escalate according to incident response policy; do not execute unapproved containment.

## Evidence record
| Field | Value |
|---|---|
| Case ID | |
| Host / user | |
| First / last seen (UTC) | |
| Event IDs / sources | |
| Related indicators | |
| Benign explanation checked | |
| Analyst conclusion | |
| Escalation | |
