# Production-Log Handling Checklist

Use this checklist before importing any real security telemetry into SentinelX.

## Before ingestion

- [ ] Confirm the data source and owner are authorised.
- [ ] Remove passwords, tokens, session cookies and API keys.
- [ ] Minimise personal data that is not needed for triage.
- [ ] Replace public-facing identifiers with consistent pseudonyms when possible.
- [ ] Confirm retention and access rules for the storage location.

## During analysis

- [ ] Keep the original evidence separate from analyst annotations.
- [ ] Record the dataset time range and timezone.
- [ ] Treat heuristic risk scores and anomaly flags as review cues, not verdicts.
- [ ] Validate event order before escalating a suspected compromise.
- [ ] Avoid sending confidential logs to optional third-party enrichment services.

## Before sharing or publishing

- [ ] Check for internal hostnames, email addresses and customer identifiers.
- [ ] Confirm that sample files use synthetic or documentation-only values.
- [ ] Review generated reports for copied secrets or sensitive payloads.
- [ ] Document what was redacted and why.

## Safety principle

SentinelX is a defensive triage lab. It should not automatically block accounts, terminate sessions or make high-impact decisions without authorised human review and a documented response process.
