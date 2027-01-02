# SOC Authentication Event Timeline Builder

A small SOC L1 investigation helper that sorts a local authentication-event CSV into chronological order.

## Features
- Validates required CSV columns.
- Parses ISO-8601 timestamps.
- Sorts events chronologically.
- Prints username, source IP, event and status.
- Includes synthetic documentation-range IP addresses.

## Run
```bash
python build_timeline.py sample_auth_events.csv
```

## Investigation practice
Review repeated failures followed by a success. Check whether the account, source address, time and surrounding activity are expected before escalating.

## Limitations
This tool does not detect brute force by itself, enrich IP reputation, connect to a SIEM or prove account compromise. It only organises supplied events. Timestamps should be normalised before comparing events from different time zones.

## Safety
Dataset is synthetic and uses documentation-only IP ranges. Do not commit real authentication logs, usernames or personal data.
