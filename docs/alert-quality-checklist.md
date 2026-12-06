# Alert Quality Checklist

Use this checklist before escalating an alert or treating a model/rule result as an incident.

## 1. Validate the event

- Confirm the timestamp and timezone.
- Confirm the source, destination and username fields are populated.
- Check whether the event is duplicated in the source feed.
- Preserve the original raw record before enrichment or filtering.

## 2. Check context

- Compare the activity with the user's normal working hours and location.
- Check approved maintenance, travel, automation and service-account activity.
- Correlate nearby events from the same source, account and host.
- Record which facts are observed versus inferred.

## 3. Evaluate model and rule output

- Treat Isolation Forest and risk scores as prioritisation hints, not proof.
- Inspect the underlying features that caused the alert.
- Look for missing fields, time-window artefacts and small-sample effects.
- Do not suppress an alert solely because a model score is low.

## 4. Escalate safely

Escalate with a concise evidence bundle:

- Alert identifier and detection time
- Relevant user, host and source identifiers
- Timeline of supporting events
- Rule/model output and known limitations
- Analyst confidence and recommended next validation step

## Safety and privacy

Use authorised lab or production data only. Avoid copying secrets, tokens, passwords or unnecessary personal data into reports. Any containment action must be approved through the organisation's incident-response process; this repository does not perform automatic blocking or account changes.
