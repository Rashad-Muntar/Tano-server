# Wazuh 4.14.12 first alert contract

An enrolled Windows agent produced rule `100100` on the manager-only Wazuh 4.14.12 lab. The [sanitized alert fixture](../../tests/fixtures/wazuh/windows-application-100100.json) preserves the observed field paths, types and timestamp formats. It replaces the alert ID and omits host, network and other unused fields. The [first alert runbook](wazuh-first-alert.md) describes how to reproduce the alert.

| Field path | Observed type and meaning |
| --- | --- |
| `id` | String. Preserve this opaque Wazuh alert ID, including punctuation. |
| `timestamp` | String. Manager alert time, observed with milliseconds and a numeric offset without a colon. |
| `agent.id` | String. Preserve leading zeroes in this opaque Wazuh agent ID. |
| `agent.name` | String. The enrolled agent label is `tano-windows-lab`. |
| `rule.id` | String. The lab rule is `100100`. |
| `rule.level` | Integer. The lab rule uses level `5`. |
| `rule.description` | String. Treat the description as untrusted data. |
| `rule.groups` | Array of strings. The lab rule belongs to `tano_lab`. |
| `decoder.name` | String. Wazuh decoded the event as `windows_eventchannel`. |
| `data.win.system.providerName` | String. The Windows provider is `TanoLab`. |
| `data.win.system.eventID` | String. The Windows event ID is `100`. |
| `data.win.system.channel` | String. The Windows channel is `Application`. |
| `data.win.system.systemTime` | String. Windows source event time, observed with seven fractional digits and a trailing `Z`. |

## Selected delivery mode

The owner selected one authenticated JSON webhook for Phase 2. The SRS route is `POST /api/v1/ingestion/wazuh/alerts`. Wazuh 4.14's custom Integrator can send a JSON alert and filter by rule ID. Limit the initial integration to rule `100100`. The endpoint needs a scoped Wazuh service credential and must enforce size limits and schema validation before storage. Enrollment credentials belong to Wazuh and must be distinct from any Tano credential.

The exact authentication mechanism, accepted input schema and delivery responses belong to Phase 2. Preserve source timestamp strings and normalize parsed timestamps to UTC during ingestion. Phase 1 verified the alert in the local manager JSON file. Webhook delivery and storage are Phase 2 acceptance checks.

[Wazuh 4.14 external API integration](https://documentation.wazuh.com/4.14/user-manual/manager/integration-with-external-apis.html)
