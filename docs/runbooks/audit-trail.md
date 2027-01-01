# Security audit trail

FR-022 records Wazuh ingestion and replay, detection and incident changes, investigation runs and tool calls, human approval decisions, and simulator execution and verification. Denied API requests include their HTTP status. Each entry has a timestamp, outcome, server-generated correlation ID, actor identity and type, and a resource ID when available. The Wazuh and worker service actors are distinct from human analysts. Unauthenticated callers are recorded as anonymous.

Grant `audit:read` explicitly to the analysts who can review this history in the local analysts file. The authorized `GET /api/v1/audit-events` endpoint returns the newest entries first. Use `limit` from 1 to 100 and, optionally, `correlation_id` from the operation's `X-Correlation-ID` response header. The default is 50 entries.

The database record has a fixed set of fields. It stores internal resource IDs and controlled action and outcome labels. Credentials, request bodies, raw telemetry, investigation prompts and model replies, incident notes, and exception text stay outside the audit trail. Application database roles can append records. The ingest and worker roles have no access to read history, and application roles lack update, delete and truncate permissions on the audit table.

Committed state changes and their audit records share a database transaction. The worker joins the first ingestion trace to processing and carries the investigation request trace through agent and tool outcomes. A denied request remains denied if the database is unreachable. In that case, the service emits a sanitized warning with the action and correlation ID.

The feed records activity after deployment. Earlier feature history remains in its original storage.
