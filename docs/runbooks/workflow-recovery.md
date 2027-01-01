# Workflow recovery

## Investigation failures

Open the incident's investigation and inspect its failure. An analyst with `investigation:start` can use **Retry investigation** once on an open incident for `model_unavailable`, `model_timeout`, or `worker_interrupted`. Restore the local provider or worker before retrying. The API is `POST /api/v1/incidents/{id}/investigations/retry`.

The retry keeps the investigation ID and original evidence snapshot. It records the previous failure and starts a fresh read-only graph run. A running job is treated as interrupted after two minutes. Late results from that job cannot overwrite the new attempt. Duplicate requests reuse the saved investigation. If the broker is unavailable after the retry is saved, repeat the request or use **Requeue investigation** when Redis returns.

Malformed model responses and failures on the second attempt require operator investigation. The dashboard shows the failure and the audit trail retains the attempts.

## Simulator outcomes

Use **Check recorded outcome** or `POST /api/v1/approvals/{id}/reconcile` with the original `binding` object and an analyst with `playbook:execute`. This reads the existing receipt and checks committed simulator state when verification was unavailable. It can run with execution disabled or after the original approval has expired. Successful and failed verification results are preserved. The route never dispatches a simulator action.

If reconciliation reports `simulation_outcome_unconfirmed`, retain the action and audit records and investigate manually. Do not delete the reservation or dispatch a replacement action. If storage is unavailable, restore it before checking the outcome. A `simulation_execution_not_recorded` response means no receipt exists for that approval. The lab simulator writes its effect and receipt in a single PostgreSQL transaction.
