# Analyst dashboard

Start the existing Wazuh and Ollama lab and run `docker compose up -d --build --wait`. Open [the local dashboard](http://127.0.0.1:8080/). Compose publishes the API and dashboard on the Windows loopback interface. Set `TANO_DASHBOARD_PORT` if you need a different host port. The API also continues to accept Wazuh requests on the existing Docker webhook network.

Use an analyst token from `.secrets/analysts.json`. Add capabilities only for the analyst's lab role. The dashboard keeps the token in memory until sign-out or a page reload.

| Capability | Dashboard access |
| --- | --- |
| `incident:read` | Incident list, filters, normalized evidence and lab health |
| `investigation:read`, `investigation:start` | Open an incident investigation. The start capability enables starting a run or requeueing a queued run. |
| `approval:request` | Request simulator approval from an open incident and see your own requests |
| `approval:decide` | See all approval requests and decide requests submitted by a different analyst |
| `playbook:execute` | Run the simulator from an accessible approved request while simulation is enabled |
| `audit:read` | Read and filter audit entries by correlation ID |

For a lab walkthrough, generate the approved Windows Application event from the [Wazuh ingestion runbook](wazuh-ingestion.md), select its incident and open the investigation. The report links timeline entries and findings to stored evidence. Request approval from the incident, then switch to a second analyst with review permission. For a verification run, enable the existing simulator switch as described in the [lab action runbook](lab-approvals.md). The execution receipt links to the related audit entries. Restore the default disabled switch afterward.

The health panel shows current PostgreSQL and Redis reachability, queued broker messages, failed investigations over the last 24 hours, and the latest stored Wazuh ingestion and model timing when available. The date filters compare incident window starts and interpret entered times in the browser's local timezone. Displayed timestamps use UTC.
