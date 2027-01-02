# Optional lab observability

NFR-011 and ADR-011 provide two independent stages. The default Compose file starts the lab without either stage. PostgreSQL remains the source of record for investigations and audit.

## Prometheus and Grafana

After configuring the normal lab secrets, create two fresh, distinct random values in the ignored files `.secrets/metrics-token` and `.secrets/grafana-admin-password`. The metrics token requires 32–128 URL-safe characters. Python's `secrets.token_urlsafe(32)` generates a suitable value.

```sh
docker compose -f docker-compose.yml -f compose.metrics.yml --profile metrics up -d --build
```

Sign in to Grafana at `http://127.0.0.1:3000` as `admin` and select the **Tano lab** dashboard. The provided password file sets the initial password for a fresh Grafana volume. If port 3000 is in use, set `TANO_GRAFANA_PORT` before starting the profile.

Allow two scrape intervals for the dashboard to fill. The metrics endpoint requires the dedicated Prometheus token. Prometheus is reachable through the internal network. The graphs cover database and broker reachability, detection queue depth, latest ingestion lag, latest measured model duration and failed investigations in the last 24 hours. A missing measurement appears as a gap. Metrics carry no event, incident, or analyst identifiers. Prometheus retains historical blocks for up to seven days or 256 MB.

To disable the stage, stop Grafana and Prometheus and recreate the API using the base Compose file. These commands preserve the monitoring volumes.

```sh
docker compose -f docker-compose.yml -f compose.metrics.yml --profile metrics stop grafana prometheus
docker compose -f docker-compose.yml up -d --no-deps --force-recreate api
```

## Separately managed Langfuse

Provision a project on your lab Langfuse instance and create a project-scoped key pair. Create the ignored file `.secrets/langfuse.json` and replace the placeholders locally.

```json
{
  "base_url": "http://host.docker.internal:3001",
  "public_key": "<lab project public key>",
  "secret_key": "<lab project secret key>"
}
```

Use `host.docker.internal` for a listener on the Docker host. For a separate lab host, use its private IPv4 address with HTTPS and a trusted certificate valid for that address. Supply the origin without a path. Use a key pair dedicated to this lab project.

```sh
docker compose -f docker-compose.yml -f compose.langfuse.yml up -d --build
```

To run both stages, pass both override files and `--profile metrics`. After an authorized investigation calls Ollama, check the Langfuse project for a `triage.generate` observation. It carries the model, duration, outcome, and available token counts. Trace IDs are generated for telemetry. The payload excludes alert content, prompts, responses, exceptions, application identifiers and credentials.

The worker attempts one export per recorded generation, bounded to two seconds. If the endpoint fails, the worker emits a fixed warning and continues normal investigation handling. To disable exports, recreate the worker without the Langfuse override. Include the metrics override if that stage remains enabled.
