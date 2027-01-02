"""Persist the first triage run, scoped evidence, and report."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0004_triage_investigations"
down_revision = "0003_incident_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "investigations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("requested_by", sa.String(64), nullable=False),
        sa.Column("correlation_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(16), server_default=sa.text("'queued'"), nullable=False),
        sa.Column("model", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("report", JSONB()),
        sa.Column("error", sa.String(64)),
        sa.Column("input_tokens", sa.Integer()),
        sa.Column("output_tokens", sa.Integer()),
        sa.Column("elapsed_ms", sa.Integer()),
        sa.UniqueConstraint("incident_id", name="uq_investigations_incident"),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_investigations_status",
        ),
    )
    op.create_table(
        "investigation_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("investigations.id"), nullable=False),
        sa.Column("event_id", sa.Uuid(), sa.ForeignKey("security_events.id"), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("facts", JSONB(), nullable=False),
        sa.UniqueConstraint("investigation_id", "position", name="uq_investigation_evidence_position"),
        sa.UniqueConstraint("investigation_id", "event_id", name="uq_investigation_evidence_event"),
        sa.CheckConstraint("position BETWEEN 1 AND 4", name="ck_investigation_evidence_position"),
    )
    op.execute("GRANT SELECT ON incident_events TO tano_incident_api")
    op.execute(
        "GRANT SELECT (id, source, severity, occurred_at, normalized_fields) "
        "ON security_events TO tano_incident_api"
    )
    op.execute("GRANT SELECT, INSERT ON investigations, investigation_evidence TO tano_incident_api")
    op.execute("GRANT SELECT ON investigation_evidence TO tano_worker")
    op.execute(
        "GRANT SELECT (id, status, started_at), "
        "UPDATE (status, started_at, finished_at, report, error, input_tokens, output_tokens, elapsed_ms) "
        "ON investigations TO tano_worker"
    )


def downgrade() -> None:
    op.execute("REVOKE SELECT ON incident_events FROM tano_incident_api")
    op.execute(
        "REVOKE SELECT (id, source, severity, occurred_at, normalized_fields) "
        "ON security_events FROM tano_incident_api"
    )
    op.drop_table("investigation_evidence")
    op.drop_table("investigations")
