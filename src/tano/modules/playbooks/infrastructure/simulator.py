from uuid import UUID

from sqlalchemy import CheckConstraint, Column, Connection, ForeignKey, String, Table, Uuid

from tano.infrastructure.database import metadata


simulated_session_containments = Table(
    "simulated_session_containments",
    metadata,
    Column("incident_id", Uuid, ForeignKey("incidents.id"), primary_key=True),
    Column("execution_id", Uuid, ForeignKey("response_actions.id"), unique=True, nullable=False),
    Column("state", String(16), nullable=False),
    CheckConstraint("state = 'contained'", name="ck_simulated_session_contained"),
)


def contain_demo_session(connection: Connection, incident_id: UUID, execution_id: UUID) -> None:
    """Record containment of the incident's synthetic demo session."""
    connection.execute(simulated_session_containments.insert().values(
        incident_id=incident_id, execution_id=execution_id, state="contained",
    ))
