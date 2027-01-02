import os
from pathlib import Path

import psycopg
from psycopg import sql

from tano.bootstrap import database_url

ROLES = (
    ("tano_worker", "TANO_WORKER_PASSWORD_FILE"),
    ("tano_incident_api", "TANO_INCIDENT_PASSWORD_FILE"),
)


def main() -> None:
    url = database_url(os.environ["TANO_DATABASE_URL_FILE"])
    try:
        with psycopg.connect(
            host=url.host, port=url.port, dbname=url.database, user=url.username,
            password=url.password, connect_timeout=3,
        ) as connection:
            for role, setting in ROLES:
                exists = connection.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
                if not exists:
                    password = Path(os.environ[setting]).read_text(encoding="ascii").strip()
                    if not password:
                        raise RuntimeError("A database service password file is empty")
                    connection.execute(
                        sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                            sql.Identifier(role), sql.Literal(password),
                        )
                    )
                connection.execute(
                    sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                        sql.Identifier(url.database), sql.Identifier(role),
                    )
                )
    except (KeyError, OSError, UnicodeError, psycopg.Error):
        raise RuntimeError("Could not provision the local database roles") from None


if __name__ == "__main__":
    main()
