import os
from pathlib import Path

import psycopg
from psycopg import sql

from tano.bootstrap import database_url


def main() -> None:
    url = database_url(os.environ["TANO_DATABASE_URL_FILE"])
    password = Path(os.environ["TANO_WORKER_PASSWORD_FILE"]).read_text(encoding="ascii").strip()
    if not password:
        raise RuntimeError("The database worker password file is empty")

    with psycopg.connect(
        host=url.host,
        port=url.port,
        dbname=url.database,
        user=url.username,
        password=url.password,
        connect_timeout=3,
    ) as connection:
        exists = connection.execute("SELECT 1 FROM pg_roles WHERE rolname = 'tano_worker'").fetchone()
        if not exists:
            connection.execute(
                sql.SQL("CREATE ROLE tano_worker LOGIN PASSWORD {}").format(sql.Literal(password))
            )


        connection.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO tano_worker").format(sql.Identifier(url.database))
        )


if __name__ == "__main__":
    main()
