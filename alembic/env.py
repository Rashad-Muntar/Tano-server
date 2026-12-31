import os

from alembic import context
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

from tano.bootstrap import database_url
from tano.modules.incidents.infrastructure.postgres import incidents

url = database_url(os.environ["TANO_DATABASE_URL_FILE"])

if context.is_offline_mode():
    context.configure(url=url, target_metadata=incidents.metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_engine(url, poolclass=NullPool, hide_parameters=True)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=incidents.metadata)
        with context.begin_transaction():
            context.run_migrations()
