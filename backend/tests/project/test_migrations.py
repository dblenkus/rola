"""Keep the fresh migration graph apart from the historical migration chains."""

import uuid
from io import StringIO

import pytest
from django.contrib.postgres.operations import CryptoExtension
from django.core.management import call_command
from django.db import connection
from django.db.migrations.exceptions import InconsistentMigrationHistory
from django.db.migrations.loader import MigrationLoader
from django.db.migrations.recorder import MigrationRecorder
from django.utils import timezone

from rola.accounts.models import User

SCHEMA_APPS = ["accounts", "contests", "entries", "payments", "judging"]


@pytest.mark.django_db
def test_migrate_rejects_a_database_with_the_historical_chains():
    # The historical chains recorded 0001_initial for every app (core through
    # the replaces list of its squashed migration). Such a database must fail
    # before any DDL instead of looking fully migrated.
    recorder = MigrationRecorder(connection)
    recorder.migration_qs.filter(app__in=SCHEMA_APPS).delete()
    for app in SCHEMA_APPS:
        recorder.record_applied(app, "0001_initial")

    with pytest.raises(InconsistentMigrationHistory):
        call_command("migrate", plan=True, stdout=StringIO())


@pytest.mark.django_db
def test_an_account_inserted_without_the_organizer_column_is_no_organizer():
    # The transfer copies accounts_user from a database that has no
    # is_organizer column, so the column needs a database default.
    values = {
        "password": "",
        "id": uuid.uuid4(),
        "email": "copied@example.org",
        "is_staff": False,
        "is_superuser": False,
        "is_active": True,
        "date_joined": timezone.now(),
        "password_reset_counter": 0,
    }
    fields = [User._meta.get_field(name) for name in values]
    columns = ", ".join(connection.ops.quote_name(field.column) for field in fields)
    params = [
        field.get_db_prep_value(value, connection)
        for field, value in zip(fields, values.values(), strict=True)
    ]
    placeholders = ", ".join(["%s"] * len(params))
    with connection.cursor() as cursor:
        cursor.execute(
            f"INSERT INTO {User._meta.db_table} ({columns}) VALUES ({placeholders})",
            params,
        )

    assert User.objects.get(email="copied@example.org").is_organizer is False


def test_rating_schema_installs_pgcrypto():
    # makemigrations does not generate CryptoExtension, so regenerating the
    # migration drops it, and judging (ordered by SHA1()) fails on PostgreSQL.
    migration = MigrationLoader(None).get_migration("judging", "0001_schema")

    assert any(isinstance(op, CryptoExtension) for op in migration.operations)
