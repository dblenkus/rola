"""Keep the fresh migration graph apart from the historical chains, and check the data migrations."""

import importlib
import uuid
from datetime import timedelta
from io import StringIO

import pytest
from django.apps import apps
from django.contrib.postgres.operations import CryptoExtension
from django.core.management import call_command
from django.db import connection
from django.db.migrations.exceptions import InconsistentMigrationHistory
from django.db.migrations.loader import MigrationLoader
from django.db.migrations.recorder import MigrationRecorder
from django.utils import timezone

from rola.accounts.models import User
from rola.contests.models import Contest
from rola.entries.models import File
from tests.factories import photo, submitted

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
    # makemigrations does not generate CryptoExtension, and judging (ordered
    # by SHA1()) fails on PostgreSQL without it.
    migration = MigrationLoader(None).get_migration("judging", "0001_schema")

    assert any(isinstance(op, CryptoExtension) for op in migration.operations)


def measures():
    """Return each stored photograph's recorded measures by its id."""
    rows = File.objects.values("pk", "size", "width", "height")
    return {row["pk"]: row for row in rows}


def migration_module(app, name):
    """Import a migration's module, whose name starts with a digit."""
    return importlib.import_module(f"rola.{app}.migrations.{name}")


@pytest.mark.django_db
def test_contests_without_a_minimum_long_edge_get_the_one_they_showed():
    now = timezone.now()
    dates = {"start_date": now, "end_date": now + timedelta(days=1)}
    unset = Contest.objects.create(title="Unset", **dates)
    other = Contest.objects.create(title="Other", min_long_edge=1000, **dates)
    module = migration_module("contests", "0004_contest_min_long_edge")

    module.keep_the_former_minimum(apps, None)

    assert set(Contest.objects.values_list("pk", "min_long_edge")) == {
        (unset.pk, 2500),
        (other.pk, 1000),
    }
    assert (
        Contest.objects.filter(
            max_file_size=None, max_long_edge=None, min_short_edge=None
        ).count()
        == 2
    )


@pytest.mark.django_db
def test_unattached_photographs_get_their_measures_recorded(world):
    unattached = photo(world.owner, size=(640, 480))
    attached = photo(world.owner, size=(640, 480))
    submitted(world).files.add(attached)
    measured = measures()
    File.objects.update(size=None, width=None, height=None)
    module = migration_module("entries", "0003_record_unattached_file_measures")

    module.record_unattached_measures(apps, None)

    after = measures()
    assert after[unattached.pk] == measured[unattached.pk]
    assert after[unattached.pk]["width"] == 640
    assert after[attached.pk] == {
        "pk": attached.pk,
        "size": None,
        "width": None,
        "height": None,
    }
