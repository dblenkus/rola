"""Fixtures for integration tests."""

from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from rola.accounts.models import Site
from rola.contests.models import Contest, Theme
from rola.entries.models import Author
from tests.factories import CLUB_HOST, create_user


@pytest.fixture(autouse=True)
def media_root(settings, tmp_path):
    """Keep media written by tests outside the source tree."""
    settings.MEDIA_ROOT = tmp_path


@pytest.fixture
def club_site(db, settings):
    """Create the site of ``CLUB_HOST`` and accept requests to that host name."""
    settings.ALLOWED_HOSTS = [*settings.ALLOWED_HOSTS, CLUB_HOST]
    return Site.objects.create(host_name=CLUB_HOST)


@pytest.fixture
def world():
    """Create a contest, its authors and an authenticated submission client."""
    owner = create_user("owner")
    other = create_user("other")
    admin = create_user("admin", superuser=True)
    now = timezone.now()
    contest = Contest.objects.create(
        user=admin,
        title="Salon",
        start_date=now - timedelta(days=1),
        end_date=now + timedelta(days=1),
        publish_date=now + timedelta(days=2),
    )
    theme = Theme.objects.create(contest=contest, title="Nature", max_photos=4)
    author = Author.objects.create(
        user=owner, first_name="Alice", last_name="Photographer"
    )
    other_author = Author.objects.create(user=other, first_name="Other")
    client = APIClient()
    client.force_authenticate(owner)
    return SimpleNamespace(
        owner=owner,
        other=other,
        admin=admin,
        contest=contest,
        theme=theme,
        author=author,
        other_author=other_author,
        client=client,
    )


@pytest.fixture
def club_world(world, club_site):
    """Move the ``world`` fixture's contest to the club site.

    The world's client still calls the main host name, on which the contest
    is now unknown; ``on_host`` sends it to the club's.
    """
    world.contest.site = club_site
    world.contest.save(update_fields=["site"])
    return world
