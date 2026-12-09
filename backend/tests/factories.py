"""Build accounts, photographs and submissions, and share helpers between tests."""

import io
import time
from datetime import timedelta

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.urls import reverse
from django.utils import timezone
from PIL import Image
from rest_framework.test import APIClient

from rola.accounts.models import Token, User
from rola.contests.models import Contest, Organizer
from rola.entries.models import Author, File, Submission, SubmissionSet
from rola.payments.models import Payment

PASSWORD = "test-only-passphrase-A9!"

#: The host name of the additional site that the ``club_site`` fixture creates.
CLUB_HOST = "club.example.org"


def create_user(name, *, superuser=False, organizer=False):
    """Create an active account with the address ``<name>@example.org``."""
    create = User.objects.create_superuser if superuser else User.objects.create_user
    return create(
        f"{name}@example.org", PASSWORD, is_active=True, is_organizer=organizer
    )


def organized_contest(*organizers, creator=None, **fields):
    """Create a contest open for entries, organized by the given accounts.

    The creator is the first organizer unless ``creator`` names another
    account. The links are created directly, so an account need not be
    marked as an organizer; ``fields`` override the contest's values.
    """
    now = timezone.now()
    values = {
        "title": "Organized",
        "start_date": now - timedelta(days=1),
        "end_date": now + timedelta(days=1),
        "publish_date": now + timedelta(days=2),
        **fields,
    }
    if creator is None and organizers:
        creator = organizers[0]
    contest = Contest.objects.create(user=creator, **values)
    for organizer in organizers:
        Organizer.objects.create(contest=contest, organizer=organizer)
    return contest


def client_sending(authorization):
    """Send the given ``Authorization`` header with every API call."""
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=authorization)
    return client


def on_host(client, host=CLUB_HOST):
    """Send every API call of the client to the given host name."""
    client.defaults["HTTP_HOST"] = host
    return client


def api_client(account=None, *, host=None):
    """Return an API client of the account, anonymous for None, on the host name.

    Without ``host`` it calls the test client's host name, the main site's.
    """
    client = APIClient()
    if account is not None:
        client.force_authenticate(account)
    return client if host is None else on_host(client, host)


def bearer_client(key):
    """Send the given login token string as a Bearer token with every API call."""
    return client_sending(f"Bearer {key}")


def logged_in_client(user):
    """Authenticate API calls with a new login token of the given account."""
    return bearer_client(Token.objects.create_token(user=user).key)


def mark_account(user, first_name="Own"):
    """Give the account one submission set by an author of the given first name.

    Only the account's own credentials list the set, so
    :func:`marked_authors` tells which account a credential belongs to.
    """
    now = timezone.now()
    contest = Contest.objects.create(
        user=user, title="Marker", start_date=now, end_date=now, publish_date=now
    )
    author = Author.objects.create(user=user, first_name=first_name)
    return SubmissionSet.objects.create(user=user, author=author, contest=contest)


def marked_authors(client):
    """List the first names of the set authors that the API shows the caller."""
    response = client.get(reverse("submission-set-list"))
    assert response.status_code == 200
    return [result["author"]["first_name"] for result in response.data["results"]]


def photo(user, name="photo.jpg", size=(800, 600)):
    """Create a stored JPEG of the given width and height, owned by the account."""
    data = io.BytesIO()
    Image.new("RGB", size, "red").save(data, "JPEG")
    return File.objects.create(
        user=user,
        file=SimpleUploadedFile(name, data.getvalue(), content_type="image/jpeg"),
    )


def entry(world, **changes):
    """Build one submission of an upload, with a photograph owned by the submitter."""
    result = {
        "title": "Photo",
        "theme": world.theme.pk,
        "files": [photo(world.owner).pk],
    }
    result.update(changes)
    return result


def payload(world, *entries, author=None):
    """Build an upload request of the given submissions, or of one by default."""
    return {
        "author": (author or world.author).pk,
        "submissions": list(entries) if entries else [entry(world)],
    }


def submitted(world, **changes):
    """Create a submission in the fixture contest."""
    data = dict(
        user=world.owner, title="Original", theme=world.theme, author=world.author
    )
    data.update(changes)
    return Submission.objects.create(**data)


def pay(submission):
    """Put the submission in a paid submission set and return its payment."""
    group = SubmissionSet.objects.create(
        user=submission.user,
        author=submission.author,
        contest=submission.theme.contest,
    )
    group.submissions.add(submission)
    return Payment.objects.create(submission_set=group, paid=True)


def first_link(message):
    """Return the first HTTPS link in a plain-text email body."""
    return next(
        line for line in message.body.splitlines() if line.startswith("https://")
    )


def registration(email, address):
    """Return a valid registration request for a new account."""
    return {
        "email": email,
        "password": "Original!73",
        "first_name": "New",
        "last_name": "Account",
        **address,
    }


def wait_until_blocked_by_this_connection(pid):
    """Wait until database backend ``pid`` waits for a lock this connection holds."""
    deadline = time.monotonic() + 10
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_backend_pid()")
        (own_pid,) = cursor.fetchone()
        while True:
            cursor.execute("SELECT pg_blocking_pids(%s)", [pid])
            if own_pid in cursor.fetchone()[0]:
                return
            if time.monotonic() > deadline:
                pytest.fail("The other connection never waited for this one.")
            time.sleep(0.01)
