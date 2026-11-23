"""Show a contest's submission sets to its managers at /api/v1/submission-sets."""

from datetime import date
from types import SimpleNamespace

import pytest
from rest_framework.test import APIClient

from rola.contests.models import Organizer, Theme
from rola.entries.models import Author, SubmissionSet
from tests.factories import create_user, organized_contest, submitted

pytestmark = pytest.mark.django_db

URL = "/api/v1/submission-sets"


def client_of(user):
    """Return a client authenticated as the account."""
    client = APIClient()
    client.force_authenticate(user)
    return client


def new_set(user, author, contest, submission=None):
    """Create a submission set, holding the submission if one is given."""
    group = SubmissionSet.objects.create(user=user, author=author, contest=contest)
    if submission is not None:
        group.submissions.add(submission)
    return group


def listed(client, **params):
    """List the ids of the sets that the client sees."""
    response = client.get(URL, params)
    assert response.status_code == 200, response.data
    return [row["id"] for row in response.data["results"]]


@pytest.fixture
def entries(world):
    """Enter sets of two accounts in the fixture contest, and one elsewhere.

    The organizer manages the fixture contest and has a set of its own in
    another contest that it does not manage.
    """
    world.author.date_of_birth = date(2001, 2, 3)
    world.author.save()
    world.other_author.date_of_birth = date(1990, 4, 5)
    world.other_author.save()
    organizer = create_user("organizer", organizer=True)
    Organizer.objects.create(contest=world.contest, organizer=organizer)
    elsewhere = organized_contest(create_user("stranger", organizer=True))
    elsewhere_theme = Theme.objects.create(
        contest=elsewhere, title="Other", max_photos=4
    )
    own_author = Author.objects.create(user=organizer, first_name="Org")

    owner_set = new_set(world.owner, world.author, world.contest, submitted(world))
    other_set = new_set(
        world.other,
        world.other_author,
        world.contest,
        submitted(world, user=world.other, author=world.other_author),
    )
    foreign_set = new_set(
        world.other,
        world.other_author,
        elsewhere,
        submitted(
            world, user=world.other, author=world.other_author, theme=elsewhere_theme
        ),
    )
    organizer_set = new_set(organizer, own_author, elsewhere)
    return SimpleNamespace(
        organizer=organizer,
        elsewhere=elsewhere,
        owner_set=owner_set,
        other_set=other_set,
        foreign_set=foreign_set,
        organizer_set=organizer_set,
    )


def test_an_organizer_lists_the_sets_of_its_contests_and_its_own(world, entries):
    assert listed(client_of(entries.organizer)) == [
        entries.owner_set.pk,
        entries.other_set.pk,
        entries.organizer_set.pk,
    ]


def test_an_organizer_retrieves_another_accounts_set_in_its_contest(world, entries):
    client = client_of(entries.organizer)

    response = client.get(f"{URL}/{entries.other_set.pk}")

    assert response.status_code == 200, response.data
    assert response.data["id"] == entries.other_set.pk
    assert response.data["author"]["id"] == world.other_author.pk
    [submission] = response.data["submissions"]
    assert submission["title"] == "Original"


def test_an_organizer_does_not_retrieve_a_set_of_another_contest(world, entries):
    client = client_of(entries.organizer)

    response = client.get(f"{URL}/{entries.foreign_set.pk}")

    assert response.status_code == 404


def test_an_entrant_still_sees_only_its_own_sets(world, entries):
    assert listed(world.client) == [entries.owner_set.pk]
    assert world.client.get(f"{URL}/{entries.other_set.pk}").status_code == 404


def test_an_unmarked_organizer_sees_only_its_own_sets(world, entries):
    entries.organizer.is_organizer = False
    entries.organizer.save()
    client = client_of(entries.organizer)

    assert listed(client) == [entries.organizer_set.pk]
    assert client.get(f"{URL}/{entries.other_set.pk}").status_code == 404


def test_an_organizer_cannot_delete_another_accounts_set(world, entries):
    client = client_of(entries.organizer)

    response = client.delete(f"{URL}/{entries.other_set.pk}")

    assert response.status_code == 404
    assert SubmissionSet.objects.filter(pk=entries.other_set.pk).exists()
    assert entries.other_set.submissions.exists()


def test_an_organizer_deletes_its_own_set(world, entries):
    client = client_of(entries.organizer)

    response = client.delete(f"{URL}/{entries.organizer_set.pk}")

    assert response.status_code == 204
    assert not SubmissionSet.objects.filter(pk=entries.organizer_set.pk).exists()


def test_the_author_filter_narrows_the_sets(world, entries):
    client = client_of(entries.organizer)

    assert listed(client, author=world.other_author.pk) == [entries.other_set.pk]
    assert listed(client, author=world.other_author.pk, contest=world.contest.pk) == [
        entries.other_set.pk
    ]
    assert listed(client, author=world.author.pk) == [entries.owner_set.pk]
    # The filter does not widen what the caller may see.
    assert listed(world.client, author=world.other_author.pk) == []


@pytest.mark.parametrize("value", ["abc", "1.5", str(2**70)])
def test_a_malformed_author_filter_answers_400(world, entries, value):
    response = client_of(entries.organizer).get(URL, {"author": value})

    assert response.status_code == 400
    assert list(response.data) == ["author"]


def _author_of(client, group):
    response = client.get(f"{URL}/{group.pk}")
    assert response.status_code == 200, response.data
    return response.data["author"]


def test_an_organizer_reads_no_email_or_date_of_birth(world, entries):
    author = _author_of(client_of(entries.organizer), entries.other_set)

    assert (author["email"], author["date_of_birth"]) == (None, None)
    assert author["first_name"] == "Other"


def test_the_owner_reads_its_authors_date_of_birth(world, entries):
    author = _author_of(world.client, entries.owner_set)

    assert author["date_of_birth"] == "2001-02-03"
    assert author["email"] is None


def test_a_superuser_reads_the_email_and_date_of_birth(world, entries):
    author = _author_of(client_of(world.admin), entries.other_set)

    assert author["date_of_birth"] == "1990-04-05"
    assert author["email"] == world.other.email
