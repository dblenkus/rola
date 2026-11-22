"""Build a contest with entries, payments and ratings to report on."""

from types import SimpleNamespace

import pytest
from rest_framework.test import APIClient

from rola.contests.models import Organizer, Theme
from rola.entries.models import Author, Submission, SubmissionSet
from rola.judging.models import Judge, Rating
from rola.payments.models import Payment
from tests.factories import create_user, organized_contest, photo


def enter(user, author, theme, photos=1):
    """Create a submission of the given number of photos."""
    submission = Submission.objects.create(
        user=user, author=author, theme=theme, title="Entry"
    )
    submission.files.add(*[photo(user) for _ in range(photos)])
    return submission


def upload(user, author, contest, *submissions, paid=None):
    """Create a submission set; ``paid=None`` leaves it without a payment row."""
    group = SubmissionSet.objects.create(user=user, author=author, contest=contest)
    group.submissions.add(*submissions)
    if paid is not None:
        Payment.objects.create(submission_set=group, paid=paid)
    return group


@pytest.fixture
def report(world):
    """Enter photos in the fixture contest, pay some, and rate some.

    Alice and Bob are authors of the fixture's entrant account, Carol of the
    other account. Alice enters a series of three photos in two paid sets,
    and a single photo in the second of them: all her sets are paid. Bob's
    first submission is in a paid set and an unpaid one, his series of two
    only in the unpaid one: some are paid. Carol's set has no payment row:
    none is paid. Two judges rate; one also rates an unpaid submission.
    Another contest holds Carol's paid entry and its own rating, which the
    fixture contest's reports leave out.
    """
    contest = world.contest
    nature = world.theme
    portrait = Theme.objects.create(contest=contest, title="Portrait", max_photos=4)
    empty = Theme.objects.create(contest=contest, title="Empty", max_photos=4)
    owner, other = world.owner, world.other
    alice = Author.objects.create(
        user=owner,
        first_name="Alice",
        last_name="Zupan",
        email="alice@example.org",
        club="Foto klub",
        school="Gimnazija",
        mentor="Mentor",
        distinction="EFIAP",
    )
    bob = Author.objects.create(user=owner, first_name="Bob", last_name="Novak")
    carol = Author.objects.create(user=other, first_name="Carol", last_name="Novak")

    alice_series = enter(owner, alice, nature, photos=3)
    alice_single = enter(owner, alice, portrait)
    upload(owner, alice, contest, alice_series, paid=True)
    upload(owner, alice, contest, alice_series, alice_single, paid=True)
    bob_single = enter(owner, bob, nature)
    bob_series = enter(owner, bob, portrait, photos=2)
    upload(owner, bob, contest, bob_single, paid=True)
    upload(owner, bob, contest, bob_single, bob_series, paid=False)
    carol_single = enter(other, carol, nature)
    upload(other, carol, contest, carol_single)

    first = Judge.objects.create(contest=contest, judge=create_user("first"))
    second = Judge.objects.create(contest=contest, judge=create_user("second"))
    for judge, submission in [
        (first, alice_series),
        (first, alice_single),
        (first, bob_series),
        (second, alice_series),
    ]:
        Rating.objects.create(judge=judge, submission=submission, rating=5)

    elsewhere = organized_contest(title="Elsewhere")
    elsewhere_theme = Theme.objects.create(
        contest=elsewhere, title="Other", max_photos=4
    )
    carol_elsewhere = enter(other, carol, elsewhere_theme, photos=2)
    upload(other, carol, elsewhere, carol_elsewhere, paid=True)
    elsewhere_judge = Judge.objects.create(contest=elsewhere, judge=create_user("e"))
    Rating.objects.create(judge=elsewhere_judge, submission=carol_elsewhere, rating=7)

    organizer = create_user("organizer", organizer=True)
    Organizer.objects.create(contest=contest, organizer=organizer)
    stranger = create_user("stranger", organizer=True)
    Organizer.objects.create(contest=elsewhere, organizer=stranger)
    client = APIClient()
    client.force_authenticate(organizer)
    return SimpleNamespace(
        world=world,
        contest=contest,
        elsewhere=elsewhere,
        themes=SimpleNamespace(nature=nature, portrait=portrait, empty=empty),
        authors=SimpleNamespace(alice=alice, bob=bob, carol=carol),
        submissions=SimpleNamespace(
            alice_series=alice_series,
            alice_single=alice_single,
            bob_single=bob_single,
            bob_series=bob_series,
            carol_single=carol_single,
        ),
        organizer=organizer,
        stranger=stranger,
        client=client,
    )


@pytest.fixture
def client_as(report):
    """Return a function that gives a client of a role, or an anonymous one."""
    accounts = {
        "entrant": report.world.owner,
        "other organizer": report.stranger,
        "organizer": report.organizer,
        "superuser": report.world.admin,
    }

    def client(role):
        result = APIClient()
        if role != "anonymous":
            result.force_authenticate(accounts[role])
        return result

    return client
