"""Keep every contest endpoint to the contests of the request's site.

Each endpoint on the API router is either global, serving what belongs to
no contest, or has a probe here that reaches a club contest's data from the
main host name and expects nothing, and from the club's host name and
expects it. A new endpoint fails :func:`test_every_endpoint_is_global_or_probed`
until it is added to one of the two.
"""

import re
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from django.utils import timezone

import rola
from rola.config.urls import router
from rola.contests.models import Organizer, Theme
from rola.entries.models import SubmissionSet
from rola.judging.models import Judge, Rating, ThemeResults
from tests.factories import (
    CLUB_HOST,
    api_client,
    create_user,
    organized_contest,
    pay,
    photo,
    submitted,
)

pytestmark = pytest.mark.django_db

#: The endpoints of what belongs to no contest: accounts, institutions, and
#: the authors and photographs that an upload names.
GLOBAL = {
    "token",
    "user",
    "activation",
    "password-reset-request",
    "password-reset",
    "institution",
    "author",
    "file",
}

#: The probe of each contest endpoint, by its basename on the router.
PROBES = {}


def probe(basename):
    """Register the decorated function as the probe of the endpoint."""

    def register(function):
        PROBES[basename] = function
        return function

    return register


@pytest.fixture
def club(club_world):
    """Give the club contest a paid, rated entry, a judge and an organizer."""
    item = submitted(club_world)
    payment = pay(item)
    judge = Judge.objects.create(judge=create_user("judge"), contest=club_world.contest)
    Rating.objects.create(judge=judge, submission=item, rating=5)
    organizer = create_user("organizer", organizer=True)
    Organizer.objects.create(contest=club_world.contest, organizer=organizer)
    return SimpleNamespace(
        world=club_world,
        contest=club_world.contest,
        item=item,
        group=payment.submission_set,
        judge=judge.judge,
        organizer=organizer,
    )


def statuses(account, method, url, data=None):
    """Return the status of the call on the main and on the club host name."""
    return tuple(
        getattr(api_client(account, host=host), method)(
            url, data, format="json"
        ).status_code
        for host in (None, CLUB_HOST)
    )


def listed(account, url, query=None):
    """Return how many items the list holds on the main and on the club host name."""
    counts = []
    for host in (None, CLUB_HOST):
        response = api_client(account, host=host).get(url, query)
        assert response.status_code == 200, response.data
        counts.append(response.data["count"])
    return tuple(counts)


@probe("contest")
def contest_probe(club):
    assert listed(None, "/api/v1/contests") == (0, 1)
    assert statuses(None, "get", f"/api/v1/contests/{club.contest.pk}") == (404, 200)


@probe("judging-contest")
def judging_contest_probe(club):
    assert statuses(club.judge, "get", "/api/v1/judging/contests") == (403, 200)


@probe("judging-submission")
def judging_submission_probe(club):
    assert statuses(club.judge, "get", "/api/v1/judging/submissions") == (403, 200)


@probe("judging-rating")
def judging_rating_probe(club):
    assert listed(club.judge, "/api/v1/judging/ratings") == (0, 1)
    url = f"/api/v1/judging/ratings/{club.item.pk}"
    assert statuses(club.judge, "put", url, {"rating": 7}) == (404, 200)


@probe("results-submission")
def results_submission_probe(club):
    ThemeResults.objects.create(theme=club.item.theme, accepted_threshold=1)
    club.contest.publish_date = timezone.now() - timedelta(seconds=1)
    club.contest.save()
    assert listed(None, "/api/v1/results/submissions") == (0, 1)
    url = f"/api/v1/results/submissions/{club.item.pk}"
    assert statuses(None, "get", url) == (404, 200)


@probe("payment")
def payment_probe(club):
    assert listed(club.organizer, "/api/v1/payments") == (0, 1)
    url = f"/api/v1/payments/{club.group.pk}"
    assert statuses(club.world.admin, "put", url, {"paid": True}) == (404, 200)


@probe("contest-statistics")
def contest_statistics_probe(club):
    assert listed(club.organizer, "/api/v1/contest-statistics") == (0, 1)
    url = f"/api/v1/contest-statistics/{club.contest.pk}"
    assert statuses(club.organizer, "get", url) == (404, 200)


@probe("contest-author")
def contest_author_probe(club):
    url = f"/api/v1/contest-authors?contest={club.contest.pk}"
    assert statuses(club.organizer, "get", url) == (404, 200)


@probe("submission")
def submission_probe(club):
    assert listed(club.world.owner, "/api/v1/submissions") == (0, 1)


@probe("submission-set")
def submission_set_probe(club):
    assert listed(club.organizer, "/api/v1/submission-sets") == (0, 1)
    url = f"/api/v1/submission-sets/{club.group.pk}"
    assert statuses(club.world.owner, "get", url) == (404, 200)

    # A write body that names the club's theme: an upload on each host name,
    # and an edit of a set of a main-site contest, which only the main host
    # name reaches, against one of the club's set.
    owner, author = club.world.owner, club.world.author

    def body(**extra):
        item = {"theme": club.item.theme_id, "title": "New", **extra}
        return {
            "author": author.pk,
            "submissions": [{**item, "files": [photo(owner).pk]}],
        }

    def theme_refused(response):
        assert response.status_code == 400, response.data
        return response.data["submissions"][0]["theme"][0].code == "does_not_exist"

    sets = "/api/v1/submission-sets"
    assert theme_refused(api_client(owner).post(sets, body(), format="json"))
    on_club = api_client(owner, host=CLUB_HOST).post(sets, body(), format="json")
    assert on_club.status_code == 201, on_club.data

    main = organized_contest(title="Main")
    Theme.objects.create(contest=main, title="City", max_photos=4)
    main_set = SubmissionSet.objects.create(user=owner, author=author, contest=main)
    edit = {**body(), "author": {"first_name": "Alice", "last_name": "Photographer"}}
    response = api_client(owner).put(f"{sets}/{main_set.pk}", edit, format="json")
    assert theme_refused(response)
    response = api_client(owner, host=CLUB_HOST).put(url, edit, format="json")
    assert response.status_code == 200, response.data


def test_every_endpoint_is_global_or_probed():
    registered = {basename for _prefix, _viewset, basename in router.registry}

    assert registered - GLOBAL - PROBES.keys() == set(), (
        "Add a probe of the new endpoint here, or list it in GLOBAL if it "
        "serves nothing of a contest."
    )
    assert (GLOBAL | PROBES.keys()) - registered == set()
    assert GLOBAL & PROBES.keys() == set()


@pytest.mark.parametrize("basename", sorted(PROBES))
def test_the_endpoint_serves_only_the_sites_contests(club, basename):
    PROBES[basename](club)


def test_only_the_choke_point_names_the_contest_manager():
    # Every API module reaches contests through site_contests(). An empty
    # queryset, which a view declares for the schema, selects nothing.
    root = Path(rola.__file__).parent
    choke_point = root / "contests" / "api" / "querysets.py"
    offenders = [
        str(path.relative_to(root))
        for path in sorted(root.glob("*/api/*.py"))
        if path != choke_point
        and re.search(r"\bContest\.objects(?!\.none\(\))", path.read_text())
    ]
    assert offenders == []
