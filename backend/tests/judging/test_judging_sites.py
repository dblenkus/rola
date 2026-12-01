"""Judge and publish only the contests of the request's site."""

from datetime import timedelta

import pytest
from django.utils import timezone

from rola.contests.models import Theme
from rola.judging.models import Judge, Rating, ThemeResults
from tests.factories import (
    CLUB_HOST,
    api_client,
    create_user,
    organized_contest,
    pay,
    submitted,
)

pytestmark = pytest.mark.django_db

NOT_RATEABLE = {"detail": "There is no submission with this id that you can rate."}


@pytest.fixture
def judging(club_world):
    """Make a new account the judge of a paid entry of the club's contest."""
    item = submitted(club_world)
    pay(item)
    judge = Judge.objects.create(judge=create_user("judge"), contest=club_world.contest)
    return judge, item


def ids(response):
    """Return the ids of the listed items."""
    assert response.status_code == 200, response.data
    return [row["id"] for row in response.data["results"]]


def test_a_judge_of_another_sites_contest_is_refused_the_judging_lists(judging):
    judge, item = judging
    on_main = api_client(judge.judge)
    on_club = api_client(judge.judge, host=CLUB_HOST)

    assert on_main.get("/api/v1/judging/contests").status_code == 403
    assert on_main.get("/api/v1/judging/submissions").status_code == 403
    assert ids(on_club.get("/api/v1/judging/contests")) == [judge.contest_id]
    assert ids(on_club.get("/api/v1/judging/submissions")) == [item.pk]


def test_the_judging_lists_hold_only_the_sites_contests(judging, world):
    judge, item = judging
    main = organized_contest(title="Main")
    theme = Theme.objects.create(contest=main, title="City", max_photos=4)
    main_item = submitted(world, theme=theme)
    pay(main_item)
    Judge.objects.create(judge=judge.judge, contest=main)
    on_main = api_client(judge.judge)

    assert ids(on_main.get("/api/v1/judging/contests")) == [main.pk]
    assert ids(on_main.get("/api/v1/judging/submissions")) == [main_item.pk]


def test_ratings_of_another_sites_contest_are_not_listed(judging):
    judge, item = judging
    Rating.objects.create(judge=judge, submission=item, rating=5)

    assert ids(api_client(judge.judge).get("/api/v1/judging/ratings")) == []
    on_club = api_client(judge.judge, host=CLUB_HOST).get("/api/v1/judging/ratings")
    assert [row["submission"] for row in on_club.data["results"]] == [item.pk]


def test_a_submission_of_another_sites_contest_cannot_be_rated(judging):
    judge, item = judging
    url = f"/api/v1/judging/ratings/{item.pk}"
    on_main = api_client(judge.judge)

    put = on_main.put(url, {"rating": 5}, format="json")
    assert (put.status_code, put.data) == (404, NOT_RATEABLE)
    assert not Rating.objects.exists()

    created = api_client(judge.judge, host=CLUB_HOST).put(
        url, {"rating": 5}, format="json"
    )
    assert created.status_code == 201

    delete = on_main.delete(url)
    assert (delete.status_code, delete.data) == (404, NOT_RATEABLE)
    assert Rating.objects.filter(judge=judge, submission=item).exists()


def test_results_of_another_sites_contest_are_not_published(judging):
    judge, item = judging
    contest = judge.contest
    Rating.objects.create(judge=judge, submission=item, rating=5)
    ThemeResults.objects.create(theme=item.theme, accepted_threshold=3)
    contest.publish_date = timezone.now() - timedelta(seconds=1)
    contest.save()
    on_main = api_client()
    on_club = api_client(host=CLUB_HOST)

    assert ids(on_main.get("/api/v1/results/submissions")) == []
    assert on_main.get(f"/api/v1/results/submissions/{item.pk}").status_code == 404
    assert ids(on_club.get("/api/v1/results/submissions")) == [item.pk]
    assert on_club.get(f"/api/v1/results/submissions/{item.pk}").status_code == 200
