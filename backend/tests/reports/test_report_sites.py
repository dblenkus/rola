"""Report only on the contests of the request's site."""

import pytest
from rest_framework.test import APIRequestFactory

from rola.reports.api.views import ContestAuthorViewSet
from tests.factories import CLUB_HOST, api_client

pytestmark = pytest.mark.django_db


@pytest.fixture
def club_report(report, club_site):
    """Move the reported contest to the club site."""
    report.contest.site = club_site
    report.contest.save(update_fields=["site"])
    return report


@pytest.mark.parametrize("superuser", [False, True])
def test_statistics_of_another_sites_contest_are_not_found(club_report, superuser):
    account = club_report.world.admin if superuser else club_report.organizer
    url = f"/api/v1/contest-statistics/{club_report.contest.pk}"

    assert api_client(account).get(url).status_code == 404
    assert api_client(account, host=CLUB_HOST).get(url).status_code == 200


@pytest.mark.parametrize("superuser", [False, True])
def test_authors_of_another_sites_contest_are_not_found(club_report, superuser):
    account = club_report.world.admin if superuser else club_report.organizer
    query = {"contest": club_report.contest.pk}

    on_main = api_client(account).get("/api/v1/contest-authors", query)
    on_club = api_client(account, host=CLUB_HOST).get("/api/v1/contest-authors", query)

    assert on_main.status_code == 404
    assert on_club.status_code == 200
    assert {row["first_name"] for row in on_club.data["results"]} == {
        "Alice",
        "Bob",
        "Carol",
    }


def test_the_author_list_leaves_out_another_sites_contests(club_report):
    # Without the contest filter, which is required, the queryset alone must
    # still keep the club contest's authors out on the main host name.
    request = APIRequestFactory().get("/")
    request.user = club_report.world.admin
    view = ContestAuthorViewSet(request=request, action="list")

    assert set(view.get_queryset()) == {club_report.authors.carol}
