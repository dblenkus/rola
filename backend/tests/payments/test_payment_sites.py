"""List and set payments only in the contests of the request's site."""

import pytest

from rola.contests.models import Organizer
from rola.payments.models import Payment
from tests.factories import CLUB_HOST, api_client, create_user, pay, submitted

pytestmark = pytest.mark.django_db


@pytest.mark.parametrize("role", ["organizer", "superuser"])
def test_payments_of_another_sites_contest_are_not_listed(club_world, role):
    payment = pay(submitted(club_world))
    organizer = create_user("organizer", organizer=True)
    Organizer.objects.create(contest=club_world.contest, organizer=organizer)
    account = organizer if role == "organizer" else club_world.admin

    on_main = api_client(account).get("/api/v1/payments")
    on_club = api_client(account, host=CLUB_HOST).get("/api/v1/payments")

    assert on_main.status_code == on_club.status_code == 200
    assert on_main.data["results"] == []
    assert [row["submission_set"] for row in on_club.data["results"]] == [
        payment.submission_set_id
    ]


def test_a_payment_of_another_sites_contest_cannot_be_set(club_world):
    payment = pay(submitted(club_world))
    url = f"/api/v1/payments/{payment.submission_set_id}"

    on_main = api_client(club_world.admin).put(url, {"paid": False}, format="json")
    payment.refresh_from_db()
    assert (on_main.status_code, payment.paid) == (404, True)

    on_club = api_client(club_world.admin, host=CLUB_HOST).put(
        url, {"paid": False}, format="json"
    )
    payment.refresh_from_db()
    assert (on_club.status_code, payment.paid) == (200, False)
    assert Payment.objects.count() == 1
