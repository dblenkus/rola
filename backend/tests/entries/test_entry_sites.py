"""Enter, list and change entries only in the contests of the request's site."""

import uuid

import pytest

from rola.contests.models import Organizer, Theme
from rola.entries.models import Submission, SubmissionSet
from tests.factories import (
    CLUB_HOST,
    api_client,
    create_user,
    organized_contest,
    payload,
    photo,
    submitted,
)

pytestmark = pytest.mark.django_db

SETS = "/api/v1/submission-sets"


def entered(world):
    """Enter a submission with a photograph in a new set of the world's contest."""
    item = submitted(world)
    item.files.add(photo(world.owner))
    group = SubmissionSet.objects.create(
        user=world.owner, author=world.author, contest=world.contest
    )
    group.submissions.add(item)
    return item, group


def ids(response):
    """Return the ids of the listed items."""
    assert response.status_code == 200, response.data
    return [row["id"] for row in response.data["results"]]


def test_own_submissions_to_another_sites_contest_are_unknown(club_world):
    item, _group = entered(club_world)
    on_main = api_client(club_world.owner)
    on_club = api_client(club_world.owner, host=CLUB_HOST)

    assert ids(on_main.get("/api/v1/submissions")) == []
    assert on_main.delete(f"/api/v1/submissions/{item.pk}").status_code == 404
    assert Submission.objects.filter(pk=item.pk).exists()
    assert ids(on_club.get("/api/v1/submissions")) == [item.pk]


@pytest.mark.parametrize("role", ["owner", "organizer", "superuser"])
def test_sets_of_another_sites_contest_are_unknown(club_world, role):
    _item, group = entered(club_world)
    organizer = create_user("organizer", organizer=True)
    Organizer.objects.create(contest=club_world.contest, organizer=organizer)
    account = {
        "owner": club_world.owner,
        "organizer": organizer,
        "superuser": club_world.admin,
    }[role]
    on_main = api_client(account)

    assert ids(on_main.get(SETS)) == []
    assert on_main.get(f"{SETS}/{group.pk}").status_code == 404
    assert ids(api_client(account, host=CLUB_HOST).get(SETS)) == [group.pk]


def test_a_set_of_another_sites_contest_cannot_be_edited_or_deleted(club_world):
    item, group = entered(club_world)
    on_main = api_client(club_world.owner)
    body = {
        "author": {"first_name": "Changed", "last_name": "Photographer"},
        "submissions": [
            {
                "id": item.pk,
                "theme": item.theme_id,
                "title": "Changed",
                "files": [file.pk for file in item.files.all()],
            }
        ],
    }

    assert on_main.put(f"{SETS}/{group.pk}", body, format="json").status_code == 404
    assert on_main.delete(f"{SETS}/{group.pk}").status_code == 404
    item.refresh_from_db()
    assert item.title == "Original"
    assert SubmissionSet.objects.filter(pk=group.pk).exists()


def test_an_upload_to_another_sites_theme_is_refused_as_an_unknown_one(club_world):
    on_main = api_client(club_world.owner)

    response = on_main.post(SETS, payload(club_world), format="json")
    unknown = payload(club_world)
    unknown["submissions"][0]["theme"] = 999_999
    expected = on_main.post(SETS, unknown, format="json")

    assert response.status_code == expected.status_code == 400
    assert response.data["submissions"][0]["theme"][0].code == "does_not_exist"
    assert expected.data["submissions"][0]["theme"][0].code == "does_not_exist"
    assert not SubmissionSet.objects.exists()


def test_an_edit_naming_another_sites_theme_is_refused_as_an_unknown_one(
    world, club_site
):
    _item, group = entered(world)
    club = organized_contest(title="Club", site=club_site)
    club_theme = Theme.objects.create(contest=club, title="Club", max_photos=4)

    def edit(theme_id):
        body = {
            "author": {"first_name": "Alice", "last_name": "Photographer"},
            "submissions": [
                {"theme": theme_id, "title": "Added", "files": [photo(world.owner).pk]}
            ],
        }
        return api_client(world.owner).put(f"{SETS}/{group.pk}", body, format="json")

    other_site = edit(club_theme.pk)
    unknown = edit(999_999)

    assert other_site.status_code == unknown.status_code == 400
    assert set(other_site.data) == set(unknown.data) == {"submissions"}
    assert other_site.data["submissions"][0]["theme"][0].code == "does_not_exist"
    assert unknown.data["submissions"][0]["theme"][0].code == "does_not_exist"
    assert group.submissions.count() == 1


def test_an_upload_to_the_sites_theme_is_entered(club_world):
    on_club = api_client(club_world.owner, host=CLUB_HOST)

    response = on_club.post(SETS, payload(club_world), format="json")

    assert response.status_code == 201, response.data
    assert response.data["contest"] == club_world.contest.pk


def test_an_upload_key_of_another_sites_upload_is_refused(club_world, world):
    key = str(uuid.uuid4())
    on_club = api_client(club_world.owner, host=CLUB_HOST)
    first = on_club.post(
        SETS, payload(club_world), format="json", HTTP_IDEMPOTENCY_KEY=key
    )
    main = organized_contest(title="Main")
    theme = Theme.objects.create(contest=main, title="City", max_photos=4)
    body = {
        "author": world.author.pk,
        "submissions": [
            {"theme": theme.pk, "title": "City", "files": [photo(world.owner).pk]}
        ],
    }

    repeated = api_client(world.owner).post(
        SETS, body, format="json", HTTP_IDEMPOTENCY_KEY=key
    )

    assert first.status_code == 201, first.data
    assert repeated.status_code == 400
    assert SubmissionSet.objects.count() == 1


def test_the_confirmation_links_to_the_contests_site(
    club_world, settings, mailoutbox, django_capture_on_commit_callbacks
):
    settings.ROLA_FRONTEND_URL = "https://photos.example.org"
    with django_capture_on_commit_callbacks(execute=True):
        response = api_client(club_world.owner, host=CLUB_HOST).post(
            SETS, payload(club_world), format="json"
        )

    assert response.status_code == 201, response.data
    (message,) = mailoutbox
    links = [line for line in message.body.splitlines() if line.startswith("https")]
    assert links == [
        f"https://{CLUB_HOST}/contest/{club_world.contest.pk}"
        f"/entries/{club_world.author.pk}/edit",
        f"https://{CLUB_HOST}/user/submissions",
    ]
