"""Replace an author's entries in a contest with ``PUT /api/v1/submission-sets/{id}``."""

import queue
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta

import pytest
from django.core.files.storage import default_storage
from django.db import connection, transaction
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from rola.accounts.models import Email
from rola.contests.models import Contest, Organizer, Theme
from rola.entries.models import Author, File, Submission, SubmissionSet
from rola.judging.models import Judge, Rating, SubmissionReward
from rola.payments.models import Payment
from tests.factories import (
    create_user,
    pay,
    photo,
    submitted,
    wait_until_blocked_by_this_connection,
)

pytestmark = pytest.mark.django_db

ENTRIES_CLOSED = {"detail": "This contest is not accepting entries."}
UNAVAILABLE = {"files": ["An upload is no longer available."]}


def enter(world, group=None, photos=1, **changes):
    """Enter a submission with photographs, in a new set unless ``group`` is given."""
    item = submitted(world, **changes)
    item.files.add(*(photo(item.user) for _ in range(photos)))
    if group is None:
        group = SubmissionSet.objects.create(
            user=item.user, author=item.author, contest=item.theme.contest
        )
    group.submissions.add(item)
    return item, group


def kept(submission, **changes):
    """Build the request item that keeps an entered submission as it is."""
    result = {
        "id": submission.pk,
        "theme": submission.theme_id,
        "title": submission.title,
        "description": submission.description,
        "files": sorted(submission.files.values_list("pk", flat=True)),
    }
    result.update(changes)
    return result


def added(world, *, photos=1, **changes):
    """Build the request item of a new submission, with new photographs by default."""
    result = {"theme": world.theme.pk, "title": "Added", **changes}
    if "files" not in result:
        result["files"] = [photo(world.owner).pk for _ in range(photos)]
    return result


def details(**changes):
    """Build the author's details of an edit, those of the fixture's author."""
    result = {"first_name": "Alice", "last_name": "Photographer"}
    result.update(changes)
    return result


def edit(world, group, *items, author=None, client=None):
    """Replace the entries of the set's author with the given submissions."""
    return (client or world.client).put(
        f"/api/v1/submission-sets/{group.pk}",
        {"author": author or details(), "submissions": list(items)},
        format="json",
    )


def rate(world, submission, rating=7):
    """Rate the submission by a new judge of the fixture contest and reward it."""
    account = create_user(f"judge{Judge.objects.count()}")
    judge = Judge.objects.create(contest=world.contest, judge=account)
    SubmissionReward.objects.create(
        submission=submission, kind=SubmissionReward.GOLD, label="Gold"
    )
    return Rating.objects.create(
        judge=judge, submission=submission, rating=rating, user=account
    )


def other_contest_theme(world):
    """Create a theme of a second contest that accepts entries."""
    contest = Contest.objects.create(
        title="Second",
        start_date=world.contest.start_date,
        end_date=world.contest.end_date,
        publish_date=world.contest.publish_date,
    )
    return Theme.objects.create(title="Second", contest=contest, max_photos=4)


def file_ids(submission):
    """Return the ids of the submission's photographs."""
    return set(submission.files.values_list("pk", flat=True))


def test_titles_change_in_place_and_keep_payment_ratings_and_mail(world, mailoutbox):
    world.contest.confirmation_email = Email.objects.create(
        subject="Thank you", body="Submitted"
    )
    world.contest.save()
    item, _ = enter(world, description="Before")
    payment = pay(item)
    group = payment.submission_set
    rating = rate(world, item)
    created = item.created
    photographs = file_ids(item)

    response = edit(world, group, kept(item, title="Dawn", description="After"))

    assert response.status_code == 200, response.data
    assert response.json() == (
        world.client.get(f"/api/v1/submission-sets/{group.pk}").json()
    )
    item.refresh_from_db()
    assert (item.title, item.description) == ("Dawn", "After")
    assert item.created == created
    assert file_ids(item) == photographs
    assert Rating.objects.filter(pk=rating.pk).exists()
    assert SubmissionReward.objects.filter(submission=item).exists()
    assert Payment.objects.get() == payment
    assert Payment.objects.get().paid is True
    assert mailoutbox == []


def test_a_new_submission_joins_the_edited_set(world):
    item, group = enter(world)
    new = added(world, title="Dusk", description="Evening", photos=2)

    response = edit(world, group, kept(item), new)

    assert response.status_code == 200, response.data
    assert [row["title"] for row in response.data["submissions"]] == [
        "Original",
        "Dusk",
    ]
    created = Submission.objects.get(title="Dusk")
    assert (created.user, created.author, created.theme) == (
        world.owner,
        world.author,
        world.theme,
    )
    assert created.description == "Evening"
    assert file_ids(created) == set(new["files"])
    assert set(group.submissions.all()) == {item, created}


def test_a_replaced_photo_is_deleted_with_the_ratings_and_reward(
    world, django_capture_on_commit_callbacks
):
    replaced, group = enter(world, title="Replaced")
    retitled, _ = enter(world, group=group, title="Retitled")
    old = replaced.files.get()
    stored = old.file.name
    replaced_rating = rate(world, replaced)
    kept_rating = rate(world, retitled)
    new = photo(world.owner)

    with django_capture_on_commit_callbacks(execute=True):
        response = edit(
            world,
            group,
            kept(replaced, files=[new.pk]),
            kept(retitled, title="Renamed"),
        )

    assert response.status_code == 200, response.data
    assert file_ids(replaced) == {new.pk}
    assert not File.objects.filter(pk=old.pk).exists()
    assert not default_storage.exists(stored)
    assert not Rating.objects.filter(pk=replaced_rating.pk).exists()
    assert not SubmissionReward.objects.filter(submission=replaced).exists()
    assert Rating.objects.filter(pk=kept_rating.pk).exists()
    assert SubmissionReward.objects.filter(submission=retitled).exists()


def test_a_left_out_submission_is_deleted_with_its_photos(world):
    item, group = enter(world)
    gone, _ = enter(world, group=group, title="Gone")
    gone_photo = gone.files.get()
    rate(world, gone)

    response = edit(world, group, kept(item))

    assert response.status_code == 200, response.data
    assert not Submission.objects.filter(pk=gone.pk).exists()
    assert not File.objects.filter(pk=gone_photo.pk).exists()
    assert not Rating.objects.exists()
    assert [row["id"] for row in response.data["submissions"]] == [item.pk]


def test_a_photo_moves_from_a_left_out_submission_to_a_new_one(world):
    gone, group = enter(world, photos=2)
    moved, dropped = sorted(file_ids(gone))

    response = edit(world, group, added(world, files=[moved]))

    assert response.status_code == 200, response.data
    assert not Submission.objects.filter(pk=gone.pk).exists()
    assert File.objects.get(pk=moved).submission.title == "Added"
    assert not File.objects.filter(pk=dropped).exists()


def test_the_body_counts_towards_the_photo_limit_instead_of_the_stored_rows(world):
    item, group = enter(world, photos=world.theme.max_photos)
    replacements = [photo(world.owner).pk for _ in range(world.theme.max_photos)]

    response = edit(world, group, kept(item, files=replacements))

    assert response.status_code == 200, response.data
    assert file_ids(item) == set(replacements)
    assert File.objects.count() == world.theme.max_photos


def test_the_author_changes_in_place_while_entered_only_in_this_contest(world):
    item, group = enter(world)
    author = details(
        first_name="Alicia",
        last_name="Painter",
        date_of_birth="2001-02-03",
        school="School",
        mentor="Mentor",
        club="Club",
        distinction="EFIAP",
    )

    response = edit(world, group, kept(item), author=author)

    assert response.status_code == 200, response.data
    world.author.refresh_from_db()
    assert {name: getattr(world.author, name) for name in author} == {
        **author,
        "date_of_birth": date(2001, 2, 3),
    }
    assert world.author.user == world.owner
    assert Author.objects.count() == 2
    assert response.data["author"]["id"] == world.author.pk
    assert response.data["author"]["first_name"] == "Alicia"


def test_the_author_is_copied_when_entered_in_another_contest(world):
    world.author.email = "alice@example.org"
    world.author.save()
    item, group = enter(world)
    other_item, other_group = enter(world, group=None)
    elsewhere, elsewhere_group = enter(world, theme=other_contest_theme(world))

    response = edit(
        world, group, kept(item), kept(other_item), author=details(first_name="Ali")
    )

    assert response.status_code == 200, response.data
    copy = Author.objects.get(first_name="Ali")
    assert (copy.user, copy.last_name, copy.email) == (
        world.owner,
        "Photographer",
        "alice@example.org",
    )
    for row in (item, other_item, group, other_group):
        row.refresh_from_db()
        assert row.author == copy
    for row in (elsewhere, elsewhere_group):
        row.refresh_from_db()
        assert row.author == world.author
    world.author.refresh_from_db()
    assert world.author.first_name == "Alice"
    assert response.data["author"]["id"] == copy.pk


def test_a_copied_author_keeps_the_details_the_body_leaves_out(world):
    world.author.club = "Foto klub"
    world.author.save()
    item, group = enter(world)
    enter(world, theme=other_contest_theme(world))

    response = edit(world, group, kept(item), author=details(first_name="Ali"))

    assert response.status_code == 200, response.data
    assert Author.objects.get(first_name="Ali").club == "Foto klub"


def test_the_entry_spans_the_authors_sets_in_the_contest(world):
    first, group = enter(world, title="First")
    second, second_group = enter(world, title="Second")
    third, _ = enter(world, group=second_group, title="Third")

    response = edit(world, group, kept(first), kept(second, title="Renamed"))

    assert response.status_code == 200, response.data
    assert [row["id"] for row in response.data["submissions"]] == [first.pk]
    second.refresh_from_db()
    assert second.title == "Renamed"
    assert list(second_group.submissions.all()) == [second]
    assert not Submission.objects.filter(pk=third.pk).exists()


def test_another_authors_entries_are_out_of_scope(world):
    item, group = enter(world)
    sibling = Author.objects.create(user=world.owner, first_name="Bob")
    theirs, _ = enter(world, author=sibling)

    response = edit(world, group, kept(item))

    assert response.status_code == 200, response.data
    assert Submission.objects.filter(pk=theirs.pk).exists()


def test_edits_are_refused_after_the_contest_closes(world):
    item, group = enter(world)
    world.contest.end_date = timezone.now() - timedelta(hours=1)
    world.contest.save()

    response = edit(world, group, kept(item, title="Late"))

    assert response.status_code == 403
    assert response.json() == ENTRIES_CLOSED
    item.refresh_from_db()
    assert item.title == "Original"


def _client(world, who):
    """Return an API client of the named account that is not the set's own."""
    if who == "other":
        account = world.other
    elif who == "organizer":
        account = create_user("organizer", organizer=True)
        Organizer.objects.create(contest=world.contest, organizer=account)
    else:
        account = world.admin
    client = APIClient()
    client.force_authenticate(account)
    return client


@pytest.mark.parametrize("who", ["other", "organizer", "superuser"])
def test_another_accounts_set_answers_404(world, who):
    item, group = enter(world)
    client = _client(world, who)

    response = edit(world, group, kept(item, title="Taken"), client=client)

    assert response.status_code == 404, response.data
    item.refresh_from_db()
    assert item.title == "Original"
    if who != "other":
        # The managers and superusers still read it.
        assert client.get(f"/api/v1/submission-sets/{group.pk}").status_code == 200


def test_patch_is_not_allowed(world):
    item, group = enter(world)

    response = world.client.patch(
        f"/api/v1/submission-sets/{group.pk}", {"author": details()}, format="json"
    )

    assert response.status_code == 405


TOO_MANY = 'Too many photographs for the theme "Nature", which accepts 4 per author.'
REJECTIONS = {
    "empty": {"submissions": {"non_field_errors": ["This list may not be empty."]}},
    "no_files": {"submissions": {"0": {"files": ["This list may not be empty."]}}},
    "missing_first_name": {"author": {"first_name": ["This field is required."]}},
    "changed_theme": {"submissions": ["An entered submission keeps its theme."]},
    "theme_of_another_contest": [
        "All submissions must belong to the contest of the submission set."
    ],
    "unknown_submission": {
        "submissions": [
            "A submission must be one of the author's entries in this contest."
        ]
    },
    "another_authors_submission": {
        "submissions": [
            "A submission must be one of the author's entries in this contest."
        ]
    },
    "submission_twice": {"submissions": ["Each submission may only be listed once."]},
    "another_accounts_file": UNAVAILABLE,
    "unknown_file": UNAVAILABLE,
    "file_attached_outside_the_entry": UNAVAILABLE,
    "file_twice": ["Each file may only be used once."],
    "too_many_photographs": {"files": [TOO_MANY]},
}


def _rejected(world, case, item, group):
    """Return the arguments of an edit that breaks the named rule."""
    items = [kept(item, title="Changed")]
    author = None
    if case == "empty":
        items = []
    elif case == "no_files":
        items[0]["files"] = []
    elif case == "missing_first_name":
        author = {"last_name": "Photographer"}
    elif case == "changed_theme":
        city = Theme.objects.create(contest=world.contest, title="City", max_photos=4)
        items[0]["theme"] = city.pk
    elif case == "theme_of_another_contest":
        items.append(added(world, theme=other_contest_theme(world).pk))
    elif case == "unknown_submission":
        items.append(kept(item, id=999999))
    elif case == "another_authors_submission":
        sibling = Author.objects.create(user=world.owner, first_name="Bob")
        items.append(kept(enter(world, author=sibling)[0]))
    elif case == "submission_twice":
        items.append(kept(item))
    elif case == "another_accounts_file":
        items.append(added(world, files=[photo(world.other).pk]))
    elif case == "unknown_file":
        items.append(added(world, files=[999999]))
    elif case == "file_attached_outside_the_entry":
        elsewhere, _ = enter(world, theme=other_contest_theme(world))
        items.append(added(world, files=sorted(file_ids(elsewhere))))
    elif case == "file_twice":
        items.append(added(world, files=items[0]["files"]))
    elif case == "too_many_photographs":
        items.append(added(world, photos=world.theme.max_photos))
    return items, author


@pytest.mark.parametrize("case", list(REJECTIONS))
def test_an_edit_that_breaks_a_rule_changes_nothing(world, case):
    item, group = enter(world)
    items, author = _rejected(world, case, item, group)
    attachments = dict(File.objects.values_list("pk", "submission"))
    submissions = set(Submission.objects.values_list("pk", "title", "author"))
    authors = set(Author.objects.values_list("pk", "first_name"))

    response = edit(world, group, *items, author=author)

    assert response.status_code == 400, response.data
    assert response.json() == REJECTIONS[case]
    assert dict(File.objects.values_list("pk", "submission")) == attachments
    assert set(Submission.objects.values_list("pk", "title", "author")) == (submissions)
    assert set(Author.objects.values_list("pk", "first_name")) == authors


@pytest.mark.skipif(
    connection.vendor != "postgresql", reason="Row locks need PostgreSQL."
)
@pytest.mark.django_db(transaction=True)
def test_an_upload_deleted_during_an_edit_answers_a_files_error(world):
    item, group = enter(world)
    image = photo(world.owner)
    client = APIClient()
    client.force_authenticate(world.owner)
    items = [kept(item), added(world, files=[image.pk])]
    backend_pids = queue.SimpleQueue()

    def edit_on_another_connection():
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_backend_pid()")
                backend_pids.put(cursor.fetchone()[0])
            return edit(world, group, *items, client=client)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=1) as executor:
        with transaction.atomic():
            File.objects.select_for_update().get(pk=image.pk)
            edited = executor.submit(edit_on_another_connection)
            # The edit has validated the body, waits for the upload's row lock
            # and then finds it deleted.
            wait_until_blocked_by_this_connection(backend_pids.get(timeout=10))
            File.objects.filter(pk=image.pk).delete()
        response = edited.result(timeout=10)

    assert response.status_code == 400
    assert response.json() == UNAVAILABLE
    assert list(Submission.objects.all()) == [item]


@pytest.mark.skipif(
    connection.vendor != "postgresql", reason="Row locks need PostgreSQL."
)
def test_an_edit_locks_no_theme_of_the_contest(world):
    item, group = enter(world)

    with CaptureQueriesContext(connection) as queries:
        response = edit(world, group, kept(item, title="Changed"))

    assert response.status_code == 200, response.data
    locks = [query["sql"] for query in queries if "FOR UPDATE" in query["sql"]]
    assert locks
    # Every other entrant's upload takes a key share lock on its theme.
    assert not any('"contests_theme"' in sql.split(" WHERE ")[0] for sql in locks)
