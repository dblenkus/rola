"""Record each photograph's measures and enter only those within the contest's limits."""

import io

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import ExifTags, Image

from rola.entries.models import File, Submission, SubmissionSet
from tests.factories import entry, payload, photo, submitted

pytestmark = pytest.mark.django_db

UPLOADS = "/api/v1/submission-sets"


def limit(world, **limits):
    """Set the fixture contest's photograph limits."""
    for name, value in limits.items():
        setattr(world.contest, name, value)
    world.contest.save()


def enter(world, *files):
    """Upload one entry of the given photographs."""
    item = entry(world, files=[file.pk for file in files])
    return world.client.post(UPLOADS, payload(world, item), format="json")


def entered(world, image):
    """Enter a submission with the photograph as a submission set."""
    item = submitted(world)
    item.files.add(image)
    group = SubmissionSet.objects.create(
        user=world.owner, author=world.author, contest=world.contest
    )
    group.submissions.add(item)
    return item, group


def kept(submission, **changes):
    """Build the request item that keeps an entered submission as it is."""
    return {
        "id": submission.pk,
        "theme": submission.theme_id,
        "title": submission.title,
        "description": submission.description,
        "files": sorted(submission.files.values_list("pk", flat=True)),
        **changes,
    }


def edit(world, group, *items):
    """Replace the entries of the set's author with the given submissions."""
    return world.client.put(
        f"{UPLOADS}/{group.pk}",
        {
            "author": {"first_name": "Alice", "last_name": "Photographer"},
            "submissions": list(items),
        },
        format="json",
    )


def test_a_photograph_records_its_size_and_dimensions(world):
    image = photo(world.owner, size=(800, 600))

    with image.file.open("rb") as stored:
        size = len(stored.read())
    stored_row = File.objects.values("size", "width", "height").get(pk=image.pk)
    assert stored_row == {"size": size, "width": 800, "height": 600}


def test_a_rotated_photograph_records_its_stored_dimensions(world):
    # The sensor's pixels are 800 by 600; the orientation shows them upright
    # as 600 by 800, which leaves the long and the short edge as they are.
    exif = Image.Exif()
    exif[ExifTags.Base.Orientation] = 6
    data = io.BytesIO()
    Image.new("RGB", (800, 600), "red").save(data, "JPEG", exif=exif)

    image = File.objects.create(
        user=world.owner,
        file=SimpleUploadedFile("photo.jpg", data.getvalue(), "image/jpeg"),
    )

    assert (image.width, image.height) == (800, 600)
    with image.thumbnail.open("rb") as source, Image.open(source) as thumbnail:
        assert thumbnail.size == (300, 400)


@pytest.mark.parametrize(
    ("limits", "message"),
    [
        (
            {"min_long_edge": 801},
            "Photograph {pk} has a long edge of 800 px; this contest needs at "
            "least 801 px.",
        ),
        (
            {"max_long_edge": 799},
            "Photograph {pk} has a long edge of 800 px; this contest accepts at "
            "most 799 px.",
        ),
        (
            {"min_short_edge": 601},
            "Photograph {pk} has a short edge of 600 px; this contest needs at "
            "least 601 px.",
        ),
    ],
)
def test_an_upload_refuses_a_photograph_outside_an_edge_limit(world, limits, message):
    limit(world, **limits)
    image = photo(world.owner, size=(800, 600))

    response = enter(world, image)

    assert response.status_code == 400
    assert response.json() == {"files": [message.format(pk=image.pk)]}
    assert not Submission.objects.exists()
    assert File.objects.get(pk=image.pk).submission is None


@pytest.mark.parametrize("size", [(800, 600), (600, 800)])
def test_an_upload_accepts_a_photograph_on_the_edge_limits(world, size):
    limit(world, min_long_edge=800, max_long_edge=800, min_short_edge=600)

    response = enter(world, photo(world.owner, size=size))

    assert response.status_code == 201, response.data


def test_an_upload_refuses_a_file_above_the_size_limit(world):
    image = photo(world.owner)
    limit(world, max_file_size=image.size - 1)

    response = enter(world, image)

    assert response.status_code == 400
    megabytes = f"{image.size / 1024**2:.1f} MB"
    limit_megabytes = f"{(image.size - 1) / 1024**2:.1f} MB"
    assert response.json() == {
        "files": [
            f"Photograph {image.pk} is {megabytes} ({image.size:,} bytes); this "
            f"contest accepts at most {limit_megabytes} ({image.size - 1:,} bytes)."
        ]
    }


def test_an_upload_accepts_a_file_on_the_size_limit(world):
    image = photo(world.owner)
    limit(world, max_file_size=image.size)

    response = enter(world, image)

    assert response.status_code == 201, response.data


def test_an_upload_reports_every_broken_limit_of_every_photograph(world):
    limit(world, min_long_edge=1000, min_short_edge=700)
    small = photo(world.owner, size=(800, 600))
    large = photo(world.owner, size=(1200, 900))
    narrow = photo(world.owner, size=(1200, 600))

    response = enter(world, small, large, narrow)

    assert response.status_code == 400
    assert response.json() == {
        "files": [
            f"Photograph {small.pk} has a long edge of 800 px; this contest needs "
            "at least 1,000 px.",
            f"Photograph {small.pk} has a short edge of 600 px; this contest needs "
            "at least 700 px.",
            f"Photograph {narrow.pk} has a short edge of 600 px; this contest "
            "needs at least 700 px.",
        ]
    }


def test_unset_limits_check_only_the_hard_limits(world, settings):
    image = photo(world.owner, size=(800, 600))
    settings.ENTRIES_MAX_UPLOAD_RESOLUTION = 799

    response = enter(world, image)

    assert response.status_code == 400
    assert response.json() == {
        "files": [
            f"Photograph {image.pk} has a long edge of 800 px; this contest "
            "accepts at most 799 px."
        ]
    }


def test_unset_limits_accept_any_photograph_within_the_hard_limits(world):
    response = enter(world, photo(world.owner, size=(1, 1)))

    assert response.status_code == 201, response.data


def test_an_edit_refuses_a_new_photograph_outside_the_limits(world):
    item, group = entered(world, photo(world.owner, size=(800, 600)))
    limit(world, min_long_edge=1000)
    small = photo(world.owner, size=(800, 600))

    response = edit(
        world,
        group,
        kept(item),
        {
            "theme": world.theme.pk,
            "title": "Added",
            "files": [small.pk],
        },
    )

    assert response.status_code == 400
    assert response.json() == {
        "files": [
            f"Photograph {small.pk} has a long edge of 800 px; this contest needs "
            "at least 1,000 px."
        ]
    }
    assert Submission.objects.get() == item


def test_an_edit_refuses_a_replacement_photograph_outside_the_limits(world):
    item, group = entered(world, photo(world.owner, size=(1200, 900)))
    limit(world, min_long_edge=1000)
    small = photo(world.owner, size=(800, 600))

    response = edit(world, group, kept(item, files=[small.pk]))

    assert response.status_code == 400
    assert list(response.json()) == ["files"]
    assert File.objects.get(pk=small.pk).submission is None


def test_an_edit_does_not_check_the_entrys_own_photographs_again(world):
    first = photo(world.owner, size=(800, 600))
    second = photo(world.owner, size=(800, 600))
    item, group = entered(world, first)
    other, _ = entered(world, second)
    group.submissions.add(other)
    limit(world, min_long_edge=1000)

    # A changed title, and a photograph that moves to another submission.
    response = edit(
        world,
        group,
        kept(item, title="Changed", files=[first.pk, second.pk]),
    )

    assert response.status_code == 200, response.data
    assert set(item.files.values_list("pk", flat=True)) == {first.pk, second.pk}


def test_an_edit_does_not_check_photographs_entered_before_they_were_measured(
    world,
):
    image = photo(world.owner)
    item, group = entered(world, image)
    File.objects.filter(pk=image.pk).update(size=None, width=None, height=None)
    limit(world, min_long_edge=1000)

    response = edit(world, group, kept(item, title="Changed"))

    assert response.status_code == 200, response.data


def test_a_photograph_without_measures_is_measured_when_entered(world):
    # An upload taken by an app version that did not record measures.
    image = photo(world.owner, size=(640, 480))
    File.objects.filter(pk=image.pk).update(size=None, width=None, height=None)
    limit(world, min_long_edge=1000)

    response = enter(world, image)

    assert response.status_code == 400, response.data
    assert response.data["files"] == [
        f"Photograph {image.pk} has a long edge of 640 px; this contest needs "
        "at least 1,000 px."
    ]


def test_an_entered_photograph_keeps_the_measures_taken_on_entry(world):
    image = photo(world.owner, size=(640, 480))
    File.objects.filter(pk=image.pk).update(size=None, width=None, height=None)

    response = enter(world, image)

    assert response.status_code == 201, response.data
    image.refresh_from_db()
    assert (image.width, image.height) == (640, 480)
    assert image.size == image.file.size
