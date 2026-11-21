"""Export a contest's entries from the admin and the exportcontest command."""

import io
import os
import tracemalloc
import zipfile
from datetime import datetime, timedelta
from html.parser import HTMLParser

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import CommandError, call_command
from django.test import Client
from django.urls import reverse
from django.utils.text import slugify
from PIL import Image

from rola.contests.models import Organizer
from rola.entries.models import File
from tests.factories import (
    PASSWORD,
    create_user,
    organized_contest,
    photo,
    submitted,
)

pytestmark = pytest.mark.django_db


def download_url(contest):
    """Return the admin's download URL of the contest."""
    return f"/django-admin/contests/contest/{contest.pk}/download/"


def staff_organizer(world, name="organizer"):
    """Return a staff account marked as an organizer of the world's contest."""
    organizer = create_user(name, organizer=True)
    organizer.is_staff = True
    organizer.save()
    Organizer.objects.create(contest=world.contest, organizer=organizer)
    return organizer


class FormParser(HTMLParser):
    """Collect the page's forms, how deeply each is nested, and its buttons."""

    def __init__(self):
        super().__init__()
        self.depth = 0
        self.forms = {}
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.depth += 1
            self.forms[attrs.get("id")] = {"depth": self.depth, **attrs, "inputs": {}}
            self.current = attrs.get("id")
        elif tag == "input" and self.depth:
            self.forms[self.current]["inputs"][attrs.get("name")] = attrs.get("value")
        elif tag == "button":
            self.buttons.append(attrs)

    def handle_endtag(self, tag):
        if tag == "form":
            self.depth -= 1


def test_export_requires_organizer_and_includes_every_file(world):
    item = submitted(world)
    files = [photo(world.owner, "first.jpg"), photo(world.owner, "second.jpg")]
    item.files.add(*files)
    url = download_url(world.contest)
    staff = create_user("staff")
    staff.is_staff = True
    staff.save()
    world.client.force_login(staff)
    assert world.client.post(url).status_code == 403
    world.client.force_login(world.admin)
    response = world.client.post(url)
    assert response.status_code == 200
    with zipfile.ZipFile(io.BytesIO(response.getvalue())) as archive:
        members = [name for name in archive.namelist() if not name.endswith("/")]
        assert len(members) == 2
        assert len(set(members)) == 2
        for name in members:
            assert Image.open(io.BytesIO(archive.read(name))).size == (800, 600)
            # Photographs carry the time of the download, in local time.
            written = datetime(*archive.getinfo(name).date_time)
            assert abs(written - datetime.now()) < timedelta(minutes=5)


@pytest.mark.parametrize("role", ["superuser", "staff organizer"])
def test_export_redirects_a_get_request_to_the_contest(world, role):
    item = submitted(world)
    item.files.add(photo(world.owner))
    browser = Client()
    browser.force_login(world.admin if role == "superuser" else staff_organizer(world))

    response = browser.get(download_url(world.contest))

    assert response.status_code == 302
    assert response.headers["Location"] == (
        f"/django-admin/contests/contest/{world.contest.pk}/change/"
    )


@pytest.mark.parametrize(
    "page",
    ["/django-admin/contests/contest/", "/django-admin/contests/contest/{pk}/change/"],
)
def test_contest_admin_download_button_submits_a_form_with_the_csrf_token(world, page):
    item = submitted(world)
    item.files.add(photo(world.owner))
    browser = Client(enforce_csrf_checks=True)
    browser.force_login(world.admin)
    response = browser.get(page.format(pk=world.contest.pk))
    assert response.status_code == 200
    parser = FormParser()
    parser.feed(response.text)

    form_id = f"contest-download-{world.contest.pk}"
    assert {
        "type": "submit",
        "class": "button",
        "form": form_id,
    } in parser.buttons
    form = parser.forms[form_id]
    # A form inside the page's own form would be dropped by the browser.
    assert form["depth"] == 1
    assert form["method"] == "post"
    assert form["action"] == download_url(world.contest)
    token = form["inputs"]["csrfmiddlewaretoken"]

    assert browser.post(form["action"]).status_code == 403
    response = browser.post(form["action"], {"csrfmiddlewaretoken": token})
    assert response.status_code == 200
    assert response.headers["Content-Type"] == "application/x-zip-compressed"


def test_export_sends_a_non_staff_organizer_to_the_admin_login(world):
    item = submitted(world)
    item.files.add(photo(world.owner))
    world.owner.is_organizer = True
    world.owner.save()
    Organizer.objects.create(contest=world.contest, organizer=world.owner)
    url = download_url(world.contest)
    browser = Client()
    browser.force_login(world.owner)
    response = browser.post(url)
    assert response.status_code == 302
    assert response.headers["Location"] == f"{reverse('admin:login')}?next={url}"


def test_export_lets_a_staff_organizer_download_their_contest(world):
    item = submitted(world)
    item.files.add(photo(world.owner))
    browser = Client()
    browser.force_login(staff_organizer(world))
    response = browser.post(download_url(world.contest))
    assert response.status_code == 200
    assert response.headers["Content-Type"] == "application/x-zip-compressed"


def test_export_refuses_staff_who_do_not_manage_the_contest(world):
    item = submitted(world)
    item.files.add(photo(world.owner))
    # The creator of a contest that it does not organize, an organizer of
    # another contest, and an organizer whose mark was removed.
    creator = create_user("creator", organizer=True)
    other = create_user("other-organizer", organizer=True)
    organized_contest(other)
    unmarked = staff_organizer(world, "unmarked")
    unmarked.is_organizer = False
    unmarked.save()
    world.contest.user = creator
    world.contest.save()
    for account in (creator, other):
        account.is_staff = True
        account.save()
    browser = Client()
    for account in (creator, other, unmarked):
        browser.force_login(account)
        response = browser.post(download_url(world.contest))
        assert response.status_code == 403, account
        assert response.text == "Only the organizer can download this contest."


def test_export_sends_a_logged_out_organizer_to_the_admin_login(world):
    item = submitted(world)
    item.files.add(photo(world.owner))
    url = download_url(world.contest)
    browser = Client()
    response = browser.post(url)
    login_url = f"{reverse('admin:login')}?next={url}"
    assert response.status_code == 302
    assert response.headers["Location"] == login_url
    response = browser.post(
        login_url, {"username": world.admin.email, "password": PASSWORD, "next": url}
    )
    assert response.status_code == 302
    assert response.headers["Location"] == url
    response = browser.post(url)
    assert response.status_code == 200
    assert response.headers["Content-Type"] == "application/x-zip-compressed"


def test_export_builds_the_archive_without_holding_it_in_memory(world):
    noise = Image.frombytes("RGB", (1000, 1000), os.urandom(3_000_000))
    data = io.BytesIO()
    noise.save(data, "JPEG", quality=95)
    item = submitted(world)
    item.files.add(
        *[
            File.objects.create(
                user=world.owner,
                file=SimpleUploadedFile(
                    f"noise-{index}.jpg", data.getvalue(), content_type="image/jpeg"
                ),
            )
            for index in range(12)
        ]
    )
    world.client.force_login(world.admin)
    url = f"/django-admin/contests/contest/{world.contest.pk}/download/"
    # The first request imports and compiles modules, which tracing would count.
    world.client.post(url).getvalue()
    tracemalloc.start()
    try:
        response = world.client.post(url)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert response.status_code == 200
    size = int(response.headers["Content-Length"])
    assert size > 12 * len(data.getvalue())
    # An archive built in memory needs more than its own size.
    assert peak < size / 4
    assert response.headers["Content-Disposition"] == (
        f'attachment; filename="{slugify(world.contest.title)}.zip"'
    )
    content = response.getvalue()
    assert len(content) == size
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        assert archive.testzip() is None
        assert len([name for name in archive.namelist() if name.endswith(".jpg")]) == 12


def test_export_command_writes_the_contest_archive(world, tmp_path):
    item = submitted(world)
    item.files.add(photo(world.owner, "first.jpg"), photo(world.owner, "second.jpg"))
    world.client.force_login(world.admin)
    response = world.client.post(download_url(world.contest))
    assert response.status_code == 200
    exports = tmp_path / "exports"
    exports.mkdir()
    path = exports / "salon.zip"

    call_command("exportcontest", world.contest.pk, str(path))

    with (
        zipfile.ZipFile(io.BytesIO(response.getvalue())) as downloaded,
        zipfile.ZipFile(path) as exported,
    ):
        assert exported.testzip() is None
        assert exported.namelist() == downloaded.namelist()
        assert len([name for name in exported.namelist() if name.endswith(".jpg")]) == 2
        for name in downloaded.namelist():
            assert exported.read(name) == downloaded.read(name)

    # An existing file is neither overwritten nor removed.
    content = path.read_bytes()
    with pytest.raises(CommandError, match="already exists"):
        call_command("exportcontest", world.contest.pk, str(path))
    assert path.read_bytes() == content

    unknown = exports / "unknown.zip"
    with pytest.raises(CommandError, match="does not exist"):
        call_command("exportcontest", world.contest.pk + 1, str(unknown))
    assert not unknown.exists()

    # A photograph missing from storage fails the export without leaving part
    # of the archive behind.
    os.remove(item.files.first().file.path)
    failed = exports / "failed.zip"
    with pytest.raises(FileNotFoundError):
        call_command("exportcontest", world.contest.pk, str(failed))
    assert not failed.exists()
