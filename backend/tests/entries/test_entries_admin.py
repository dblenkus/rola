"""Show the submission and photograph admins to superusers only."""

import pytest
from django.contrib.auth.models import Permission
from django.test import Client
from django.urls import reverse

from tests.factories import create_user, photo, submitted

pytestmark = pytest.mark.django_db


def admin_pages(world):
    """Return the changelist and change page URLs of a submission and its file."""
    item = submitted(world)
    file = photo(world.owner)
    item.files.add(file)
    return [
        reverse("admin:entries_submission_changelist"),
        reverse("admin:entries_submission_change", args=[item.pk]),
        reverse("admin:entries_file_changelist"),
        reverse("admin:entries_file_change", args=[file.pk]),
    ]


def browser_of(account):
    """Return a browser logged in to the admin as the account."""
    browser = Client()
    browser.force_login(account)
    return browser


def test_staff_with_every_entries_permission_are_refused(world):
    pages = admin_pages(world)
    account = create_user("staff", organizer=True)
    account.is_staff = True
    account.save()
    account.user_permissions.add(
        *Permission.objects.filter(content_type__app_label="entries")
    )
    browser = browser_of(account)

    index = browser.get(reverse("admin:index"))

    assert index.status_code == 200
    assert "entries" not in {app["app_label"] for app in index.context["app_list"]}
    assert [browser.get(url).status_code for url in pages] == [403] * len(pages)


def test_superusers_open_the_submission_and_file_admins(world):
    pages = admin_pages(world)
    browser = browser_of(world.admin)

    index = browser.get(reverse("admin:index"))

    entries = next(
        app for app in index.context["app_list"] if app["app_label"] == "entries"
    )
    assert {model["object_name"] for model in entries["models"]} == {
        "Submission",
        "File",
    }
    assert [browser.get(url).status_code for url in pages] == [200] * len(pages)
