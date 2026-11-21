"""Mark organizers in the Django admin, which changes nothing else on an account."""

import pytest
from django.contrib.auth.models import Permission
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import NoReverseMatch, reverse

from rola.accounts.models import Email, User
from tests.factories import PASSWORD, create_user

pytestmark = pytest.mark.django_db


@pytest.fixture
def superuser():
    """Create the superuser who marks organizers."""
    return create_user("root", superuser=True)


@pytest.fixture
def account():
    """Create the account that the superuser marks."""
    return User.objects.create_user(
        "person@example.org",
        PASSWORD,
        is_active=True,
        first_name="Ana",
        last_name="Novak",
    )


@pytest.fixture
def staff():
    """Create a staff account with every permission of the accounts app."""
    user = create_user("staff")
    user.is_staff = True
    user.save()
    user.user_permissions.set(
        Permission.objects.filter(content_type__app_label="accounts")
    )
    return user


def signed_in(user):
    """Open a browser session that is logged in to the admin as the account."""
    browser = Client()
    browser.force_login(user)
    return browser


def change_url(account):
    """Return the admin's change page of the account."""
    return reverse("admin:accounts_user_change", args=[account.pk])


def test_superuser_marks_and_unmarks_an_organizer(superuser, account):
    browser = signed_in(superuser)

    form = browser.get(change_url(account)).context["adminform"].form
    assert set(form.fields) == {"is_organizer"}

    response = browser.post(change_url(account), {"is_organizer": "on"})
    assert response.status_code == 302
    account.refresh_from_db()
    assert account.is_organizer is True

    response = browser.post(change_url(account), {})
    assert response.status_code == 302
    account.refresh_from_db()
    assert account.is_organizer is False


def test_a_crafted_change_writes_only_the_organizer_flag(superuser, account):
    browser = signed_in(superuser)
    before = User.objects.values().get(pk=account.pk)

    with CaptureQueriesContext(connection) as queries:
        response = browser.post(
            change_url(account),
            {
                "is_organizer": "on",
                "email": "attacker@example.org",
                "first_name": "Changed",
                "is_active": "",
                "is_staff": "on",
                "is_superuser": "on",
                "password": "plain",
                "groups": "1",
                "user_permissions": "1",
            },
        )

    assert response.status_code == 302
    assert User.objects.values().get(pk=account.pk) == {
        **before,
        "is_organizer": True,
    }
    (update,) = [
        query["sql"]
        for query in queries
        if query["sql"].startswith('UPDATE "accounts_user"')
    ]
    set_clause = update.split(" SET ", 1)[1].split(" WHERE ", 1)[0]
    assert set_clause.startswith('"is_organizer" = ')
    assert "," not in set_clause


def test_changelist_filters_on_the_organizer_flag(superuser, account):
    organizer = create_user("organizer", organizer=True)
    browser = signed_in(superuser)
    url = reverse("admin:accounts_user_changelist")

    response = browser.get(url, {"is_organizer__exact": "1"})

    assert response.status_code == 200
    assert list(response.context["cl"].result_list) == [organizer]
    response = browser.get(url, {"q": "novak"})
    assert list(response.context["cl"].result_list) == [account]


def test_accounts_cannot_be_added_or_deleted(superuser, account):
    browser = signed_in(superuser)
    changelist = reverse("admin:accounts_user_changelist")

    assert browser.get(reverse("admin:accounts_user_add")).status_code == 403
    delete = reverse("admin:accounts_user_delete", args=[account.pk])
    assert browser.get(delete).status_code == 403
    assert browser.post(delete, {"post": "yes"}).status_code == 403
    # Without the delete permission the changelist offers no action at all.
    assert browser.get(changelist).context["action_form"] is None
    browser.post(
        changelist,
        {"action": "delete_selected", "_selected_action": [account.pk], "post": "yes"},
    )
    assert User.objects.filter(pk=account.pk).exists()


def test_the_account_admin_has_no_password_form(superuser, account):
    browser = signed_in(superuser)

    with pytest.raises(NoReverseMatch):
        reverse("admin:accounts_user_password_change", args=[account.pk])
    # The admin's catch-all sends an unknown path below the account to its
    # change page, and that to the index, because "<pk>/password" is no id.
    password = change_url(account).removesuffix("change/") + "password/"
    response = browser.get(password, follow=True)
    assert [url for url, _ in response.redirect_chain] == [
        reverse("admin:accounts_user_change", args=[f"{account.pk}/password"]),
        reverse("admin:index"),
    ]


def test_staff_with_account_permissions_are_refused(staff, account):
    browser = signed_in(staff)

    index = browser.get(reverse("admin:index"))
    assert index.status_code == 200
    assert "accounts" not in {app["app_label"] for app in index.context["app_list"]}
    assert browser.get(reverse("admin:accounts_user_changelist")).status_code == 403
    assert browser.get(change_url(account)).status_code == 403
    assert browser.post(change_url(account), {"is_organizer": "on"}).status_code == 403
    account.refresh_from_db()
    assert account.is_organizer is False


def test_email_admin_is_superuser_only(superuser, staff):
    email = Email.objects.create(subject="Thanks", body="Thank you.")
    change = reverse("admin:accounts_email_change", args=[email.pk])

    browser = signed_in(staff)
    assert browser.get(reverse("admin:accounts_email_changelist")).status_code == 403
    assert browser.get(change).status_code == 403
    assert browser.get(reverse("admin:accounts_email_add")).status_code == 403

    browser = signed_in(superuser)
    assert browser.get(change).status_code == 200
    response = browser.post(
        reverse("admin:accounts_email_add"),
        {"subject": "Welcome", "body": "Hello.", "html_body": "<p>Hello.</p>"},
    )
    assert response.status_code == 302
    assert Email.objects.filter(subject="Welcome").exists()
