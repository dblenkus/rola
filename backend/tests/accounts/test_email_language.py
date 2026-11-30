"""Write each account email in the account's language, whatever the request carries."""

import pytest
from django.core import mail
from django.urls import reverse
from django.utils import translation
from rest_framework.test import APIClient

from rola.accounts.models import User
from tests.factories import registration

WELCOME = {
    "en": "Rola: activate your account",
    "sl": "Rola: aktiviraj svoj račun",
}
EXISTING = {"en": "Rola account", "sl": "Račun Rola"}
RESET = {"en": "Rola password reset", "sl": "Rola: ponastavitev gesla"}


def other_language(language):
    """Return an Accept-Language header that names another language than ``language``."""
    return "en" if language == "sl" else "sl"


def register(data, language_header):
    """Register an account with the given request data."""
    return APIClient().post(
        reverse("user-list"),
        data,
        format="json",
        HTTP_ACCEPT_LANGUAGE=language_header,
    )


@pytest.mark.parametrize(
    ("language", "subject"),
    [("sl", WELCOME["sl"]), ("en", WELCOME["en"]), (None, WELCOME["en"])],
)
def test_activation_email_is_in_the_registration_language(
    db, address, language, subject, django_capture_on_commit_callbacks
):
    data = registration("new@example.com", address)
    if language is not None:
        data["language"] = language

    with django_capture_on_commit_callbacks(execute=True):
        response = register(data, other_language(language))

    assert response.status_code == 202
    assert User.objects.get().language == language
    (message,) = mail.outbox
    assert message.subject == subject


@pytest.mark.parametrize("language", ["de", "", "sl-si"])
def test_registration_in_an_unknown_language_is_refused(db, address, language):
    data = {**registration("new@example.com", address), "language": language}

    response = register(data, "en")

    assert response.status_code == 400
    assert set(response.data) == {"language"}
    assert not User.objects.exists()
    assert mail.outbox == []


def with_language(data, language):
    """Add the language to request data unless it is ``None``."""
    return data if language is None else {**data, "language": language}


# The account's language wins; the request's writes the email only while
# the account's is unknown, and English without either.
LANGUAGE_CASES = [
    ("sl", "en", "sl"),
    ("en", "sl", "en"),
    (None, "sl", "sl"),
    (None, "en", "en"),
    (None, None, "en"),
]


@pytest.mark.parametrize(("own", "submitted", "expected"), LANGUAGE_CASES)
def test_registration_of_an_existing_address_keeps_the_account_language(
    account, address, own, submitted, expected, django_capture_on_commit_callbacks
):
    account.language = own
    account.save(update_fields=["language"])

    with django_capture_on_commit_callbacks(execute=True):
        existing = register(
            with_language(registration(account.email, address), submitted),
            other_language(submitted),
        )

    account.refresh_from_db()
    assert account.language == own
    (message,) = mail.outbox
    assert message.to == [account.email]
    assert message.subject == EXISTING[expected]
    new = register(
        with_language(registration("new@example.com", address), submitted),
        other_language(submitted),
    )
    assert (existing.status_code, existing.content) == (new.status_code, new.content)


@pytest.mark.parametrize(
    ("language", "subject"),
    [("sl", RESET["sl"]), ("en", RESET["en"]), (None, RESET["en"])],
)
def test_reset_email_is_in_the_account_language(
    account, language, subject, django_capture_on_commit_callbacks
):
    account.language = language
    account.save(update_fields=["language"])

    with django_capture_on_commit_callbacks(execute=True):
        response = APIClient().post(
            reverse("password-reset-request-list"),
            {"email": account.email},
            HTTP_ACCEPT_LANGUAGE=other_language(language),
        )

    assert response.status_code == 202
    (message,) = mail.outbox
    assert message.subject == subject


@pytest.mark.parametrize(("own", "submitted", "expected"), LANGUAGE_CASES)
def test_reset_email_falls_back_to_the_requested_language(
    account, own, submitted, expected, django_capture_on_commit_callbacks
):
    account.language = own
    account.save(update_fields=["language"])
    client = APIClient()

    with django_capture_on_commit_callbacks(execute=True):
        response = client.post(
            reverse("password-reset-request-list"),
            with_language({"email": account.email}, submitted),
            format="json",
            HTTP_ACCEPT_LANGUAGE=other_language(submitted),
        )

    unknown = client.post(
        reverse("password-reset-request-list"),
        with_language({"email": "unknown@example.com"}, submitted),
        format="json",
    )
    assert (response.status_code, response.content) == (202, b"")
    assert (unknown.status_code, unknown.content) == (202, b"")
    (message,) = mail.outbox
    assert message.subject == RESET[expected]
    account.refresh_from_db()
    assert account.language == own


@pytest.mark.parametrize("email", ["person@example.com", "unknown@example.com"])
@pytest.mark.parametrize("language", ["de", "", None])
def test_reset_request_in_an_unknown_language_is_refused(account, email, language):
    response = APIClient().post(
        reverse("password-reset-request-list"),
        {"email": email, "language": language},
        format="json",
    )

    assert response.status_code == 400
    assert set(response.json()) == {"language"}
    assert mail.outbox == []


def test_the_language_is_taken_when_the_email_is_scheduled(
    account, django_capture_on_commit_callbacks
):
    account.language = "sl"
    account.save(update_fields=["language"])

    with django_capture_on_commit_callbacks() as callbacks:
        APIClient().post(
            reverse("password-reset-request-list"), {"email": account.email}
        )
    with translation.override("en"):
        for callback in callbacks:
            callback()

    (message,) = mail.outbox
    assert message.subject == RESET["sl"]
