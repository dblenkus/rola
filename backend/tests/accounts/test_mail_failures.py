"""Verify mail failures remain diagnosable without exposing addresses."""

import logging
from smtplib import SMTPRecipientsRefused
from unittest.mock import patch

import pytest
from django.core import mail
from django.urls import reverse
from rest_framework.test import APIClient

from rola.accounts.models import User
from rola.accounts.utils.signing import send_reset_email
from rola.contests.models import Contest
from rola.entries.emails import send_confirmation_email
from rola.entries.models import Author
from tests.factories import registration


@pytest.mark.parametrize("kind", ["account", "confirmation"])
def test_mail_failure_logs_exception_type_without_recipient(monkeypatch, caplog, kind):
    recipient = "private@example.com"

    def fail(*args, **kwargs):
        raise SMTPRecipientsRefused({recipient: (550, b"Rejected private@example.com")})

    monkeypatch.setattr("rola.accounts.emails.send_mail", fail)
    with caplog.at_level(logging.ERROR):
        if kind == "account":
            send_reset_email(User(email=recipient), None, language="en")
        else:
            send_confirmation_email(
                User(email=recipient),
                Contest(pk=1, title="Salon"),
                Author(pk=2),
                language="en",
            )
    assert "SMTPRecipientsRefused" in caplog.text
    assert recipient not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


def register(email, address):
    """Register the address with the API."""
    return APIClient().post(
        reverse("user-list"), registration(email, address), format="json"
    )


def request_reset(email, address):
    """Request a password reset for the address with the API."""
    return APIClient().post(reverse("password-reset-request-list"), {"email": email})


@pytest.mark.parametrize(
    ("request_email", "email"),
    [
        (register, "new@example.com"),
        (register, "person@example.com"),
        (request_reset, "person@example.com"),
    ],
)
def test_a_failing_account_email_is_logged_after_the_commit(
    account, address, caplog, django_capture_on_commit_callbacks, request_email, email
):
    with (
        patch(
            "rola.accounts.utils.signing.send_templated_email",
            side_effect=ValueError("broken template"),
        ),
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        response = request_email(email, address)

    assert response.status_code == 202
    assert len(callbacks) == 1
    assert [record.levelno for record in caplog.records] == [logging.ERROR]
    assert "broken template" in caplog.text
    assert email not in caplog.text


@pytest.mark.parametrize(
    ("request_email", "email"),
    [(register, "person@example.com"), (request_reset, "person@example.com")],
)
def test_an_unsupported_account_language_fails_before_the_commit(
    account, address, django_capture_on_commit_callbacks, request_email, email
):
    User.objects.filter(pk=account.pk).update(language="de")

    with (
        django_capture_on_commit_callbacks(execute=True) as callbacks,
        pytest.raises(ValueError, match="'de'"),
    ):
        request_email(email, address)

    assert callbacks == []
    assert mail.outbox == []
