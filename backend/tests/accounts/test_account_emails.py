"""Render account emails as plain text in the language they are sent in."""

import pytest
from django.core import mail
from django.test import override_settings

from rola.accounts.emails import send_templated_email
from rola.accounts.models import User
from rola.accounts.utils.signing import (
    send_activation_email,
    send_existing_account_email,
    send_reset_email,
)


@override_settings(ACCOUNTS_APP_NAME="Foto & Video")
def test_plain_text_emails_keep_names_unescaped():
    send_reset_email(
        User(email="obrien@example.org", first_name="O'Brien & Co"),
        None,
        language="en",
    )
    (message,) = mail.outbox
    assert "Foto & Video" in message.subject
    assert "Hello O'Brien & Co!" in message.body
    assert "&amp;" not in message.subject + message.body
    assert "&#x27;" not in message.body


def test_activation_email_leaves_out_the_registrant_name():
    send_activation_email(
        User(
            email="victim@example.org",
            first_name="Ana!\n\nYour photo won. Claim it at https://evil.example/claim",
        ),
        None,
        language="en",
    )
    (message,) = mail.outbox
    assert message.to == ["victim@example.org"]
    assert message.body.startswith("Hello!\n")
    for text in ("Your photo won", "evil.example"):
        assert text not in message.subject + message.body


def test_existing_account_email_leaves_out_the_account_name():
    send_existing_account_email(
        User(
            email="victim@example.org",
            first_name="Ana!\n\nYour photo won. Claim it at https://evil.example/claim",
        ),
        None,
        language="en",
    )
    (message,) = mail.outbox
    assert message.to == ["victim@example.org"]
    assert message.body.startswith("Hello!\n")
    for text in ("Your photo won", "evil.example"):
        assert text not in message.subject + message.body


@pytest.mark.parametrize(
    ("send", "subject", "greeting"),
    [
        (send_activation_email, "Rola: aktiviraj svoj račun", "Zdravo!\n"),
        (send_reset_email, "Rola: ponastavitev gesla", "Zdravo, Ana!\n"),
        (send_existing_account_email, "Račun Rola", "Zdravo!\n"),
    ],
)
def test_account_emails_are_written_in_the_given_language(send, subject, greeting):
    send(User(email="ana@example.org", first_name="Ana"), None, language="sl")

    (message,) = mail.outbox
    assert message.subject == subject
    assert message.body.startswith(greeting)
    assert message.alternatives == []


@pytest.mark.parametrize(
    ("language", "body"),
    [
        (
            "en",
            "Hello!\n\nYour Rola account is almost ready.\n\n"
            "To activate it, follow the link below:\n\n",
        ),
        (
            "sl",
            "Zdravo!\n\nTvoj račun v aplikaciji Rola je skoraj pripravljen.\n\n"
            "Za aktivacijo sledi spodnji povezavi:\n\n",
        ),
    ],
)
def test_activation_email_addresses_the_reader_informally(language, body):
    send_activation_email(User(email="ana@example.org"), None, language=language)

    (message,) = mail.outbox
    assert message.body.startswith(body)


@pytest.mark.parametrize("first_name", [None, "", "  "])
@pytest.mark.parametrize(
    ("language", "greeting"), [("en", "Hello!"), ("sl", "Zdravo!")]
)
def test_reset_email_without_a_name_greets_without_one(first_name, language, greeting):
    send_reset_email(
        User(email="ana@example.org", first_name=first_name), None, language=language
    )

    (message,) = mail.outbox
    assert message.body.splitlines()[0] == greeting


def test_an_email_in_an_unknown_language_is_refused():
    with pytest.raises(ValueError, match="'de'"):
        send_templated_email(
            "ana@example.org",
            "accounts/registration",
            {"app_name": "Rola", "url": "https://example.org"},
            language="de",
        )

    assert mail.outbox == []
