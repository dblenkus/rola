"""Describe the signed-in account and its roles to the account itself."""

from datetime import timedelta
from unittest.mock import patch

import pytest
from django.urls import reverse
from django.utils.timezone import now
from rest_framework.test import APIClient

from rola.accounts.api.throttling import RegistrationThrottle
from rola.accounts.models import Token
from tests.factories import bearer_client, create_user, logged_in_client, registration

CURRENT = "/api/v1/users/current"


def test_current_account_path():
    assert reverse("user-current") == CURRENT


def test_current_account_answers_with_exactly_its_fields(account, client):
    account.first_name = "Ada"
    account.last_name = "Lovelace"
    account.save(update_fields=["first_name", "last_name"])

    response = client.get(CURRENT)

    assert response.status_code == 200
    assert response.json() == {
        "id": str(account.id),
        "email": "person@example.com",
        "first_name": "Ada",
        "last_name": "Lovelace",
        "is_organizer": False,
        "is_superuser": False,
    }


@pytest.mark.parametrize(
    ("roles", "flags"),
    [
        ({}, (False, False)),
        ({"organizer": True}, (True, False)),
        ({"superuser": True}, (False, True)),
        ({"organizer": True, "superuser": True}, (True, True)),
    ],
)
def test_current_account_reports_its_roles(db, roles, flags):
    user = create_user("someone", **roles)

    data = logged_in_client(user).get(CURRENT).data

    assert (data["is_organizer"], data["is_superuser"]) == flags
    assert data["email"] == "someone@example.org"


def test_current_account_reports_another_tokens_account(account, client):
    other = create_user("other", organizer=True)

    data = logged_in_client(other).get(CURRENT).data

    assert data["id"] == str(other.id)
    assert client.get(CURRENT).data["id"] == str(account.id)


def test_current_account_without_credentials_is_refused(db):
    response = APIClient().get(CURRENT)

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_current_account_with_an_expired_token_is_refused(account):
    token = Token.objects.create_token(user=account, expires=now() - timedelta(hours=1))

    response = bearer_client(token.key).get(CURRENT)

    assert response.status_code == 401
    assert response.data == {"detail": "Token has expired"}


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_current_account_cannot_be_written(account, client, method):
    response = getattr(client, method)(
        CURRENT, {"is_organizer": True, "is_superuser": True}, format="json"
    )

    assert response.status_code == 405
    account.refresh_from_db()
    assert (account.is_organizer, account.is_superuser) == (False, False)


def test_current_account_is_not_held_to_the_registration_limit(client, address):
    with patch.object(RegistrationThrottle, "rate", "1/hour", create=True):
        for _ in range(3):
            assert client.get(CURRENT).status_code == 200

        response = APIClient().post(
            reverse("user-list"),
            registration("new@example.com", address),
            format="json",
        )

    assert response.status_code == 202
