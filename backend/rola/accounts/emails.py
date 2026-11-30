"""Send plain-text emails rendered from templates in the recipient's language."""

import logging
from collections.abc import Callable, Mapping
from typing import Any

from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction
from django.template.loader import render_to_string
from django.utils import translation

logger = logging.getLogger(__name__)


def require_email_language(language: str) -> str:
    """Return the language if emails can be written in it.

    :raises ValueError: If ``language`` is not one of ``settings.LANGUAGES``.
    """
    if language not in dict(settings.LANGUAGES):
        raise ValueError(f"Unsupported email language: {language!r}.")
    return language


def send_on_commit(send: Callable[..., None], *args: Any, **kwargs: Any) -> None:
    """Call an email sender once the transaction commits.

    A failure is logged instead of raised, as the request has committed by
    then. Django logs a failed callback by its qualified name, or else by its
    ``repr``, which for a ``partial`` would show the account and its address,
    so the callback is a named function.

    :param send: The sender, called with ``args`` and ``kwargs``.
    """

    def send_email() -> None:
        send(*args, **kwargs)

    transaction.on_commit(send_email, robust=True)


def send_templated_email(
    address: str, template: str, context: Mapping[str, Any], *, language: str
) -> None:
    """Render a template's subject and body in a language and email them.

    A failure to send is logged with the template and the exception's type
    only, so the log holds neither the address nor the server's reply, which
    may quote it.

    :param address: The recipient's address.
    :param template: The template directory, which holds ``email_subject.txt``
        and ``email_body.txt``, for example ``"accounts/registration"``.
    :param context: The template variables.
    :param language: One of the codes in ``settings.LANGUAGES``.
    :raises ValueError: If ``language`` is not one of ``settings.LANGUAGES``.
    """
    with translation.override(require_email_language(language)):
        subject = "".join(
            render_to_string(f"{template}/email_subject.txt", context).splitlines()
        )
        body = render_to_string(f"{template}/email_body.txt", context)
    try:
        send_mail(subject, body, None, [address])
    except Exception as error:
        logger.error("Unable to send email %s (%s).", template, type(error).__name__)
