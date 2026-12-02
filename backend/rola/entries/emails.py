"""Confirm an upload to the account that entered it."""

from rola.accounts.emails import send_templated_email
from rola.accounts.models import User, frontend_url
from rola.contests.models import Contest
from rola.entries.models import Author


def send_confirmation_email(
    user: User, contest: Contest, author: Author, *, language: str
) -> None:
    """Email the account that its upload was received, with links to its entries.

    The links lead to the page that edits the author's entries in the
    contest and to the account's list of entries, and carry no token: both
    pages need the account's login. They lead to the app on the contest's
    site, as :func:`~rola.accounts.models.frontend_url` decides.

    :param user: The account that uploaded.
    :param contest: The contest of the upload.
    :param author: The author of the uploaded submissions.
    :param language: The language of the email.
    """
    base_url = frontend_url(contest.site)
    send_templated_email(
        user.email,
        "entries/confirmation",
        {
            "contest_title": contest.title,
            "edit_url": f"{base_url}/contest/{contest.pk}/entries/{author.pk}/edit",
            "list_url": f"{base_url}/user/submissions",
        },
        language=language,
    )
