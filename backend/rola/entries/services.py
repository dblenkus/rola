"""Enter submissions under the contest's rules.

:func:`require_open_contest` checks a contest's dates and may run anywhere.
Every other function here expects to run inside the caller's transaction,
after :func:`lock_account` has locked the requester's account. The rules
raise the REST framework's exceptions, so the API answers with their
payloads.
"""

import uuid
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any, NoReturn

from django.contrib.auth import get_user_model
from rest_framework import exceptions

from rola.accounts.emails import send_on_commit
from rola.accounts.models import User
from rola.contests.models import Contest, Theme
from rola.entries.emails import send_confirmation_email
from rola.entries.models import Author, File, Submission, SubmissionSet
from rola.entries.signals import photographs_replaced


def require_open_contest(contest: Contest) -> None:
    """Answer 403 unless the contest accepts entries.

    :raises PermissionDenied: If the contest does not accept entries now.
    """
    if not contest.accepts_entries():
        raise exceptions.PermissionDenied("This contest is not accepting entries.")


def lock_account(user: User) -> None:
    """Serialize the account's submission writes.

    Concurrent writes would otherwise each count the photographs in a
    theme without the ones that the other is adding.
    """
    get_user_model().objects.select_for_update().get(pk=user.pk)


def find_upload(user: User, upload_key: uuid.UUID) -> SubmissionSet | None:
    """Return the submission set of the user's earlier upload with the key.

    Deleting submissions keeps their set, which a payment may refer to, so
    an empty set means the earlier upload was withdrawn: the key is
    released for a new upload and ``None`` is returned.

    :param user: The account that uploads.
    :param upload_key: The upload's Idempotency-Key.
    :return: The earlier upload's set, or ``None`` if there is none to repeat.
    """
    uploaded = SubmissionSet.objects.filter(user=user, upload_key=upload_key).first()
    if uploaded is not None and not uploaded.submissions.exists():
        SubmissionSet.objects.filter(pk=uploaded.pk).update(upload_key=None)
        return None
    return uploaded


def enter_submissions(
    user: User,
    author: Author,
    items: Sequence[Mapping[str, Any]],
    upload_key: uuid.UUID | None,
) -> SubmissionSet:
    """Create the submissions of one upload and the submission set that holds them.

    The submissions must belong to one contest that accepts entries, may use
    each file once, and may not take a theme past its number of photographs
    per author. The account gets a confirmation email, in its language,
    once the transaction commits.

    :param user: The account that uploads, already locked.
    :param author: The author of all the submissions, one of the account's.
    :param items: The validated submissions, each with its ``theme``,
        ``title``, ``description`` and ``files``.
    :param upload_key: The upload's Idempotency-Key, or ``None`` without one.
    :return: The created set, whose submissions follow the order of ``items``.
    :raises ValidationError: If the submissions break one of these rules.
    :raises PermissionDenied: If the contest does not accept entries.
    """
    contest = items[0]["theme"].contest
    if any(item["theme"].contest_id != contest.pk for item in items):
        raise exceptions.ValidationError(
            "All submissions must belong to the same contest."
        )
    require_open_contest(contest)
    files = [file for item in items for file in item["files"]]
    if len({file.pk for file in files}) != len(files):
        raise exceptions.ValidationError(
            "Each file may only be used once in a submission set."
        )
    new_photos: Counter[Theme] = Counter()
    for item in items:
        new_photos[item["theme"]] += len(item["files"])
    for theme, count in new_photos.items():
        limit_photos(author, theme, count)
    check_photo_limits(contest, lock_files(user, [file.pk for file in files]))

    submissions = []
    for item in items:
        fields = {name: value for name, value in item.items() if name != "files"}
        submission = Submission.objects.create(user=user, author=author, **fields)
        submission.files.add(*item["files"])
        submissions.append(submission)

    submission_set = SubmissionSet.objects.create(
        author=author, user=user, contest=contest, upload_key=upload_key
    )
    submission_set.submissions.add(*submissions)

    if user.email:
        send_on_commit(
            send_confirmation_email,
            user,
            contest,
            author,
            language=user.email_language(),
        )
    return submission_set


def edit_entries(
    user: User,
    submission_set: SubmissionSet,
    author_fields: Mapping[str, Any],
    items: Sequence[Mapping[str, Any]],
) -> None:
    """Replace the entries of a submission set's author in the set's contest.

    The entries are the account's submissions by the set's author in the
    set's contest, across all of the author's sets there, as an author may
    upload more than once. ``items`` is the whole entry after the edit:

    * a submission with an ``id`` is one of the entries, keeps its theme and
      creation date, and takes the title and description;
    * a submission without an ``id`` is created in a theme of the contest
      and added to ``submission_set``;
    * an entry that ``items`` leaves out is deleted with its photographs,
      ratings and reward.

    A photograph is either attached to one of the entries, and may move to
    another, or one of the account's unattached uploads, and each is used
    once. An entry's photograph that ``items`` leaves out is deleted. A kept
    submission whose photographs change loses its ratings and reward: the
    judging app keeps them and deletes them on
    :data:`~rola.entries.signals.photographs_replaced`. Each theme takes at
    most its number of photographs per author, counted in ``items``.

    The author's details change in place while the author has no submission
    or set in another contest. Otherwise the contest's sets and submissions
    of the author move to a new author with the details, so the other
    contests keep the old ones.

    The contest must accept entries. No email is sent, and payments stay as
    they are, also for submissions added to a paid set.

    :param user: The account that owns the set, already locked.
    :param submission_set: The set whose author's entries to replace.
    :param author_fields: The author's validated details, without the account.
    :param items: The validated submissions, each with an optional ``id``,
        its ``theme``, ``title``, ``description`` and ``files``, the ids of
        its photographs.
    :raises ValidationError: If the submissions break one of these rules.
    :raises PermissionDenied: If the contest does not accept entries.
    """
    contest = submission_set.contest
    require_open_contest(contest)
    entered = {
        submission.pk: submission
        # The themes as a subquery rather than a join: PostgreSQL would lock
        # the joined theme rows too, and block other entrants' uploads.
        for submission in Submission.objects.select_for_update()
        .filter(
            user=user,
            author=submission_set.author_id,
            theme__in=Theme.objects.filter(contest=contest),
        )
        .order_by("pk")
    }
    kept_ids = [item["id"] for item in items if "id" in item]
    if len(set(kept_ids)) != len(kept_ids):
        raise exceptions.ValidationError(
            {"submissions": ["Each submission may only be listed once."]}
        )
    if any(pk not in entered for pk in kept_ids):
        raise exceptions.ValidationError(
            {
                "submissions": [
                    "A submission must be one of the author's entries in this contest."
                ]
            }
        )
    for item in items:
        if "id" in item:
            if item["theme"].pk != entered[item["id"]].theme_id:
                raise exceptions.ValidationError(
                    {"submissions": ["An entered submission keeps its theme."]}
                )
        elif item["theme"].contest_id != contest.pk:
            raise exceptions.ValidationError(
                "All submissions must belong to the contest of the submission set."
            )
    file_ids = [pk for item in items for pk in item["files"]]
    if len(set(file_ids)) != len(file_ids):
        raise exceptions.ValidationError("Each file may only be used once.")
    photos: Counter[Theme] = Counter()
    for item in items:
        photos[item["theme"]] += len(item["files"])
    for theme, count in photos.items():
        if count > theme.max_photos:
            _refuse_too_many_photos(theme)
    locked = lock_files(user, file_ids, holders=entered.keys())
    # The entry's own photographs met the limits when they were entered.
    check_photo_limits(contest, [file for file in locked if file.submission_id is None])
    held = list(
        File.objects.select_for_update()
        .filter(submission__in=entered.keys())
        .order_by("pk")
    )
    previous = {
        pk: {file.pk for file in held if file.submission_id == pk} for pk in entered
    }

    author = _edit_author(user, submission_set, author_fields)
    replaced = []
    created = []
    for item in items:
        if "id" in item:
            submission = entered[item["id"]]
            submission.title = item.get("title")
            submission.description = item.get("description")
            submission.save(update_fields=["title", "description", "modified"])
            if set(item["files"]) != previous[submission.pk]:
                replaced.append(submission.pk)
        else:
            submission = Submission.objects.create(
                user=user,
                author=author,
                theme=item["theme"],
                title=item.get("title"),
                description=item.get("description"),
            )
            created.append(submission)
        File.objects.filter(pk__in=item["files"]).update(submission=submission)
    submission_set.submissions.add(*created)

    File.objects.filter(
        pk__in=set().union(*previous.values()).difference(file_ids)
    ).delete()
    Submission.objects.filter(pk__in=entered.keys() - set(kept_ids)).delete()
    if replaced:
        photographs_replaced.send(sender=Submission, submission_ids=replaced)


def _edit_author(
    user: User, submission_set: SubmissionSet, fields: Mapping[str, Any]
) -> Author:
    """Give the set's author the details in the set's contest.

    :param user: The account that owns the set.
    :param submission_set: The set whose author to edit.
    :param fields: The author's validated details, without the account.
    :return: The author of the contest's entries after the edit, the set's
        own author or a new one.
    """
    author = submission_set.author
    contest_id = submission_set.contest_id
    elsewhere = (
        Submission.objects.filter(author=author)
        .exclude(theme__contest=contest_id)
        .exists()
        or SubmissionSet.objects.filter(author=author)
        .exclude(contest=contest_id)
        .exists()
    )
    if not elsewhere:
        for name, value in fields.items():
            setattr(author, name, value)
        author.save()
        return author

    # The copy starts from the author's details, the email too, which the
    # API does not write, and takes the given ones, as an edit in place does.
    details = {
        field.name: getattr(author, field.name)
        for field in Author._meta.concrete_fields
        if field.name not in ("id", "user", "created", "modified")
    }
    copy = Author.objects.create(user=user, **{**details, **fields})
    SubmissionSet.objects.filter(user=user, author=author, contest=contest_id).update(
        author=copy
    )
    Submission.objects.filter(
        user=user, author=author, theme__contest=contest_id
    ).update(author=copy)
    submission_set.author = copy
    return copy


def limit_photos(author: Author, theme: Theme, count: int) -> None:
    """Refuse more than the theme's number of photographs per author.

    The limit counts photographs, not submissions: a series is one
    submission with up to that many photographs.

    :param author: The author of the photographs.
    :param theme: The theme that the photographs are entered in.
    :param count: The number of photographs to enter.
    :raises ValidationError: If the theme would hold too many photographs.
    """
    entered = File.objects.filter(submission__author=author, submission__theme=theme)
    if entered.count() + count > theme.max_photos:
        _refuse_too_many_photos(theme)


def _refuse_too_many_photos(theme: Theme) -> NoReturn:
    """Answer that the author's photographs exceed the theme's limit.

    :param theme: The theme with too many photographs.
    :raises ValidationError: Always.
    """
    raise exceptions.ValidationError(
        {
            "files": [
                f'Too many photographs for the theme "{theme.title}", '
                f"which accepts {theme.max_photos} per author."
            ]
        }
    )


def check_photo_limits(contest: Contest, files: Iterable[File]) -> None:
    """Refuse photographs that break the contest's photograph limits.

    The limits are :meth:`~rola.contests.models.Contest.photo_limits`: the
    file size, the long edge and the short edge. Rotation by the EXIF
    orientation swaps the width and the height but not the edges, so the
    stored dimensions serve. Every photograph's every broken limit is
    reported. A photograph without recorded measures, which an older app
    version uploaded, is measured from storage first.

    :param contest: The contest that the photographs are entered in.
    :param files: The photographs to enter.
    :raises ValidationError: If a photograph breaks a limit, with a message
        for each broken limit under ``files``.
    """
    limits = contest.photo_limits()
    problems = []
    for file in files:
        if file.size is None or file.width is None or file.height is None:
            file.record_measures()
        size, width, height = file.size, file.width, file.height
        assert size is not None and width is not None and height is not None
        long_edge = max(width, height)
        short_edge = min(width, height)
        name = f"Photograph {file.pk}"
        if size > limits.max_file_size:
            problems.append(
                f"{name} is {_megabytes(size)} ({size:,} bytes); this "
                f"contest accepts at most {_megabytes(limits.max_file_size)} "
                f"({limits.max_file_size:,} bytes)."
            )
        if limits.min_long_edge is not None and long_edge < limits.min_long_edge:
            problems.append(
                f"{name} has a long edge of {long_edge:,} px; this contest needs "
                f"at least {limits.min_long_edge:,} px."
            )
        if long_edge > limits.max_long_edge:
            problems.append(
                f"{name} has a long edge of {long_edge:,} px; this contest accepts "
                f"at most {limits.max_long_edge:,} px."
            )
        if limits.min_short_edge is not None and short_edge < limits.min_short_edge:
            problems.append(
                f"{name} has a short edge of {short_edge:,} px; this contest needs "
                f"at least {limits.min_short_edge:,} px."
            )
    if problems:
        raise exceptions.ValidationError({"files": problems})


def _megabytes(size: int) -> str:
    """Return a size in bytes as megabytes of 1,048,576 bytes, to one decimal."""
    return f"{size / 1024**2:.1f} MB"


def lock_files(
    user: User, file_ids: Iterable[int], holders: Collection[int] = ()
) -> list[File]:
    """Recheck attachment state under a lock to prevent concurrent file reuse.

    A file may be the account's own upload that no submission holds yet, or
    one already attached to a submission among ``holders``.

    :param user: The account that must own the unattached files.
    :param file_ids: The ids of the files to attach.
    :param holders: The ids of the submissions whose files may be attached
        again, as an edit moves them between its submissions.
    :return: The locked files, ordered by id.
    :raises ValidationError: If a file is gone, someone else's, or attached
        to a submission outside ``holders``.
    """
    file_ids = set(file_ids)
    locked = list(
        File.objects.select_for_update().filter(pk__in=file_ids).order_by("pk")
    )
    if len(locked) != len(file_ids) or not all(
        file.submission_id in holders
        if file.submission_id is not None
        else file.user_id == user.pk
        for file in locked
    ):
        raise exceptions.ValidationError(
            {"files": ["An upload is no longer available."]}
        )
    return locked
