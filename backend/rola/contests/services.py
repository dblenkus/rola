"""Create and change contests and their themes under the rules of their stages.

A contest moves through four stages: upcoming until its start date, open
for entries until they close, in judging until the results are published,
and published after that. An organizer may change a value only while
changing it cannot move the contest back to an earlier stage or change the
rules for entries already made. Superusers follow the same rules in the API;
the Django admin does not apply them.

A refused value raises the REST framework's ``ValidationError``, keyed by
field, so the API answers 400 with its payload. A refused operation, such
as adding a theme after entries close, raises its ``PermissionDenied``, so
the API answers 403.
"""

import logging
from collections.abc import Collection, Mapping
from datetime import datetime
from typing import Any

from django.db import models, transaction
from django.utils import timezone
from rest_framework import exceptions

from rola.accounts.models import User
from rola.contests.models import Contest, Organizer, Theme

logger = logging.getLogger(__name__)

#: Fields that may change in every stage.
TEXT_FIELDS = frozenset({"title", "description", "notice_html", "confirmation_html"})

#: The dates, in the order that a contest reaches them.
DATE_FIELDS = ("start_date", "end_date", "publish_date")

#: What the upload form asks of entrants, fixed once the contest starts.
ENTRANT_FIELDS = frozenset(
    {
        "date_of_birth_required",
        "club_visible",
        "club_required",
        "school_visible",
        "school_required",
    }
)

#: Every contest field that the services write.
WRITABLE_FIELDS = TEXT_FIELDS | frozenset(DATE_FIELDS) | ENTRANT_FIELDS

#: Every theme field that the services write.
THEME_FIELDS = frozenset({"title", "is_series", "max_photos"})

Errors = dict[str, list[str]]


def create_contest(user: User, values: Mapping[str, Any]) -> Contest:
    """Create a contest that still takes entries.

    The start date may be in the past, so that entries can open at once, for
    example at midnight of the current day. The end date must be in the
    future and after the start date, and the publish date no earlier than
    the end date. A required club or school
    must also be visible. The account becomes the contest's creator, and
    also its organizer unless it is a superuser, who manages every contest
    anyway.

    :param user: The organizer or superuser who creates the contest.
    :param values: The contest's fields, all three dates included.
    :return: The created contest.
    :raises ValidationError: If the values break one of these rules.
    """
    _require_writable(values, WRITABLE_FIELDS)
    now = timezone.now()
    errors: Errors = {}
    if values["end_date"] <= now:
        _add(errors, "end_date", "The end date must be in the future.")
    if not errors:
        _check_order(values, set(DATE_FIELDS), errors)
    _check_visibility(values, errors)
    if errors:
        raise exceptions.ValidationError(errors)

    with transaction.atomic():
        contest = Contest.objects.create(user=user, **values)
        if user.is_organizer and not user.is_superuser:
            Organizer.objects.create(contest=contest, organizer=user)
    logger.info(
        "Account %s created contest %s with %s.",
        user.pk,
        contest.pk,
        ", ".join(sorted(values)),
    )
    return contest


def update_contest(user: User, contest: Contest, values: Mapping[str, Any]) -> Contest:
    """Change the contest's fields that the stage it is in leaves open.

    The contest is locked and read again first, so that the rules see what
    concurrent changes of its other organizers stored. A field counts as
    changed only when its value differs from the stored one, so a client
    may send back a value that can no longer change.

    * The title, the description and the two texts change in every stage.
    * A date may change only until the stored date is reached: the start
      date until the contest starts, the end date until entries close, the
      publish date until the results are published. The end and publish
      dates change only to a moment in the future; the start date may move
      into the past, which opens entries at once. A changed date must keep its order with the dates next to
      it: the start date before the end date, and the end date no later
      than the publish date.
    * The entrant details change only until the contest starts, and a
      required club or school must also be visible.

    :param user: The account that changes the contest, which manages it.
    :param contest: The contest to change.
    :param values: The fields to change and their new values.
    :return: The contest as stored after the change.
    :raises ValidationError: If a change breaks one of these rules.
    """
    _require_writable(values, WRITABLE_FIELDS)
    with transaction.atomic():
        contest = Contest.objects.select_for_update().get(pk=contest.pk)
        now = timezone.now()
        changed = {
            name: value
            for name, value in values.items()
            if getattr(contest, name) != value
        }
        errors = _stage_errors(contest, changed, now)
        merged = {
            name: changed.get(name, getattr(contest, name)) for name in WRITABLE_FIELDS
        }
        # The rules between fields apply once each field passes its own.
        if not errors:
            _check_order(merged, changed.keys(), errors)
        if not errors:
            _check_visibility(merged, errors)
        if errors:
            raise exceptions.ValidationError(errors)
        if not changed:
            return contest

        for name, value in changed.items():
            setattr(contest, name, value)
        contest.save(update_fields=[*changed, "modified"])
    logger.info(
        "Account %s changed %s of contest %s.",
        user.pk,
        ", ".join(sorted(changed)),
        contest.pk,
    )
    return contest


def create_theme(user: User, contest: Contest, values: Mapping[str, Any]) -> Theme:
    """Add a theme to the contest until its entries close.

    The theme belongs to the contest's creator, like the contest, so that
    deleting the account of a co-organizer who added it keeps it.

    :param user: The account that adds the theme, which manages the contest.
    :param contest: The contest to add the theme to.
    :param values: The theme's fields.
    :return: The created theme.
    :raises PermissionDenied: If the contest's entries have closed.
    """
    _require_writable(values, THEME_FIELDS)
    with transaction.atomic():
        contest = Contest.objects.select_for_update().get(pk=contest.pk)
        if contest.has_closed(timezone.now()):
            raise exceptions.PermissionDenied(
                "Entries have closed, so the contest can get no new themes."
            )
        theme = Theme.objects.create(contest=contest, user=contest.user, **values)
    logger.info(
        "Account %s added theme %s with %s to contest %s.",
        user.pk,
        theme.pk,
        ", ".join(sorted(values)),
        contest.pk,
    )
    return theme


def update_theme(user: User, theme: Theme, values: Mapping[str, Any]) -> Theme:
    """Change the theme's fields that the stage of its contest leaves open.

    The contest is locked and the theme read again first, as in
    :func:`update_contest`, and a field counts as changed only when its
    value differs from the stored one.

    * The title changes in every stage.
    * Whether the theme is a series changes only until the contest starts.
    * The number of photographs changes freely until the contest starts,
      may only rise while entries are open, and stays fixed once they close,
      so that no entry made exceeds it.

    :param user: The account that changes the theme, which manages its
        contest.
    :param theme: The theme to change.
    :param values: The fields to change and their new values.
    :return: The theme as stored after the change.
    :raises ValidationError: If a change breaks one of these rules.
    :raises NotFound: If the theme was deleted in the meantime.
    """
    _require_writable(values, THEME_FIELDS)
    with transaction.atomic():
        contest = Contest.objects.select_for_update().get(pk=theme.contest_id)
        stored = Theme.objects.filter(pk=theme.pk).first()
        if stored is None:
            raise exceptions.NotFound()
        now = timezone.now()
        changed = {
            name: value
            for name, value in values.items()
            if getattr(stored, name) != value
        }
        errors = _theme_stage_errors(contest, stored, changed, now)
        if errors:
            raise exceptions.ValidationError(errors)
        if not changed:
            return stored

        for name, value in changed.items():
            setattr(stored, name, value)
        stored.save(update_fields=[*changed, "modified"])
    logger.info(
        "Account %s changed %s of theme %s of contest %s.",
        user.pk,
        ", ".join(sorted(changed)),
        stored.pk,
        contest.pk,
    )
    return stored


def delete_theme(user: User, theme: Theme) -> None:
    """Delete the theme while its contest has not started.

    No entry can be made before the contest starts. A theme that has a
    submission anyway, such as one entered in the Django admin, is kept.

    :param user: The account that deletes the theme, which manages its
        contest.
    :param theme: The theme to delete.
    :raises PermissionDenied: If the contest has started, or the theme has
        submissions.
    """
    # Deleting the theme clears its primary key, which the log names.
    theme_id = theme.pk
    with transaction.atomic():
        contest = Contest.objects.select_for_update().get(pk=theme.contest_id)
        if contest.has_started(timezone.now()):
            raise exceptions.PermissionDenied(
                "The contest has started, so its themes can no longer be deleted."
            )
        try:
            theme.delete()
        except models.ProtectedError as error:
            raise exceptions.PermissionDenied(
                "The theme has submissions, so it cannot be deleted."
            ) from error
    logger.info(
        "Account %s deleted theme %s of contest %s.", user.pk, theme_id, contest.pk
    )


def _require_writable(values: Mapping[str, Any], writable: frozenset[str]) -> None:
    """Refuse a field that the services do not write.

    :param values: The fields to write.
    :param writable: The names of the fields that the services write.
    :raises ValueError: If ``values`` names another field, which is an
        error of the caller rather than of the request.
    """
    unknown = values.keys() - writable
    if unknown:
        raise ValueError(f"Not a field to write: {', '.join(sorted(unknown))}.")


def _stage_errors(
    contest: Contest, changed: Mapping[str, Any], now: datetime
) -> Errors:
    """Return the errors of the changed fields that the stage keeps fixed.

    :param contest: The contest with its stored values.
    :param changed: The fields whose values change.
    :param now: The moment of the change.
    """
    errors: Errors = {}
    frozen = {
        "start_date": (
            contest.has_started(now),
            "The contest has started, so its start date can no longer change.",
        ),
        "end_date": (
            contest.has_closed(now),
            "Entries have closed, so the end date can no longer change.",
        ),
        "publish_date": (
            contest.publish_date <= now,
            "The results are published, so the publish date can no longer change.",
        ),
    }
    for name in DATE_FIELDS:
        if name not in changed:
            continue
        is_frozen, message = frozen[name]
        if is_frozen:
            _add(errors, name, message)
        elif name != "start_date" and changed[name] <= now:
            _add(errors, name, "The date must be in the future.")
    if contest.has_started(now):
        for name in sorted(ENTRANT_FIELDS & changed.keys()):
            _add(
                errors,
                name,
                "The contest has started, so what it asks of entrants can no "
                "longer change.",
            )
    return errors


def _theme_stage_errors(
    contest: Contest, theme: Theme, changed: Mapping[str, Any], now: datetime
) -> Errors:
    """Return the errors of the changed theme fields that the stage keeps fixed.

    :param contest: The theme's contest with its stored values.
    :param theme: The theme with its stored values.
    :param changed: The fields whose values change.
    :param now: The moment of the change.
    """
    errors: Errors = {}
    if not contest.has_started(now):
        return errors
    if "is_series" in changed:
        _add(
            errors,
            "is_series",
            "The contest has started, so whether the theme is a series can no "
            "longer change.",
        )
    if "max_photos" in changed:
        if contest.has_closed(now):
            _add(
                errors,
                "max_photos",
                "Entries have closed, so the number of photographs can no longer "
                "change.",
            )
        elif changed["max_photos"] < theme.max_photos:
            _add(
                errors,
                "max_photos",
                "Entries are open, so the number of photographs can only rise.",
            )
    return errors


def _check_order(
    values: Mapping[str, Any], changed: Collection[str], errors: Errors
) -> None:
    """Add an error for each pair of dates out of order that a change touches.

    The pairs are the start and end dates, and the end and publish dates. A
    pair counts only when one of its dates changes, so that an older contest
    whose results came before its end date keeps its other values editable.
    Each error goes to the date of the pair that changes, or to the later one
    if both change.

    :param values: The three dates, among other fields.
    :param changed: The names of the fields that change.
    :param errors: The errors to add to.
    """
    start, end, publish = (values[name] for name in DATE_FIELDS)
    if not start < end:
        if "end_date" in changed:
            _add(errors, "end_date", "The end date must be after the start date.")
        elif "start_date" in changed:
            _add(errors, "start_date", "The start date must be before the end date.")
    if not end <= publish:
        if "publish_date" in changed:
            _add(
                errors,
                "publish_date",
                "The results cannot be published before the end date.",
            )
        elif "end_date" in changed:
            _add(
                errors,
                "end_date",
                "The end date cannot be after the results are published.",
            )


def _check_visibility(values: Mapping[str, Any], errors: Errors) -> None:
    """Add an error for a required club or school that the form would hide.

    The upload form requires a required field even where it hides it, so a
    hidden required field would refuse every entry.

    :param values: The entrant details, among other fields.
    :param errors: The errors to add to.
    """
    if values.get("club_required") and not values.get("club_visible"):
        _add(errors, "club_required", "A required club must also be visible.")
    if values.get("school_required") and not values.get("school_visible"):
        _add(errors, "school_required", "A required school must also be visible.")


def _add(errors: Errors, name: str, message: str) -> None:
    """Add an error message for the field."""
    errors.setdefault(name, []).append(message)
