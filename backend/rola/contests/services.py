"""Create and change contests and their themes under the rules of their stages.

A contest moves through four stages: upcoming until its start date, open
for entries until they close, in judging until the results are published,
and published after that. An organizer may change a value only while
changing it cannot move the contest back to an earlier stage or change the
rules for entries already made. Superusers follow the same rules in the API;
the Django admin does not apply them.

A contest's themes are written with the contest, as its whole list of
themes. A refused value or theme raises the REST framework's
``ValidationError``, keyed by field and, for themes, by position in the
list, so the API answers 400 with its payload.
"""

import logging
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from django.db import models, transaction
from django.utils import timezone
from rest_framework import exceptions

from rola.accounts.models import Site, User
from rola.contests.models import Contest, Organizer, Theme, photo_limit_errors

logger = logging.getLogger(__name__)

#: Fields that may change in every stage.
TEXT_FIELDS = frozenset({"title", "description", "notice_html", "confirmation_html"})

#: The dates, in the order that a contest reaches them.
DATE_FIELDS = ("start_date", "end_date", "publish_date")

#: The limits of the contest's photographs.
PHOTO_LIMIT_FIELDS = (
    "max_file_size",
    "min_long_edge",
    "max_long_edge",
    "min_short_edge",
)

#: What the upload form asks of entrants, fixed once the contest starts.
ENTRANT_FIELDS = frozenset(
    {
        "date_of_birth_required",
        "club_visible",
        "club_required",
        "school_visible",
        "school_required",
        *PHOTO_LIMIT_FIELDS,
    }
)

#: Every contest field that the services write.
WRITABLE_FIELDS = TEXT_FIELDS | frozenset(DATE_FIELDS) | ENTRANT_FIELDS

#: Every theme field that the services write.
THEME_FIELDS = frozenset({"title", "is_series", "max_photos"})

#: The fields of an item of a contest's list of themes: an id names a stored
#: theme.
THEME_ITEM_FIELDS = THEME_FIELDS | {"id"}

NO_THEMES = "A contest needs at least one theme."

NEW_THEME_ID = "A theme of a new contest cannot have an id."

Errors = dict[str, list[str]]


def create_contest(
    user: User,
    site: Site | None,
    values: Mapping[str, Any],
    themes: Sequence[Mapping[str, Any]],
) -> Contest:
    """Create a contest that still takes entries, together with its themes.

    The start date may be in the past, so that entries can open at once, for
    example at midnight of the current day. The end date must be in the
    future and after the start date, and the publish date no earlier than
    the end date. A required club or school must also be visible. The
    photograph limits stay within the upload's hard limits and in order, as
    :func:`~rola.contests.models.photo_limit_errors` checks. The contest
    needs at least one theme, and its themes name no id, since none is
    stored yet. The account becomes the contest's creator, and also its
    organizer unless it is a superuser, who manages every contest anyway.
    The themes belong to the contest's creator.

    :param user: The organizer or superuser who creates the contest.
    :param site: The site of the contest, ``None`` for the main site. It is
        not one of ``values``, which a contest change can name too: a
        contest stays in its site.
    :param values: The contest's fields, all three dates included.
    :param themes: The fields of each theme, in the order to store them.
    :return: The created contest.
    :raises ValidationError: If the values or the themes break one of these
        rules; nothing is stored then.
    """
    _require_writable(values, WRITABLE_FIELDS)
    for theme in themes:
        _require_writable(theme, THEME_ITEM_FIELDS)
    now = timezone.now()
    errors: Errors = {}
    if values["end_date"] <= now:
        _add(errors, "end_date", "The end date must be in the future.")
    if not errors:
        _check_order(values, set(DATE_FIELDS), errors)
    _check_visibility(values, errors)
    _check_photo_limits(values, errors)
    item_errors = {
        index: {"id": [NEW_THEME_ID]}
        for index, theme in enumerate(themes)
        if "id" in theme
    }
    theme_errors = _theme_errors(item_errors, [] if themes else [NO_THEMES])
    if errors or theme_errors:
        raise exceptions.ValidationError({**errors, **theme_errors})

    with transaction.atomic():
        contest = Contest.objects.create(user=user, site=site, **values)
        if user.is_organizer and not user.is_superuser:
            Organizer.objects.create(contest=contest, organizer=user)
        added = Theme.objects.bulk_create(
            Theme(contest=contest, user=contest.user, **theme) for theme in themes
        )
    logger.info(
        "Account %s created contest %s with %s, and themes %s.",
        user.pk,
        contest.pk,
        ", ".join(sorted(values)),
        _ids(added),
    )
    return contest


def update_contest(
    user: User,
    contest: Contest,
    values: Mapping[str, Any],
    themes: Sequence[Mapping[str, Any]] | None = None,
) -> Contest:
    """Change the contest's fields and themes that its stage leaves open.

    The contest is locked and read again first, together with its themes, so
    that the rules see what concurrent changes of its other organizers
    stored. A field counts as changed only when its value differs from the
    stored one, so a client may send back a value that can no longer change.

    * The title, the description and the two texts change in every stage.
    * A date may change only until the stored date is reached: the start
      date until the contest starts, the end date until entries close, the
      publish date until the results are published. The end and publish
      dates change only to a moment in the future; the start date may move
      into the past, which opens entries at once. A changed date must keep its order with the dates next to
      it: the start date before the end date, and the end date no later
      than the publish date.
    * The entrant details and the photograph limits change only until the
      contest starts. A required club or school must also be visible, and
      a changed photograph limit must keep all four within the upload's
      hard limits and in order.

    ``themes``, when given, is the contest's whole list of themes: an item
    with an id changes the stored theme of that id, an item without one adds
    a theme, and a stored theme that the list leaves out is deleted. The
    list keeps at least one theme and names each stored theme at most once.

    * A theme's title changes in every stage.
    * Whether a theme is a series changes only until the contest starts.
    * A theme's number of photographs changes freely until the contest
      starts, may only rise while entries are open, and stays fixed once
      they close, so that no entry made exceeds it.
    * Themes are added until entries close, and deleted until the contest
      starts. A theme that has submissions anyway, such as one entered in
      the Django admin, is not deleted.

    Every error is collected first, and nothing is stored if there is one.
    An item's errors are keyed by its position in ``themes``, as the REST
    framework reports a nested list. The errors of the list as a whole, such
    as a deletion after the contest starts, are reported only when no item
    has one.

    :param user: The account that changes the contest, which manages it.
    :param contest: The contest to change.
    :param values: The fields to change and their new values.
    :param themes: The contest's themes, or ``None`` to leave them as they
        are.
    :return: The contest as stored after the change.
    :raises ValidationError: If a change breaks one of these rules.
    """
    _require_writable(values, WRITABLE_FIELDS)
    for theme in themes or ():
        _require_writable(theme, THEME_ITEM_FIELDS)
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
            # Only a change checks them, so that a contest keeps its other
            # values editable after a hard limit is lowered below its own.
            if changed.keys() & set(PHOTO_LIMIT_FIELDS):
                _check_photo_limits(merged, errors)
        theme_errors: dict[str, Any] = {}
        if themes is None:
            plan = _ThemePlan()
        else:
            plan, theme_errors = _plan_themes(contest, themes, now)
        if errors or theme_errors:
            raise exceptions.ValidationError({**errors, **theme_errors})
        if not changed and plan.is_empty():
            return contest

        if changed:
            for name, value in changed.items():
                setattr(contest, name, value)
            contest.save(update_fields=[*changed, "modified"])
        _write_themes(plan)
    logger.info(
        "Account %s changed contest %s: fields %s; themes added %s, changed %s, "
        "deleted %s.",
        user.pk,
        contest.pk,
        ", ".join(sorted(changed)) or "none",
        _ids(plan.added),
        _ids(theme for theme, _ in plan.changed),
        ", ".join(str(theme_id) for theme_id in plan.deleted_ids) or "none",
    )
    return contest


@dataclass
class _ThemePlan:
    """The theme writes that a contest's new list of themes makes."""

    #: The themes to add, not stored yet.
    added: list[Theme] = field(default_factory=list)
    #: The stored themes to change, each with its changed fields.
    changed: list[tuple[Theme, dict[str, Any]]] = field(default_factory=list)
    #: The stored themes to delete.
    deleted: list[Theme] = field(default_factory=list)
    #: The ids of the deleted themes, which deleting them clears.
    deleted_ids: list[int] = field(default_factory=list)

    def is_empty(self) -> bool:
        """Check whether the plan writes nothing."""
        return not (self.added or self.changed or self.deleted)


def _plan_themes(
    contest: Contest, themes: Sequence[Mapping[str, Any]], now: datetime
) -> tuple[_ThemePlan, dict[str, Any]]:
    """Return the theme writes of the new list, and the errors of the list.

    :param contest: The locked contest with its stored values.
    :param themes: The contest's whole new list of themes.
    :param now: The moment of the change.
    :return: The writes, and the errors keyed ``themes`` if there are any.
    """
    stored = {theme.pk: theme for theme in contest.themes.order_by("pk")}
    plan = _ThemePlan()
    item_errors: dict[int, Errors] = {}
    named: set[int] = set()
    for index, values in enumerate(themes):
        fields = {name: value for name, value in values.items() if name != "id"}
        theme_id = values.get("id")
        errors: Errors = {}
        if theme_id is None:
            plan.added.append(Theme(contest=contest, user=contest.user, **fields))
        elif theme_id in named:
            _add(errors, "id", "This id appears more than once in the list.")
        elif theme_id not in stored:
            _add(errors, "id", "The contest has no theme with this id.")
        else:
            theme = stored[theme_id]
            changed = {
                name: value
                for name, value in fields.items()
                if getattr(theme, name) != value
            }
            errors = _theme_stage_errors(contest, theme, changed, now)
            if changed:
                plan.changed.append((theme, changed))
        if theme_id is not None:
            named.add(theme_id)
        if errors:
            item_errors[index] = errors
    plan.deleted = [theme for pk, theme in stored.items() if pk not in named]
    plan.deleted_ids = [theme.pk for theme in plan.deleted]

    list_errors = []
    if not themes:
        list_errors.append(NO_THEMES)
    if plan.added and contest.has_closed(now):
        list_errors.append("Entries have closed, so the contest can get no new themes.")
    if plan.deleted and contest.has_started(now):
        list_errors.append(
            "The contest has started, so its themes can no longer be deleted."
        )
    return plan, _theme_errors(item_errors, list_errors)


def _write_themes(plan: _ThemePlan) -> None:
    """Store the theme writes of the plan.

    :param plan: The writes, which the stage allows.
    :raises ValidationError: If a theme to delete has submissions.
    """
    for theme in plan.deleted:
        try:
            theme.delete()
        except models.ProtectedError as error:
            raise exceptions.ValidationError(
                {
                    "themes": [
                        f'The theme "{theme.title}" has submissions, so it '
                        "cannot be deleted."
                    ]
                }
            ) from error
    for theme, changed in plan.changed:
        for name, value in changed.items():
            setattr(theme, name, value)
        theme.save(update_fields=[*changed, "modified"])
    # bulk_create sets the primary keys of the added themes, which the log
    # names.
    Theme.objects.bulk_create(plan.added)


def _theme_errors(
    item_errors: Mapping[int, Errors], list_errors: list[str]
) -> dict[str, Any]:
    """Return the errors of a list of themes in the REST framework's shape.

    The errors of the items come first: the list's own errors, which are
    about which themes it holds, count only once each item is valid.

    :param item_errors: Each erring item's errors, by its position.
    :param list_errors: The messages about the list as a whole.
    :return: The errors keyed ``themes``, or no key if there are none.
    """
    if item_errors:
        return {"themes": dict(item_errors)}
    if list_errors:
        return {"themes": list_errors}
    return {}


def _ids(themes: Iterable[Theme]) -> str:
    """Return the ids of the themes for a log line, or ``none``."""
    return ", ".join(str(theme.pk) for theme in themes) or "none"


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


def _check_photo_limits(values: Mapping[str, Any], errors: Errors) -> None:
    """Add an error for each photograph limit beyond a hard limit or out of order.

    :param values: The photograph limits, among other fields; a missing or
        ``None`` limit is unset.
    :param errors: The errors to add to.
    """
    found = photo_limit_errors(
        **{name: values.get(name) for name in PHOTO_LIMIT_FIELDS}
    )
    for name, messages in found.items():
        for message in messages:
            _add(errors, name, message)


def _add(errors: Errors, name: str, message: str) -> None:
    """Add an error message for the field."""
    errors.setdefault(name, []).append(message)
