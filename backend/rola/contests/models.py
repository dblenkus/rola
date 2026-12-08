"""Store contests, their themes and participating institutions."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.conf import settings
from django.contrib import admin
from django.contrib.auth.models import AnonymousUser
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Count, Exists, F, Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from rola.accounts.models import Site, User
from rola.common.models import BaseModel


class ContestQuerySet(models.QuerySet):
    """Select contests by the dates that open and close each of their stages.

    The comparisons differ on purpose at the boundary instants, so each
    caller picks the rule by name rather than writing the dates again.
    """

    def active(self):
        """Return contests between their start and end dates, both included."""
        now = timezone.now()
        return self.filter(start_date__lte=now, end_date__gte=now)

    def inactive(self):
        """Return contests that have not started yet or have ended."""
        now = timezone.now()
        return self.exclude(start_date__lte=now, end_date__gte=now)

    def in_judging(self):
        """Return contests whose judging lists are open.

        The lists stay open up to and including the publish instant, unlike
        :meth:`results_unpublished`, which ends just before it.
        """
        return self.filter(publish_date__gte=timezone.now())

    def results_unpublished(self) -> ContestQuerySet:
        """Return contests whose results are not published yet."""
        return self.filter(publish_date__gt=timezone.now())

    def results_published(self):
        """Return contests whose results are published."""
        return self.filter(publish_date__lte=timezone.now())

    def on_host(self, host_name: str) -> ContestQuerySet:
        """Return the contests of the site that a host name belongs to.

        A host name that has a :class:`~rola.accounts.models.Site` sees that
        site's contests. Any other host name, such as the main one, sees
        the contests without a site, the main site's. The site is looked up
        in a subquery, so the filter adds no query of its own.

        :param host_name: The request's host name, as
            :func:`rola.accounts.api.site.request_host` returns it.
        """
        named = Site.objects.filter(host_name=host_name)
        return self.filter(Q(site__in=named) | (Q(site=None) & ~Exists(named)))

    def managed_by(self, user: User | AnonymousUser) -> ContestQuerySet:
        """Return the contests that the account may manage.

        A superuser manages every contest. Any other account manages the
        contests it is an organizer of, and only while it is active and
        marked as an organizer, so unmarking an account revokes its contests
        without removing the links.
        """
        if isinstance(user, AnonymousUser) or not user.is_active:
            return self.none()
        if user.is_superuser:
            return self.all()
        if not user.is_organizer:
            return self.none()
        return self.filter(organizers=user)


@dataclass(frozen=True)
class PhotoLimits:
    """The limits that a contest's photographs must meet when they are entered.

    The maximums are always set: an unset maximum of the contest is the
    upload's hard limit from the settings. An unset minimum is ``None``.
    """

    #: The largest file, in bytes.
    max_file_size: int
    #: The shortest long edge, in pixels, or ``None`` for no minimum.
    min_long_edge: int | None
    #: The longest long edge, in pixels.
    max_long_edge: int
    #: The shortest short edge, in pixels, or ``None`` for no minimum.
    min_short_edge: int | None


def photo_limit_errors(
    max_file_size: int | None,
    min_long_edge: int | None,
    max_long_edge: int | None,
    min_short_edge: int | None,
) -> dict[str, list[str]]:
    """Return the errors of a contest's photograph limits, keyed by field.

    A maximum may not exceed the upload's hard limit from the settings,
    ``ENTRIES_MAX_UPLOAD_SIZE`` or ``ENTRIES_MAX_UPLOAD_RESOLUTION``, which
    can change without a migration, so no database constraint holds them. A
    minimum may not exceed the maximum long edge, the hard limit while the
    contest sets none. ``None`` is an unset limit.

    :return: The messages of each field that breaks a rule, empty if none
        does.
    """
    errors: dict[str, list[str]] = {}
    size_ceiling = settings.ENTRIES_MAX_UPLOAD_SIZE
    edge_ceiling = settings.ENTRIES_MAX_UPLOAD_RESOLUTION
    if max_file_size is not None and max_file_size > size_ceiling:
        errors["max_file_size"] = [
            f"The largest file size can be at most {size_ceiling:,} bytes."
        ]
    if max_long_edge is not None and max_long_edge > edge_ceiling:
        errors["max_long_edge"] = [
            f"The maximum long edge can be at most {edge_ceiling:,} px."
        ]
    longest = edge_ceiling if max_long_edge is None else max_long_edge
    if min_long_edge is not None and min_long_edge > longest:
        errors["min_long_edge"] = [
            f"The minimum long edge cannot be above the maximum long edge, "
            f"{longest:,} px."
        ]
    if min_short_edge is not None and min_short_edge > longest:
        errors["min_short_edge"] = [
            f"The minimum short edge cannot be above the maximum long edge, "
            f"{longest:,} px."
        ]
    return errors


class Contest(BaseModel):
    """Model for storing contests.

    Contest object is the main object of single contest. It can contain
    multiple themes and all important dates for contest (start, end and
    results date).

    A contest belongs to one site, and the API knows it only on that site's
    host name, as :meth:`ContestQuerySet.on_host` decides. A contest without
    a site belongs to the main site.
    """

    class Meta:
        """Contest Meta options."""

        ordering = ["id"]
        verbose_name = _("contest")
        verbose_name_plural = _("contests")
        # The upload form requires a required field even where it hides it,
        # so a hidden required field would refuse every entry.
        constraints = [
            models.CheckConstraint(
                condition=models.Q(club_visible=True) | models.Q(club_required=False),
                name="contests_club_required_is_visible",
                violation_error_message=(
                    'A required club must be visible: tick "Club visible" or '
                    'untick "Club required".'
                ),
            ),
            models.CheckConstraint(
                condition=models.Q(school_visible=True)
                | models.Q(school_required=False),
                name="contests_school_required_is_visible",
                violation_error_message=(
                    'A required school must be visible: tick "School visible" '
                    'or untick "School required".'
                ),
            ),
            # The settings' hard limits can change, so Contest.clean() and
            # the contest services check the maximums against them instead.
            models.CheckConstraint(
                condition=models.Q(min_long_edge__isnull=True)
                | models.Q(max_long_edge__isnull=True)
                | models.Q(min_long_edge__lte=F("max_long_edge")),
                name="contests_min_long_edge_within_max",
                violation_error_message=(
                    "The minimum long edge cannot be above the maximum long edge."
                ),
            ),
            models.CheckConstraint(
                condition=models.Q(min_short_edge__isnull=True)
                | models.Q(max_long_edge__isnull=True)
                | models.Q(min_short_edge__lte=F("max_long_edge")),
                name="contests_min_short_edge_within_max",
                violation_error_message=(
                    "The minimum short edge cannot be above the maximum long edge."
                ),
            ),
        ]

    objects = ContestQuerySet.as_manager()

    #: title of the contest
    title = models.CharField(_("Title"), max_length=100)

    #: description of the contest
    description = models.TextField(_("Description"), null=True, blank=True)

    #: date when contest starts
    start_date = models.DateTimeField(_("Start date"))

    #: date when contest ends
    end_date = models.DateTimeField(_("End date"))

    #: date when results will be published
    publish_date = models.DateTimeField(_("Publish date"), blank=True)

    #: indicate if user must be logged-in to participate in contest
    login_required = models.BooleanField(_("Login required"), default=False)

    #: header image of the contest
    header_image = models.ImageField(null=True, blank=True)

    #: notice in HTML form
    notice_html = models.TextField(default="", blank=True)

    #: confirmation in HTML form
    confirmation_html = models.TextField(default="", blank=True)

    #: accounts that manage the contest, besides superusers
    organizers = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        through="Organizer",
        related_name="organized_contests",
        blank=True,
    )

    #: the site whose host name shows the contest, or none for the main site
    site = models.ForeignKey(
        Site,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="contests",
        help_text="The host name that shows the contest. Empty for the main "
        "site, whose host names have no site.",
    )

    date_of_birth_required = models.BooleanField(default=False)

    club_visible = models.BooleanField(default=False)

    club_required = models.BooleanField(default=False)

    school_visible = models.BooleanField(default=False)

    school_required = models.BooleanField(default=False)

    max_file_size = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1)],
        help_text="The largest photograph file, in bytes. Empty for the upload's "
        "hard limit.",
    )

    min_long_edge = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1)],
        help_text="The shortest long edge of a photograph, in pixels. Empty for "
        "no minimum.",
    )

    max_long_edge = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1)],
        help_text="The longest long edge of a photograph, in pixels. Empty for "
        "the upload's hard limit.",
    )

    min_short_edge = models.PositiveIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(1)],
        help_text="The shortest short edge of a photograph, in pixels. Empty for "
        "no minimum.",
    )

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Save Contest instance."""
        if not self.publish_date:
            self.publish_date = self.end_date

        super().save(*args, **kwargs)

    def __str__(self):
        """Return Contest's title."""
        return self.title

    def clean(self) -> None:
        """Keep the photograph limits within the upload's hard limits and in order.

        :raises ValidationError: If a limit breaks a rule of
            :func:`photo_limit_errors`.
        """
        super().clean()
        errors = photo_limit_errors(
            self.max_file_size,
            self.min_long_edge,
            self.max_long_edge,
            self.min_short_edge,
        )
        if errors:
            raise ValidationError(errors)

    def photo_limits(self) -> PhotoLimits:
        """Return the limits that the contest's photographs must meet.

        An unset maximum is the upload's hard limit from the settings.
        """
        max_file_size = self.max_file_size
        if max_file_size is None:
            max_file_size = settings.ENTRIES_MAX_UPLOAD_SIZE
        max_long_edge = self.max_long_edge
        if max_long_edge is None:
            max_long_edge = settings.ENTRIES_MAX_UPLOAD_RESOLUTION
        return PhotoLimits(
            max_file_size=max_file_size,
            min_long_edge=self.min_long_edge,
            max_long_edge=max_long_edge,
            min_short_edge=self.min_short_edge,
        )

    @admin.display(boolean=True, ordering="end_date", description=_("active"))
    def is_active(self):
        """Check if contest is active."""
        return self.start_date <= timezone.now() <= self.end_date

    def accepts_entries(self, now: datetime | None = None) -> bool:
        """Check whether entries may be created, changed or deleted.

        Entries close at the end date, or earlier if the results are
        published first.

        :param now: The moment to check, the current time by default.
        """
        if now is None:
            now = timezone.now()
        return self.start_date <= now <= self.end_date and now < self.publish_date

    def has_started(self, now: datetime | None = None) -> bool:
        """Check whether the contest has reached its start date.

        :param now: The moment to check, the current time by default.
        """
        if now is None:
            now = timezone.now()
        return self.start_date <= now

    def has_closed(self, now: datetime | None = None) -> bool:
        """Check whether entries have closed for good.

        Entries close after the end date, or at the publish date if the
        results are published first, the same instants at which
        :meth:`accepts_entries` stops accepting them.

        :param now: The moment to check, the current time by default.
        """
        if now is None:
            now = timezone.now()
        return now > self.end_date or now >= self.publish_date

    def is_managed_by(self, user: User | AnonymousUser) -> bool:
        """Check whether the account may manage the contest.

        :param user: The account to check, as :meth:`ContestQuerySet.managed_by`
            decides.
        """
        return type(self).objects.managed_by(user).filter(pk=self.pk).exists()

    def results_published(self):
        """Check whether the contest's results are published."""
        return self.publish_date <= timezone.now()

    @admin.display(description=_("number of submissons"))
    def number_of_photos(self):
        """Return number of photos submitted to the current contest."""
        return self.themes.aggregate(count=Count("submission"))["count"]


#: Why an account that judges a contest cannot organize it.
JUDGE_CANNOT_ORGANIZE = "A judge of this contest cannot also organize it."


class Organizer(models.Model):
    """Link a contest to an account that manages it.

    Not a :class:`~rola.common.models.BaseModel`: its ``user`` would delete
    the link together with the account that added it.
    """

    class Meta:
        """Organizer Meta options."""

        verbose_name = _("organizer")
        verbose_name_plural = _("organizers")
        constraints = [
            models.UniqueConstraint(
                fields=["contest", "organizer"],
                name="contests_unique_contest_organizer",
                violation_error_message=(
                    "This account is already an organizer of this contest."
                ),
            ),
        ]

    contest = models.ForeignKey(
        Contest, on_delete=models.CASCADE, related_name="organizer_links"
    )

    organizer = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )

    #: date when the account became an organizer of the contest
    created = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        """Return the organizer's email address."""
        return str(self.organizer)

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Save the link, refusing an account that judges the contest.

        :raises ValidationError: If the account is a judge of the contest.
        """
        self._refuse_a_judge()
        super().save(*args, **kwargs)

    def _refuse_a_judge(self) -> None:
        """Refuse an account that judges the contest.

        An organizer sees who entered each submission, which a judge must
        not know, so one account is never both for the same contest.
        :class:`rola.judging.models.Judge` checks the other way round.

        :raises ValidationError: If the account is a judge of the contest.
        """
        if (
            self.contest_id is not None
            and self.organizer_id is not None
            and self.contest.judges.filter(judge_id=self.organizer_id).exists()
        ):
            raise ValidationError({"organizer": JUDGE_CANNOT_ORGANIZE})

    def clean(self) -> None:
        """Refuse to link a contest to an unmarked account or to one of its judges.

        The mark is checked on a new link and on a link moved to another
        account. A link that keeps its account stays valid after the account
        is unmarked, so that the contest can still be saved; the account
        manages nothing until it is marked again.
        """
        super().clean()
        if self.organizer_id is None:
            return
        self._refuse_a_judge()
        if not self._state.adding:
            stored = (
                Organizer.objects.filter(pk=self.pk)
                .values_list("organizer_id", flat=True)
                .first()
            )
            if stored == self.organizer_id:
                return
        if not User.objects.filter(pk=self.organizer_id, is_organizer=True).exists():
            message = "Only an account marked as an organizer can organize a contest."
            raise ValidationError({"organizer": message})


class Theme(BaseModel):
    """Model for storing themes."""

    class Meta:
        """Theme Meta options."""

        ordering = ["id"]
        verbose_name = _("theme")
        verbose_name_plural = _("themes")

    #: title of the theme
    title = models.CharField(_("Title"), max_length=100)

    #: contest that theme belongs to
    contest = models.ForeignKey(
        Contest, related_name="themes", on_delete=models.CASCADE
    )

    #: indicates whether the theme is a series or not
    is_series = models.BooleanField(default=False)

    #: number of photos that can be submited to theme
    max_photos = models.IntegerField(
        _("Number of photos"),
        validators=[MinValueValidator(1), MaxValueValidator(100)],
    )

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Save Theme instance."""
        if getattr(self, "user", None) is None:
            self.user = self.contest.user

        super().save(*args, **kwargs)

    def __str__(self):
        """Return theme's title."""
        return self.title


class Institution(BaseModel):
    """Store a participating institution."""

    SCHOOL = 1
    KIND_CHOICES = [
        (SCHOOL, "School"),
    ]

    kind = models.SmallIntegerField(choices=KIND_CHOICES)

    name = models.CharField(max_length=100)

    class Meta:
        """Keep institution names unique within each kind."""

        constraints = [
            models.UniqueConstraint(fields=["kind", "name"], name="unique_name_kind"),
        ]
