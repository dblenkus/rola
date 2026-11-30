"""Store judges, ratings, results and rewards."""

from typing import Any

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.dispatch import receiver

from rola.common.models import BaseModel
from rola.contests.models import Contest, Organizer, Theme
from rola.entries.models import Author, Submission
from rola.entries.signals import photographs_replaced

#: Why an account that organizes a contest cannot judge it.
ORGANIZER_CANNOT_JUDGE = "An organizer of this contest cannot also judge it."


class Judge(BaseModel):
    """Model for assigning judges to contests."""

    class Meta:
        """Judge Meta options."""

        constraints = [
            models.UniqueConstraint(
                fields=["contest", "judge"],
                name="judging_unique_contest_judge",
                violation_error_message=(
                    "This account is already a judge of this contest."
                ),
            ),
        ]

    contest = models.ForeignKey(
        Contest, on_delete=models.CASCADE, related_name="judges"
    )

    judge = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )

    def clean(self) -> None:
        """Refuse an account that organizes the contest."""
        super().clean()
        self._refuse_an_organizer()

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Save the judge, refusing an account that organizes the contest.

        :raises ValidationError: If the account organizes the contest.
        """
        self._refuse_an_organizer()
        super().save(*args, **kwargs)

    def _refuse_an_organizer(self) -> None:
        """Refuse an account that organizes the contest.

        An organizer sees who entered each submission, which would end the
        judge's blind rating. :class:`rola.contests.models.Organizer` checks
        the other way round.

        :raises ValidationError: If the account organizes the contest.
        """
        if (
            self.contest_id is not None
            and self.judge_id is not None
            and Organizer.objects.filter(
                contest_id=self.contest_id, organizer_id=self.judge_id
            ).exists()
        ):
            raise ValidationError({"judge": ORGANIZER_CANNOT_JUDGE})


class Rating(BaseModel):
    """Model for rating submissions."""

    class Meta:
        """Rating Meta options."""

        constraints = [
            models.UniqueConstraint(
                fields=["judge", "submission"], name="judging_unique_judge_submission"
            ),
            models.CheckConstraint(
                condition=models.Q(rating__gte=1, rating__lte=10),
                name="judging_rating_between_1_and_10",
            ),
        ]

    judge = models.ForeignKey(Judge, on_delete=models.CASCADE, related_name="ratings")

    submission = models.ForeignKey(Submission, on_delete=models.CASCADE)

    rating = models.PositiveSmallIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(10)]
    )


class ThemeResults(BaseModel):
    """Model for theme results."""

    theme = models.OneToOneField(
        Theme, on_delete=models.CASCADE, related_name="results"
    )

    accepted_threshold = models.SmallIntegerField()


class SubmissionReward(BaseModel):
    """Model for submission rewards."""

    GOLD = 1
    SILVER = 2
    BRONZE = 3
    HONORABLE_MENTION = 4
    KIND_CHOICES = [
        (GOLD, "Gold"),
        (SILVER, "Silver"),
        (BRONZE, "Bronze"),
        (HONORABLE_MENTION, "Honorable Mention"),
    ]

    submission = models.OneToOneField(
        Submission, on_delete=models.CASCADE, related_name="reward"
    )

    kind = models.SmallIntegerField(choices=KIND_CHOICES)

    label = models.CharField(max_length=100)


class AuthorReward(BaseModel):
    """Model for submission rewards."""

    author = models.OneToOneField(
        Author, on_delete=models.CASCADE, related_name="reward"
    )

    theme = models.ForeignKey(
        Theme, on_delete=models.CASCADE, related_name="author_reward"
    )

    label = models.CharField(max_length=100)


@receiver(photographs_replaced)
def forget_replaced_photographs(
    sender: type[Submission], submission_ids: list[int], **kwargs: Any
) -> None:
    """Delete the ratings and rewards of submissions whose photographs changed.

    They judged the photographs that the submission held before, so they
    must not carry over to the new ones. The entries app cannot import
    this one, so it sends the signal inside the edit's transaction.
    """
    Rating.objects.filter(submission__in=submission_ids).delete()
    SubmissionReward.objects.filter(submission__in=submission_ids).delete()
