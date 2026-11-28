"""Keep an account a judge of a contest at most once."""

from datetime import timedelta

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from rola.contests.models import Contest
from rola.judging.models import Judge
from tests.factories import create_user, organized_contest


def create_contest(title="Salon"):
    """Create a contest in judging."""
    now = timezone.now()
    return Contest.objects.create(
        title=title,
        start_date=now - timedelta(days=2),
        end_date=now - timedelta(days=1),
        publish_date=now + timedelta(days=1),
    )


@pytest.mark.django_db
def test_an_account_judges_a_contest_once():
    contest = create_contest()
    account = create_user("judge")
    judge = Judge.objects.create(contest=contest, judge=account)

    with pytest.raises(IntegrityError), transaction.atomic():
        Judge.objects.create(contest=contest, judge=account)
    assert list(Judge.objects.values_list("pk", flat=True)) == [judge.pk]


@pytest.mark.django_db
def test_an_account_judges_several_contests_and_a_contest_has_several_judges():
    contest, other_contest = create_contest(), create_contest("Other salon")
    account, other_account = create_user("judge"), create_user("other")

    Judge.objects.create(contest=contest, judge=account)
    Judge.objects.create(contest=other_contest, judge=account)
    Judge.objects.create(contest=contest, judge=other_account)

    assert Judge.objects.count() == 3


@pytest.mark.django_db
def test_validation_refuses_a_second_judge_row_for_one_account():
    contest = create_contest()
    account = create_user("judge")
    Judge.objects.create(contest=contest, judge=account)

    with pytest.raises(ValidationError) as error:
        Judge(contest=contest, judge=account).full_clean()
    assert error.value.messages == ["This account is already a judge of this contest."]


@pytest.mark.django_db
def test_validation_refuses_an_organizer_of_the_contest_as_its_judge():
    account = create_user("organizer", organizer=True)
    contest = organized_contest(account)

    with pytest.raises(ValidationError) as error:
        Judge(contest=contest, judge=account).full_clean()
    assert error.value.message_dict == {
        "judge": ["An organizer of this contest cannot also judge it."]
    }


@pytest.mark.django_db
def test_saving_refuses_an_organizer_of_the_contest_as_its_judge():
    account = create_user("organizer", organizer=True)
    contest = organized_contest(account)

    with pytest.raises(ValidationError):
        Judge.objects.create(contest=contest, judge=account)
    assert not Judge.objects.exists()


@pytest.mark.django_db
def test_an_organizer_of_another_contest_judges_this_one():
    account = create_user("organizer", organizer=True)
    organized_contest(account)
    contest = create_contest()

    Judge(contest=contest, judge=account).full_clean()
    Judge.objects.create(contest=contest, judge=account)
    assert Judge.objects.filter(judge=account).count() == 1
