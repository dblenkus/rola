"""Check who may create and change contests and their themes."""

from rest_framework import permissions
from rest_framework.request import Request
from rest_framework.views import APIView

from rola.accounts.models import User
from rola.contests.models import Contest, Theme


class ContestPermission(permissions.BasePermission):
    """Let anyone read contests and themes, and only their managers write them.

    An active organizer or a superuser may create a contest, and may change
    one that it manages, as :meth:`~rola.contests.models.Contest.is_managed_by`
    decides, together with its themes. Any other account is refused with
    403, and a caller without a valid login token with 401.
    """

    def has_permission(self, request: Request, view: APIView) -> bool:
        """Allow reads, and writes by an active organizer or superuser."""
        if request.method in permissions.SAFE_METHODS:
            return True
        user = request.user
        return (
            isinstance(user, User)
            and user.is_active
            and (user.is_superuser or user.is_organizer)
        )

    def has_object_permission(
        self, request: Request, view: APIView, obj: object
    ) -> bool:
        """Allow reads, and writes by an account that manages the contest.

        :param obj: A contest, or a theme, which its contest decides for.
        """
        if request.method in permissions.SAFE_METHODS:
            return True
        user = request.user
        contest = obj.contest if isinstance(obj, Theme) else obj
        return (
            isinstance(contest, Contest)
            and isinstance(user, User)
            and contest.is_managed_by(user)
        )
