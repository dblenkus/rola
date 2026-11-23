"""Check who may create and change contests."""

from rest_framework import permissions
from rest_framework.request import Request
from rest_framework.views import APIView

from rola.accounts.models import User
from rola.contests.models import Contest


class ContestPermission(permissions.BasePermission):
    """Let anyone read contests, and only their managers write them.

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

        :param obj: The contest.
        """
        if request.method in permissions.SAFE_METHODS:
            return True
        user = request.user
        return (
            isinstance(obj, Contest)
            and isinstance(user, User)
            and obj.is_managed_by(user)
        )


class IsOrganizer(permissions.BasePermission):
    """Allow access only to active organizers and superusers.

    Which contests such an account manages is for the view's queryset to
    decide, as :meth:`~rola.contests.models.ContestQuerySet.managed_by`
    does. Any other account is refused with 403, and a caller without a
    valid login token with 401.
    """

    def has_permission(self, request: Request, view: APIView) -> bool:
        """Require an active account marked as an organizer, or a superuser."""
        user = request.user
        return (
            isinstance(user, User)
            and user.is_active
            and (user.is_superuser or user.is_organizer)
        )
