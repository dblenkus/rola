"""Check who may judge a contest."""

from rest_framework import permissions

from rola.contests.api.querysets import site_contests
from rola.judging.models import Judge


class IsActiveJudge(permissions.BasePermission):
    """Allows access only to judges of a contest of the site in judging."""

    def has_permission(self, request, view):
        """Return `True` if the user judges a contest of the request's site in judging."""
        return (
            request.user.is_authenticated
            and Judge.objects.filter(
                judge=request.user, contest__in=site_contests(request).in_judging()
            ).exists()
        )
