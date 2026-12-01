"""Select the contests that a request may know of.

The API knows only the contests of the site that a request's host name
belongs to, for every caller, so every endpoint starts from
:func:`site_contests` rather than from ``Contest.objects``.
"""

from django.http import HttpRequest

from rola.accounts.api.site import request_host
from rola.contests.models import Contest, ContestQuerySet


def site_contests(request: HttpRequest) -> ContestQuerySet[Contest]:
    """Return the contests of the request's site, as a lazy queryset.

    :raises DisallowedHost: If ``ALLOWED_HOSTS`` does not accept the host.
    """
    return Contest.objects.on_host(request_host(request))
