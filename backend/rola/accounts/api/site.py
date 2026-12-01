"""Tell which site a request is for, by the host name it was sent to.

Django's :meth:`~django.http.HttpRequest.get_host` has checked the host
against ``ALLOWED_HOSTS`` by then, so a request reaches only a host name
that the deployment accepts. :class:`~rola.accounts.models.Site` describes
which host name sees which contests.
"""

from django.http import HttpRequest
from django.http.request import split_domain_port

from rola.accounts.models import Site


def request_host(request: HttpRequest) -> str:
    """Return the request's host name, in lower case and without a port.

    It is written as :func:`~rola.accounts.models.validate_host_name` requires
    of a site's host name, so the two compare equal.

    :raises DisallowedHost: If ``ALLOWED_HOSTS`` does not accept the host.
    """
    return split_domain_port(request.get_host())[0]


def request_site(request: HttpRequest) -> Site | None:
    """Return the site of the request's host name, or ``None`` for the main site.

    It costs a query, so it is only for writes that store the site or link
    back to it; reads filter by :func:`request_host` instead.

    :raises DisallowedHost: If ``ALLOWED_HOSTS`` does not accept the host.
    """
    return Site.objects.filter(host_name=request_host(request)).first()
