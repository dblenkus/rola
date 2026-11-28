"""Apply request limits to credential and email endpoints."""

import ipaddress

from django.db import connection, transaction
from rest_framework.request import Request
from rest_framework.throttling import SimpleRateThrottle
from rest_framework.views import APIView

# The length of an IPv6 subnet prefix. A host chooses the remaining 64 bits
# itself (RFC 4291, section 2.5.1), so it can use any address of its subnet.
IPV6_CLIENT_PREFIX_LENGTH = 64


class ClientAddressThrottle(SimpleRateThrottle):
    """Limit requests by client address, even when the caller is authenticated."""

    def get_ident(self, request: Request) -> str:
        """Name the client: its IPv4 address, or the /64 network of its IPv6 one.

        Parsing gives every spelling of an address one name, and a zone
        identifier (``%eth0``) is ignored. An IPv4-mapped IPv6 address
        (``::ffff:192.0.2.1``) is named by its IPv4 address, because all
        such addresses lie in one /64 network.

        :return: The IPv4 address, such as ``192.0.2.1``, or the IPv6
            network, such as ``2001:db8:1:2::/64``.
        :raises ValueError: If the client address is not an IP address.
            Behind correctly counted proxies the counted entry is one that a
            proxy appended, so ``ROLA_NUM_PROXIES`` is wrong or a proxy does
            not append the address it received the request from.
        """
        ident = super().get_ident(request)
        try:
            address = ipaddress.ip_address(ident)
        except ValueError as error:
            raise ValueError(
                f"The client address {ident!r} is not an IP address; check "
                "ROLA_NUM_PROXIES and the proxies' X-Forwarded-For handling."
            ) from error
        if isinstance(address, ipaddress.IPv4Address):
            return str(address)
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        # The integer carries no zone identifier, which the address would keep
        # in the network when its interface identifier is zero.
        return str(
            ipaddress.IPv6Network(
                (int(address), IPV6_CLIENT_PREFIX_LENGTH), strict=False
            )
        )

    def allow_request(self, request: Request, view: APIView) -> bool:
        """Check and record the request while no other worker checks its key.

        DRF reads the request history and writes it back in separate cache
        calls, so concurrent checks of one key would each pass on the same
        history. On PostgreSQL an advisory lock on the key serializes them.
        The database cache uses this connection, so the lock is held until
        the new history is committed.
        """
        key = self.get_cache_key(request, view)
        with transaction.atomic():
            if connection.vendor == "postgresql":
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", [key])
            return super().allow_request(request, view)

    def get_cache_key(self, request: Request, view: APIView) -> str:
        """Key the request count on the client address and the throttle scope."""
        return self.cache_format % {
            "scope": self.scope,
            "ident": self.get_ident(request),
        }


class LoginThrottle(ClientAddressThrottle):
    """Limit login attempts."""

    scope = "login"


class RegistrationThrottle(ClientAddressThrottle):
    """Limit account registration."""

    scope = "registration"


class ActivationThrottle(ClientAddressThrottle):
    """Limit account activation."""

    scope = "activation"


class RecoveryThrottle(ClientAddressThrottle):
    """Limit password reset requests and confirmations."""

    scope = "recovery"
