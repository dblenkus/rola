"""Serve the payment API endpoint."""

from django.shortcuts import get_object_or_404
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.response import Response

from rola.common.ids import ID_PATH_PATTERN
from rola.common.permissions import IsSuperUser
from rola.contests.api.permissions import IsOrganizer
from rola.contests.api.querysets import site_contests
from rola.entries.models import SubmissionSet
from rola.payments import services
from rola.payments.api.filters import PaymentFilter
from rola.payments.api.serializers import PaymentSerializer
from rola.payments.models import Payment


class PaymentViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """List payments to contests' managers, and set them as a superuser.

    Organizers list the payments of the contests they manage; any other
    account that is neither an organizer nor a superuser is refused with
    403. Only superusers set a payment. Only the payments of the contests of
    the request's site are listed and set; the submission set of another
    site's contest answers 404.
    """

    queryset = Payment.objects.order_by("pk")
    serializer_class = PaymentSerializer
    filterset_class = PaymentFilter
    # A submission set has at most one payment, so its id names the payment.
    lookup_field = "submission_set"
    lookup_value_regex = ID_PATH_PATTERN

    def get_permissions(self):
        """Let organizers list payments, and only superusers do anything else."""
        if self.action == "list":
            return [IsOrganizer()]
        return [IsSuperUser()]

    def get_queryset(self):
        """Return the payments of the submission sets of the contests managed.

        Only the contests of the request's site count. Superusers manage
        every contest, as
        :meth:`~rola.contests.models.ContestQuerySet.managed_by` decides.
        """
        managed = site_contests(self.request).managed_by(self.request.user)
        return super().get_queryset().filter(submission_set__contest__in=managed)

    @extend_schema(
        parameters=[
            OpenApiParameter(
                "submission_set",
                int,
                OpenApiParameter.PATH,
                description="The id of the submission set that the payment is for.",
            )
        ],
        responses={
            200: OpenApiResponse(
                PaymentSerializer, description="The set's payment, updated."
            ),
            201: OpenApiResponse(
                PaymentSerializer, description="The set's payment, created."
            ),
        },
    )
    def update(self, request, *args, **kwargs):
        """Set whether a submission set is paid, creating its payment if needed.

        Answers 201 when the payment is created and 200 when it existed, and
        404 for a set that is unknown or of another site's contest.
        """
        submission_set = get_object_or_404(
            SubmissionSet.objects.filter(contest__in=site_contests(request)),
            pk=self.kwargs[self.lookup_field],
        )
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        payment, created = services.set_payment(
            submission_set, serializer.validated_data["paid"], request.user
        )
        return Response(
            self.get_serializer(payment).data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )
