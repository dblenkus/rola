"""Filter the contest list."""

from django_filters import rest_framework as filters


class ContestFilter(filters.FilterSet):
    """Filter contests by their stage, and by who manages them."""

    def filter_is_active(self, queryset, name, value):
        """Return active contests, or the others when ``value`` is false."""
        return queryset.active() if value else queryset.inactive()

    def filter_results_published(self, queryset, name, value):
        """Return contests whose results are published, or the others if false."""
        if value:
            return queryset.results_published()
        return queryset.results_unpublished()

    def filter_managed(self, queryset, name, value):
        """Return the contests that the caller manages when ``value`` is true.

        A false value selects every contest, as leaving the filter out does.
        """
        return queryset.managed_by(self.request.user) if value else queryset

    is_active = filters.BooleanFilter(method="filter_is_active")
    results_published = filters.BooleanFilter(
        method="filter_results_published",
        help_text="Only the contests whose results are published, or only the "
        "others when false.",
    )
    managed = filters.BooleanFilter(
        method="filter_managed",
        help_text="Only the contests that the caller organizes, or every contest "
        "for a superuser.",
    )
