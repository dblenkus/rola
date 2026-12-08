"""Configure contests and their themes in the Django admin.

The contest download needs the entries, so :mod:`rola.entries.admin`
registers Contest with a subclass of :class:`ContestAdmin` that adds it.

Superusers manage every contest and its organizers. A staff account that is
not a superuser sees only the contests it manages and changes only the
header image, the setting that the app does not offer organizers yet.

The admin lists the contests of every site, whatever host name it is
opened on, and only superusers choose a contest's site.

The notice and the confirmation text are sanitized when they are saved.
"""

from django import forms
from django.contrib import admin
from django.contrib.admin.utils import flatten_fieldsets

from rola.common.html import sanitize_html
from rola.contests.models import Contest, Organizer, Theme

#: The contest fields that a staff account which is not a superuser may change.
STAFF_EDITABLE_FIELDS = ("header_image",)


class OrganizerInline(admin.TabularInline):
    """The accounts that organize the contest, which only superusers see and set.

    The autocomplete offers only accounts marked as organizers, through
    :meth:`rola.accounts.admin.AccountAdmin.get_search_results`.
    """

    model = Organizer
    fields = ("organizer",)
    autocomplete_fields = ("organizer",)
    extra = 0

    def has_view_permission(self, request, obj=None):
        """Show the organizers to superusers only."""
        return request.user.is_superuser

    def has_add_permission(self, request, obj=None):
        """Let superusers only add an organizer."""
        return request.user.is_superuser

    def has_change_permission(self, request, obj=None):
        """Let superusers only change an organizer."""
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        """Let superusers only remove an organizer."""
        return request.user.is_superuser


class ThemeInline(admin.TabularInline):
    """Inline Theme tabular used in `ContestAdmin`, read-only for non-superusers."""

    model = Theme
    fields = ("title", "max_photos", "is_series")
    extra = 1

    def has_add_permission(self, request, obj=None):
        """Let superusers only add a theme."""
        return request.user.is_superuser

    def has_change_permission(self, request, obj=None):
        """Let superusers only change a theme."""
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        """Let superusers only delete a theme."""
        return request.user.is_superuser


class ContestAdminForm(forms.ModelForm):
    """The contest form, which stores the notice and confirmation text sanitized."""

    class Meta:
        """Form configuration; the admin's fieldsets choose the fields shown."""

        model = Contest
        fields = "__all__"

    def clean_notice_html(self):
        """Return the notice with only the allowed markup."""
        return sanitize_html(self.cleaned_data["notice_html"])

    def clean_confirmation_html(self):
        """Return the confirmation text with only the allowed markup."""
        return sanitize_html(self.cleaned_data["confirmation_html"])


class ContestAdmin(admin.ModelAdmin):
    """Contest configuration."""

    form = ContestAdminForm
    fieldsets_new = [
        (None, {"fields": ("title", "description", "site")}),
        ("Dates", {"fields": ("start_date", "end_date", "publish_date")}),
        ("Details", {"fields": ("header_image", "notice_html")}),
    ]
    fieldsets = [
        (None, {"fields": ("title", "description", "site")}),
        ("Dates", {"fields": ("start_date", "end_date", "publish_date")}),
        (
            "Author informations",
            {
                "fields": (
                    "date_of_birth_required",
                    "club_visible",
                    "club_required",
                    "school_visible",
                    "school_required",
                )
            },
        ),
        (
            "Photographs",
            {
                "fields": (
                    "max_file_size",
                    "min_long_edge",
                    "max_long_edge",
                    "min_short_edge",
                )
            },
        ),
        (
            "Details",
            {
                "fields": (
                    "header_image",
                    "notice_html",
                    "confirmation_html",
                )
            },
        ),
    ]

    inlines = [OrganizerInline, ThemeInline]

    list_display: tuple[str, ...] = (
        "title",
        "site",
        "start_date",
        "end_date",
        "is_active",
        "number_of_photos",
    )
    # Only the sites of the contests that the account sees: staff may not
    # read the list of every site.
    list_filter = [
        ("site", admin.RelatedOnlyFieldListFilter),
        "start_date",
        "end_date",
        "publish_date",
    ]
    search_fields = ["title"]

    def get_queryset(self, request):
        """Return the contests that the signed-in account manages."""
        return super().get_queryset(request).managed_by(request.user)

    def has_add_permission(self, request):
        """Let superusers only add a contest."""
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        """Let superusers only delete a contest, which also hides the bulk delete."""
        return request.user.is_superuser

    def get_readonly_fields(self, request, obj=None):
        """Leave non-superusers only the fields in :data:`STAFF_EDITABLE_FIELDS`."""
        readonly = tuple(super().get_readonly_fields(request, obj))
        if request.user.is_superuser:
            return readonly
        shown = flatten_fieldsets(self.get_fieldsets(request, obj))
        return readonly + tuple(
            field
            for field in shown
            if field not in STAFF_EDITABLE_FIELDS and field not in readonly
        )

    def save_model(self, request, obj, form, change):
        """Add current user to the model and save it."""
        if getattr(obj, "user", None) is None:
            obj.user = request.user
        obj.save()

    def get_fieldsets(self, request, obj=None):
        """Return different fieldset for new and existing objects."""
        if obj:
            return self.fieldsets

        return self.fieldsets_new
