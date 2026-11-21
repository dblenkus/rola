"""Register accounts and host-managed email templates in the Django admin."""

from django.contrib import admin
from django.db.models import Model
from django.forms import ModelForm
from django.http import HttpRequest

from rola.accounts.models import Email, User


class SuperuserOnlyAdmin(admin.ModelAdmin):
    """Show and change the model to superusers only, whatever staff permissions say."""

    def has_module_permission(self, request: HttpRequest) -> bool:
        """List the model on the admin index for superusers only."""
        return request.user.is_superuser

    def has_view_permission(
        self, request: HttpRequest, obj: Model | None = None
    ) -> bool:
        """Let superusers only view the model."""
        return request.user.is_superuser

    def has_add_permission(self, request: HttpRequest) -> bool:
        """Let superusers only add a row."""
        return request.user.is_superuser

    def has_change_permission(
        self, request: HttpRequest, obj: Model | None = None
    ) -> bool:
        """Let superusers only change a row."""
        return request.user.is_superuser

    def has_delete_permission(
        self, request: HttpRequest, obj: Model | None = None
    ) -> bool:
        """Let superusers only delete a row."""
        return request.user.is_superuser


@admin.register(Email)
class EmailAdmin(SuperuserOnlyAdmin):
    """Contest confirmation emails.

    Superusers only: ``html_body`` goes to entrants as it is stored, without
    sanitizing.
    """


@admin.register(User)
class AccountAdmin(SuperuserOnlyAdmin):
    """Accounts, of which a superuser changes only the organizer flag.

    Django's ``UserAdmin`` does not fit: it needs a ``username``, does not
    know the case-insensitive email constraint, and its password form would
    bypass :func:`rola.accounts.services.change_password` and the login
    throttle. Accounts are neither added nor deleted here.
    """

    list_display = (
        "email",
        "first_name",
        "last_name",
        "is_active",
        "is_organizer",
        "is_staff",
        "is_superuser",
    )
    list_filter = ("is_organizer", "is_active", "is_staff", "is_superuser")
    search_fields = ("email", "first_name", "last_name")
    fields = (
        "email",
        "first_name",
        "last_name",
        "is_active",
        "is_organizer",
        "is_staff",
        "is_superuser",
        "date_joined",
        "last_login",
    )
    readonly_fields = tuple(field for field in fields if field != "is_organizer")

    def has_add_permission(self, request: HttpRequest) -> bool:
        """Refuse to add accounts, which register through the API."""
        return False

    def has_delete_permission(
        self, request: HttpRequest, obj: Model | None = None
    ) -> bool:
        """Refuse to delete accounts."""
        return False

    def save_model(
        self, request: HttpRequest, obj: User, form: ModelForm, change: bool
    ) -> None:
        """Save the organizer flag only, the one field the form edits.

        Saving every field would write back values loaded with the form,
        such as a password that changed in the meantime.
        """
        obj.save(update_fields=["is_organizer"])
