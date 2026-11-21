"""Register the submitted entries in the Django admin."""

import tempfile

from django.contrib import admin
from django.http import FileResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect
from django.urls import path, reverse
from django.utils.html import format_html
from django.utils.text import slugify
from django.views.decorators.http import require_http_methods

from rola.accounts.admin import SuperuserOnlyAdmin
from rola.contests.admin import ContestAdmin
from rola.contests.models import Contest
from rola.entries.archive import write_contest_archive
from rola.entries.models import File, Submission


class ContestDownloadAdmin(ContestAdmin):
    """Contest configuration with a download of the contest's submissions.

    The download builds the archive on POST only, so that a page that embeds
    its URL, such as an image in a contest's notice, cannot start building
    an archive in the browser of a superuser who views it. A GET redirects
    to the contest's change page, where a logged-out organizer lands after
    the admin login sends them back to the URL. The change form and the
    changelist are forms already, and a form cannot hold another one, so the
    templates add one hidden form per contest after them, which carries the
    CSRF token, and each Download button submits its contest's form.
    """

    change_form_template = "admin/entries/contest_download/change_form.html"
    change_list_template = "admin/entries/contest_download/change_list.html"

    fieldsets = [
        *ContestAdmin.fieldsets,
        ("Download", {"fields": ("download_action",)}),
    ]
    readonly_fields = ("download_action",)
    list_display = (*ContestAdmin.list_display, "download_action")

    def get_urls(self):
        """Add the contest download in front of the change view's catch-all URL."""
        download = path(
            "<int:contest_id>/download/",
            self.admin_site.admin_view(
                require_http_methods(["GET", "POST"])(self.download_view)
            ),
            name="contests_contest_download",
        )
        return [download, *super().get_urls()]

    def download_view(self, request, contest_id):
        """Download all submissions of the contest as zip file.

        Only an account that manages the contest may download it; the admin
        site already requires a staff login. The archive is as large as the
        contest's photographs together, so it is built in a temporary file
        instead of in memory.
        """
        if request.method == "GET":
            return redirect(
                f"{self.admin_site.name}:contests_contest_change", contest_id
            )
        contest = get_object_or_404(Contest, pk=contest_id)
        if not contest.is_managed_by(request.user):
            return HttpResponseForbidden(
                "Only the organizer can download this contest."
            )

        # The response closes the file, which deletes it.
        archive = tempfile.TemporaryFile()  # noqa: SIM115
        try:
            write_contest_archive(contest, archive)
        except BaseException:
            archive.close()
            raise
        archive.seek(0)
        return FileResponse(
            archive,
            as_attachment=True,
            filename=f"{slugify(contest.title)}.zip",
            content_type="application/x-zip-compressed",
        )

    @admin.display(description="Download")
    def download_action(self, obj):
        """Generate the Download button, which submits the contest's download form."""
        return format_html(
            '<button type="submit" class="button" form="{}">Download</button>',
            download_form_id(obj),
        )

    def render_change_form(self, request, context, *args, **kwargs):
        """Give the template the download form of the contest being changed."""
        obj = kwargs.get("obj")
        context["download_forms"] = [self.download_form(obj)] if obj else []
        return super().render_change_form(request, context, *args, **kwargs)

    def changelist_view(self, request, extra_context=None):
        """Give the template the download forms of the listed contests."""
        response = super().changelist_view(request, extra_context)
        context = getattr(response, "context_data", None)
        if context is not None and "cl" in context:
            context["download_forms"] = [
                self.download_form(contest) for contest in context["cl"].result_list
            ]
        return response

    def download_form(self, contest):
        """Return the id and the action of the contest's download form."""
        return {
            "id": download_form_id(contest),
            "action": reverse(
                f"{self.admin_site.name}:contests_contest_download", args=[contest.pk]
            ),
        }


def download_form_id(contest):
    """Return the HTML id of the contest's download form."""
    return f"contest-download-{contest.pk}"


admin.site.register(Contest, ContestDownloadAdmin)
admin.site.register(Submission, SuperuserOnlyAdmin)
admin.site.register(File, SuperuserOnlyAdmin)
