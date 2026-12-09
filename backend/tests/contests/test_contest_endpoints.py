"""Serve contests and institutions under ``/api/v1``."""

import re
from datetime import timedelta

import pytest
from django.urls import resolve
from django.utils import timezone
from drf_spectacular.generators import SchemaGenerator
from rest_framework.test import APIClient

from rola.contests.models import Contest, Institution, Theme
from tests.factories import submitted

pytestmark = pytest.mark.django_db

THEME_FIELDS = ["id", "created", "modified", "title", "is_series", "max_photos"]


@pytest.fixture(scope="module")
def schema():
    """Generate the API schema the way the offline schema command does."""
    return SchemaGenerator().get_schema(request=None, public=True)


def ref(component):
    """Return a reference to a component schema."""
    return {"$ref": f"#/components/schemas/{component}"}


def contest_operations(paths):
    """Return the operations, by path and method, that the contests app serves."""
    operations = {}
    for path, methods in paths.items():
        url = re.sub(r"\{[^}]+\}", "1", path)
        if resolve(url).func.cls.__module__.startswith("rola.contests."):
            for method, operation in methods.items():
                operations[path, method] = operation
    return operations


def query_parameters(operation):
    """Return the names of an operation's query parameters."""
    return {
        item["name"]
        for item in operation.get("parameters", [])
        if item["in"] == "query"
    }


def ids(response):
    """Return the ids of a paginated list response."""
    assert response.status_code == 200, response.data
    return [item["id"] for item in response.data["results"]]


@pytest.fixture
def past(world):
    """Create a contest that has ended."""
    return Contest.objects.create(
        title="Past",
        start_date=timezone.now() - timedelta(days=4),
        end_date=timezone.now() - timedelta(days=2),
    )


def test_anonymous_visitors_list_and_read_contests(world, past):
    client = APIClient()

    assert ids(client.get("/api/v1/contests")) == [world.contest.pk, past.pk]
    detail = client.get(f"/api/v1/contests/{world.contest.pk}")
    assert detail.status_code == 200, detail.data
    assert detail.data["title"] == "Salon"
    assert [theme["id"] for theme in detail.data["themes"]] == [world.theme.pk]


def test_contest_themes_carry_no_submission_count(world, past):
    submitted(world)
    client = APIClient()

    contests = client.get("/api/v1/contests")
    detail = client.get(f"/api/v1/contests/{world.contest.pk}")

    assert contests.status_code == 200, contests.data
    assert detail.status_code == 200, detail.data
    assert [
        [list(theme) for theme in contest["themes"]]
        for contest in contests.json()["results"]
    ] == [[THEME_FIELDS], []]
    assert [list(theme) for theme in detail.json()["themes"]] == [THEME_FIELDS]


@pytest.mark.parametrize(
    ("value", "expected"), [("true", "contest"), ("false", "past")]
)
def test_contests_filter_by_activity(world, past, value, expected):
    contest = {"contest": world.contest, "past": past}[expected]

    response = APIClient().get("/api/v1/contests", {"is_active": value})

    assert ids(response) == [contest.pk]


@pytest.mark.parametrize(
    ("value", "expected"), [("true", "published"), ("false", "contest")]
)
def test_contests_filter_by_published_results(world, value, expected):
    published = Contest.objects.create(
        title="Published",
        start_date=timezone.now() - timedelta(days=4),
        end_date=timezone.now() - timedelta(days=2),
        publish_date=timezone.now() - timedelta(days=1),
    )
    contest = {"contest": world.contest, "published": published}[expected]

    response = APIClient().get("/api/v1/contests", {"results_published": value})

    assert ids(response) == [contest.pk]


def test_anonymous_visitors_list_institutions(db):
    first = Institution.objects.create(kind=Institution.SCHOOL, name="School")
    second = Institution.objects.create(kind=Institution.SCHOOL, name="Elsewhere")

    response = APIClient().get("/api/v1/institutions", {"page_size": 1000})

    assert ids(response) == [first.pk, second.pk]
    row = response.data["results"][0]
    assert set(row) == {"id", "created", "modified", "name", "kind"}
    assert (row["name"], row["kind"]) == ("School", Institution.SCHOOL)


def test_the_submitted_filter_is_ignored(world):
    submitted(world)
    other = Contest.objects.create(
        title="Other",
        start_date=world.contest.start_date,
        end_date=world.contest.end_date,
    )
    Theme.objects.create(contest=other, title="City", max_photos=4)
    expected = [world.contest.pk, other.pk]

    for value in ("true", "false"):
        response = world.client.get("/api/v1/contests", {"submitted": value})
        assert ids(response) == expected


@pytest.mark.parametrize(
    "parameters",
    [
        {"kind": 2},
        {"name": "School"},
        {"name__contains": "zzz"},
        {"name__icontains": "zzz"},
        {"name__iexact": "school"},
        {"name__istartswith": "zzz"},
        {"name__startswith": "zzz"},
    ],
)
def test_institution_filters_are_ignored(db, parameters):
    first = Institution.objects.create(kind=Institution.SCHOOL, name="School")
    second = Institution.objects.create(kind=Institution.SCHOOL, name="Elsewhere")

    response = APIClient().get("/api/v1/institutions", parameters)

    assert ids(response) == [first.pk, second.pk]


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("put", "/api/v1/contests/{id}"),
        ("delete", "/api/v1/contests/{id}"),
        ("post", "/api/v1/institutions"),
    ],
)
def test_contest_puts_deletes_and_institution_writes_are_not_allowed_even_for_a_superuser(
    world, method, path
):
    client = APIClient()
    client.force_authenticate(world.admin)
    before = list(Contest.objects.values())
    institutions = Institution.objects.count()

    response = getattr(client, method)(
        path.format(id=world.contest.pk),
        {"title": "Changed", "kind": Institution.SCHOOL, "name": "New"},
        format="json",
    )

    assert response.status_code == 405, response.data
    assert list(Contest.objects.values()) == before
    assert Institution.objects.count() == institutions


@pytest.mark.parametrize("method", ["put", "patch", "delete"])
def test_anonymous_contest_writes_need_an_account(world, method):
    before = list(Contest.objects.values())

    response = getattr(APIClient(), method)(
        f"/api/v1/contests/{world.contest.pk}", {"title": "Changed"}, format="json"
    )

    assert response.status_code == 401, response.data
    assert list(Contest.objects.values()) == before


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/api/v1/contest"),
        ("post", "/api/v1/contest"),
        ("get", "/api/v1/contest/{id}"),
        ("put", "/api/v1/contest/{id}"),
        ("patch", "/api/v1/contest/{id}"),
        ("delete", "/api/v1/contest/{id}"),
        ("get", "/api/v1/institution"),
        ("post", "/api/v1/themes"),
        ("get", "/api/v1/themes/{id}"),
        ("patch", "/api/v1/themes/{id}"),
        ("delete", "/api/v1/themes/{id}"),
    ],
)
def test_removed_contest_paths_are_not_served(world, method, path):
    client = APIClient()
    client.force_authenticate(world.admin)

    response = getattr(client, method)(path.format(id=world.contest.pk), format="json")

    assert response.status_code == 404


def test_contest_operations_are_the_reads_and_the_writes_of_contests(schema):
    operations = contest_operations(schema["paths"])

    assert set(operations) == {
        ("/api/v1/contests", "get"),
        ("/api/v1/contests", "post"),
        ("/api/v1/contests/{id}", "get"),
        ("/api/v1/contests/{id}", "patch"),
        ("/api/v1/institutions", "get"),
    }
    responses = {
        key: {
            status: (
                response["content"]["application/json"]["schema"]
                if "content" in response
                else None
            )
            for status, response in operation["responses"].items()
        }
        for key, operation in operations.items()
    }
    assert responses == {
        ("/api/v1/contests", "get"): {"200": ref("PaginatedContestList")},
        ("/api/v1/contests", "post"): {"201": ref("Contest")},
        ("/api/v1/contests/{id}", "get"): {"200": ref("Contest")},
        ("/api/v1/contests/{id}", "patch"): {"200": ref("Contest")},
        ("/api/v1/institutions", "get"): {"200": ref("PaginatedInstitutionList")},
    }
    security = {key: operation["security"] for key, operation in operations.items()}
    assert security == {
        ("/api/v1/contests", "get"): [{"tokenAuth": []}, {}],
        ("/api/v1/contests", "post"): [{"tokenAuth": []}],
        ("/api/v1/contests/{id}", "get"): [{"tokenAuth": []}, {}],
        ("/api/v1/contests/{id}", "patch"): [{"tokenAuth": []}],
        ("/api/v1/institutions", "get"): [{"tokenAuth": []}, {}],
    }
    requests = {
        key: operation["requestBody"]["content"]["application/json"]["schema"]
        for key, operation in operations.items()
        if "requestBody" in operation
    }
    assert requests == {
        ("/api/v1/contests", "post"): ref("ContestRequest"),
        ("/api/v1/contests/{id}", "patch"): ref("PatchedContestRequest"),
    }
    assert query_parameters(operations["/api/v1/contests", "get"]) == {
        "is_active",
        "managed",
        "page",
        "page_size",
        "results_published",
    }
    assert query_parameters(operations["/api/v1/institutions", "get"]) == {
        "page",
        "page_size",
    }


def test_the_contest_detail_declares_only_the_managed_filter(schema):
    operation = schema["paths"]["/api/v1/contests/{id}"]["get"]

    (managed,) = [item for item in operation["parameters"] if item["in"] == "query"]
    assert managed["name"] == "managed"
    assert managed["schema"] == {"type": "boolean"}
    assert not managed.get("required", False)
    patch = schema["paths"]["/api/v1/contests/{id}"]["patch"]
    assert query_parameters(patch) == set()


def test_contest_components_keep_their_names(schema):
    components = schema["components"]["schemas"]

    assert components["PaginatedContestList"]["properties"]["results"]["items"] == (
        ref("Contest")
    )
    assert components["PaginatedInstitutionList"]["properties"]["results"][
        "items"
    ] == ref("Institution")
    assert components["Contest"]["properties"]["themes"]["items"] == ref("Theme")
    assert list(components["Theme"]["properties"]) == THEME_FIELDS
    assert "InstitutionKindEnum" in components
    for removed in (
        "InstitutionRequest",
        "ContestTheme",
        "ContestThemeRequest",
        "PatchedContestThemeRequest",
        "PatchedThemeRequest",
    ):
        assert removed not in components


def test_contest_requests_take_only_the_writable_fields(schema):
    components = schema["components"]["schemas"]
    writable = [
        "title",
        "description",
        "start_date",
        "end_date",
        "publish_date",
        "themes",
        "notice_html",
        "confirmation_html",
        "date_of_birth_required",
        "club_visible",
        "club_required",
        "school_visible",
        "school_required",
        "max_file_size",
        "min_long_edge",
        "max_long_edge",
        "min_short_edge",
    ]

    create = components["ContestRequest"]
    change = components["PatchedContestRequest"]
    assert list(create["properties"]) == writable
    assert sorted(create["required"]) == [
        "end_date",
        "publish_date",
        "start_date",
        "themes",
        "title",
    ]
    assert list(change["properties"]) == writable
    assert "required" not in change
    for name in ("notice_html", "confirmation_html"):
        assert create["properties"][name]["maxLength"] == 50_000
    assert create["properties"]["description"]["maxLength"] == 5000
    for component in (create, change):
        assert component["properties"]["themes"] == {
            "type": "array",
            "items": ref("ThemeRequest"),
            "minItems": 1,
            "maxItems": 50,
        }


def test_judging_contests_declare_no_contest_filters(schema):
    operation = schema["paths"]["/api/v1/judging/contests"]["get"]

    assert query_parameters(operation) == {"page", "page_size"}
