"""Describe the contest, judging, result and report endpoints in the API contract."""

import io

import pytest
from django.core.management import call_command
from drf_spectacular.generators import SchemaGenerator
from PIL import Image


@pytest.fixture(scope="module")
def schema():
    """Generate the API schema the way the offline schema command does."""
    return SchemaGenerator().get_schema(request=None, public=True)


@pytest.fixture(scope="module")
def components(schema):
    """Return the component schemas of the generated API schema."""
    return schema["components"]["schemas"]


def ref(component):
    """Return a reference to a component schema."""
    return {"$ref": f"#/components/schemas/{component}"}


def json_schema(body):
    """Return the JSON schema of a request body or a response."""
    return body["content"]["application/json"]["schema"]


def test_schema_generates_without_warnings(tmp_path):
    call_command(
        "spectacular",
        "--validate",
        "--fail-on-warn",
        "--file",
        str(tmp_path / "openapi.yaml"),
    )


def test_institution_kinds_have_a_named_enum(components):
    kind = components["Institution"]["properties"]["kind"]
    assert kind["allOf"] == [ref("InstitutionKindEnum")]
    assert components["InstitutionKindEnum"]["enum"] == [1]
    assert "KindEnum" not in components


def test_judging_contests_have_their_own_components(components):
    judge_themes = components["JudgeContest"]["properties"]["themes"]
    assert judge_themes["items"] == {"$ref": "#/components/schemas/JudgeTheme"}
    assert "rating_count" in components["JudgeTheme"]["properties"]
    themes = components["Contest"]["properties"]["themes"]
    assert themes["items"] == {"$ref": "#/components/schemas/Theme"}
    assert "rating_count" not in components["Theme"]["properties"]
    assert "submission_count" not in components["Theme"]["properties"]


CONTEST_PROPERTIES = [
    "id",
    "created",
    "modified",
    "title",
    "description",
    "start_date",
    "end_date",
    "publish_date",
    "themes",
    "header_image",
    "notice_html",
    "confirmation_html",
    "date_of_birth_required",
    "club_visible",
    "club_required",
    "school_visible",
    "school_required",
]


@pytest.mark.parametrize("component", ["Contest", "JudgeContest"])
def test_contests_show_only_the_listed_fields(components, component):
    properties = components[component]["properties"]

    assert list(properties) == CONTEST_PROPERTIES
    for name in ("start_date", "end_date", "publish_date"):
        assert properties[name] == {"type": "string", "format": "date-time"}
    assert properties["header_image"]["readOnly"] is True


def test_contests_write_their_themes_as_items(components):
    theme = components["Theme"]
    item = components["ThemeRequest"]

    assert list(item["properties"]) == ["id", "title", "is_series", "max_photos"]
    assert item["properties"]["id"] == {"type": "integer"}
    assert sorted(item["required"]) == ["max_photos", "title"]
    for component in (theme, item):
        max_photos = component["properties"]["max_photos"]
        assert (max_photos["minimum"], max_photos["maximum"]) == (1, 100)


def test_counts_and_acceptance_are_typed(components):
    judge_theme = components["JudgeTheme"]["properties"]
    assert judge_theme["rating_count"]["type"] == "integer"
    assert judge_theme["submission_count"]["type"] == "integer"
    assert (
        components["SubmissionResults"]["properties"]["accepted"]["type"] == "boolean"
    )


@pytest.mark.parametrize(
    ("component", "field", "expected"),
    [
        ("Author", "email", {"type": "string", "nullable": True, "readOnly": True}),
        (
            "AuthorResults",
            "country",
            {"type": "string", "nullable": True, "readOnly": True},
        ),
        (
            "AuthorResults",
            "reward",
            {"type": "string", "nullable": True, "readOnly": True},
        ),
        (
            "AuthorResults",
            "reward_theme",
            {"type": "integer", "nullable": True, "readOnly": True},
        ),
        (
            "SubmissionResults",
            "score",
            {"type": "integer", "nullable": True, "readOnly": True},
        ),
        (
            "SubmissionResults",
            "reward_kind",
            {"type": "string", "nullable": True, "readOnly": True},
        ),
        (
            "SubmissionResults",
            "reward_label",
            {"type": "string", "nullable": True, "readOnly": True},
        ),
        (
            "SubmissionResults",
            "files",
            {
                "type": "array",
                "items": {"$ref": "#/components/schemas/File"},
                "nullable": True,
                "readOnly": True,
            },
        ),
    ],
)
def test_optional_result_fields_are_nullable(components, component, field, expected):
    schema = dict(components[component]["properties"][field])
    schema.pop("description", None)
    assert schema == expected


def test_result_authors_have_only_public_fields(components):
    assert set(components["AuthorResults"]["properties"]) == {
        "id",
        "first_name",
        "last_name",
        "school",
        "club",
        "country",
        "reward",
        "reward_theme",
    }


@pytest.mark.django_db
def test_photograph_upload_takes_a_jpeg_body(schema, world):
    upload = schema["paths"]["/api/v1/files"]["post"]
    assert upload["requestBody"]["content"] == {
        "image/jpeg": {"schema": {"type": "string", "format": "binary"}}
    }
    [disposition] = [
        parameter
        for parameter in upload["parameters"]
        if parameter["name"] == "Content-Disposition"
    ]
    assert disposition["in"] == "header"
    assert disposition["required"] is True
    assert json_schema(upload["responses"]["201"]) == ref("File")

    jpeg = io.BytesIO()
    Image.new("RGB", (100, 100)).save(jpeg, "JPEG")
    unnamed = world.client.post(
        "/api/v1/files", jpeg.getvalue(), content_type="image/jpeg"
    )
    assert unnamed.status_code == 400
    named = world.client.post(
        "/api/v1/files",
        jpeg.getvalue(),
        content_type="image/jpeg",
        headers={"Content-Disposition": 'attachment; filename="photo.jpg"'},
    )
    assert named.status_code == 201


def test_contest_statistics_have_their_own_components(schema, components):
    operation = schema["paths"]["/api/v1/contest-statistics/{id}"]
    assert list(operation) == ["get"]
    assert json_schema(operation["get"]["responses"]["200"]) == ref("ContestStatistics")
    statistics = components["ContestStatistics"]["properties"]
    assert list(statistics) == ["totals", "themes", "jury", "daily"]
    assert statistics["totals"] == ref("StatisticsTotals")
    assert statistics["themes"]["items"] == ref("ThemeStatistics")
    assert statistics["jury"] == ref("JuryStatistics")
    assert statistics["daily"]["items"] == ref("DailySubmissions")
    assert list(components["StatisticsTotals"]["properties"]) == [
        "photos",
        "submissions",
        "authors",
        "accounts",
        "submission_sets",
        "paid_submission_sets",
        "paid_submissions",
        "paid_photos",
    ]
    assert list(components["ThemeStatistics"]["properties"]) == [
        "id",
        "title",
        "photos",
        "submissions",
        "authors",
        "paid_submissions",
        "paid_photos",
    ]
    assert list(components["JuryStatistics"]["properties"]) == [
        "judges",
        "ratings",
        "expected_ratings",
    ]
    daily = components["DailySubmissions"]["properties"]
    assert list(daily) == ["date", "submissions"]
    assert (daily["date"]["type"], daily["date"]["format"]) == ("string", "date")


def test_contest_statistics_list_pages_of_contest_counts(schema, components):
    operation = schema["paths"]["/api/v1/contest-statistics"]
    assert list(operation) == ["get"]
    parameters = {item["name"] for item in operation["get"]["parameters"]}
    assert parameters == {"page", "page_size"}
    assert json_schema(operation["get"]["responses"]["200"]) == ref(
        "PaginatedContestCountsList"
    )
    counts = components["ContestCounts"]
    assert list(counts["properties"]) == ["id", "authors", "submissions", "photos"]
    assert {item["type"] for item in counts["properties"].values()} == {"integer"}
    assert sorted(counts["required"]) == ["authors", "id", "photos", "submissions"]


def test_contest_authors_have_only_public_fields(schema, components):
    operation = schema["paths"]["/api/v1/contest-authors"]
    assert list(operation) == ["get"]
    [contest] = [
        item for item in operation["get"]["parameters"] if item["name"] == "contest"
    ]
    assert (contest["in"], contest["required"]) == ("query", True)
    assert contest["schema"] == {"type": "integer"}
    assert json_schema(operation["get"]["responses"]["200"]) == ref(
        "PaginatedContestAuthorList"
    )
    author = components["ContestAuthor"]["properties"]
    assert list(author) == [
        "id",
        "first_name",
        "last_name",
        "club",
        "school",
        "themes",
        "photos",
        "submissions",
        "paid",
    ]
    assert author["themes"]["items"] == ref("AuthorThemeEntries")
    assert author["paid"]["allOf"] == [ref("PaidEnum")]
    assert components["PaidEnum"]["enum"] == ["all", "some", "none"]
    assert list(components["AuthorThemeEntries"]["properties"]) == [
        "theme",
        "photos",
        "submissions",
    ]
