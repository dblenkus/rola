"""Clean the HTML that organizers write, such as a contest's notice.

The frontend sanitizes the same HTML again before it shows it, with its own
allow-list in ``frontend/src/shared/ui/SanitizedHtml.tsx``. This one is the
stricter of the two, so whatever the server keeps the browser keeps too.
"""

from urllib.parse import urlsplit

import nh3

#: The schemes a link or an image may use.
URL_SCHEMES = frozenset({"http", "https", "mailto"})

# The prose elements. Left out: h1, because the content sits under the page's
# own h1; form controls; embedded content such as iframe, object and svg; and
# style and font, which would restyle the page or bring their own colours.
TAGS = frozenset(
    {
        "a",
        "abbr",
        "b",
        "blockquote",
        "br",
        "caption",
        "cite",
        "code",
        "col",
        "colgroup",
        "dd",
        "del",
        "div",
        "dl",
        "dt",
        "em",
        "figcaption",
        "figure",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "i",
        "img",
        "ins",
        "kbd",
        "li",
        "mark",
        "ol",
        "p",
        "pre",
        "q",
        "s",
        "small",
        "span",
        "strong",
        "sub",
        "sup",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "u",
        "ul",
    }
)

# No class or id, which would let the content pick up the app's own classes
# or take over its anchors. The target of a link has its own rule below:
# nh3 refuses an attribute that is both listed here and limited in values.
ATTRIBUTES = {
    "*": frozenset({"title", "lang", "dir", "style"}),
    "a": frozenset({"href", "hreflang"}),
    "img": frozenset({"src", "alt", "width", "height"}),
    "col": frozenset({"span"}),
    "colgroup": frozenset({"span"}),
    "td": frozenset({"colspan", "rowspan"}),
    "th": frozenset({"colspan", "rowspan", "scope"}),
}

# The typographic part of keptStyles in SanitizedHtml.tsx, keep the two in
# step. Margin and padding, which the frontend keeps, are left out, as are the
# sizes: none of these can carry a colour. vertical-align and baseline-shift
# take lengths and can still shift text far within its line; the containment
# on the frontend's .ui-prose keeps that inside the text's box.
STYLE_PROPERTIES = frozenset(
    {
        "text-align",
        "text-align-all",
        "text-align-last",
        "font-weight",
        "font-style",
        "text-decoration-line",
        "vertical-align",
        "alignment-baseline",
        "baseline-shift",
        "baseline-source",
        "white-space",
        "white-space-collapse",
        "white-space-trim",
        "text-wrap-mode",
        "list-style-type",
    }
)

# What a browser ignores in a URL: the leading and trailing C0 controls and
# spaces, and every tab and newline inside it.
_URL_EDGES = "".join(chr(code) for code in range(0x21))
_URL_IGNORED = str.maketrans("", "", "\t\n\r")


def _is_absolute_url(url: str) -> bool:
    """Tell whether the URL names its own host, or is a ``mailto`` address.

    A relative URL resolves against the page that shows the text, so the
    same link or image would lead somewhere else on each page. A web URL
    must therefore start with its scheme and ``//``, so that neither a
    protocol-relative ``//host`` nor ``https:/path``, which a browser reads
    as a path on the page's own host, gets through. A URL that does not
    parse, such as one with an unbalanced ``[`` in its host, is not absolute
    either. An absolute URL may still name the site's own host; that is
    harmless because the admin writes only on a POST with a CSRF token and
    the API authenticates by header, not by cookie.
    """
    try:
        parts = urlsplit(url.strip(_URL_EDGES).translate(_URL_IGNORED))
    except ValueError:
        # nh3 keeps the value when the filter raises, so refuse it here.
        return False
    if parts.scheme == "mailto":
        return True
    return parts.scheme in URL_SCHEMES and bool(parts.netloc)


def _filter_attribute(tag: str, attribute: str, value: str) -> str | None:
    """Drop a link or an image URL that is not absolute, and keep the rest."""
    if attribute in {"href", "src"} and not _is_absolute_url(value):
        return None
    return value


_cleaner = nh3.Cleaner(
    tags=TAGS,
    clean_content_tags={"script", "style"},
    attributes=ATTRIBUTES,
    attribute_filter=_filter_attribute,
    strip_comments=True,
    link_rel="noopener noreferrer",
    tag_attribute_values={"a": {"target": {"_blank"}}},
    url_schemes=URL_SCHEMES,
    filter_style_properties=STYLE_PROPERTIES,
)


def sanitize_html(html: str) -> str:
    """Return the HTML with only the allowed elements, attributes and styles.

    Elements outside the allow-list go but keep their text, except
    ``script`` and ``style``, which go with their content. Comments go, and
    every link gets ``rel="noopener noreferrer"``. A link may open in a new
    tab with ``target="_blank"``, and links and images keep only absolute
    ``http``, ``https`` and ``mailto`` URLs.

    :param html: HTML that an organizer wrote.
    :return: The cleaned HTML.
    """
    return _cleaner.clean(html)
