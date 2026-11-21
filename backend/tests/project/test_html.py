"""Sanitize the HTML that organizers write."""

import pytest

from rola.common.html import STYLE_PROPERTIES, sanitize_html

REL = 'rel="noopener noreferrer"'


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        pytest.param("<p>Hi<script>alert(1)</script></p>", "<p>Hi</p>", id="script"),
        pytest.param(
            "<style>body { display: none }</style><p>Hi</p>", "<p>Hi</p>", id="style"
        ),
        pytest.param(
            '<p onclick="steal()" onmouseover="steal()">Hi</p>',
            "<p>Hi</p>",
            id="handlers",
        ),
        pytest.param(
            '<a href="javascript:alert(1)">Hi</a>', f"<a {REL}>Hi</a>", id="javascript"
        ),
        pytest.param(
            '<a href="java&#x09;script:alert(1)">Hi</a>',
            f"<a {REL}>Hi</a>",
            id="javascript-tab",
        ),
        pytest.param(
            '<img src="data:image/png;base64,AAAA" alt="A">', '<img alt="A">', id="data"
        ),
        pytest.param(
            '<a href="/django-admin/">Hi</a>', f"<a {REL}>Hi</a>", id="relative-path"
        ),
        pytest.param('<img src="download/" alt="A">', '<img alt="A">', id="relative"),
        pytest.param(
            '<a href="//example.com/">Hi</a>',
            f"<a {REL}>Hi</a>",
            id="protocol-relative",
        ),
        pytest.param(
            '<a href="\\\\example.com/">Hi</a>', f"<a {REL}>Hi</a>", id="backslashes"
        ),
        pytest.param(
            '<img src="//[x/a" alt="A">', '<img alt="A">', id="unparseable-host"
        ),
        pytest.param(
            '<a href="//example.com／path">Hi</a>',
            f"<a {REL}>Hi</a>",
            id="host-with-fullwidth-slash",
        ),
        pytest.param(
            '<img src="https:/django-admin/" alt="A">',
            '<img alt="A">',
            id="scheme-without-host",
        ),
        pytest.param(
            '<a href="ftp://example.com/">Hi</a>', f"<a {REL}>Hi</a>", id="other-scheme"
        ),
        pytest.param(
            '<p class="rl-overlay" id="main">Hi</p>', "<p>Hi</p>", id="class-and-id"
        ),
        pytest.param('<p data-x="1">Hi</p>', "<p>Hi</p>", id="data-attribute"),
        pytest.param(
            '<iframe src="https://example.com/"></iframe><p>Hi</p>',
            "<p>Hi</p>",
            id="iframe",
        ),
        pytest.param('<svg><circle r="1"/></svg><p>Hi</p>', "<p>Hi</p>", id="svg"),
        pytest.param("<h1>Title</h1>", "Title", id="h1"),
        pytest.param('<font color="red">Hi</font>', "Hi", id="font"),
        pytest.param(
            '<form action="https://example.com/"><input name="a"><button>Pay</button></form>',
            "Pay",
            id="form",
        ),
        pytest.param(
            '<p style="color: red; background: url(https://example.com/)">Hi</p>',
            '<p style="">Hi</p>',
            id="colours",
        ),
        pytest.param(
            '<p style="margin: -100vh; padding: 100vh">Hi</p>',
            '<p style="">Hi</p>',
            id="margins",
        ),
        pytest.param(
            '<p style="width: 100vw; position: fixed">Hi</p>',
            '<p style="">Hi</p>',
            id="layout",
        ),
        pytest.param(
            '<a href="https://example.com/" target="_top">Hi</a>',
            f'<a href="https://example.com/" {REL}>Hi</a>',
            id="target-top",
        ),
        pytest.param(
            '<a href="https://example.com/" rel="opener">Hi</a>',
            f'<a href="https://example.com/" {REL}>Hi</a>',
            id="rel",
        ),
        pytest.param("<!-- a comment --><p>Hi</p>", "<p>Hi</p>", id="comment"),
    ],
)
def test_sanitize_html_removes(html, expected):
    assert sanitize_html(html) == expected


@pytest.mark.parametrize(
    "html",
    [
        pytest.param(
            "<h2>Rules</h2><p><strong>Bold</strong>, <em>italic</em>, <b>b</b>, <i>i</i>, "
            "<u>u</u>, <s>s</s>, <del>del</del>, <ins>ins</ins>, <mark>mark</mark>, "
            "<small>small</small>, <sub>1</sub><sup>2</sup>, <code>code</code>, "
            '<kbd>kbd</kbd>, <abbr title="Abbreviation">abbr</abbr>, <q>q</q>, '
            "<cite>cite</cite><br></p>",
            id="inline",
        ),
        pytest.param(
            "<h3>A</h3><h4>B</h4><h5>C</h5><h6>D</h6><hr><blockquote><p>Quote</p></blockquote>"
            "<pre>pre</pre><div><span>span</span></div>",
            id="blocks",
        ),
        pytest.param(
            "<ul><li>One</li></ul><ol><li>Two</li></ol><dl><dt>Term</dt><dd>Definition</dd></dl>",
            id="lists",
        ),
        pytest.param(
            '<table><caption>Prizes</caption><colgroup><col span="2"></colgroup>'
            '<thead><tr><th scope="col" colspan="2">Place</th></tr></thead>'
            '<tbody><tr><td rowspan="2">1</td><td>Gold</td></tr></tbody>'
            "<tfoot><tr><td>All</td></tr></tfoot></table>",
            id="table",
        ),
        pytest.param(
            '<figure><img src="https://example.com/a.jpg" alt="A" width="640" height="480">'
            "<figcaption>Caption</figcaption></figure>",
            id="image",
        ),
        pytest.param(
            '<p lang="sl" dir="ltr" title="Title">'
            '<a href="https://example.com/rules" hreflang="sl" target="_blank" '
            f'{REL}>Rules</a> and <a href="mailto:jury@example.com" {REL}>the jury</a></p>',
            id="links",
        ),
        pytest.param(
            '<p style="text-align:center;font-weight:bold;font-style:italic;'
            'text-decoration-line:underline;white-space:nowrap">Hi</p>'
            '<ol style="list-style-type:lower-roman"><li>One</li></ol>'
            '<p><span style="vertical-align:super">2</span></p>',
            id="styles",
        ),
    ],
)
def test_sanitize_html_keeps_allowed_markup(html):
    assert sanitize_html(html) == html


def test_sanitize_html_keeps_only_the_allowed_style_declarations():
    html = (
        '<p style="color: red; font-weight: bold; margin: 0; text-align: center">Hi</p>'
    )

    assert sanitize_html(html) == '<p style="font-weight:bold;text-align:center">Hi</p>'


def test_sanitize_html_adds_rel_to_links():
    html = '<a href="https://example.com/">Hi</a>'

    assert sanitize_html(html) == f'<a href="https://example.com/" {REL}>Hi</a>'


def test_sanitize_html_keeps_text_escaped():
    assert sanitize_html("1 < 2 & <b>3</b>") == "1 &lt; 2 &amp; <b>3</b>"


def test_style_properties_are_typographic():
    # The frontend twin, SanitizedHtml.tsx, also keeps margin, padding and
    # sizes; the server keeps none of them.
    expected = {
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

    assert expected == STYLE_PROPERTIES
