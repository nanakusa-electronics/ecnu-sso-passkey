"""ECNU SSO endpoints and server-rendered page metadata."""

from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .errors import SSORequestError


class PageMetadata(HTMLParser):
    """Read named hidden fields and ECNU's server-rendered metadata elements."""

    def __init__(self, html: str):
        super().__init__(convert_charrefs=True)
        self.fields = {}
        self.elements = {}
        self._stack = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value", "")
        if tag not in ("input", "meta", "link", "br", "img", "hr", "source"):
            self._stack.append((tag, attrs.get("id")))
        if attrs.get("id"):
            self.elements.setdefault(attrs["id"], "")

    def handle_endtag(self, tag):
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index][0] == tag:
                del self._stack[index:]
                break

    def handle_data(self, data):
        for _, element_id in self._stack:
            if element_id:
                self.elements[element_id] += data

    def text(self, element_id):
        return self.elements.get(element_id, "").strip()


def execution_value(html: str) -> str:
    page = PageMetadata(html)
    if page.text("riskSystemSwitch") == "USTC":
        raise SSORequestError("This login flow requires browser risk verification")
    value = page.text("login-page-flowkey") or page.fields.get("execution")
    if not value:
        raise SSORequestError("ECNU login page has no execution token")
    return value


def account_username(html: str) -> str:
    return PageMetadata(html).text("ps-username")


def expect_mapping(value, field_name):
    if not isinstance(value, dict):
        raise SSORequestError("Expected an object for " + field_name)
    return value


def require_success(value, action):
    data = expect_mapping(value, action)
    if data.get("success") is not True:
        # Do not include server bodies, which may contain session tokens.
        raise SSORequestError(action + " was rejected by ECNU SSO")
    return data


def finish_url(base_url, actions):
    actions = expect_mapping(actions, "ceremony actions")
    value = actions.get("finish")
    if not isinstance(value, str) or not value:
        raise SSORequestError("Missing ceremony finish URL")
    result = urljoin(base_url + "/", value)
    parsed = urlsplit(result)
    if (
        (parsed.scheme, parsed.netloc)
        != (urlsplit(base_url).scheme, urlsplit(base_url).netloc)
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise SSORequestError("Ceremony finish URL must stay on the SSO origin")
    return result
