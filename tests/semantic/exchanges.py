"""
The shared exchange helper of the conformance suite: one HTTP request to a front
end's mount, and its response reduced to what both front ends must agree on.
"""

import json as jsonlib
from dataclasses import dataclass
from typing import Any

from django.test import Client

#: Each front end's mount in the test URLconf (tests/urls.py).
MOUNTS = {"drf": "/drf/", "ninja": "/ninja/"}

#: The placeholder the mount prefix becomes, in bodies and headers.
MOUNT = "{mount}"

#: The relation of the HTTP Schema Resource link scrudful (0.10) adds to every
#: response of a described path.
HSR_REL = "https://w3id.org/semantic-http/ns#http-schema-resource-document"

#: The placeholder the HSR link's target becomes in ``Link``: each front end
#: serves its HSRs at URLs of its own (DRF's ``hsr_urls()`` by URL name at the
#: root, ninja's ``ScrudfulRouter`` by path under the router), so only the
#: target differs; the relation and the type are compared, and the documents by
#: ``test_parity.test_same_http_schema_resource``.
HSR = "{hsr}"

#: The HSR link of a described path's responses, its target masked.
HSR_LINK = f'<{HSR}>; rel="{HSR_REL}"; type="application/json"'

#: The only response headers compared.
KEPT_HEADERS = ("ETag", "Last-Modified", "Link", "Location", "Allow", "Content-Type")

#: The response headers the parity suite ignores (with ``every_header``): those
#: the design's normalization drops. Framework cookies are ``Set-Cookie``.
IGNORED_HEADERS = ("Date", "Vary", "WWW-Authenticate", "Set-Cookie")

_PREFIXES = ("scoped-rbac/", "example/")

#: The headers of an error response that its body decides.
_ERROR_BODY_HEADERS = ("content-type", "content-length", "link")


@dataclass
class Exchange:
    status: int
    headers: dict[str, str]
    body: Any


def call(
    front_end,
    user,
    method,
    path,
    *,
    json=None,
    headers=None,
    client=None,
    content=None,
    content_type=None,
    every_header=False,
    compare_errors=True,
) -> Exchange:
    """
    Send `method` `path` to `front_end`'s mount as `user` (``None``: anonymous).

    `path` starts with ``scoped-rbac/`` (scoped-rbac's own endpoints) or
    ``example/`` (the worked example) and may carry a query string. `json` is sent
    as an ``application/json`` body, `headers` as request headers.

    `client` is the Django test ``Client`` to send with (default: a new one),
    `content` a raw body (``str`` or ``bytes``) sent instead of `json`, and
    `content_type` the body's media type (default ``application/json`` for
    `json`, ``application/octet-stream`` for `content`).

    With `every_header` (the parity suite), the exchange keeps every response
    header but :data:`IGNORED_HEADERS`, as sent (a ``Content-Length`` is that of
    the body with the mount replaced: for a HEAD, of the body of the same request
    sent as a GET), and the body as text (``None`` when empty), with the mount
    replaced: nothing else is normalized.

    With `compare_errors` false (a front end that opted out of uniform errors,
    ``SCOPED_RBAC["UNIFORM_ERRORS"]``), an error response (status 400 or more)
    keeps its status and its headers but ``Content-Type``, ``Content-Length`` and
    ``Link`` (those of the error body), and its body is ``None``: only what both
    front ends still agree on is compared.
    """
    if not path.startswith(_PREFIXES):
        raise ValueError(f"path must start with one of {_PREFIXES}: {path!r}")
    mount = MOUNTS[front_end]
    if client is None:
        client = Client()
    if user is not None:
        client.force_login(user)
    kwargs = {"headers": dict(headers or {})}
    if content is not None:
        kwargs["data"] = content
        kwargs["content_type"] = content_type or "application/octet-stream"
    elif json is not None:
        kwargs["data"] = jsonlib.dumps(json)
        kwargs["content_type"] = content_type or "application/json"
    response = client.generic(method, mount + path, **kwargs)
    if not compare_errors and response.status_code >= 400:
        headers = (
            _every_header(response, mount, None)
            if every_header
            else _headers(response, mount)
        )
        return Exchange(
            status=response.status_code,
            headers={
                name: value
                for name, value in headers.items()
                if name.lower() not in _ERROR_BODY_HEADERS
            },
            body=None,
        )
    if every_header:
        text = response.content.decode() if response.content else None
        length_of = text
        if method == "HEAD" and response.has_header("Content-Length"):
            # The body a HEAD leaves out is the GET's: its Content-Length counts
            # the mount too.
            get = client.generic("GET", mount + path, **kwargs)
            assert get.status_code == response.status_code, get
            length_of = get.content.decode()
        return Exchange(
            status=response.status_code,
            headers=_every_header(response, mount, length_of),
            body=None if text is None else text.replace(mount, MOUNT),
        )
    return Exchange(
        status=response.status_code,
        headers=_headers(response, mount),
        body=_normalized(_body(response), mount),
    )


def hsr_get(front_end, path):
    """The GET of the HTTP Schema Resource `front_end` links `path` to (its
    OPTIONS's HSR link), as :func:`call` reduces it."""
    mount = MOUNTS[front_end]
    client = Client()
    target = hsr_target(client.options(mount + path).headers.get("Link", ""))
    assert target, f"no HSR link for {path}"
    response = client.get(target)
    return Exchange(
        status=response.status_code,
        headers=_headers(response, mount),
        body=_normalized(_body(response), mount),
    )


def _every_header(response, mount, text):
    """`response`'s headers but the ignored ones, with the mount replaced; its
    ``Content-Length`` is that of `text` (its body, or a HEAD's GET body) with
    the mount replaced."""
    kept = {}
    for name, value in response.headers.items():
        if name.lower() in {ignored.lower() for ignored in IGNORED_HEADERS}:
            continue
        if name.lower() == "content-length" and text is not None:
            if int(value) != len(text.encode()):
                raise AssertionError(f"Content-Length {value} is not the body's")
            value = str(len(text.replace(mount, MOUNT).encode()))
        if name.lower() == "link":
            value = masked_hsr(value)
        kept[name] = value.replace(mount, MOUNT)
    return kept


def _headers(response, mount):
    kept = {}
    for name in KEPT_HEADERS:
        value = response.headers.get(name)
        if value is None:
            continue
        if name == "Link":
            value = ", ".join(sorted(split_links(masked_hsr(value))))
        kept[name] = value.replace(mount, MOUNT)
    return kept


def split_links(value):
    """The link-values of a Link field value (no URL here holds ``", <"``)."""
    return [part if part.startswith("<") else "<" + part for part in value.split(", <")]


def hsr_target(value):
    """The target of the HSR link of the Link field value `value`, or ``None``."""
    for link in split_links(value):
        if f'rel="{HSR_REL}"' in link:
            return link[1 : link.index(">")]
    return None


def masked_hsr(value):
    """The Link field value `value` with its HSR link's target :data:`HSR`."""
    return ", ".join(
        f"<{HSR}>{link[link.index('>') + 1 :]}" if f'rel="{HSR_REL}"' in link else link
        for link in split_links(value)
    )


def _body(response):
    content = response.content
    if not content:
        return None
    content_type = response.headers.get("Content-Type", "")
    if "json" in content_type:
        return jsonlib.loads(content)
    return content.decode()


def _normalized(value, mount):
    if isinstance(value, str):
        return value.replace(mount, MOUNT)
    if isinstance(value, list):
        return [_normalized(item, mount) for item in value]
    if isinstance(value, dict):
        return {
            _normalized(key, mount): _normalized(item, mount)
            for key, item in value.items()
        }
    return value
