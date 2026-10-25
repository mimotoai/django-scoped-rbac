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

#: The only response headers compared.
KEPT_HEADERS = ("ETag", "Last-Modified", "Link", "Location", "Allow", "Content-Type")

_PREFIXES = ("scoped-rbac/", "example/")


@dataclass
class Exchange:
    status: int
    headers: dict[str, str]
    body: Any


def call(front_end, user, method, path, *, json=None, headers=None) -> Exchange:
    """
    Send `method` `path` to `front_end`'s mount as `user` (``None``: anonymous).

    `path` starts with ``scoped-rbac/`` (scoped-rbac's own endpoints) or
    ``example/`` (the worked example) and may carry a query string. `json` is sent
    as an ``application/json`` body, `headers` as request headers.
    """
    if not path.startswith(_PREFIXES):
        raise ValueError(f"path must start with one of {_PREFIXES}: {path!r}")
    mount = MOUNTS[front_end]
    client = Client()
    if user is not None:
        client.force_login(user)
    kwargs = {"headers": dict(headers or {})}
    if json is not None:
        kwargs["data"] = jsonlib.dumps(json)
        kwargs["content_type"] = "application/json"
    response = client.generic(method, mount + path, **kwargs)
    return Exchange(
        status=response.status_code,
        headers=_headers(response, mount),
        body=_normalized(_body(response), mount),
    )


def _headers(response, mount):
    kept = {}
    for name in KEPT_HEADERS:
        value = response.headers.get(name)
        if value is None:
            continue
        if name == "Link":
            value = ", ".join(sorted(split_links(value)))
        kept[name] = value.replace(mount, MOUNT)
    return kept


def split_links(value):
    """The link-values of a Link field value (no URL here holds ``", <"``)."""
    return [part if part.startswith("<") else "<" + part for part in value.split(", <")]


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
