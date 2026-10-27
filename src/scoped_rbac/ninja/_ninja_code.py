"""
The guard of scoped-rbac's copy of ninja's authentication loop
(``blocks._record_authenticator``), as scrudful guards its copy of
``_run_checks``: the copy is installed only on an operation whose class runs
the code it was written from, recognised by the digest of its source.
"""

import functools
import hashlib
import inspect
import io
import logging
import textwrap
import tokenize

logger = logging.getLogger("scoped_rbac")

#: The digests (:func:`source_digest`) of ninja's ``_run_authentication``
#: that ``blocks._record_authenticator`` copies: ninja 1.7.0 and 1.7.1 (whose
#: sync one awaits an async auth once), the same on Python 3.11 to 3.13.
KNOWN_RUN_AUTHENTICATION = {
    "Operation": frozenset(
        {
            "f8f3bff9009cdc09a5e651bf23168060d084061bf2a64eca975af09b00363517",
            "a07ef4988adebe087dd596db4df8540e67b65b55285c1667fc8cce154a49f298",
        }
    ),
    "AsyncOperation": frozenset(
        {"e403cc7bfd6e5e87e66aa993830a9cf40ae12eec5bb6be58a90c516826d4230b"}
    ),
}

#: Tokens that don't change the code: comments and blank lines.
_IGNORED_TOKENS = frozenset({tokenize.COMMENT, tokenize.NL})
#: Tokens kept by type only (their text is whitespace).
_STRUCTURE_TOKENS = frozenset(
    {tokenize.INDENT, tokenize.DEDENT, tokenize.NEWLINE, tokenize.ENDMARKER}
)


def source_digest(func) -> str | None:
    """The SHA-256 of `func`'s source tokens, insensitive to comments, blank
    lines and its docstring (as scrudful's digest of ninja's ``_run_checks``);
    ``None`` when the source isn't available or can't be read."""
    try:
        source = textwrap.dedent(inspect.getsource(func))
        tokens = [
            token
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
            if token.type not in _IGNORED_TOKENS
        ]
    except (OSError, TypeError, tokenize.TokenError, SyntaxError):
        return None
    digest = hashlib.sha256()
    for token in _without_docstring(tokens):
        text = "" if token.type in _STRUCTURE_TOKENS else token.string
        digest.update(f"{tokenize.tok_name[token.type]}\0{text}\1".encode())
    return digest.hexdigest()


def _without_docstring(tokens):
    """The tokens of a function but its docstring: the strings alone on the
    first line of its body."""
    body = next(
        (
            index + 1
            for index, token in enumerate(tokens)
            if token.type == tokenize.INDENT
        ),
        len(tokens),
    )
    end = body
    while end < len(tokens) and tokens[end].type == tokenize.STRING:
        end += 1
    if end == body or end == len(tokens) or tokens[end].type != tokenize.NEWLINE:
        return tokens
    return tokens[:body] + tokens[end + 1 :]


@functools.cache
def is_known_run_authentication(func, kind: str) -> bool:
    """Whether `func` (an operation class's ``_run_authentication``) is the
    code of ninja's ``kind`` (``"Operation"`` or ``"AsyncOperation"``) the
    copy was written from. Memoized; on a mismatch (another ninja, a subclass
    overriding it) or an unreadable source, a warning is logged once and the
    copy is not installed: every session user is then CSRF-checked."""
    digest = source_digest(func)
    if digest is not None and digest in KNOWN_RUN_AUTHENTICATION[kind]:
        return True
    import ninja

    logger.warning(
        "scoped-rbac does not recognise %s._run_authentication of django-ninja "
        "%s (digest %s): it cannot tell which auth authenticated a request, so "
        "every unsafe request by the session's user is CSRF-checked.",
        kind,
        getattr(ninja, "__version__", "?"),
        digest,
    )
    return False
