from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("django-scoped-rbac")
except PackageNotFoundError:  # not installed, e.g. run from a bare source tree
    __version__ = "0+unknown"
