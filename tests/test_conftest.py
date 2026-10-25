"""The checks tests/conftest.py makes of every test."""

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

REPOSITORY = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "traced, change",
    [
        (False, "sys.settrace(lambda *args: None)"),
        # As under coverage, whose trace function the test removes.
        (True, "sys.settrace(None)"),
    ],
    ids=["untraced", "traced"],
)
def test_a_test_that_changes_the_trace_function_fails(tmp_path, traced, change):
    """And one that puts it back passes (the trace function would be coverage's,
    which measures nothing after it is replaced)."""
    (tmp_path / "conftest.py").write_text(
        textwrap.dedent(
            f"""
            import sys
            sys.path.insert(0, {str(REPOSITORY)!r})
            from tests.conftest import trace_function_is_kept  # noqa: F401

            if {traced}:
                sys.settrace(lambda *args: None)
            """
        )
    )
    (tmp_path / "test_trace.py").write_text(
        textwrap.dedent(
            f"""
            import sys

            def test_changes_it():
                {change}

            def test_puts_it_back():
                previous = sys.gettrace()
                {change}
                sys.settrace(previous)
            """
        )
    )

    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-rA", "-q"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert run.returncode == 1, run.stdout
    assert "PASSED test_trace.py::test_puts_it_back" in run.stdout
    assert "ERROR test_trace.py::test_changes_it" in run.stdout
    assert "the test changed the trace function" in run.stdout
