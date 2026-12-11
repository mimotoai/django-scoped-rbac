"""The runnable example of ``docs/engine.rst`` runs, and says what it claims."""

import re
from pathlib import Path

from scoped_rbac import config

DOC = Path(__file__).resolve().parents[2] / "docs" / "engine.rst"


def _example():
    text = DOC.read_text()
    blocks = re.findall(
        r"^\.\. code-block:: python\n\n((?:(?:    .*)?\n)+)", text, re.MULTILINE
    )
    assert len(blocks) == 1, "docs/engine.rst must hold exactly one python example"
    return "\n".join(line[4:] for line in blocks[0].splitlines())


def test_the_engine_doc_example_runs():
    namespace = {}
    try:
        exec(compile(_example(), str(DOC), "exec"), namespace)
    finally:
        config.reset()
    assert namespace["allowed"] is True
    assert namespace["denied"] is False
    assert namespace["readable"] is True
