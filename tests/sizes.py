"""Sizes (and the bytecode count) shared by the tests."""

import sys

WIDE = 70
"""How many entries the tests of many entries use (keys, contexts, conditions,
roles, list items): more than any small cut-off a regression might have, such as
handling only the first 8, 16, 32 or 64 entries."""


def bytecodes(function):
    """The number of Python bytecodes `function()` executes."""
    count = 0

    def tracer(frame, event, arg):
        nonlocal count
        frame.f_trace_opcodes = True
        if event == "opcode":
            count += 1
        return tracer

    previous = sys.gettrace()
    sys.settrace(tracer)
    try:
        function()
    finally:
        sys.settrace(previous)
    return count
