"""The deadline helper used by the cost and hang tests (tests/deadline.py)."""

import signal
import time

import pytest

from .. import deadline as module
from ..deadline import deadline

MODES = {
    False: (signal.ITIMER_REAL, signal.SIGALRM),
    True: (signal.ITIMER_PROF, signal.SIGPROF),
}


# How much more a timer can read than it was set to: Linux rounds timer values up
# to its clock's resolution (e.g. a CPU timer set to 30 s reads 30.000991).
TIMER_ROUNDING = 0.05


def state(cpu):
    timer, signum = MODES[cpu]
    return signal.getitimer(timer), signal.getsignal(signum)


def busy(seconds):
    start = time.process_time()
    while time.process_time() - start < seconds:
        pass


@pytest.fixture(params=[False, True], ids=["wall", "cpu"])
def cpu(request):
    """The mode; a signal that reaches the handler from before the test (which
    by default ends the process) fails the test instead, as does a timer left on
    (which is then switched off, not to end a later test)."""
    timer, signum = MODES[request.param]
    stray = []
    original = signal.signal(signum, lambda *args: stray.append(True))
    try:
        before = state(request.param)
        yield request.param
        assert state(request.param) == before
        assert not stray, "a signal reached the handler from before"
    finally:
        signal.setitimer(timer, 0)
        signal.signal(signum, original)


def test_a_block_that_ends_in_time(cpu):
    with deadline(5, cpu=cpu):
        pass


def test_a_failing_block_keeps_its_exception(cpu):
    with pytest.raises(ValueError, match="mine"), deadline(5, cpu=cpu):
        raise ValueError("mine")


def test_a_block_that_takes_too_long(cpu):
    with pytest.raises(TimeoutError), deadline(0.05, cpu=cpu):
        busy(5)


def test_cpu_time_does_not_count_waiting():
    with deadline(0.1, cpu=True):
        time.sleep(0.3)


def test_wall_time_counts_waiting():
    with pytest.raises(TimeoutError), deadline(0.1):
        time.sleep(2)


def test_an_outer_deadline_still_applies_after_an_inner_one(cpu):
    with pytest.raises(TimeoutError), deadline(0.2, cpu=cpu):
        with deadline(5, cpu=cpu):
            pass
        busy(2)


def test_an_outer_deadline_applies_inside_an_inner_one(cpu):
    start = time.monotonic()
    with pytest.raises(TimeoutError), deadline(0.1, cpu=cpu):
        with deadline(5, cpu=cpu):
            busy(2)
    assert time.monotonic() - start < 1


def test_an_inner_deadline_applies_and_the_outer_one_continues(cpu):
    with deadline(5, cpu=cpu):
        with pytest.raises(TimeoutError), deadline(0.05, cpu=cpu):
            busy(2)
        timer, _ = MODES[cpu]
        remaining, _ = signal.getitimer(timer)
        assert 0 < remaining <= 5 + TIMER_ROUNDING


def test_a_timer_that_fires_while_cleaning_up_is_cancelled(cpu, monkeypatch):
    """The timer can fire after the block, before it is cancelled: that neither
    raises nor stops the clean-up."""
    setitimer, fired = signal.setitimer, []

    def firing_once(timer, seconds, *args):
        if seconds == 0 and not fired:
            fired.append(True)
            signal.raise_signal(MODES[cpu][1])
        return setitimer(timer, seconds, *args)

    monkeypatch.setattr(module.signal, "setitimer", firing_once)

    with deadline(5, cpu=cpu):
        pass

    assert fired


LOOP = """
import sys, time
sys.path.insert(0, sys.argv[1])
from deadline import deadline
end = time.monotonic() + float(sys.argv[3])
while time.monotonic() < end:
    try:
        with deadline(1e-6, cpu=sys.argv[2] == "cpu"):
            pass
    except TimeoutError:
        pass
"""


@pytest.mark.parametrize("mode, seconds", [("wall", 5), ("cpu", 1)])
def test_a_timer_that_fires_as_it_is_cancelled_cannot_kill_the_process(mode, seconds):
    """A signal generated just before the timer is cancelled can arrive after; it
    must not meet the default action (which ends the process) or a deadline that
    has ended. (On macOS, before the fix, about 9 runs in 10 of the wall-time
    loop failed within 5 s.)"""
    import subprocess
    import sys
    from pathlib import Path

    tests = str(Path(__file__).parent.parent)
    run = subprocess.run(
        [sys.executable, "-c", LOOP, tests, mode, str(seconds)],
        capture_output=True,
        timeout=60,
    )

    assert run.returncode == 0, (run.returncode, run.stderr[-500:])


def test_a_timeout_names_the_deadline_that_ran_out(cpu):
    with pytest.raises(TimeoutError, match=r"more than 0\.1 s"), deadline(0.1, cpu=cpu):
        with deadline(5, cpu=cpu):
            busy(2)
    with deadline(5, cpu=cpu):
        with pytest.raises(TimeoutError, match=r"more than 0\.05 s"):
            with deadline(0.05, cpu=cpu):
                busy(2)


def test_the_outer_deadline_keeps_only_the_time_it_has_left(cpu):
    """An inner deadline does not give the outer one its full time again."""
    with pytest.raises(TimeoutError, match=r"more than 0\.3 s"), deadline(0.3, cpu=cpu):
        with deadline(5, cpu=cpu):
            busy(0.2)
        timer, _ = MODES[cpu]
        left, _ = signal.getitimer(timer)
        assert 0 < left < 0.15 + TIMER_ROUNDING
        busy(0.2)


def test_a_cpu_deadline_counts_only_cpu_time_across_an_inner_one():
    with deadline(0.3, cpu=True):
        with deadline(5, cpu=True):
            time.sleep(0.25)  # Not CPU time.
        busy(0.2)


NESTED = """
import signal, sys, time
sys.path.insert(0, sys.argv[1])
import deadline as module
cpu = sys.argv[2] == "cpu"
timer, signum = module.MODES[cpu][0], module.MODES[cpu][1]
original = signal.getsignal(signum)
end = time.monotonic() + float(sys.argv[3])
iterations = 0
while time.monotonic() < end:
    iterations += 1
    try:
        with module.deadline(0.001, cpu=cpu):
            with module.deadline(1e-6, cpu=cpu):
                pass
    except TimeoutError:
        pass
    left = signal.getitimer(timer)
    handler = signal.getsignal(signum)
    if left != (0.0, 0.0) or handler is not original or module._OUTER[cpu]:
        print("left behind after", iterations, left, handler, module._OUTER[cpu])
        sys.exit(1)
"""


@pytest.mark.parametrize("mode", ["wall", "cpu"])
def test_nested_deadlines_leave_nothing_behind(mode):
    """After each pair of nested deadlines, the timer is off, the handler is the
    original and no deadline is left on the stack, whenever the timers fire."""
    import subprocess
    import sys
    from pathlib import Path

    run = subprocess.run(
        [sys.executable, "-c", NESTED, str(Path(__file__).parent.parent), mode, "4"],
        capture_output=True,
        timeout=60,
    )

    assert run.returncode == 0, (run.returncode, run.stdout[-500:], run.stderr[-500:])


def fire_at(event, cpu):
    """Run nested deadlines, raising their signal (as the timer would) at the
    `event`-th line run in the deadline code while a timer is on, or a deadline's
    handler is (a signal can arrive a little after its timer is cancelled). True
    if there was such a line."""
    import sys

    timer, signum = MODES[cpu]
    original = signal.getsignal(signum)
    seen = [0]
    fired = [False]

    def can_fire():
        return signal.getitimer(timer)[0] > 0 or signal.getsignal(signum) != original

    def tracer(frame, what, arg):
        if frame.f_code.co_filename != module.__file__:
            return tracer
        if what == "line" and not fired[0] and can_fire():
            seen[0] += 1
            if seen[0] == event:
                fired[0] = True
                signal.raise_signal(signum)
        return tracer

    previous = sys.gettrace()
    sys.settrace(tracer)
    try:
        try:
            with deadline(5, cpu=cpu):
                with deadline(5, cpu=cpu):
                    pass
        except TimeoutError:
            pass
    finally:
        sys.settrace(previous)
    return fired[0]


def test_a_timer_firing_at_any_line_leaves_nothing_behind(cpu):
    timer, signum = MODES[cpu]
    original = signal.getsignal(signum)
    event = 1
    while fire_at(event, cpu):
        assert signal.getitimer(timer) == (0.0, 0.0), event
        assert signal.getsignal(signum) is original, event
        assert module._OUTER[cpu] == [], event
        event += 1
    assert event > 10


def test_a_timer_that_fires_in_a_deadlines_own_code_fires_again(cpu):
    """A deadline does not raise in its own code, but the time is still up: the
    deadline in force raises soon after, in its block."""
    import sys

    timer, signum = MODES[cpu]
    previous = sys.gettrace()  # E.g. coverage's.

    def tracer(frame, what, arg):
        if frame.f_code is deadline.__exit__.__code__ and what == "return":
            sys.settrace(previous)
            signal.raise_signal(signum)  # After the outer timer is set again.
        return tracer

    try:
        with pytest.raises(TimeoutError, match=r"more than 5 s"):
            with deadline(5, cpu=cpu):
                with deadline(5, cpu=cpu):
                    sys.settrace(tracer)
                busy(1)
    finally:
        sys.settrace(previous)


def test_an_outer_deadline_whose_time_ran_out_in_an_inner_one_raises(cpu, monkeypatch):
    """When an inner deadline ends after the outer one's time is up, the outer
    timer is set again (for a moment, not switched off)."""
    timer, signum, clock = module.MODES[cpu]
    later = [0]
    monkeypatch.setitem(module.MODES, cpu, (timer, signum, lambda: clock() + later[0]))

    with pytest.raises(TimeoutError, match=r"more than 5 s"), deadline(5, cpu=cpu):
        with deadline(10, cpu=cpu):
            later[0] = 6  # As if 6 s had passed in the inner block.
        busy(1)


MIXED = """
import signal, sys, time
sys.path.insert(0, sys.argv[1])
import deadline as module
from deadline import deadline

ROUNDING = float(sys.argv[2])

def off():
    return [signal.getitimer(t) for t in (signal.ITIMER_REAL, signal.ITIMER_PROF)]

def busy(seconds):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        pass

for outer, inner in ((False, True), (True, False)):
    (outer_timer, outer_signal), inner_timer = module.MODES[outer][:2], module.MODES[inner][0]
    with deadline(30, cpu=outer) as kept:
        with deadline(20, cpu=inner):
            assert signal.getitimer(outer_timer)[0] > 0
        # The inner one has ended: its timer is off; the outer one's timer has
        # (about) the time it had, and its handler is in place.
        assert signal.getitimer(inner_timer) == (0.0, 0.0), inner
        left = signal.getitimer(outer_timer)[0]
        assert 25 < left <= 30 + ROUNDING, left
        assert signal.getsignal(outer_signal) == kept._expire, signal.getsignal(outer_signal)
        assert module._OUTER[inner] == [] and len(module._OUTER[outer]) == 1
    assert off() == [(0.0, 0.0), (0.0, 0.0)], (outer, off())
    assert module._OUTER == {False: [], True: []}

    # And the outer one still raises in its block when its time is up.
    try:
        with deadline(0.3, cpu=outer):
            with deadline(10, cpu=inner):
                pass
            busy(5)
    except TimeoutError as e:
        assert "more than 0.3 s" in str(e), e
    else:
        raise AssertionError(f"the outer deadline did not fire ({outer=})")
    assert off() == [(0.0, 0.0), (0.0, 0.0)], (outer, off())
print("ok")
"""


def test_a_deadline_of_one_mode_in_one_of_the_other_keeps_them_apart():
    """Each mode has its own timer and stack. (In a subprocess: a timer left on
    in the wrong mode would end the process.)"""
    import subprocess
    import sys
    from pathlib import Path

    run = subprocess.run(
        [
            sys.executable,
            "-c",
            MIXED,
            str(Path(__file__).parent.parent),
            str(TIMER_ROUNDING),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert (run.returncode, run.stdout.strip()) == (0, "ok"), run.stderr[-800:]
