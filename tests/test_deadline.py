"""The deadline helper used by the cost and hang tests (tests/deadline.py)."""

import signal
import time

import pytest

from . import deadline as module
from .deadline import deadline

MODES = {
    False: (signal.ITIMER_REAL, signal.SIGALRM),
    True: (signal.ITIMER_PROF, signal.SIGPROF),
}


def state(cpu):
    timer, signum = MODES[cpu]
    return signal.getitimer(timer), signal.getsignal(signum)


def busy(seconds):
    start = time.process_time()
    while time.process_time() - start < seconds:
        pass


@pytest.fixture(params=[False, True], ids=["wall", "cpu"])
def cpu(request):
    before = state(request.param)
    yield request.param
    assert state(request.param) == before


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
        assert 0 < remaining <= 5


def test_a_timer_that_fires_while_cleaning_up_is_cancelled(cpu, monkeypatch):
    """The timer can fire after the block, before it is cancelled."""
    setitimer, fired = signal.setitimer, []

    def firing_once(timer, seconds, *args):
        if seconds == 0 and not fired:
            fired.append(True)
            raise TimeoutError("fired while cleaning up")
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

    tests = str(Path(__file__).parent)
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
        assert 0 < left < 0.15
        busy(0.2)


def test_a_cpu_deadline_counts_only_cpu_time_across_an_inner_one():
    with deadline(0.3, cpu=True):
        with deadline(5, cpu=True):
            time.sleep(0.25)  # Not CPU time.
        busy(0.2)
