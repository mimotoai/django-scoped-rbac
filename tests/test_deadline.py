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
