"""A deadline for tests of work that a regression could make take very long."""

import contextlib
import signal
import time

MODES = {
    # timer, signal, clock
    False: (signal.ITIMER_REAL, signal.SIGALRM, time.monotonic),
    True: (signal.ITIMER_PROF, signal.SIGPROF, time.process_time),
}


def _absorb(signum, frame):
    """Take a signal of a cancelled deadline."""


# How long a timer that was about to fire, or had fired, can still deliver its
# signal after it is cancelled: about 0.1 ms on macOS; more, to allow for load.
LATE = 0.002


# For each mode, the deadlines (seconds) the current one is in, outermost first.
_OUTER = {False: [], True: []}


@contextlib.contextmanager
def deadline(seconds, cpu=False):
    """Raise ``TimeoutError`` in the block if it runs for more than `seconds` of
    wall time, or of the process's CPU time if `cpu` (POSIX only, in the main
    thread). Deadlines nest: an outer deadline still applies inside an inner one,
    and keeps the time it has left when the inner one ends."""
    timer, signum, clock = MODES[cpu]
    outer_left, _ = signal.getitimer(timer)  # 0 if there is no outer deadline.
    start = clock()
    # The deadline that runs out first, which the timer is set for: this one, or
    # (if it has less time left) the one this is in.
    first = seconds
    if outer_left and outer_left < seconds and _OUTER[cpu]:
        first = _OUTER[cpu][-1]

    def expire(signum, frame):
        raise TimeoutError(f"took more than {first} s")

    _OUTER[cpu].append(first)
    previous = signal.signal(signum, expire)
    try:
        # In the try, so that a timer firing at once is cleaned up too.
        signal.setitimer(timer, min(seconds, outer_left) if outer_left else seconds)
        yield
    finally:
        # The timer may fire before it is cancelled; then cancel it again. The
        # block is over, so that time out is not raised. A signal of a timer that
        # had (almost) run out may still arrive after it is cancelled: a handler
        # that does nothing takes it while we wait a little (not SIG_IGN, with
        # which Python reports a pending signal as an error), rather than the
        # previous handler, which by default ends the process.
        while True:
            try:
                left, _ = signal.setitimer(timer, 0)
                signal.signal(signum, _absorb)
                if left < 5 * LATE:
                    time.sleep(LATE)  # For a signal already on its way.
                signal.signal(signum, previous)
                if outer_left:
                    left = outer_left - (clock() - start)
                    signal.setitimer(timer, max(left, 1e-6))
                break
            except TimeoutError:
                continue
        _OUTER[cpu].pop()
