"""A deadline for tests of work that a regression could make take very long."""

import signal
import time

MODES = {
    # timer, signal, clock
    False: (signal.ITIMER_REAL, signal.SIGALRM, time.monotonic),
    True: (signal.ITIMER_PROF, signal.SIGPROF, time.process_time),
}

# How long a timer that was about to fire, or had fired, can still deliver its
# signal after it is cancelled: about 0.1 ms on macOS; more, to allow for load.
LATE = 0.002

# For each mode, the deadlines in force, outermost first.
_OUTER = {False: [], True: []}


class deadline:  # noqa: N801 (used like a function)
    """Raise ``TimeoutError`` in the block if it runs for more than `seconds` of
    wall time, or of the process's CPU time if `cpu` (POSIX only, in the main
    thread). Deadlines nest: an outer deadline still applies inside an inner one,
    and keeps the time it has left when the inner one ends.

    The timer may fire at any point, also while a deadline is set up or cleaned
    up. In a deadline's own code, the handler then only sets the timer again for
    a little later, unless the deadline is being cleaned up: so a deadline raises
    only in a block that is running, its clean-up always runs to the end, and
    afterwards the timer, its handler and the deadlines in force are as they were.
    """

    def __init__(self, seconds, cpu=False):
        self.seconds = seconds
        self.cpu = cpu

    def __enter__(self):
        timer, signum, clock = MODES[self.cpu]
        outer = _OUTER[self.cpu]
        self.ending = False
        # When the time is up: this deadline's, or (if it ends first) the one
        # this is in; `first` names the deadline that ends first.
        self.end, self.first = clock() + self.seconds, self.seconds
        if outer and outer[-1].end < self.end:
            self.end, self.first = outer[-1].end, outer[-1].first
        # What the clean-up undoes is all recorded before the timer is set.
        outer.append(self)
        self.previous = signal.signal(signum, self._expire)
        signal.setitimer(timer, _left(self))
        return self

    def __exit__(self, *exc_info):
        timer, signum, _ = MODES[self.cpu]
        outer = _OUTER[self.cpu]
        self.ending = True  # From here, the handler does nothing.
        # A signal of a timer that had (almost) run out may still arrive after it
        # is cancelled: our handler takes it while we wait a little, rather than
        # the previous one, which by default ends the process.
        left, _ = signal.setitimer(timer, 0)
        if left < 5 * LATE:
            time.sleep(LATE)
        outer.remove(self)
        signal.signal(signum, self.previous)
        if outer:
            signal.setitimer(timer, _left(outer[-1]))
        return False

    def _expire(self, signum, frame):
        """The timer's handler while this is the innermost deadline."""
        while frame is not None:
            if frame.f_code in _OWN_CODE:
                if not self.ending:
                    signal.setitimer(MODES[self.cpu][0], LATE)  # Try again then.
                return
            frame = frame.f_back
        raise TimeoutError(f"took more than {self.first} s")


def _left(deadline):
    """The time `deadline` has left: never 0, which would switch its timer off."""
    _, _, clock = MODES[deadline.cpu]
    return max(deadline.end - clock(), 1e-6)


_OWN_CODE = {
    deadline.__enter__.__code__,
    deadline.__exit__.__code__,
    deadline._expire.__code__,
    _left.__code__,
}
