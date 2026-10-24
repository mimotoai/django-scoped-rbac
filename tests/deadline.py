"""A deadline for tests of work that a regression could make take very long."""

import contextlib
import signal
import time

MODES = {
    # timer, signal, clock
    False: (signal.ITIMER_REAL, signal.SIGALRM, time.monotonic),
    True: (signal.ITIMER_PROF, signal.SIGPROF, time.process_time),
}


@contextlib.contextmanager
def deadline(seconds, cpu=False):
    """Raise ``TimeoutError`` in the block if it runs for more than `seconds` of
    wall time, or of the process's CPU time if `cpu` (POSIX only, in the main
    thread). Deadlines nest: an outer deadline still applies inside an inner one,
    and keeps the time it has left when the inner one ends."""
    timer, signum, clock = MODES[cpu]

    def expire(signum, frame):
        raise TimeoutError(f"took more than {seconds} s")

    outer_left, _ = signal.getitimer(timer)  # 0 if there is no outer deadline.
    start = clock()
    previous = signal.signal(signum, expire)
    signal.setitimer(timer, min(seconds, outer_left) if outer_left else seconds)
    try:
        yield
    finally:
        # The timer may fire before it is cancelled; then cancel it again. The
        # block is over, so that time out is not raised.
        while True:
            try:
                signal.setitimer(timer, 0)
                signal.signal(signum, previous)
                if outer_left:
                    left = outer_left - (clock() - start)
                    signal.setitimer(timer, max(left, 1e-6))
                break
            except TimeoutError:
                continue
