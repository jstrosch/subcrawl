"""Crawl heartbeat: a progress line every few seconds, so a quiet console
(many dead hosts, nothing to report) can be told apart from a stuck crawl."""
import threading
import time


class Heartbeat:
    """Counts finished hosts and logs progress from a background thread.

    Start it only after the worker processes exist (after the first batch is
    submitted): forking while this thread holds a lock could hang a worker."""

    STALL_SECONDS = 300  # this long with no host finished: say so plainly

    def __init__(self, log, interval, total, batches, clock=time.monotonic):
        self.log = log
        self.interval = interval
        self.total = total
        self.batches = batches
        self.batch = 0
        self.done = 0
        self._last_done = 0
        self._quiet = 0  # beats in a row with no host finished
        self._clock = clock
        self._start = clock()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def host_done(self):
        with self._lock:
            self.done += 1

    def line(self):
        with self._lock:
            done, recent = self.done, self.done - self._last_done
            self._last_done = self.done
        self._quiet = self._quiet + 1 if recent == 0 else 0
        elapsed = int(self._clock() - self._start)
        return ("[HEARTBEAT] %d/%d hosts done (batch %d of %d), %d in the last %ds, %dh%02dm elapsed"
                % (done, self.total, self.batch, self.batches, recent, self.interval,
                   elapsed // 3600, elapsed // 60 % 60))

    def start(self):
        if self.interval > 0 and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="heartbeat", daemon=True)
            self._thread.start()
        return self

    def stalled(self):
        """True once, when no host has finished for STALL_SECONDS (then again after progress)."""
        beats = max(1, int(self.STALL_SECONDS // self.interval)) if self.interval > 0 else 0
        return beats > 0 and self._quiet == beats

    def _run(self):
        while not self._stop.wait(self.interval):
            try:  # a log line must never stop the heartbeat
                self.log(self.line())
                if self.stalled():
                    self.log("[HEARTBEAT] WARNING: no host finished in %d minutes; a worker may be "
                             "stuck on a slow server, or the crawl may be hung" % (self.STALL_SECONDS // 60))
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
