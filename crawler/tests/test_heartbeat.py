# Crawl heartbeat: progress lines while a crawl runs with nothing to report.
import time

from utils.heartbeat import Heartbeat


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_line_counts_hosts_and_resets_the_recent_count():
    clock = _Clock()
    hb = Heartbeat(None, 60, 1192, 5, clock=clock)
    hb.batch = 3
    for _ in range(38):
        hb.host_done()
    clock.now += 3 * 3600 + 12 * 60 + 30
    assert hb.line() == "[HEARTBEAT] 38/1192 hosts done (batch 3 of 5), 38 in the last 60s, 3h12m elapsed"
    hb.host_done()
    assert "39/1192 hosts done" in hb.line()
    assert "0 in the last 60s" in hb.line()  # nothing finished since the last beat: the stuck signal


def test_zero_interval_never_starts_a_thread():
    lines = []
    hb = Heartbeat(lines.append, 0, 10, 1).start()
    assert hb._thread is None
    hb.stop()
    assert lines == []


def test_beats_while_running_and_stops_cleanly():
    lines = []
    hb = Heartbeat(lines.append, 0.05, 10, 1)
    hb.start().start()  # a second start (every batch calls it) adds no thread
    hb.host_done()
    time.sleep(0.3)
    hb.stop()
    assert not hb._thread.is_alive()
    count = len(lines)
    assert count >= 2 and lines[0].startswith("[HEARTBEAT] 1/10 hosts done")
    time.sleep(0.15)
    assert len(lines) == count  # nothing after stop


def test_a_failing_log_does_not_kill_the_heartbeat():
    calls = []

    def flaky(line):
        calls.append(line)
        if len(calls) == 1:
            raise OSError("disk full")

    hb = Heartbeat(flaky, 0.05, 10, 1).start()
    time.sleep(0.3)
    hb.stop()
    assert len(calls) >= 2
