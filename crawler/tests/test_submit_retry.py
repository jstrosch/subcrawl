# submit.py _post: paced, retries busy answers (502/503/504, dropped connections), nothing else.
import pytest
import requests

import submit


class _Resp:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data or {}

    def json(self):
        return self._data


def _fake(monkeypatch, answers):
    calls = []

    def fake_post(url, headers=None, timeout=None, **kwargs):
        calls.append(url)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(submit.requests, "post", fake_post)
    return calls


def test_busy_answers_are_retried(monkeypatch, capsys):
    calls = _fake(monkeypatch, [_Resp(503), requests.ConnectionError("reset"), _Resp(200, {"query_status": "ok"})])
    assert submit._post("https://x.test/", "k", data={}) == {"query_status": "ok"}
    assert len(calls) == 3
    assert "retrying in 5s (1 of 3)" in capsys.readouterr().err


def test_gives_up_after_the_last_wait(monkeypatch):
    calls = _fake(monkeypatch, [_Resp(503)] * 4)
    with pytest.raises(RuntimeError, match="HTTP 503"):
        submit._post("https://x.test/", "k", data={})
    assert len(calls) == 4


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429, 500])
def test_other_errors_are_not_retried(monkeypatch, status):
    calls = _fake(monkeypatch, [_Resp(status)])
    with pytest.raises(RuntimeError, match="HTTP %d" % status):
        submit._post("https://x.test/", "k", data={})
    assert len(calls) == 1


def test_requests_are_paced(monkeypatch):
    waits = []
    monkeypatch.setattr(submit, "_sleep", waits.append)
    _fake(monkeypatch, [_Resp(200), _Resp(200)])
    submit._post("https://x.test/", "k")
    submit._post("https://x.test/", "k")
    assert waits and 0 < waits[-1] <= submit.PACE_SECONDS
