"""The model gate's resends on the plaintext path: each chat call's retry wait takes a bounded
random jitter from the gate's draw (``ModelGate(jitter=)``, ``jittered``: never below the wait, so
a ``Retry-After`` holds, never past ``RETRY_WAIT_CAP``); a gateway's HTML 429 page (nginx's, no
JSON) is a 429 like any other, resent within the call's deadline; and a call whose 429 recovers
is a completed call in the trial's ``model_calls`` (no failed call), while one whose 429 lasts to
the deadline latches as before. Every other test holds the jitter at 0 (``tests/conftest.py``);
these set it back."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from chutes_sandboxes_runner import gate as gm
from chutes_sandboxes_runner import records as rec

from tests.fakes.runner_td import chat_reply, gate_run

pytestmark = pytest.mark.anyio
MODEL = "moonshotai/Kimi-K2.6-TEE"
NGINX_429 = (
    b"<html>\r\n<head><title>429 Too Many Requests</title></head>\r\n<body>\r\n"
    b"<center><h1>429 Too Many Requests</h1></center>\r\n<hr><center>nginx</center>\r\n"
    b"</body>\r\n</html>\r\n"
)


@pytest.fixture
def jitter_on(monkeypatch):
    monkeypatch.setattr(gm, "RETRY_JITTER", 0.25)


def _body() -> dict[str, Any]:
    return {"model": MODEL, "messages": [{"role": "user", "content": "hi"}]}


def answers(*statuses: int, retry_after: str | None = None) -> Any:
    """A provider answering each attempt with the next status: a refusal is nginx's HTML page
    (``text/html``, no JSON), a 200 a completion of 15 tokens."""
    queue = list(statuses)

    def handler(request: httpx.Request) -> httpx.Response:
        status = queue.pop(0)
        if status == 200:
            return httpx.Response(200, json=chat_reply())
        headers = {"content-type": "text/html", "server": "nginx"}
        if retry_after is not None:
            headers["Retry-After"] = retry_after
        return httpx.Response(status, headers=headers, content=NGINX_429)

    return handler


def instant(waits: list[float]):
    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    return sleep


class VirtualTime:
    """The gate's clock and sleep on virtual seconds: each wait moves the clock and is kept
    (a run-wide hold's wait included)."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.waits: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds


def test_the_jitter_only_adds_and_stays_under_the_cap(jitter_on) -> None:
    for delay in (2.0, 4.0, 8.0, 16.0, 30.0):
        assert gm.jittered(delay, 0.0) == delay
        for draw in (0.0, 0.25, 0.5, 0.999999):
            assert delay <= gm.jittered(delay, draw) <= min(delay * 1.25, gm.RETRY_WAIT_CAP)
    assert gm.jittered(2.0, 0.5) == 2.25 and gm.jittered(16.0, 1.0) == 20.0
    assert gm.jittered(30.0, 0.9) == gm.RETRY_WAIT_CAP  # a wait at the cap stays there
    assert gm.jittered(28.0, 0.9) == gm.RETRY_WAIT_CAP
    # A draw outside [0, 1) is clamped; no wait is no wait.
    assert gm.jittered(4.0, -3.0) == 4.0 and gm.jittered(4.0, 7.0) == 5.0
    assert gm.jittered(0.0, 0.5) == 0.0


async def test_a_calls_retry_waits_take_the_gates_draw(jitter_on) -> None:
    """Two 429 pages, then the reply: the waits are the backoff (2 s, 4 s) each plus the draw's
    share (0.5 of 25 %)."""
    waits: list[float] = []
    draws: list[float] = []

    def draw() -> float:
        draws.append(0.5)
        return 0.5

    r = await gate_run(answers(429, 429, 200), model=MODEL, sleep=instant(waits), jitter=draw)
    await r.gate.complete(_body())
    assert waits == [2.25, 4.5] and len(draws) == 2


async def test_the_default_draw_spreads_each_wait_within_its_bounds(jitter_on) -> None:
    waits: list[float] = []
    r = await gate_run(answers(*([429] * 6), 200), model=MODEL, sleep=instant(waits))
    await r.gate.complete(_body())
    for wait, backoff in zip(waits, (2.0, 4.0, 8.0, 16.0, 30.0, 30.0), strict=True):
        assert backoff <= wait <= min(backoff * 1.25, gm.RETRY_WAIT_CAP)


@pytest.mark.parametrize(
    ("retry_after", "draw", "low", "high"),
    [("10", 0.0, 10.0, 10.0), ("10", 0.999, 12.49, 12.5), ("45", 0.999, 30.0, 30.0)],
)
async def test_a_retry_after_is_never_shortened_and_the_cap_holds(
    jitter_on, retry_after, draw, low, high
) -> None:
    """The refused call's own wait (the run-wide hold its Retry-After set ends within it, so
    there is no further wait): at least the Retry-After, at most the cap."""
    clock = VirtualTime()
    r = await gate_run(
        answers(429, 200, retry_after=retry_after),
        model=MODEL,
        monotonic=clock,
        sleep=clock.sleep,
        jitter=lambda: draw,
    )
    await r.gate.complete(_body())
    (wait,) = clock.waits
    assert low <= wait <= high


async def test_an_nginx_429_page_is_resent_and_its_call_is_not_a_failed_call() -> None:
    """The page is stored as the attempt's response and settles to 0 tokens (a known
    refusal); the next attempt of the same logical call completes. The trial's ``model_calls``
    (its result's) counts one call and no failed call; nothing latches; no ``Retry-After``, so no
    run-wide hold."""
    waits: list[float] = []
    r = await gate_run(answers(429, 200), model=MODEL, sleep=instant(waits))
    data = await r.gate.complete(_body())
    assert data["usage"]["total_tokens"] == 15 and waits == [2.0]
    accepts, outcomes = r.accepts(), r.outcomes()
    assert [a["wire_attempt"] for a in accepts] == [1, 2]
    assert len({a["logical_call_id"] for a in accepts}) == 1
    assert [(o["status"], o["http_status"], o["error_code"]) for o in outcomes] == [
        ("failed", 429, "upstream_429"),
        ("completed", 200, None),
    ]
    assert r.store.bodies[("model_response", outcomes[0]["response_sha256"])] == NGINX_429
    assert outcomes[0]["response_sha256"] == rec.sha256_hex(NGINX_429)
    assert r.charges() == {"requests": 2, "tokens": 15}
    counted = r.gate.model_calls("trial-1")
    assert {k: counted[k] for k in ("calls", "failed_calls", "prompt_tokens")} == {
        "calls": 1,
        "failed_calls": 0,
        "prompt_tokens": 10,
    }
    state = r.gate.state
    assert not state.latched and state.latch_cause is None and r.gate.hold.until == 0.0
    assert json.loads(r.chats()[0].content) == json.loads(r.chats()[1].content)


async def test_an_nginx_429_page_until_the_deadline_latches_as_before(monkeypatch) -> None:
    """Scaled: the 540 s deadline as 5.4 s, each wait at 1/100. The call latches naming the 429
    (the result's ``resent_cause``) and its logical call is the trial's one failed call."""
    monkeypatch.setattr(gm, "CALL_DEADLINE", 5.4)
    real = gm.retry_delay
    monkeypatch.setattr(
        gm, "retry_delay", lambda response, attempt, now=None: real(response, attempt, now) / 100
    )
    r = await gate_run(answers(*([429] * 100)), model=MODEL)
    with pytest.raises(gm.GateRefused):
        await r.gate.complete(_body())
    state = r.gate.state
    assert state.latched and state.resent_cause == f"upstream 429 after {len(r.chats())}"
    assert r.gate.model_calls("trial-1")["failed_calls"] == 1
