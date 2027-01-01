"""What this service is doing, kept where a person can read it.

Asked for as: "There are no live logs that I have in the other apps".

The Controller has an activity feed and its own service log; Baseline, Flashback
and the Visualizer had neither. When Baseline said "could not run" on nine hosts
there was nowhere to look: not what it asked the Controller, not what came back,
not when. Working that out took a day and two screenshots.

So: an in-process ring of the last N records, a route that serves them, and a
view that shows them. Deliberately NOT a file and not a database.

  * A FILE in a container is a file nobody can reach without a shell on the
    host, which is exactly the position this feature exists to get out of.
  * A DATABASE makes logging a write that can fail, and a log that can fail the
    thing it is logging is worse than no log.

A ring in memory is lost on restart, and that is the honest trade: it answers
"what is happening now and what just went wrong", which is the question being
asked. The view says so rather than letting an empty page after a restart read
as a quiet service.

DELIBERATELY DUPLICATED into each app rather than shared. These are separate
containers with separate requirements and separate Dockerfiles; a shared package
would need build plumbing in four of them to save ninety lines. If this file
changes, change the copies — a test in each app pins the contract so a copy that
rots is a failure rather than a surprise.
"""
from __future__ import annotations

import collections
import logging
import os
import threading
import time

# How many records to keep. Bounded because this lives in the process's memory
# and a chatty hour must not become the reason the service is killed.
MAX_LINES = int(os.getenv("SYSIBLE_LOG_RING", "2000") or 2000)

_lock = threading.Lock()
_ring: collections.deque = collections.deque(maxlen=MAX_LINES)
_installed = False
_started_at = time.time()

# Values that must never reach a log line. The ring is served to any operator of
# the app, so a secret in a message would be a secret on a screen — and these
# services hold a gateway secret and an agent token.
_SECRET_ENV = ("SYSIBLE_BASELINE_AGENT_TOKEN", "SYSIBLE_BASELINE_GATEWAY_SECRET",
               "SYSIBLE_SSO_SHARED_SECRET", "SYSIBLE_FLASHBACK_AGENT_TOKEN",
               "SYSIBLE_VISUALIZER_AGENT_TOKEN", "SYSIBLE_API_KEY")


def _redact(text: str) -> str:
    """Replace any configured secret that appears in a line.

    Exact-value matching, not a pattern: a pattern for "things that look like a
    token" either misses the real one or redacts half the log. Short values are
    skipped — a 4-character secret would turn every line into asterisks.
    """
    out = text
    for name in _SECRET_ENV:
        val = os.getenv(name) or ""
        if len(val) >= 12 and val in out:
            out = out.replace(val, f"[{name} redacted]")
    return out


class _RingHandler(logging.Handler):
    """Append to the ring. NEVER raises.

    A logging handler that can throw turns every logging call in the service
    into a possible failure, which is the opposite of what a log is for.
    """

    # Marked with an ATTRIBUTE, not identified by isinstance. Reloading this
    # module (which the tests do, and which any importlib-reloading harness
    # does) rebinds _RingHandler to a new class object, so isinstance against
    # the handler already attached to the root logger is False — and install()
    # then attaches a second one. Both write to the module's current ring, so
    # every line appears twice, and a doubled log is a log nobody trusts the
    # count of.
    _sysible_ring = True

    def emit(self, record):
        try:
            line = (f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(record.created))} "
                    f"{record.levelname:<7} {record.name}: {self.format(record)}")
            with _lock:
                _ring.append(_redact(line))
        except Exception:                   # noqa: BLE001 - see above
            pass


def install(*logger_names) -> bool:
    """Attach the ring to the root logger, and to the ones that do not reach it.

    ONLY to loggers that do not propagate. A record from `sysible.baseline`
    reaches the root logger by propagation, so attaching the handler to both
    writes every line TWICE — which is what the first version of this did, and
    a doubled log is a log nobody trusts the count of. uvicorn sets
    propagate=False on its own loggers, which is why they are named here.

    `logger_names` only has its LEVEL set, so an app can make its own logger
    chatty without acquiring a second copy of every line.

    Idempotent. Returns whether it did anything.
    """
    global _installed
    if _installed:
        return False
    _installed = True
    # A handler left attached by a PREVIOUS incarnation of this module writes
    # into whatever _ring is current, so it has to go rather than be tolerated.
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        for h in [h for h in lg.handlers if getattr(h, "_sysible_ring", False)]:
            lg.removeHandler(h)
    handler = _RingHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        if not any(getattr(h, "_sysible_ring", False) for h in lg.handlers):
            lg.addHandler(handler)
        if lg.level == logging.NOTSET:
            lg.setLevel(logging.INFO)
    for name in ("sysible",) + tuple(logger_names):
        logging.getLogger(name).setLevel(logging.INFO)
    return True


def tail(lines: int = 400) -> str:
    """The last `lines` records, oldest first, as one blob."""
    n = max(1, min(int(lines or 400), MAX_LINES))
    with _lock:
        rows = list(_ring)[-n:]
    return "\n".join(rows)


def stats() -> dict:
    """What the view needs to say what it is showing — and what it is not.

    `held` versus `capacity` is the difference between "nothing has happened"
    and "the oldest of what happened has already been dropped", and `since` is
    what stops an empty log after a restart reading as a quiet service.
    """
    with _lock:
        held = len(_ring)
    return {"held": held, "capacity": MAX_LINES, "since": _started_at,
            "full": held >= MAX_LINES}


def clear() -> None:
    with _lock:
        _ring.clear()
