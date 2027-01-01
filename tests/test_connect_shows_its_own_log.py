"""Connect can show what Connect has been doing.

    "There are no live logs that I have in the other apps."

Connect writes to stdout, which in a container means `docker logs` — fine if
you have a shell on the box, useless from the browser, and the whole point of
Connect is that you should not need a shell on the box.

The audit trail beside this answers a different question. It records who did
what to which host, and it is written AFTER a websocket is accepted — so a
terminal refused before accept (the wrong role, a bad origin, a host that is no
longer in the inventory) left no trace in it at all. Those refusals are the ones
an operator is trying to understand when a terminal opens blank, and they are
here.
"""
import logging

import backend.applog as applog


def test_the_log_needs_a_session(client):
    """Not a secret itself, but it names hosts, users and what was attempted."""
    assert client.get("/api/logs").status_code == 401


def test_a_signed_in_caller_can_read_it(auth_client):
    r = auth_client.get("/api/logs")
    assert r.status_code == 200, r.text
    body = r.json()
    for key in ("log", "held", "capacity", "since", "full"):
        assert key in body, body


def test_what_the_service_logs_comes_back(auth_client):
    logging.getLogger("sysible.connect").info("a line only this test wrote")
    body = auth_client.get("/api/logs").json()
    assert "a line only this test wrote" in body["log"]
    assert body["held"] >= 1


def test_a_refused_terminal_reaches_the_log(auth_client):
    """The reason this exists. A websocket closed before accept() is invisible
    in the audit trail — that is written after accept — so a blank terminal left
    nothing behind on the server either. _ws_refuse logs it."""
    import backend.app as app_mod
    import inspect
    src = inspect.getsource(app_mod._ws_refuse)
    assert "_log.warning" in src, src
    assert "terminal websocket refused" in src


def test_a_sync_records_both_outcomes(auth_client):
    """A log that only records failures cannot answer "did the sync run at
    all", which is the first question when the host list looks stale."""
    import backend.app as app_mod
    import inspect
    src = inspect.getsource(app_mod.controller_sync)
    assert "controller sync requested by" in src
    assert "controller sync done" in src
    assert "controller sync refused" in src


def test_the_sync_summary_reads_the_reply_rather_than_restating_it():
    """Built from what controller.sync() actually returned, so the log and the
    console cannot disagree about what a sync did."""
    import backend.app as app_mod
    line = app_mod._sync_summary({"imported": 7, "skipped": 1, "removed": 2,
                                  "agents": 5, "online": 4, "offline": 1,
                                  "ssh_hosts": 3,
                                  "controller": "https://ctrl.example:8800"})
    assert "7 imported" in line and "1 skipped" in line and "2 removed" in line
    assert "5 agents" in line and "4 online" in line and "1 offline" in line
    assert "3 ssh" in line
    # The Controller's address is in the reply and deliberately left out: it is
    # already on screen in the Controller section, and repeating an address on
    # every sync only makes the log harder to read.
    assert "ctrl.example" not in line, line


def test_the_sync_summary_survives_a_reply_it_does_not_recognise():
    """A log line is never worth an exception. An older Controller, or a future
    one, must not turn a working sync into a 500 on the way to the log."""
    import backend.app as app_mod
    assert app_mod._sync_summary({}) and app_mod._sync_summary(None)


def test_the_line_count_is_bounded(auth_client):
    """An unbounded ?lines= is a way to ask one HTTP request to build a string
    of any size. Clamped rather than refused, because unlike the other apps
    this route takes a plain int."""
    assert auth_client.get("/api/logs?lines=0").status_code == 200
    assert auth_client.get("/api/logs?lines=99999999").status_code == 200


def test_the_ring_is_installed_at_import_not_at_startup():
    """uvicorn configures its own handlers when it starts. Attaching the ring
    in a startup hook attaches it to loggers that have already been replaced,
    and the log then comes back empty for ever."""
    import backend.app  # noqa: F401  (import is the point)
    root = logging.getLogger()
    rings = [h for h in root.handlers if getattr(h, "_sysible_ring", False)]
    assert len(rings) == 1, root.handlers


def test_the_ring_is_attached_once_not_once_per_logger():
    """Attached to the root AND to a propagating named logger, every line was
    kept twice — a 2000-line ring holding 1000 lines of history."""
    applog.clear()
    logging.getLogger("sysible.connect").info("exactly once please")
    assert applog.tail(50).count("exactly once please") == 1, applog.tail(50)
