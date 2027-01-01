"""An abandoned terminal held a root shell open for the life of the container.

terminal_ws checks the operator's identity exactly ONCE, on the upgrade, and
nothing ever closed the session afterwards. So:

  * a tab left open overnight kept a root PTY on the host,
  * a shell opened BEFORE an operator was deprovisioned, or before they signed
    out of SLOP, went on working indefinitely -- the gateway's identity decision
    had no way to reach a session that was already up.

The timeout deliberately counts traffic in BOTH directions. An operator watching
a long build sends no input for minutes at a time, and reaping that would be a
bug dressed up as hardening, so one test below asserts the busy case survives.

Also here: two frames a client could send that killed the session outright (a
non-JSON frame, and a non-numeric window size), and the banner that says whether
this is the host or merely a container -- which was written, "tested" by
`assert "def banner" in TERMINALS`, and never called by anything.

EVERY websocket conversation here runs under a hard time bound. Written the
obvious way these tests HANG rather than fail when the watchdog is missing --
receive_json() just waits for a close that never comes. Verified against the
unfixed handler, where that is exactly what they did. A regression has to be a
red test, not a stuck one, and pytest-timeout is not a dependency here.
"""
import re
import threading

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import backend.app as capp

SECRET = "sso-shared-secret"
ORIGIN = "https://slop.lan"
URL = "/api/terminal/ws?kind=local"

# Generous enough for a 5s shell loop on a slow runner, short enough that a
# missing watchdog is a fast red rather than a hung job.
LIMIT = 30.0


@pytest.fixture(autouse=True)
def container_shell(monkeypatch):
    """No nsenter into PID 1 from a test runner, so this is the fallback shell.
    An operator is allowed that one -- only the HOST shell needs superuser."""
    monkeypatch.setenv("SYSIBLE_CONNECT_HOST_SHELL", "0")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(capp, "_TRUST_GATEWAY", True)
    monkeypatch.setattr(capp, "_SSO_SECRET", SECRET)
    return TestClient(capp.app)


def _hdrs():
    return {"origin": ORIGIN, "host": "slop.lan", "x-sysible-auth": SECRET,
            "x-sysible-user": "alice", "x-sysible-role": "superuser"}


def _bounded(fn, limit: float = LIMIT, why: str = ""):
    """Run `fn` on a thread; FAIL if it has not finished within `limit`."""
    box = {}

    def go():
        try:
            box["ok"] = fn()
        except BaseException as exc:      # noqa: BLE001 - re-raised below
            box["err"] = exc

    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(limit)
    if t.is_alive():
        pytest.fail(why or ("the websocket conversation did not finish within "
                            "%gs -- something that should close or answer did "
                            "neither" % limit))
    if "err" in box:
        raise box["err"]
    return box.get("ok")


class _Reader:
    """Collects output frames, and remembers errors and the exit frame."""

    def __init__(self, ws):
        self.ws = ws
        self.text = ""
        self.errors = []

    def until(self, pattern: "re.Pattern", tries: int = 2000) -> str:
        """Read frames until one matches.

        NOTE on markers: a PTY echoes what you type, so `echo HELLO` puts HELLO
        on the wire whether or not the shell ever ran it -- a test matching a
        literal marker passes against a DEAD shell. Every marker below is
        arithmetic the shell has to evaluate, so only real execution produces it.
        """
        for _ in range(tries):
            msg = self.ws.receive_json()
            kind = msg.get("t")
            if kind == "o":
                self.text += msg.get("d", "")
                if pattern.search(self.text):
                    return self.text
            elif kind == "error":
                self.errors.append(msg.get("d", ""))
            elif kind == "exit":
                pytest.fail("the shell exited early; saw %r" % self.text[-300:])
        pytest.fail("never matched %r; saw %r" % (pattern.pattern, self.text[-300:]))

    def drain_until_closed(self):
        """Read until the server closes, keeping any error text it sent."""
        with pytest.raises(WebSocketDisconnect) as ei:
            while True:
                msg = self.ws.receive_json()
                if msg.get("t") == "error":
                    self.errors.append(msg.get("d", ""))
        return ei.value.code


def _talk(client, body, limit: float = LIMIT, why: str = ""):
    """Open the terminal websocket and run `body(reader)` under a time bound."""
    def go():
        with client.websocket_connect(URL, headers=_hdrs()) as ws:
            return body(_Reader(ws))
    return _bounded(go, limit, why)


class TestAnIdleSessionIsClosed:
    def test_it_closes_and_says_why(self, client, monkeypatch):
        monkeypatch.setattr(capp, "_TERMINAL_IDLE_SECONDS", 1)

        def body(r):
            return r.drain_until_closed(), r.errors

        code, errors = _talk(
            client, body,
            why="no idle timeout fired -- an abandoned root shell would stay "
                "open for the life of the container")
        assert code == 4408, "a distinct close code, not a generic one"
        assert errors, "it closed without telling the operator anything"
        assert "idle" in errors[0].lower(), errors[0]
        assert "new terminal" in errors[0].lower(), \
            "tell them how to carry on: %s" % errors[0]

    def test_the_timeout_is_recorded_in_the_audit_trail(self, client, monkeypatch):
        monkeypatch.setattr(capp, "_TERMINAL_IDLE_SECONDS", 1)
        _talk(client, lambda r: r.drain_until_closed(),
              why="no idle timeout fired, so nothing could be audited")
        actions = [e.get("action") for e in capp.audit.list_entries(500, 0)]
        assert "terminal_idle_timeout" in actions, \
            "a session the platform closed by itself must be on the record"

    def test_zero_disables_it(self, client, monkeypatch):
        """An operator who wants the previous behaviour can still have it."""
        monkeypatch.setattr(capp, "_TERMINAL_IDLE_SECONDS", 0)

        def body(r):
            r.ws.send_json({"t": "i", "d": "echo ZERO-$((20+3))\n"})
            r.until(re.compile(r"ZERO-23\b"))

        _talk(client, body)


class TestABusySessionIsNotClosed:
    def test_output_alone_keeps_it_open(self, client, monkeypatch):
        """THE REGRESSION THIS MUST NOT BECOME. A build the operator is watching
        produces output and no input for minutes; reaping that is a bug."""
        monkeypatch.setattr(capp, "_TERMINAL_IDLE_SECONDS", 2)

        def body(r):
            # Chatter for ~5s, well past the 2s limit, with no input at all.
            r.ws.send_json({"t": "i",
                            "d": "for i in 1 2 3 4 5 6 7 8 9 10; "
                                 "do echo TICK$i; sleep 0.5; done; "
                                 "echo BUSY-$((6*7))\n"})
            seen = r.until(re.compile(r"BUSY-42\b"))
            assert "TICK10" in seen, "the loop was cut short: %r" % seen[-200:]

        _talk(client, body)


class TestAJunkFrameDoesNotKillTheShell:
    def test_a_non_json_frame_is_ignored(self, client):
        def body(r):
            r.ws.send_text("this is not json {{{")
            r.ws.send_json({"t": "i", "d": "echo JUNK-$((20+4))\n"})
            r.until(re.compile(r"JUNK-24\b"))

        _talk(client, body, why="a junk frame took the shell down with it")

    def test_a_non_numeric_window_size_is_ignored(self, client):
        def body(r):
            r.ws.send_json({"t": "r", "cols": "wide", "rows": None})
            r.ws.send_json({"t": "i", "d": "echo SIZE-$((20+5))\n"})
            r.until(re.compile(r"SIZE-25\b"))

        _talk(client, body, why="a bad window size took the shell down with it")

    def test_a_bare_json_string_is_ignored(self, client):
        def body(r):
            r.ws.send_json("not an object")
            r.ws.send_json({"t": "i", "d": "echo STR-$((20+6))\n"})
            r.until(re.compile(r"STR-26\b"))

        _talk(client, body, why="a non-object frame took the shell down with it")


class TestItSaysWhichShellThisIs:
    def test_the_container_fallback_announces_itself(self, client):
        """banner() was dead code. The operator who asked "why does my local
        shell have no sudo?" was looking at exactly this case."""
        def body(r):
            seen = r.until(re.compile("NOT the Sysible host"))
            assert "host shell disabled" in seen or "nsenter" in seen, \
                "it must say WHY it fell back: %r" % seen

        _talk(client, body,
              why="nothing announced which shell this is -- banner() is dead "
                  "code again, so a container shell looks like the host")
