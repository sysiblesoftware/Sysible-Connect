"""Closing a browser tab left processes, a zombie, and a wedged thread behind.

LocalSession.close() was `proc.terminate()` and `os.close(self.master)`. Each
closed tab leaked three separate things:

  1. A ZOMBIE -- terminate() with no wait(), so the shell was never reaped.
  2. ORPHANS HOLDING THE PTY -- the signal went to the shell and nothing it had
     started. The process GROUP is not enough either: job control puts each
     background job in a group of its own, so `sleep 300 &` survives a killpg on
     the shell's group. The SESSION is the unit that matches "this terminal".
  3. A WEDGED READER THREAD, and with it OTHER SESSIONS' OUTPUT. Closing an fd
     does not wake a thread blocked in read() on it. That thread stayed blocked
     on a closed descriptor -- and when pty.openpty() later handed the same
     number to a NEW session, the stale thread read the new terminal's master,
     stealing bytes from a live session into a queue nobody drained.

app.py's `finally: sess.close()` was always there and always ran; the leak was
that close() did too little.
"""
import os
import pathlib
import re
import sys
import threading
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

from backend import terminals  # noqa: E402


def _alive(pid: int) -> bool:
    return pathlib.Path("/proc/%d" % pid).exists()


def _wait_gone(pid: int, timeout: float = 8.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if not _alive(pid):
            return True
        time.sleep(0.1)
    return False


@pytest.fixture
def sess(monkeypatch):
    """A container-fallback session; closed even if the test fails."""
    monkeypatch.setenv("SYSIBLE_CONNECT_HOST_SHELL", "0")
    s = terminals.LocalSession(cols=80, rows=24)
    try:
        yield s
    finally:
        try:
            s.close()
        except Exception:        # noqa: BLE001 - the test owns the assertion
            pass


def _run(s, line: str, want: "re.Pattern", timeout: float = 15.0):
    """Send a line, collect PTY output until `want` matches, return the match."""
    s.write(line.encode())
    out = b""
    end = time.time() + timeout
    while time.time() < end:
        out += s.read_available(0.3)
        m = want.search(out)
        if m:
            return m
    pytest.fail("never saw %r; got %r" % (want.pattern, out[-400:]))


class TestTheShellItself:
    def test_the_shell_is_its_own_session_leader(self, sess):
        """Everything close() does depends on this, so it is asserted, not assumed.
        If it were false, signalling the session would signal Connect itself."""
        assert os.getsid(sess.proc.pid) == sess.proc.pid
        assert os.getsid(sess.proc.pid) != os.getsid(0)

    def test_closing_reaps_it_rather_than_leaving_a_zombie(self, sess):
        pid = sess.proc.pid
        sess.close()
        assert sess.proc.poll() is not None, "never reaped -- this is the zombie"
        assert _wait_gone(pid), "pid %d still present after close()" % pid

    def test_closing_twice_is_safe(self, sess):
        """close() runs from a `finally`, and can be reached more than once. A
        second os.close() of the same number could land on a descriptor another
        thread has since been given."""
        sess.close()
        sess.close()
        assert sess.master == -1


class TestWhatTheOperatorStarted:
    def test_a_background_job_does_not_survive_the_tab(self, sess):
        """`sleep &` is in its OWN process group thanks to job control -- the
        case a killpg on the shell's group misses entirely."""
        m = _run(sess, "sleep 300 & echo MARK$!MARK\n", re.compile(rb"MARK(\d+)MARK"))
        child = int(m.group(1))
        assert _alive(child), "the background job never started; test is vacuous"
        sess.close()
        assert _wait_gone(child), (
            "sleep %d outlived the terminal -- an orphan holding the PTY" % child)

    def test_a_disowned_job_does_not_survive_either(self, sess):
        """disown detaches it from the shell's job table, so the shell will not
        hang it up on SIGHUP. It is still in the session."""
        m = _run(sess, "sleep 300 & echo MARK$!MARK\ndisown\n",
                 re.compile(rb"MARK(\d+)MARK"))
        child = int(m.group(1))
        assert _alive(child)
        sess.close()
        assert _wait_gone(child), "disowned sleep %d outlived the terminal" % child


class TestTheReaderThread:
    def test_a_blocked_reader_is_released_by_close(self, sess):
        """The reader thread in app.py blocks in sess.read(). Closing the fd does
        NOT wake it; killing the session does, because the last slave fd goes with
        it and read() then fails. A thread left blocked on a closed fd is also how
        a later session's output got stolen, once the number was reused."""
        done = threading.Event()

        def reader():
            while True:
                if not sess.read():
                    break
            done.set()

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        time.sleep(0.3)
        assert not done.is_set(), "the reader was not actually blocked; test is vacuous"
        sess.close()
        assert done.wait(timeout=8), "the reader thread never came back from read()"


class TestItStillWorks:
    def test_the_shell_runs_commands(self, sess):
        """None of the above is worth anything if the terminal stopped working."""
        _run(sess, "echo SYSIBLE-OK\n", re.compile(rb"SYSIBLE-OK"))
        assert sess.alive()

    def test_resize_does_not_raise_after_close(self, sess):
        """app.py can still deliver a queued resize while the socket is tearing
        down; master is -1 by then and the ioctl must not explode."""
        sess.close()
        sess.resize(120, 40)
        sess.write(b"ignored\n")
        assert sess.read() == b""
