"""A browser terminal was handed this container's whole environment.

backend/terminals.py built its child env as `dict(os.environ, TERM=...)`, so a
shell opened from the browser inherited everything this process holds --
including SYSIBLE_SSO_SHARED_SECRET, the secret the SLOP gateway signs identity
headers with. `env | grep SECRET` in a Connect terminal printed it.

That is a privilege escalation, not just untidiness. With that secret an
OPERATOR can assert `X-Sysible-Auth` plus `X-Sysible-Role: superuser` straight
to any app on the platform and skip the IdP entirely -- including the superuser
gate backend/app.py puts in front of the HOST shell, which is root on the
machine. The lesser role held the key to the greater one.

And the exposure was WORST in the hardened configuration. app.py withholds only
the HOST shell from an operator; with SYSIBLE_CONNECT_HOST_SHELL=0, or the host
namespaces unreachable, an operator IS allowed a container shell -- which is
exactly where this environment lives. Turning the host shell off is what made
the escalation reachable.
"""
import os
import pathlib
import sys
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

from backend import terminals  # noqa: E402

SECRETS = ("SYSIBLE_SSO_SHARED_SECRET", "SYSIBLE_SECRET_KEY",
           "SYSIBLE_CONNECT_PASSWORD", "SYSIBLE_API_KEY")


@pytest.fixture
def container_shell(monkeypatch):
    """Force the container fallback: no nsenter into PID 1 from a test runner."""
    monkeypatch.setenv("SYSIBLE_CONNECT_HOST_SHELL", "0")


class TestTheEnvironmentIsAnAllowlist:
    def test_the_sso_signing_secret_is_not_passed_to_a_shell(self, monkeypatch):
        monkeypatch.setenv("SYSIBLE_SSO_SHARED_SECRET", "s3cret-gateway-key")
        for on_host in (True, False):
            env = terminals.shell_env(on_host)
            assert "SYSIBLE_SSO_SHARED_SECRET" not in env, (
                "the gateway signing secret reached the shell (on_host=%s)" % on_host)
            assert "s3cret-gateway-key" not in "".join(env.values())

    def test_no_sysible_variable_of_any_name_is_passed(self, monkeypatch):
        """An allowlist, so a secret added LATER is excluded by default -- the
        whole point of not writing this as a denylist."""
        monkeypatch.setenv("SYSIBLE_SOME_FUTURE_TOKEN", "nope")
        env = terminals.shell_env(False)
        leaked = [k for k in env if k.startswith("SYSIBLE_")]
        assert leaked == [], "SYSIBLE_* reached the shell: %s" % leaked

    def test_a_usable_shell_still_gets_what_it_needs(self, monkeypatch):
        monkeypatch.setenv("HOME", "/root")
        monkeypatch.setenv("LANG", "en_GB.UTF-8")
        env = terminals.shell_env(False)
        assert env["TERM"] == "xterm-256color"
        assert env["PATH"], "a shell with no PATH cannot find anything"
        assert env["HOME"] == "/root"
        assert env["LANG"] == "en_GB.UTF-8"

    def test_shell_is_not_passed_through(self):
        """A login shell that re-execs $SHELL would land back in this image's
        bash instead of the host's -- the reason it was popped originally."""
        assert "SHELL" not in terminals.shell_env(True)

    def test_the_host_gets_a_fixed_path_not_this_images(self, monkeypatch):
        monkeypatch.setenv("PATH", "/opt/container-only/bin")
        assert "/opt/container-only/bin" not in terminals.shell_env(True)["PATH"]
        # ...but a container shell keeps working the way it always did.
        assert "/opt/container-only/bin" in terminals.shell_env(False)["PATH"]


def _real_environ_of(pid, timeout=10.0):
    """(environ bytes, seconds waited) -- polled, not read once.

    subprocess.Popen returns as soon as the exec has been reported, but the
    shell is a separate process on a loaded box: under this suite's own load
    this read came back EMPTY about one run in three, which turned CI red on
    main at the same rate. An empty read is also what a process that has
    already exited gives, so the two cases are told apart by the caller.
    """
    deadline = time.monotonic() + timeout
    started = time.monotonic()
    path = pathlib.Path("/proc/%d/environ" % pid)
    while True:
        try:
            raw = path.read_bytes()
        except OSError:
            raw = b""
        if raw or time.monotonic() >= deadline:
            return raw, time.monotonic() - started
        time.sleep(0.05)


def _whatever_it_printed(master_fd, limit=2000):
    """Anything the shell wrote before dying -- the actual reason, usually."""
    import fcntl
    try:
        flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
        fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        return os.read(master_fd, limit)
    except OSError:
        return b""


class TestTheRunningShellReally(object):
    """Not just the helper -- what the spawned process actually holds."""

    def test_the_secret_is_absent_from_the_childs_real_environ(
            self, container_shell, monkeypatch):
        monkeypatch.setenv("SYSIBLE_SSO_SHARED_SECRET", "s3cret-gateway-key")
        sess = terminals.LocalSession(cols=80, rows=24)
        try:
            raw, waited = _real_environ_of(sess.proc.pid)
            status = sess.proc.poll()
            spoke = _whatever_it_printed(sess.master)
        finally:
            sess.close()

        # BEFORE the security assertions, not after: an empty environ makes
        # every "the secret is not in here" check true for the wrong reason.
        # Read too early, or after the shell has died, /proc/<pid>/environ is
        # empty, and `secret not in b""` passes while proving nothing. This
        # test used to fail on `TERM` instead -- its tripwire caught the
        # vacuum, but reported it as "but it is still a usable terminal",
        # which describes neither the cause nor the thing at risk.
        assert raw, (
            "the shell's environment could not be read after %.1fs, so this "
            "test proves NOTHING about whether the secret leaked. "
            "exit status=%r (None means it was still running), and it printed "
            "%r" % (waited, status, spoke))

        names = {kv.split(b"=", 1)[0] for kv in raw.split(b"\0") if b"=" in kv}
        for secret in SECRETS:
            assert secret.encode() not in names, "%s is in the shell's environ" % secret
        assert b"s3cret-gateway-key" not in raw
        assert b"TERM" in names, "but it is still a usable terminal"
