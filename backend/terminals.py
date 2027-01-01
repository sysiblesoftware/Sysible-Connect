"""Terminal sessions for Sysible Connect.

Two kinds, one interface (read/write/resize/alive/close):
  * LocalSession — a shell on the Connect server itself, via a real PTY.
  * SshSession   — an interactive shell on a managed host, via paramiko.

Each session's read() BLOCKS until data (or EOF → b""), so the app runs one
reader thread per session and pumps bytes to the websocket. Writes and resizes
come back the other way. Secrets (host password/key) never leave the backend.
"""
from __future__ import annotations

import fcntl
import io
import os
import pty
import shutil
import signal
import struct
import subprocess
import termios

from .auth import DATA_DIR

# Persistent SSH known-hosts for the DIRECT-SSH path: trust a host's key on first
# contact and pin it, so a later key change (host rebuilt, or a man-in-the-middle)
# is rejected instead of silently trusted.
_KNOWN_HOSTS = DATA_DIR / "known_hosts"


# WHAT AN INTERACTIVE SHELL IS ALLOWED TO INHERIT.
#
# An ALLOWLIST, not a denylist. This container's environment holds
# SYSIBLE_SSO_SHARED_SECRET -- the secret the gateway signs identity headers
# with -- and `env = dict(os.environ, ...)` handed the whole of it to the
# operator's shell. `env | grep SECRET` in a Connect terminal printed it.
#
# With that secret an OPERATOR could assert `X-Sysible-Auth` plus
# `X-Sysible-Role: superuser` straight to any app on the platform and bypass the
# IdP completely -- including the superuser gate that app.py puts in front of the
# HOST shell, i.e. root on this machine. The lesser role was handed the key to
# the greater one.
#
# Worse, the exposure was WORST in the hardened configuration: with
# SYSIBLE_CONNECT_HOST_SHELL=0 (or the namespaces unreachable) an operator is
# allowed a container shell, which is exactly where this env lives. Turning the
# host shell off made the escalation reachable.
#
# A denylist would need editing every time a secret is added, and would be wrong
# by default. This list is what a login shell actually needs; its own profile
# sets up the rest.
_ENV_PASSTHROUGH = ("HOME", "USER", "LOGNAME", "LANG", "LANGUAGE",
                    "LC_ALL", "LC_CTYPE", "TZ")

# Not this image's PATH. On the host, container directories may not exist, and a
# login shell's profile replaces PATH anyway -- this only has to be good enough
# to find the shell itself.
_SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def shell_env(on_host: bool) -> dict:
    """The environment for an interactive shell: inherited names only from
    _ENV_PASSTHROUGH, never the whole process environment."""
    env = {}
    for name in _ENV_PASSTHROUGH:
        val = os.environ.get(name)
        if val:
            env[name] = val
    env["TERM"] = "xterm-256color"
    # SHELL is deliberately absent: see the call site -- a login shell that
    # re-execs $SHELL would land back in this image's bash.
    env["PATH"] = _SAFE_PATH if on_host else os.environ.get("PATH") or _SAFE_PATH
    return env


def _load_known_hosts(client) -> None:
    try:
        if _KNOWN_HOSTS.exists():
            client.load_host_keys(str(_KNOWN_HOSTS))
    except Exception:  # noqa: BLE001 — a corrupt file must not block connecting
        pass


def _tofu_policy():
    """A paramiko MissingHostKeyPolicy that records an unknown host's key and saves
    it. A host already pinned with a DIFFERENT key raises BadHostKeyException in
    paramiko's own verification (before this runs), which is the pin."""
    import paramiko

    class _Tofu(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            hk = client.get_host_keys()
            hk.add(hostname, key.get_name(), key)
            try:
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                hk.save(str(_KNOWN_HOSTS))
            except Exception:  # noqa: BLE001
                pass

    return _Tofu()


# Can this process step out of its container and onto the host?
#
# "Local shell" used to mean Popen([shell, "-l"]) — a shell wherever THIS process
# runs, which is inside the Connect container. An operator who opened it got a
# minimal Debian image as the unprivileged `connect` user: no sudo, an empty
# /opt, and none of the server they were trying to administer. Reported as "when
# I open a local shell why does it not have sudo?", and installing sudo there
# would have answered the error message rather than the question — root in a
# throwaway container still cannot see the host.
#
# Entering PID 1's namespaces is what makes it the HOST's shell. It needs the
# container to be started with pid: host and the right capabilities (see
# deploy/docker-compose.yml); without them nsenter fails, and the fallback below
# is the old container shell with a banner that SAYS it is one. Silently handing
# back a container shell is what caused this report.
def host_shell_available() -> tuple[bool, str]:
    """(usable, why-not). Cheap enough to call per session."""
    if os.environ.get("SYSIBLE_CONNECT_HOST_SHELL", "1") != "1":
        return False, "host shell disabled by SYSIBLE_CONNECT_HOST_SHELL=0"
    if not shutil.which("nsenter"):
        return False, "nsenter is not installed in this image"
    try:
        # With pid: host, PID 1 is the host's init rather than this container's.
        os.stat("/proc/1/ns/mnt")
    except OSError as e:
        return False, f"/proc/1/ns/mnt is not readable ({e.__class__.__name__})"
    if os.geteuid() != 0:
        return False, "this container does not run as root"
    # Readable is not the same as enterable: without CAP_SYS_ADMIN setns fails at
    # the moment of use, which would be a session that dies the instant it opens.
    probe = subprocess.run(
        ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--", "true"],
        capture_output=True, timeout=10)
    if probe.returncode != 0:
        err = (probe.stderr or b"").decode(errors="replace").strip()
        return False, f"nsenter cannot enter the host namespaces ({err or 'permission denied'})"
    return True, ""


def session_pids(sid: int) -> list[int]:
    """Every pid in terminal session `sid`, read from /proc.

    The process GROUP is not the right unit for tearing a terminal down. An
    interactive bash has job control on, so `sleep 300 &` is placed in a NEW
    process group and killpg() on the shell's group never reaches it. Everything
    started from one terminal does share the SESSION, and that is what has to go.

    Best-effort: a pid that exits mid-scan is skipped.
    """
    found = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return found
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % entry, "rb") as fh:
                raw = fh.read()
        except OSError:          # exited, or not ours to read
            continue
        # comm is parenthesised and may itself contain spaces and ')', so parse
        # from the LAST ')': after it come state, ppid, pgrp, session, ...
        cut = raw.rfind(b")")
        if cut < 0:
            continue
        fields = raw[cut + 1:].split()
        if len(fields) < 4:
            continue
        try:
            if int(fields[3]) == sid:
                found.append(int(entry))
        except ValueError:
            continue
    return found


class LocalSession:
    """A login shell on the Sysible host, wired to a PTY.

    Falls back to a shell inside this container when the host namespaces are not
    reachable — and says so, rather than looking like the host.
    """

    kind = "local"

    def __init__(self, cols: int = 80, rows: int = 24, cwd: str | None = None):
        shell = os.environ.get("SHELL") or shutil.which("bash") or "/bin/sh"
        on_host, why = host_shell_available()
        self.on_host = on_host
        self.degraded_reason = "" if on_host else why

        if on_host:
            # -m -u -i -n -p: mount, UTS, IPC, network and PID namespaces. The
            # host's own shell is used, not this image's: /bin/bash here may not
            # exist over there, and a login shell must read the host's profile.
            argv = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--",
                    "/bin/sh", "-c",
                    "exec \"$(command -v bash || command -v sh)\" -l"]
            start_cwd = None          # the host's /, not a path from this image
        else:
            argv = [shell, "-l"]
            start_cwd = cwd or os.path.expanduser("~")

        self.master, slave = pty.openpty()
        self._set_size(cols, rows)
        # shell_env(), NOT dict(os.environ): this process holds the platform's
        # SSO signing secret. SHELL is among the names it does not pass through.
        env = shell_env(on_host)
        # start_new_session, NOT preexec_fn=os.setsid. Both make the shell a
        # session leader with its own process group (which close() needs to
        # signal), but preexec_fn runs arbitrary Python between fork and exec and
        # is documented as unsafe in a process with threads -- and this one is
        # full of them: uvicorn's worker pool, and a reader thread per session.
        self.proc = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, env=env, cwd=start_cwd, close_fds=True)
        os.close(slave)

    def banner(self) -> bytes:
        """What the operator is actually looking at. Written before the first
        prompt, because the two shells are indistinguishable once you are in one
        — that ambiguity is the whole bug."""
        if self.on_host:
            return b"\r\n\x1b[32m* Sysible host shell\x1b[0m\r\n"
        return (b"\r\n\x1b[33m* Container shell, NOT the Sysible host.\x1b[0m\r\n"
                b"  " + self.degraded_reason.encode(errors="replace") + b"\r\n"
                b"  Nothing here is the server: no sudo, and /opt and /etc belong\r\n"
                b"  to this container.\r\n")

    # close() sets master to -1 so it can never be closed twice. Every operation
    # below therefore has to cope with a session that is already gone: the
    # websocket can still deliver a queued resize or keystroke while it tears
    # down. A negative fd raises ValueError, NOT the OSError these used to catch,
    # so an unguarded ioctl/select would now raise straight through app.py's
    # handler instead of being ignored.
    def _closed(self) -> bool:
        fd = getattr(self, "master", -1)
        return fd is None or fd < 0

    def _set_size(self, cols: int, rows: int):
        if self._closed():
            return
        try:
            fcntl.ioctl(self.master, termios.TIOCSWINSZ,
                        struct.pack("HHHH", max(1, rows), max(1, cols), 0, 0))
        except (OSError, ValueError):
            pass

    def read(self, n: int = 65536) -> bytes:
        if self._closed():
            return b""
        try:
            return os.read(self.master, n)
        except (OSError, ValueError):
            return b""

    def read_available(self, timeout: float = 0.7) -> bytes:
        """Non-blocking-ish read for fleet capture: up to `timeout` seconds, b'' if idle."""
        import select
        if self._closed():
            return b""
        try:
            r, _, _ = select.select([self.master], [], [], timeout)
        except (OSError, ValueError):
            return b""
        if not r:
            return b""
        try:
            return os.read(self.master, 65536)
        except (OSError, ValueError):
            return b""

    def write(self, data: bytes):
        if self._closed():
            return
        try:
            os.write(self.master, data)
        except (OSError, ValueError):
            pass

    def resize(self, cols: int, rows: int):
        self._set_size(cols, rows)

    def alive(self) -> bool:
        return self.proc.poll() is None

    def close(self):
        """Tear down the whole terminal SESSION, reap it, then close the fd.

        What this used to be -- terminate() on the shell and close() on the
        master -- leaked three different things every time a browser tab shut:

        1. ZOMBIES. terminate() was never followed by wait(), so each closed tab
           left an unreaped child.
        2. ORPHANS HOLDING THE PTY. The signal reached the shell and nothing it
           had started. A `tail -f`, a build, a vim: still running, still holding
           the slave open, for the life of the container. Note that the process
           GROUP is not enough either -- job control puts each background job in
           a group of its own -- which is why this walks the SESSION.
        3. A WEDGED READER THREAD -- and with it, OTHER SESSIONS' OUTPUT.
           Closing an fd does NOT wake a thread blocked in read() on it (POSIX
           leaves it undefined; Linux does not). That thread stayed blocked on a
           closed descriptor, and when pty.openpty() later handed the SAME
           number to a new session, the stale thread was reading the NEW
           terminal's master -- stealing bytes from a live session and dropping
           them into a queue nobody was draining. A terminal silently losing
           output because an unrelated tab was closed earlier.

        So: signal the session, WAIT for the shell to go (which closes the last
        slave fd and makes the reader's read() fail with EIO, ending that
        thread), sweep any straggler, and only then close the master -- once.
        
        """
        proc = getattr(self, "proc", None)
        if proc is not None and proc.poll() is None:
            # Is this child really its own SESSION leader? Everything below
            # signals a whole session, so if start_new_session did not take, the
            # session is OURS and this cleanup would kill Connect. Two
            # independent checks, neither assumed.
            sid = None
            try:
                own = os.getsid(0)
                maybe = os.getsid(proc.pid)
                if maybe == proc.pid and maybe != own:
                    sid = maybe
            except OSError:
                pass

            def _signal(sig):
                """Signal the session if we proved we own one, else just the shell."""
                if sid is None:
                    try:
                        proc.send_signal(sig)
                    except (OSError, ProcessLookupError, ValueError):
                        pass
                    return
                # A pid in session `sid` cannot be this process: we established
                # above that our own session id differs from it.
                for pid in session_pids(sid):
                    if pid <= 1:
                        continue
                    try:
                        os.kill(pid, sig)
                    except (OSError, ProcessLookupError):
                        pass

            # SIGHUP first -- that is what a closing terminal MEANS, and a shell
            # answers it by hanging up its jobs. SIGTERM for whatever ignored
            # that, SIGKILL last.
            for sig, grace in ((signal.SIGHUP, 1.5), (signal.SIGTERM, 1.5),
                               (signal.SIGKILL, 2.0)):
                _signal(sig)
                try:
                    proc.wait(timeout=grace)
                    break
                except subprocess.TimeoutExpired:
                    continue

            # The shell is gone; sweep anything in its session that outlived it
            # -- a disowned job, a double-forked daemon -- so no orphan keeps the
            # PTY slave open for the life of the container.
            if sid is not None:
                for pid in session_pids(sid):
                    if pid <= 1:
                        continue
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except (OSError, ProcessLookupError):
                        pass

        # Exactly once, and never a bare retry: a second close() could land on a
        # descriptor another thread has since been given.
        fd = getattr(self, "master", -1)
        self.master = -1
        if fd is not None and fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _load_private_key(text: str):
    import paramiko
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except Exception:  # noqa: BLE001 — wrong type, try the next
            continue
    raise ValueError("Unsupported or encrypted private key.")


class SshSession:
    """An interactive shell on a managed host over SSH (paramiko)."""

    kind = "ssh"

    def __init__(self, host: dict, cols: int = 80, rows: int = 24):
        import paramiko
        addr = str(host.get("address", "")).strip("[]")
        user = str(host.get("user") or "root")
        port = int(host.get("port", 22))
        self.client = paramiko.SSHClient()
        # Pin host keys (trust-on-first-use): load what we've seen before, and record
        # a new host's key on first contact. A CHANGED key raises BadHostKeyException.
        _load_known_hosts(self.client)
        self.client.set_missing_host_key_policy(_tofu_policy())
        base = dict(hostname=addr, port=port, username=user, timeout=20, banner_timeout=20)
        try:
            if host.get("key"):
                self.client.connect(pkey=_load_private_key(host["key"]),
                                    allow_agent=False, look_for_keys=False, **base)
            elif host.get("password"):
                self.client.connect(password=host["password"],
                                    allow_agent=False, look_for_keys=False, **base)
            else:
                # No stored credential — fall back to the agent / default keys.
                self.client.connect(allow_agent=True, look_for_keys=True, **base)
        except paramiko.BadHostKeyException as e:
            raise ValueError(
                f"Host key for {addr} changed since first contact — refusing to connect "
                f"(possible man-in-the-middle, or the host was rebuilt). If you trust the "
                f"change, remove its line from {_KNOWN_HOSTS} and reconnect. ({e})")
        self.chan = self.client.invoke_shell(term="xterm-256color", width=cols, height=rows)
        self.chan.settimeout(None)   # blocking recv → one reader thread per session

    def read(self, n: int = 65536) -> bytes:
        try:
            return self.chan.recv(n)          # b"" on EOF
        except Exception:  # noqa: BLE001
            return b""

    def read_available(self, timeout: float = 0.7) -> bytes:
        self.chan.settimeout(timeout)
        try:
            return self.chan.recv(65536)
        except Exception:  # noqa: BLE001 — timeout / no data
            return b""
        finally:
            try:
                self.chan.settimeout(None)
            except Exception:  # noqa: BLE001
                pass

    def write(self, data: bytes):
        try:
            self.chan.sendall(data)
        except Exception:  # noqa: BLE001
            pass

    def resize(self, cols: int, rows: int):
        try:
            self.chan.resize_pty(width=max(1, cols), height=max(1, rows))
        except Exception:  # noqa: BLE001
            pass

    def alive(self) -> bool:
        return not self.chan.closed

    def close(self):
        try:
            self.chan.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.client.close()
        except Exception:  # noqa: BLE001
            pass


def open_session(kind: str, *, host: dict | None = None, cols: int = 80, rows: int = 24,
                 identity: dict | None = None):
    """Factory: 'local' → a server shell; 'ssh' → direct SSH to `host`;
    'controller' → a shell on a Controller-managed host, proxied THROUGH the
    connected Controller (agent PTY or its SSH key), so no local credential and no
    inbound SSH to the host are needed.

    `identity` is the acting operator ({"user","role"}) for the Controller-proxied
    kind, so the remote shell runs as their account and is attributed to them. Local
    and direct-SSH sessions already run as a known account, so they ignore it."""
    if kind == "controller":
        if not host or not host.get("name"):
            raise ValueError("A Controller terminal needs a host.")
        from . import controller   # lazy: local shells don't need requests
        return controller.TerminalProxy(str(host["name"]), cols, rows, identity=identity)
    if kind == "ssh":
        if not host:
            raise ValueError("An SSH terminal needs a host.")
        return SshSession(host, cols, rows)
    return LocalSession(cols, rows)
