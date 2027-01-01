"""The mirror, end to end, against a Controller that really answers.

The prune's own tests replace _fleet with a stub, which proves the DECISION and
nothing about the plumbing: whether Connect's reader matches what a Controller
actually serves, whether an import and a prune agree on what a host is called,
whether a 401 really produces the empty-agent-list reading the guard exists for.
A mirror that is correct in the unit and wrong on the wire is not working.

So this stands up an HTTP server that answers the two routes the real Controller
answers, in the shapes it really returns -- checked against the Controller's own
source:

    GET /agents        -> {"agents": [{hostname, ip, revoked, last_seen, ...}]}
                          (apps/controller/backend/app.py, get_agents)
    GET /remote/hosts  -> {name: {ip, user, port, environment, ...}}
                          (apps/controller/backend/remote_routes.py, list_hosts)

and drives controller.sync() through its real _request and _fleet.

Run: pytest tests/test_the_connect_mirror_actually_mirrors.py
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import backend.controller as controller
import backend.hosts as host_store


def _bindable_address():
    """An address of this machine that Connect is allowed to dial.

    NOT loopback. Connect refuses to send to a loopback peer on purpose --
    _blocked_ip, the on-host SSRF guard -- so a stand-in Controller on 127.0.0.1
    is unreachable BY DESIGN, and a test built on one proves only that the guard
    works. The first version of this file used 127.0.0.1 and every case failed
    with "SSRF guard: refusing to send to blocked peer address 127.0.0.1", which
    is the guard doing its job and says nothing about the mirror.
    """
    import ipaddress
    import socket
    from backend.controller import _blocked_ip
    # The address this machine would SOURCE an outbound packet from -- i.e. one
    # that is really assigned to an interface. Resolving the hostname is not the
    # same question and answered it wrongly here: the name mapped to an address
    # no interface had, and the bind failed with EADDRNOTAVAIL. No packet is
    # sent; connect() on a UDP socket only sets the route.
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))      # TEST-NET-1, never routed anywhere
        local = probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()
    try:
        if _blocked_ip(ipaddress.ip_address(local)):
            return None
    except ValueError:
        return None
    return local


def test_the_guard_still_refuses_loopback():
    """Stated here because it is why this file cannot use 127.0.0.1, and
    because it would otherwise look like an oversight to the next reader."""
    import ipaddress
    from backend.controller import _blocked_ip
    assert _blocked_ip(ipaddress.ip_address("127.0.0.1"))
    assert _blocked_ip(ipaddress.ip_address("169.254.169.254"))


class _Fleet:
    """What the stand-in Controller currently has, and how it behaves."""
    def __init__(self):
        self.ssh = {}
        self.agents = []
        self.agents_status = 200
        self.agents_body = None      # override the body entirely
        self.seen = []               # every path requested, in order


@pytest.fixture()
def controller_server():
    fleet = _Fleet()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            fleet.seen.append(self.path)
            if self.path.startswith("/remote/hosts"):
                body, code = json.dumps(fleet.ssh).encode(), 200
            elif self.path.startswith("/agents"):
                code = fleet.agents_status
                body = (fleet.agents_body if fleet.agents_body is not None
                        else json.dumps({"agents": fleet.agents})).encode()
            else:
                body, code = b'{"detail":"not found"}', 404
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    addr = _bindable_address()
    if not addr:
        pytest.skip("no non-loopback address on this machine to stand a Controller on")
    # Listen on every interface and DIAL the routable address: binding to that
    # address alone is one more thing that can fail for reasons unrelated to the
    # mirror, and this test is about the mirror.
    srv = HTTPServer(("", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    fleet.host, fleet.port = addr, srv.server_address[1]
    try:
        yield fleet
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=5)


@pytest.fixture()
def mirror(tmp_path, monkeypatch, controller_server):
    """Connect pointed at that server, with a host store of its own."""
    f = tmp_path / "hosts.json"
    monkeypatch.setattr(host_store, "_HOSTS_FILE", f)
    assert host_store.list_hosts() == [], "the store is not isolated from the real one"
    cfg = {"base_url": f"http://{controller_server.host}:{controller_server.port}",
           "api_key": "k"}
    monkeypatch.setattr(controller, "_load", lambda: dict(cfg))
    monkeypatch.setattr(controller, "_save", lambda _c: None)
    return controller_server


def _names():
    return sorted(h["name"] for h in host_store.list_hosts())


# --------------------------------------------------------------- it mirrors

def test_it_imports_what_the_controller_really_serves(mirror):
    """No stub in the way: the real reader against the real shapes."""
    mirror.agents = [{"hostname": "lab-1", "ip": "10.0.0.1", "last_seen": 0},
                     {"hostname": "lab-2", "ip": "10.0.0.2", "last_seen": 0}]
    mirror.ssh = {"ssh-1": {"ip": "10.0.0.5", "user": "root", "port": 22}}
    out = controller.sync()
    assert out["imported"] == 3, out
    assert _names() == ["lab-1", "lab-2", "ssh-1"]
    assert "/agents" in "".join(mirror.seen) and "/remote/hosts" in "".join(mirror.seen)


def test_a_host_the_controller_stops_serving_leaves_the_list(mirror):
    """THE WHOLE POINT. Disenrol on the Controller, and Connect follows."""
    mirror.agents = [{"hostname": "lab-1", "ip": "10.0.0.1"},
                     {"hostname": "lab-2", "ip": "10.0.0.2"}]
    controller.sync()
    assert _names() == ["lab-1", "lab-2"]

    mirror.agents = [{"hostname": "lab-2", "ip": "10.0.0.2"}]   # lab-1 disenrolled
    out = controller.sync()
    assert _names() == ["lab-2"], "the disenrolled host is still offered a terminal"
    assert out["removed"] == 1


def test_an_ssh_host_removed_on_the_controller_leaves_too(mirror):
    mirror.ssh = {"ssh-1": {"ip": "10.0.0.5"}, "ssh-2": {"ip": "10.0.0.6"}}
    controller.sync()
    assert _names() == ["ssh-1", "ssh-2"]
    mirror.ssh = {"ssh-2": {"ip": "10.0.0.6"}}
    controller.sync()
    assert _names() == ["ssh-2"]


def test_an_emptied_controller_empties_the_mirror(mirror):
    mirror.agents = [{"hostname": "lab-1"}, {"hostname": "lab-2"}]
    controller.sync()
    mirror.agents = []
    out = controller.sync()
    assert _names() == []
    assert out["removed"] == 2


def test_revoking_a_host_on_the_controller_removes_it_here(mirror):
    mirror.agents = [{"hostname": "lab-1", "ip": "10.0.0.1"}]
    controller.sync()
    assert _names() == ["lab-1"]
    mirror.agents = [{"hostname": "lab-1", "ip": "10.0.0.1", "revoked": True}]
    controller.sync()
    assert _names() == [], "a revoked agent is still offered a terminal"


def test_a_host_added_by_hand_survives_every_sync(mirror):
    host_store.add_host("mine", "10.0.0.9", "root")
    mirror.agents = [{"hostname": "lab-1"}]
    controller.sync()
    mirror.agents = []
    controller.sync()
    assert _names() == ["mine"]


# ------------------------------------------- and it refuses to guess

def test_a_refused_agent_list_removes_nothing(mirror):
    """The guard, exercised for real: a 401 on /agents yields an empty agent
    list WITHOUT raising, and pruning on that would empty the host list because
    the Controller refused one call."""
    mirror.agents = [{"hostname": "lab-1"}, {"hostname": "lab-2"}]
    controller.sync()
    assert _names() == ["lab-1", "lab-2"]

    mirror.agents_status = 401
    out = controller.sync()
    assert _names() == ["lab-1", "lab-2"], "a 401 on /agents emptied the host list"
    assert out["removed"] == 0
    assert any("may already be gone" in n for n in out["notes"]), out["notes"]


def test_a_malformed_agent_body_removes_nothing(mirror):
    mirror.agents = [{"hostname": "lab-1"}]
    controller.sync()
    mirror.agents_body = '["not", "a", "map"]'
    out = controller.sync()
    assert _names() == ["lab-1"]
    assert out["removed"] == 0


def test_an_unreachable_controller_removes_nothing(mirror, monkeypatch):
    """_fleet raises on /remote/hosts, so sync never reaches the prune."""
    mirror.agents = [{"hostname": "lab-1"}]
    controller.sync()
    monkeypatch.setattr(controller, "_load",
                        lambda: {"base_url": f"http://{mirror.host}:1", "api_key": "k"})
    with pytest.raises(Exception):
        controller.sync()
    assert _names() == ["lab-1"]


def test_the_recovery_is_automatic(mirror):
    """After the Controller answers properly again, the stale host goes."""
    mirror.agents = [{"hostname": "lab-1"}, {"hostname": "lab-2"}]
    controller.sync()
    mirror.agents_status = 401
    controller.sync()
    assert _names() == ["lab-1", "lab-2"]
    mirror.agents_status, mirror.agents = 200, [{"hostname": "lab-2"}]
    controller.sync()
    assert _names() == ["lab-2"], "the mirror did not catch up once it could read again"
