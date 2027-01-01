"""A sync that imports nothing says why, instead of reporting success.

REPORTED twice. First: "The hosts were registered and show up in controller but
they aren't in connect" -- answered by the Controller's fleet being imported
only once, at connect time. Then, after syncing: "And connect still isn't
showing the hosts", and at that point there was nothing on the screen, in the
alert, or in the API response that could tell anyone why.

_fleet raised on a bad status from /remote/hosts but SWALLOWED one from /agents:
a 401, a 403, a 502 from the gateway, anything at all, collapsed into
`agents = []`, and the sync went on to report "Synced 0 host(s) (0 agent, 0
SSH)" in the same tone it uses for a complete import. On a fleet whose hosts are
all enrolled agents -- which is what the Controller screenshot showed, 5/5
reporting -- that is the entire import failing silently and claiming success.

Checked and ruled out before changing anything, so these are not the cause:
the Controller really serves /agents and /remote/hosts; its agent rows really
carry `hostname`, the field the importer reads; the response really is
{"agents": [...]}; and the reported host names (arch-1, rocky-1, suse-1,
ubuntu-1, sysible-server) all pass Connect's name rule. The code path is sound,
which is exactly why the silence mattered: the fault is at the HTTP call, and
the HTTP call said nothing.

A failed agent list still does not raise -- it is not a reason to discard the
SSH hosts that were read -- but it is carried out in `notes` and shown.

Run: pytest tests/test_a_sync_that_imports_nothing_says_why.py
"""
import pathlib

import pytest

import backend.controller as controller


class _Resp:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


@pytest.fixture
def cfg(monkeypatch):
    monkeypatch.setattr(controller, "_load", lambda: {"base_url": "https://c:9000"})
    monkeypatch.setattr(controller, "_save", lambda c: None)
    return {"base_url": "https://c:9000"}


def _routes(monkeypatch, hosts_resp, agents_resp):
    def fake(cfg, method, path, **kw):
        return hosts_resp if path == "/remote/hosts" else agents_resp
    monkeypatch.setattr(controller, "_request", fake)


def test_a_refused_agent_list_is_reported(monkeypatch, cfg):
    _routes(monkeypatch, _Resp(200, {}), _Resp(403))
    out = controller.sync()
    assert out["imported"] == 0
    assert out["notes"], "a refused agent list produced no explanation"
    joined = " ".join(out["notes"])
    assert "403" in joined, f"the status is not named: {joined}"
    assert "reconnect" in joined.lower(), \
        "a 401/403 does not point at the stale Controller credential"


def test_a_server_error_on_the_agent_list_is_reported(monkeypatch, cfg):
    _routes(monkeypatch, _Resp(200, {}), _Resp(502))
    out = controller.sync()
    assert any("502" in n for n in out["notes"])
    # 502 is not a credential problem, so it must not advise reconnecting.
    assert not any("reconnect" in n.lower() for n in out["notes"])


def test_an_unreadable_agent_list_is_reported(monkeypatch, cfg):
    _routes(monkeypatch, _Resp(200, {}), _Resp(200, ValueError("not json")))
    out = controller.sync()
    assert out["notes"], "unreadable JSON produced no explanation"


def test_a_bare_list_does_not_escape_as_a_crash(monkeypatch, cfg):
    # {"agents": [...]} is expected; a bare list would hit .get and raise
    # AttributeError out of the route as an unexplained 500.
    _routes(monkeypatch, _Resp(200, {}), _Resp(200, [{"hostname": "a"}]))
    out = controller.sync()
    assert out["imported"] == 0
    assert out["notes"]


def test_an_empty_controller_is_distinguished_from_a_failure(monkeypatch, cfg):
    # Everything worked and there was genuinely nothing there. That is its own
    # answer, and a different one from "the import failed".
    _routes(monkeypatch, _Resp(200, {}), _Resp(200, {"agents": []}))
    out = controller.sync()
    assert out["imported"] == 0
    joined = " ".join(out["notes"]).lower()
    assert "no hosts to import" in joined
    assert "refused" not in joined, "a healthy empty fleet was reported as a failure"


def test_a_good_sync_reports_no_problem(monkeypatch, cfg):
    agents = [{"hostname": "arch-1", "ip": "10.0.0.5", "last_seen": 0,
               "environment": "dev"}]
    _routes(monkeypatch, _Resp(200, {}), _Resp(200, {"agents": agents}))
    imported = []
    monkeypatch.setattr(controller.host_store, "upsert_controller_host",
                        lambda name, **kw: imported.append(name))
    out = controller.sync()
    assert out["imported"] == 1 and imported == ["arch-1"]
    assert out["notes"] == [], f"a clean sync complained anyway: {out['notes']}"


def test_a_skipped_name_is_counted_and_explained(monkeypatch, cfg):
    _routes(monkeypatch, _Resp(200, {}),
            _Resp(200, {"agents": [{"hostname": "!!bad!!", "last_seen": 0}]}))
    out = controller.sync()
    assert out["skipped"] == 1
    assert any("skipped" in n.lower() for n in out["notes"])


def test_a_rejected_stored_key_says_to_reconnect(monkeypatch, cfg):
    """Connect never re-exchanges the key it saved when it was attached.

    Recreate the Controller's data volume and it mints a new machine key; Connect
    is then holding one that no longer exists, nothing self-heals, and the old
    message -- "Could not list Controller hosts (HTTP 401)." -- named neither the
    cause nor the cure.
    """
    _routes(monkeypatch, _Resp(401), _Resp(200, {"agents": []}))
    with pytest.raises(controller.ControllerError) as e:
        controller.sync()
    assert "reconnect" in str(e.value).lower(), f"no route forward: {e.value}"


def test_a_server_error_is_not_blamed_on_the_key(monkeypatch, cfg):
    _routes(monkeypatch, _Resp(503), _Resp(200, {"agents": []}))
    with pytest.raises(controller.ControllerError) as e:
        controller.sync()
    assert "reconnect" not in str(e.value).lower(), \
        f"a 503 sent the operator to re-enter credentials: {e.value}"


def test_the_hosts_call_still_raises(monkeypatch, cfg):
    # /remote/hosts failing is fatal to the whole sync and always was -- that
    # behaviour must not be loosened into a note.
    _routes(monkeypatch, _Resp(500), _Resp(200, {"agents": []}))
    with pytest.raises(controller.ControllerError):
        controller.sync()


def test_the_dialog_shows_the_notes():
    ws = (pathlib.Path(__file__).resolve().parent.parent / "webgui" / "frontend"
          / "src" / "Workspace.jsx").read_text(encoding="utf-8")
    at = ws.index("const syncController")
    block = ws[at:at + 1200]
    assert "d.notes" in block, "the alert throws away the explanation"
    assert "No hosts were imported" in block, \
        "zero imported still reads like a successful sync"
