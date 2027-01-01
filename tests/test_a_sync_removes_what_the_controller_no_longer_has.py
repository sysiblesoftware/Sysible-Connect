"""Connect's host list stops offering machines that are gone.

The import was ADDITIVE. A host disenrolled on the Controller -- by a SLEP
destroy, by a Decom step, by somebody deleting it there -- stayed in Connect's
list for ever, offering a terminal to a machine that does not exist. A mirror
that never removes is not a mirror.

THE DANGEROUS HALF, and why `complete` exists. _fleet does not raise when
/agents answers 401, or 502, or a body in the wrong shape: it returns
`agents = []` and a note. That is the exact reading a pruning sync must never
act on, because it would empty Connect of every agent host the moment the
Controller refused one call. An absence of evidence is not evidence of absence,
so _fleet reports whether both lists were read IN FULL and the prune is gated on
it.

Run: pytest tests/test_a_sync_removes_what_the_controller_no_longer_has.py
"""
import pytest

import backend.controller as controller
import backend.hosts as host_store


@pytest.fixture()
def store(tmp_path, monkeypatch):
    """A real host store on disk, so deletes are real deletes."""
    f = tmp_path / "hosts.json"
    # NAMED, not guessed at. The first version of this set a list of plausible
    # attribute names with raising=False, so a rename would have left the tests
    # writing to the real DATA_DIR/hosts.json and passing.
    monkeypatch.setattr(host_store, "_HOSTS_FILE", f)
    assert host_store._HOSTS_FILE == f
    assert host_store.list_hosts() == [], "the store is not isolated from the real one"
    return f


def _fleet_returning(ssh, agents, complete, notes=None):
    return lambda _cfg: (ssh, agents, list(notes or []), complete)


@pytest.fixture()
def wired(monkeypatch, store):
    monkeypatch.setattr(controller, "_load", lambda: {"base_url": "https://c", "sso": True})
    monkeypatch.setattr(controller, "_save", lambda _c: None)
    return monkeypatch


def _names():
    return sorted(h["name"] for h in host_store.list_hosts())


def test_a_host_the_controller_no_longer_has_is_removed(wired):
    host_store.upsert_controller_host("lab-1", address="10.0.0.1")
    host_store.upsert_controller_host("lab-2", address="10.0.0.2")
    wired.setattr(controller, "_fleet",
                  _fleet_returning({}, [{"hostname": "lab-2", "ip": "10.0.0.2"}], True))
    out = controller.sync()
    assert _names() == ["lab-2"]
    assert out["removed"] == 1
    assert any("no longer on the Controller" in n for n in out["notes"])


def test_a_host_somebody_added_by_hand_is_never_touched(wired):
    """It is theirs, it carries its own credentials, and the Controller has no
    opinion about it."""
    host_store.add_host("mine", "10.0.0.9", "root")
    host_store.upsert_controller_host("lab-1", address="10.0.0.1")
    wired.setattr(controller, "_fleet", _fleet_returning({}, [], True))
    controller.sync()
    assert _names() == ["mine"]


def test_an_incomplete_read_removes_nothing(wired):
    """THE ONE THAT MATTERS. /agents answering 401 gives an empty agent list
    without raising; pruning on it would empty Connect."""
    host_store.upsert_controller_host("lab-1", address="10.0.0.1")
    host_store.upsert_controller_host("lab-2", address="10.0.0.2")
    wired.setattr(controller, "_fleet", _fleet_returning({}, [], False,
                                                         ["The Controller refused the agent list (HTTP 401)"]))
    out = controller.sync()
    assert _names() == ["lab-1", "lab-2"], "a refused agent list emptied the host list"
    assert out["removed"] == 0


def test_an_incomplete_read_says_the_list_may_be_stale(wired):
    """Silence here reads as 'this list is current', and it is not."""
    host_store.upsert_controller_host("lab-1", address="10.0.0.1")
    wired.setattr(controller, "_fleet", _fleet_returning({}, [], False))
    out = controller.sync()
    assert any("may already be gone" in n for n in out["notes"]), out["notes"]


def test_a_revoked_agent_is_removed_too(wired):
    """The import skips a revoked agent because it is not a usable host. One
    revoked AFTER it was imported must not be kept, or Connect offers a terminal
    it would refuse to create today."""
    host_store.upsert_controller_host("lab-1", address="10.0.0.1")
    wired.setattr(controller, "_fleet",
                  _fleet_returning({}, [{"hostname": "lab-1", "revoked": True}], True))
    controller.sync()
    assert _names() == []


def test_an_ssh_host_on_the_controller_keeps_its_place(wired):
    host_store.upsert_controller_host("ssh-1", address="10.0.0.5")
    wired.setattr(controller, "_fleet",
                  _fleet_returning({"ssh-1": {"ip": "10.0.0.5", "user": "root"}}, [], True))
    controller.sync()
    assert _names() == ["ssh-1"]


def test_nothing_to_remove_is_not_reported_as_a_removal(wired):
    host_store.upsert_controller_host("lab-1", address="10.0.0.1")
    wired.setattr(controller, "_fleet",
                  _fleet_returning({}, [{"hostname": "lab-1"}], True))
    out = controller.sync()
    assert out["removed"] == 0
    assert not any("removed from Connect" in n for n in out["notes"])


# ----------------------------------------------------- the completeness flag

def test_fleet_reports_completeness(monkeypatch):
    """Four readings, and only one of them may be pruned on."""
    class _R:
        def __init__(self, code, payload):
            self.status_code, self._p = code, payload
        def json(self):
            if isinstance(self._p, Exception):
                raise self._p
            return self._p

    def _wire(hosts_r, agents_r):
        monkeypatch.setattr(controller, "_request",
                            lambda cfg, m, path, **k: hosts_r if "remote/hosts" in path else agents_r)

    _wire(_R(200, {"a": {}}), _R(200, {"agents": []}))
    assert controller._fleet({})[3] is True

    _wire(_R(200, {"a": {}}), _R(401, {}))
    assert controller._fleet({})[3] is False, "a refused agent list read as complete"

    _wire(_R(200, {"a": {}}), _R(200, ["not", "a", "map"]))
    assert controller._fleet({})[3] is False, "a bad agent payload read as complete"

    _wire(_R(200, ValueError("not json")), _R(200, {"agents": []}))
    assert controller._fleet({})[3] is False, "unparseable hosts read as complete"
