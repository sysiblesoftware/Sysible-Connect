""""The Controller sync failed." must never be the whole answer.

REPORTED by screenshot after three rounds of this: the sidebar note, working as
designed, showing nothing but its own generic fallback. By then the operator had
already proved with curl that the Controller, the machine key, the derived URL
and the SSO shared secret were all healthy -- /agents answered 200 from inside
the Connect container -- so the fault was in sync() itself, and the one place it
could have been named said "The Controller sync failed."

Two swallowers, one on each side:

  * The route caught ControllerError and nothing else, so any other exception
    left as an unhandled 500. FastAPI sends no `detail` for those.
  * api() built `new Error(detail || res.statusText)`, and res.statusText is the
    EMPTY STRING over HTTP/2. No detail plus no status text is an Error whose
    message is '', so every caller fell through to its own generic wording.

Together they turn any unexpected failure into a sentence that names neither the
fault nor a next step. A sync runs behind require_operator, and the operator is
the person who has to fix whatever broke.

Run: pytest tests/test_a_failed_sync_names_the_fault.py
"""
import pathlib
import re

import backend.controller as controller

# auth_client, from conftest: /api/controller/sync is behind require_operator, so
# an unauthenticated client only ever proves that the 401 works.
def test_an_unexpected_error_is_named_not_swallowed(auth_client, monkeypatch):
    def boom():
        raise RuntimeError("the host store is read-only")
    monkeypatch.setattr(controller, "sync", boom)
    monkeypatch.setattr(controller, "note_gateway_host", lambda *a, **k: None)
    r = auth_client.post("/api/controller/sync")
    assert r.status_code == 500, r.status_code
    detail = (r.json() or {}).get("detail", "")
    assert "RuntimeError" in detail, f"the exception type is not named: {detail!r}"
    assert "read-only" in detail, f"the exception message is lost: {detail!r}"


def test_a_controller_error_still_reads_as_a_400(auth_client, monkeypatch):
    # An expected, explained failure must not be dressed up as an internal fault.
    def nope():
        raise controller.ControllerError("No Controller connected.")
    monkeypatch.setattr(controller, "sync", nope)
    monkeypatch.setattr(controller, "note_gateway_host", lambda *a, **k: None)
    r = auth_client.post("/api/controller/sync")
    assert r.status_code == 400
    assert "No Controller connected." in (r.json() or {}).get("detail", "")


def test_the_route_catches_more_than_controller_error():
    src = (pathlib.Path(__file__).resolve().parent.parent / "backend"
           / "app.py").read_text(encoding="utf-8")
    at = src.index("def controller_sync(")
    body = src[at:src.index("\n@app.", at)]
    assert "except Exception" in body, \
        "an unexpected failure is an unhandled 500 again, with no detail at all"
    assert "_log.exception" in body, "nothing records the traceback for the logs"


def test_an_http_error_always_carries_a_message():
    """res.statusText is '' over HTTP/2, so `detail || res.statusText` can be ''."""
    api = (pathlib.Path(__file__).resolve().parent.parent / "webgui" / "frontend"
           / "src" / "api.js").read_text(encoding="utf-8")
    m = re.search(r"const err = new Error\(([^\n]*)\)", api)
    assert m, "the error construction moved -- this test is checking nothing"
    expr = m.group(1)
    # NOT `"res.status" in expr`: that is a substring of "res.statusText", so the
    # check passed on the very expression it exists to reject. Pin the third
    # fallback itself.
    assert "${res.status}" in expr, (
        "the message can still come out empty: it needs a last resort that is not "
        f"statusText, which is '' over HTTP/2 -- got {expr!r}")
