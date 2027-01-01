"""A connected Controller's fleet is mirrored on load, however it was attached.

REPORTED twice. "The hosts were registered and show up in controller but they
aren't in connect", and then, after a sync button was added, "And connect still
isn't showing the hosts" -- followed by "you also didn't fix the connect", which
was fair: the first pass made the failure easier to SEE and easier to correct by
hand, and never made the hosts appear.

THE BUG, found by reading what the mount effect was gated on:

    if (s && s.connected && s.sso) api('controller/sync', ...)

`&& s.sso`. Only an SSO auto-attach ever refreshed itself. A Controller attached
by hand -- username and password, which is what sets admin_user and therefore
the "runs as admin" line in the sidebar -- imported its fleet ONCE, at connect
time, and never again. The reporter's Connect showed exactly that: a green
Controller, "runs as admin", and "No hosts yet." beside a Controller reporting
5/5 agents. Enrol a host after connecting, which is the normal order, and
nothing would ever show it.

status() makes the two states independent: run_as comes from admin_user, sso is
its own flag. So "runs as admin" and "sso: false" is an ordinary, supported
attach -- and the one the auto-refresh skipped.

A Controller-sourced host is a MIRROR of the Controller's fleet, not a list
anyone curates in Connect. Keeping it in step is the whole job; how the call is
authenticated has nothing to say about whether the fleet should be current.

Everything else in the path was checked and found sound before this was changed:
the Controller serves /agents and /remote/hosts, its rows carry `hostname`, the
response is {"agents": [...]}, the names pass validation, upsert writes and
list_hosts reads the same store.

Run: pytest tests/test_connect_keeps_the_controllers_fleet_current.py
"""
import pathlib
import re

WS = (pathlib.Path(__file__).resolve().parent.parent / "webgui" / "frontend" / "src"
      / "Workspace.jsx").read_text(encoding="utf-8")


def _mount():
    """The on-mount effect that loads the Controller and its fleet.

    Bounded at the effect's own `}, [])` rather than a fixed character count: a
    900-char window ran straight past it into syncController, whose alert() then
    failed the "does not alert on load" check against the wrong code.
    """
    at = WS.index("api('controller').then((s) => {")
    end = WS.index("}, [])", at)
    return WS[at:end]


def _refresh():
    """The single definition of "mirror the Controller now"."""
    at = WS.index("const refreshFleet =")
    return WS[at:WS.index("\n  useEffect", at)]


def test_the_fleet_is_pulled_for_any_connected_controller():
    block = _mount()
    assert "s.sso" not in block, (
        "the auto-sync is gated on the attach mode again -- a hand-attached "
        "Controller will go stale and never show a host enrolled after connect")
    assert "refreshFleet()" in block, "nothing refreshes the fleet on load"
    assert "controller/sync" in _refresh(), "refreshFleet does not sync"


def test_it_does_not_sync_without_a_controller():
    block = _mount()
    assert re.search(r"if \(!\(s && s\.connected\)\) return", block), \
        "a sync is attempted with no Controller attached"


def test_a_failed_auto_sync_is_not_silent():
    # It must not alert -- this runs on load AND on a timer -- and it must not say
    # nothing either, which is what made this unanswerable for two rounds.
    block = _refresh()
    # In the CATCH, not merely somewhere in the block: setSyncNote also appears in
    # the success path, so "is it in here anywhere" passed with the catch gutted
    # to .catch(() => {}) -- the exact silence this test exists to forbid.
    at = block.index(".catch(")
    assert "setSyncNote" in block[at:], "a failed refresh leaves no trace at all"
    assert "alert(" not in block, \
        "the automatic refresh alerts, so it would fire on load and every minute"


def test_the_fleet_keeps_refreshing_while_the_page_is_open():
    """On-load alone still goes stale the moment a host is enrolled.

    Reported as "I shouldn't have sync the hosts on connect with the controller
    it should automatically do it" -- enrolling on the Controller has to show up
    here without a button and without a reload.
    """
    at = WS.index("const timer = setInterval(")
    block = WS[max(0, at - 700):at + 300]
    # The interval must actually CALL tick. Looking for refreshFleet anywhere in
    # the window passed with the callback replaced by () => {}, because tick's
    # own definition sits in that window and still mentioned it.
    assert "setInterval(tick, FLEET_REFRESH_MS)" in block, \
        "the timer fires something other than the refresh"
    tick = WS[WS.index("const tick = ()"):at]
    assert "refreshFleet()" in tick, "tick does not refresh the fleet"
    assert "FLEET_REFRESH_MS" in block, "the interval is a magic number"
    assert "clearInterval(timer)" in block, \
        "the timer is never cleared -- it survives unmount and multiplies"
    assert "[ctrl.connected]" in WS[at:at + 400], \
        "the timer is not tied to whether a Controller is attached"


def test_a_hidden_tab_is_not_polled():
    at = WS.index("const timer = setInterval(")
    block = WS[max(0, at - 700):at]
    assert "visibilityState" in block, \
        "a forgotten background tab polls the Controller every minute for ever"


def test_exactly_one_place_syncs_the_controller():
    """The invariant, stated exactly instead of sampled.

    This used to read `"controller/sync" in WS[at:at + 900]` from the start of
    syncController -- and it passed while the claim above it was FALSE: the
    button had a second implementation of its own, so the timer and the button
    knew nothing about each other and could run two syncs at once. A sync is a
    write; the Controller fetches its whole fleet and imports it.

    Counting the call sites is the invariant. A fixed window is a guess about
    where the code happens to sit, which is also how a 900-character window from
    `_mount()` once ran into the next function entirely.
    """
    assert WS.count("api('controller/sync'") == 1, (
        "controller/sync is POSTed from %d places; they will drift and they can "
        "overlap" % WS.count("api('controller/sync'"))
    assert WS.count("refreshFleet()") >= 2, "refreshFleet has only one caller"


def test_the_sync_button_goes_through_the_shared_refresh():
    at = WS.index("const syncController")
    body = WS[at:WS.index("\n  const ", at + 10)]
    assert "refreshFleet()" in body, \
        "the Sync button syncs by itself again, so it can race the timer"
    assert "api(" not in body, \
        "the Sync button talks to the API directly again"


def test_two_syncs_cannot_overlap():
    """A sync slower than the 60s timer used to start a second, then a third --
    against a Controller already struggling, which is when this fires."""
    at = WS.index("const refreshFleet")
    body = WS[at:WS.index("\n  useEffect(", at)]
    assert "fleetInFlight" in body, "nothing stops two syncs running at once"
    assert "finally" in body, "the in-flight flag is never cleared"
    assert "fleetSeq" in body, \
        "a superseded response can still overwrite a newer one"


def test_a_wedged_sync_cannot_disable_the_refresh_for_ever():
    """api() puts no deadline on a fetch. A Controller that accepts the connection
    and then never answers leaves the promise pending, so .finally() never runs --
    and an unconditional in-flight guard would block every later refresh for as
    long as the browser holds that socket. That trades a pile-up for a permanent
    stall, in the very failing-Controller case the guard was added for."""
    body = _refresh()
    assert "FLEET_STUCK_MS" in body, \
        "the in-flight guard has no deadline, so one hung sync blocks every later one"
    assert "fleetStarted" in body, "nothing records when the in-flight sync began"
    assert "fleetInFlight.current &&" in body, \
        "the guard still refuses on the bare flag, with no elapsed-time test"


def test_the_deadline_is_longer_than_the_refresh_interval():
    """A real sync of a large fleet can outlast one tick. The deadline must not
    call slow "wedged" on the very next timer fire."""
    import re
    stuck = int(re.search(r"const FLEET_STUCK_MS = (\d+)", WS).group(1))
    every = int(re.search(r"const FLEET_REFRESH_MS = (\d+)", WS).group(1))
    assert stuck > every, (stuck, every)


def test_only_the_newest_sync_releases_the_guard():
    """Once a tick is let past the deadline there are two in flight. A wedged one
    that settles late must not clear the flag for the request that replaced it, or
    the pile-up this guard exists to stop comes back two at a time."""
    body = _refresh()
    at = body.index(".finally(")
    assert "seq === fleetSeq.current" in body[at:], \
        "a stale completion still releases the in-flight guard"


def test_a_skipped_sync_is_not_silent():
    """Pressing Sync while the timer is mid-sync must say something; a button
    that appears to do nothing is the complaint this feature started from."""
    at = WS.index("const syncController")
    body = WS[at:WS.index("\n  const ", at + 10)]
    assert "skipped" in body, "a skipped press is swallowed"
    assert "already running" in body, "and it does not say why"


def test_the_note_is_rendered_where_the_hosts_would_be():
    assert "{syncNote && <div" in WS, "the note is recorded and never shown"
    at = WS.index("{syncNote && <div")
    assert "side-sec\">Hosts" in WS[max(0, at - 1400):at], \
        "the note is not in the Hosts section, where the absence is noticed"


def test_the_note_is_styled_and_the_style_exists():
    at = WS.index("{syncNote && <div")
    cls = re.search(r'className="([^"]*side-sync-note[^"]*)"', WS[at:at + 200])
    assert cls, "the note carries no class of its own"
    css = (pathlib.Path(__file__).resolve().parent.parent / "webgui" / "frontend"
           / "src" / "styles.css").read_text(encoding="utf-8")
    assert re.search(r"\.side-sync-note\s*\{", css), "the note has no base rule"
    # Same bug class that cost a legible label elsewhere this week.
    defined = set(re.findall(r"(--[a-z0-9-]+)\s*:", css))
    at2 = css.index(".side-sync-note")
    for m in re.finditer(r"var\((--[a-z0-9-]+)\s*(,)?", css[at2:at2 + 200]):
        assert m.group(1) in defined or m.group(2), \
            f"var({m.group(1)}) is neither defined nor given a fallback"


def test_a_manual_sync_clears_a_stale_note():
    """Otherwise the sidebar keeps reporting a problem the operator just fixed.

    Asserted where the work now happens. The note is set by refreshFleet, which
    the button goes through -- the previous version looked for setSyncNote inside
    syncController and broke the moment the two were unified, without the
    behaviour changing at all.
    """
    at = WS.index("const refreshFleet")
    body = WS[at:WS.index("\n  useEffect(", at)]
    assert "setSyncNote" in body, \
        "a sync no longer refreshes the note it is meant to resolve"
    assert "loadHosts()" in body, "and it does not reload the hosts either"


def test_connecting_a_controller_still_imports_immediately():
    at = WS.index("const connectController")
    assert "syncController()" in WS[at:at + 400], \
        "attaching a Controller no longer imports its fleet"
