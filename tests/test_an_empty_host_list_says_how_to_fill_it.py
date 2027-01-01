"""An empty Hosts list offers the sync, instead of being a dead end.

REPORTED with two screenshots side by side -- the Controller showing "5 / 5
reporting" and five hosts, Connect showing "No hosts yet.":

    "The hosts were registered and show up in controller but they aren't in
     connect"

Nothing was broken. The Controller's fleet is imported ONCE, by
connectController calling syncController immediately after a Controller is
attached, and never again. Anyone who enrols hosts AFTER connecting -- which is
the normal order, and was this order -- is left with a green Controller, agents
reporting on the other screen, and an empty list.

The sync exists. It is the glyph in the CONTROLLER section header, whose title
is "Sync the fleet from the Controller". But the two buttons in the HOSTS
section, where the emptiness is, ping and add; neither fetches anything, and a
circular arrow above a connected Controller reads as "refresh the connection",
not "import the fleet". So the one thing to press was in the wrong section
under the wrong metaphor.

The empty state now says why it is empty and carries the action. These tests pin
the two things that make that true -- the explanation and a button wired to the
sync -- because an empty state that merely says "No hosts yet." passes any test
about rendering and still tells the operator nothing.

Run: pytest tests/test_an_empty_host_list_says_how_to_fill_it.py
"""
import pathlib
import re

SRC = pathlib.Path(__file__).resolve().parent.parent / "webgui" / "frontend" / "src"
WS = (SRC / "Workspace.jsx").read_text(encoding="utf-8")
CSS = (SRC / "styles.css").read_text(encoding="utf-8")


def _empty_block():
    """The hosts-empty branch, from its condition to the end of its JSX."""
    at = WS.index("{hosts.length === 0 && (ctrl.connected")
    return WS[at:at + 1200]


def test_the_empty_state_is_not_just_no_hosts_yet():
    block = _empty_block()
    assert "not imported automatically" in block, \
        "the empty state does not explain why it is empty"


def test_the_empty_state_offers_the_sync():
    block = _empty_block()
    assert "onClick={syncController}" in block, \
        "the empty state has no button wired to the sync"
    assert "Sync hosts from the Controller" in block, \
        "the button does not say what it does"


def test_the_sync_button_is_disabled_while_syncing():
    block = _empty_block()
    assert "disabled={syncing}" in block, "the sync can be double-fired"
    assert "Syncing" in block, "no feedback while it runs"


def test_a_disconnected_controller_is_told_something_different():
    """Offering "sync from the Controller" with no Controller would be a lie."""
    block = _empty_block()
    assert "Connect a Controller above" in block, \
        "with no Controller attached the empty state gives no route forward"


def test_the_button_has_styling_that_exists():
    cls = re.search(r'<button className="(side-empty-do)"', _empty_block())
    assert cls, "the button carries no class"
    # The BASE rule, not just the name appearing somewhere: ".side-empty-do"
    # also occurs in the :hover and :disabled rules, so a bare substring check
    # passed with the base rule renamed away.
    assert re.search(r"\.%s\s*\{" % re.escape(cls.group(1)), CSS), \
        f"{cls.group(1)} has no base rule -- the button renders unstyled"


def test_the_style_uses_only_variables_the_stylesheet_defines():
    """The bug class that cost a legible label elsewhere this week.

    An unknown custom property is valid CSS until it is substituted, and then the
    whole declaration falls back to its initial value -- silently.
    """
    defined = set(re.findall(r"(--[a-z0-9-]+)\s*:", CSS))
    at = CSS.index(".side-empty-do")
    block = CSS[at:at + 500]
    for m in re.finditer(r"var\((--[a-z0-9-]+)\s*(,)?", block):
        assert m.group(1) in defined or m.group(2), \
            f"var({m.group(1)}) is neither defined nor given a fallback"


def test_the_controller_section_keeps_its_own_sync():
    # The new button is an extra route to the same action, not a replacement --
    # the Controller header is still where you re-sync once hosts exist.
    assert 'title="Sync the fleet from the Controller"' in WS, \
        "the original sync button was removed"


def test_connecting_a_controller_still_syncs_immediately():
    # The first import must keep happening on connect; the empty-state button is
    # for the hosts that arrive afterwards.
    at = WS.index("const connectController")
    assert "syncController()" in WS[at:at + 400], \
        "attaching a Controller no longer imports its fleet"
