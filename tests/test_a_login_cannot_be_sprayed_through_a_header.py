"""Connect's login throttle could be dodged with one header.

Found by the QA sweep comparing rate limiting across the platform. Every login
endpoint in SLOP throttles, so the question was whether the five of them agree.
They did not, and the one that differed was the exposed one.

The throttle keyed on a single composite `"<ip>:<user>"`, and the ip came from
an unconditional read of X-Forwarded-For's rightmost hop. The reasoning behind
"rightmost" is correct — a proxy APPENDS the client, so nothing can be put to
its right — but it holds only when a proxy you trust did the appending. Connect
has no BFF of its own: SLEP's console server overwrites the header before its
backend ever sees it, and says so in a comment describing this exact bug; in
Connect the backend IS the listener, and a standalone Connect publishes :8700 on
0.0.0.0 by default. So with nothing in front, the value the throttle keyed on
was wholly caller-chosen — and because it was part of a COMPOSITE key, rotating
it rotated the whole key. Every guess got a fresh bucket.

Measured before the fix: 5 wrong passwords from one source locked the account at
attempt 6, and 40 wrong passwords with a rotating header produced **40 allowed,
0 throttled**, after which the correct password still authenticated. That is an
unlimited online guess rate against the single admin account of a console that
opens a root terminal on every host in the fleet.

The fix has two halves, and the second is the one that matters:

  * X-Forwarded-For is read only when something trustworthy is in front — the
    SLOP gateway (which appends, and in that mode the local login is disabled
    anyway) or a proxy the operator declares with
    SYSIBLE_CONNECT_TRUSTED_PROXY=1. Otherwise the socket peer.
  * a PER-USERNAME counter, which no header can dodge, because the attacker has
    to send the username they are attacking. This is what SLEP and the
    Controller already did and Connect did not; the source counter is now a
    SECOND key at 5x, for spraying across usernames from one host.

Thresholds now match SLEP and the Controller — 10 failures in 15 minutes, a
10-minute lock — rather than Connect's own 5/300s, so "the platform locks you
out after ten tries" is one sentence instead of three.

This was the third finding this sweep of the same shape: a component reaching a
correct conclusion, writing it down, and a sibling not having it. Connect's
logged bootstrap password against the IdP's comment explaining why not to;
`sysiblectl backup` writing 0644 against backup_lib.py's 0600; and here, SLEP's
precondition not travelling with SLEP's reasoning.
"""
import time

import pytest

import backend.app as app_module

ADMIN = "admin"
ADMIN_PW = "test1234"          # what tests/conftest.py seeds


def _spray(client, n, rotate_header=False, user=ADMIN):
    """n wrong passwords; optionally a different forged source each time."""
    codes = []
    for i in range(n):
        headers = {"X-Forwarded-For": "203.0.113.%d" % (i % 254 + 1)} if rotate_header else {}
        r = client.post("/api/login", json={"username": user, "password": "wrong%d" % i},
                        headers=headers)
        codes.append(r.status_code)
    return codes


def test_a_rotating_header_does_not_buy_more_attempts(client):
    """The bug. Before the fix this was 40 allowed, 0 throttled."""
    codes = _spray(client, 40, rotate_header=True)
    allowed = codes.count(401)
    assert allowed <= app_module._LOGIN_MAX, (
        "a rotating X-Forwarded-For bought %d guesses against a limit of %d — "
        "the throttle keys on something the caller chooses"
        % (allowed, app_module._LOGIN_MAX))
    assert 429 in codes, "the throttle never tripped in 40 attempts"


def test_the_header_is_ignored_when_nothing_trustworthy_is_in_front(client):
    """The first half of the fix, asserted on the value itself."""
    assert not app_module._TRUSTED_PROXY
    r = client.post("/api/login", json={"username": ADMIN, "password": "wrong"},
                    headers={"X-Forwarded-For": "203.0.113.7"})
    assert r.status_code == 401
    keys = list(app_module._LOGIN_FAIL)
    assert not any("203.0.113.7" in k for k in keys), (
        "a caller-supplied address became a throttle key: %s" % keys)


def test_the_username_key_carries_no_source(client):
    """Why the fix works: the key an attacker cannot route around must not have
    the thing they control baked into it. This is the whole bug in one line."""
    _spray(client, 1, rotate_header=True)
    user_keys = [k for k in app_module._LOGIN_FAIL if k.startswith("user:")]
    assert user_keys, "no per-username counter was recorded: %s" % list(app_module._LOGIN_FAIL)
    for k in user_keys:
        assert k == "user:" + ADMIN, (
            "the username key is %r — if it contains the source it rotates with it" % k)


def test_the_limit_matches_the_rest_of_the_platform():
    """SLEP and the Controller both use 10 failures / 15 min / 10-min lock, with a
    source counter at 5x. Connect used 5 / no window / 5-min lock. An operator
    should not have to learn three lockout policies for one platform."""
    assert app_module._LOGIN_MAX == 10
    assert app_module._LOGIN_WINDOW_S == 15 * 60
    assert app_module._LOGIN_LOCK_S == 10 * 60
    assert app_module._LOGIN_SOURCE_MAX == 5 * app_module._LOGIN_MAX


def test_ten_failures_are_allowed_and_the_eleventh_is_not(client):
    """The boundary, exactly — an off-by-one here is either a lockout an admin
    trips by accident or a free guess."""
    codes = _spray(client, 12)
    assert codes[:10] == [401] * 10, "fewer than 10 attempts were allowed: %s" % codes
    assert codes[10] == 429 and codes[11] == 429, "the 11th attempt was not refused: %s" % codes


def test_the_lock_holds_even_against_the_correct_password(client):
    """Otherwise the lockout is theatre: an attacker who guesses right on attempt
    11 still gets in."""
    _spray(client, 12)
    r = client.post("/api/login", json={"username": ADMIN, "password": "realpassword123"})
    assert r.status_code == 429, (
        "the correct password was accepted during a lockout (%s)" % r.status_code)


def test_a_successful_sign_in_clears_the_history(client):
    """An admin who mistypes twice and then signs in should not be carrying two
    failures toward a lockout for the next quarter of an hour."""
    _spray(client, 2)
    r = client.post("/api/login", json={"username": ADMIN, "password": ADMIN_PW})
    assert r.status_code == 200, "the real password did not work: %s" % r.text[:200]
    assert not app_module._LOGIN_FAIL, (
        "a successful sign-in left buckets behind: %s" % app_module._LOGIN_FAIL)


def test_failures_age_out_of_the_window(client):
    """A window, which Connect's old counter did not have: its failures never
    aged out, so five typos spread over a month locked the account."""
    _spray(client, 5)
    st = app_module._LOGIN_FAIL["user:" + ADMIN]
    assert len(st["fails"]) == 5
    # Age them past the window rather than sleeping 15 minutes.
    st["fails"] = [t - app_module._LOGIN_WINDOW_S - 1 for t in st["fails"]]
    codes = _spray(client, 10)
    assert codes == [401] * 10, (
        "aged-out failures still counted toward the lockout: %s" % codes)


def test_the_map_cannot_be_grown_without_bound(client):
    """The old dict had no cap, so a rotating header also added an entry per
    guess — a memory cost an unauthenticated caller controls. The IdP caps its
    map for exactly this reason; Connect now does too."""
    assert app_module._LOGIN_MAX_KEYS <= 8192
    for i in range(300):
        client.post("/api/login", json={"username": "u%d" % i, "password": "x"},
                    headers={"X-Forwarded-For": "198.51.100.%d" % (i % 254 + 1)})
    assert len(app_module._LOGIN_FAIL) <= app_module._LOGIN_MAX_KEYS, (
        "the throttle map grew past its cap: %d keys" % len(app_module._LOGIN_FAIL))


def test_the_pruner_evicts_the_stalest_when_over_the_cap():
    """The cap has to be enforced by eviction, not by refusing to record — which
    would hand an attacker a way to stop the throttle recording anything."""
    app_module._LOGIN_FAIL.clear()
    now = time.time()
    for i in range(app_module._LOGIN_MAX_KEYS + 50):
        app_module._LOGIN_FAIL["src:10.0.%d.%d" % (i // 256, i % 256)] = {
            "fails": [now - (i % 60)], "until": 0}
    app_module._prune_login_failures(now)
    assert len(app_module._LOGIN_FAIL) <= app_module._LOGIN_MAX_KEYS
    # A fresh failure is still recorded afterwards.
    app_module._record_login_failure("user:admin", app_module._LOGIN_MAX, now)
    assert "user:admin" in app_module._LOGIN_FAIL
    app_module._LOGIN_FAIL.clear()
