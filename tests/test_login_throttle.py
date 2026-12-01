"""Brute-force throttle on the Connect password login (F8).

Thresholds come from the module rather than being written in here twice: they
were raised from Connect's own 5 / 300s to the platform's 10 / 15min / 10min
when the throttle was reworked, and a test that hard-codes a policy number is a
test that has to be edited every time the policy is right.

The dodge this throttle used to be open to — rotating X-Forwarded-For to get a
fresh bucket per guess — is covered in
test_a_login_cannot_be_sprayed_through_a_header.py.
"""
import backend.app as app_module

MAX = app_module._LOGIN_MAX


def test_login_locks_out_after_repeated_failures(client):
    for i in range(MAX):
        r = client.post("/api/login", json={"username": "admin", "password": "nope"})
        assert r.status_code == 401, "attempt %d was not a plain refusal: %s" % (i + 1, r.text)
    # The next failure within the window is locked out...
    assert client.post("/api/login",
                       json={"username": "admin", "password": "nope"}).status_code == 429
    # ...and even the CORRECT password is refused during the lockout, or the
    # lockout is theatre: a guess that happens to land still gets in.
    assert client.post("/api/login",
                       json={"username": "admin", "password": "test1234"}).status_code == 429


def test_successful_login_clears_failures(client):
    for _ in range(MAX - 1):
        client.post("/api/login", json={"username": "admin", "password": "nope"})
    assert client.post("/api/login",
                       json={"username": "admin", "password": "test1234"}).status_code == 200
    # Counter reset — a fresh burst starts from zero, so an admin who mistypes
    # and then signs in is not one typo away from a lockout.
    for i in range(MAX):
        r = client.post("/api/login", json={"username": "admin", "password": "nope"})
        assert r.status_code == 401, "the counter was not cleared (attempt %d)" % (i + 1)
