"""Connect must refuse a secret REFERENCE where it wants a password.

REPORTED as "This is the playbook I'm using to set the password. The password is
calling the secret. It's not working in connect", with a terminal showing:

    [sudo] password for admin:
    Sorry, try again.
    [sudo] password for admin:
    Sorry, try again.
    sudo: 3 incorrect password attempts

WHAT HAPPENS. SLEP resolves `secrets.NAME` when it runs a playbook -- that is
SLEP's spelling for "look this up in the Secrets store". Connect has no access to
that store and never has: this vault holds a LITERAL, encrypted with Connect's
own per-install key (backend/secret.py), for typing at a sudo prompt.

So `secrets.deploy_password` entered here was stored verbatim, and those twenty
three characters were typed at the prompt. sudo said the only thing it can say.
Nothing anywhere said why, and the two spellings look identical to an operator
who has just used the working one in a playbook three minutes earlier.

Refusing it with a sentence is the whole fix. Resolving it would mean giving
Connect read access to SLEP's secrets, which is a different decision entirely
and not one to make by accident inside a password box.

Run: pytest tests/test_a_secret_name_is_not_a_sudo_password.py
"""
import os

import pytest

import backend.sudo_vault as sudo_vault


@pytest.mark.parametrize("ref", [
    "secrets.deploy_password",          # the one that was reported
    "secrets.sudo",
    "vault.sudo_password",
    "SECRETS.Deploy_Password",          # the store is not case sensitive about it
    "  secrets.deploy_password  ",      # pasted with whitespace
])
def test_a_reference_is_refused(ref):
    # No storage is touched: the refusal happens before anything is written.
    with pytest.raises(ValueError) as e:
        sudo_vault.set_password("alice", ref)
    msg = str(e.value)
    assert "name of a secret" in msg, msg
    assert "Secrets" in msg, "the message should say where that spelling does work"


@pytest.mark.parametrize("pw", [
    "hunter2",
    "my secrets.are.safe",              # the words in a real password
    "secrets",                          # no dot: a password, oddly chosen
    "vault.",                           # nothing after the dot
    "correct horse battery staple",
])
def test_a_real_password_still_goes_in(pw, monkeypatch):
    monkeypatch.setattr(sudo_vault, "_write", lambda d: None)
    monkeypatch.setattr(sudo_vault, "_read", lambda: {})
    out = sudo_vault.set_password("alice", pw)
    assert out.get("set") is True, f"refused a real password: {pw!r}"


def test_the_endpoint_turns_it_into_a_readable_400():
    """A ValueError that reaches the operator as a 500 helps nobody."""
    app_py = open(os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "backend", "app.py"), encoding="utf-8").read()
    i = app_py.index("def sudo_set(")
    body = app_py[i:i + 600]
    assert "except ValueError" in body and "status_code=400" in body, (
        "POST /api/sudo must relay the refusal as a 400 with its message:\n" + body)
