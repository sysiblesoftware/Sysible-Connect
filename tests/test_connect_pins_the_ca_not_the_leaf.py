"""Connect could not verify the Controller even after re-pinning it.

    certificate verify failed: unable to get local issuer certificate

Trust-on-first-use stored the certificate it was SERVED and handed that to
requests as the CA bundle. A certificate is only a trust anchor when it signed
itself -- which every Controller's did, until the Controller was given a local
CA. From then on the pin was a leaf with no issuer attached, verifiable by
nothing, and re-pinning fetched the same unverifiable leaf again. Reproduced
against real TLS before any of this was written:

    self-signed served, pin it   -> VERIFIES      (how it worked for years)
    CA leaf served,     pin leaf -> unable to get local issuer certificate
    CA leaf served,     pin CA   -> VERIFIES

So Connect pins the CA. That is also what the local CA is FOR: a reissued leaf
stops stranding anyone, which pinning a leaf would undo at every rotation.

The bundle arrives over a connection nothing has verified yet -- the same
assumption trust-on-first-use already makes about the leaf -- so it is accepted
only when it holds a certificate that actually SIGNED the leaf just served. By
signature, not by issuer name: the name only says who claims to have signed it.

Run: pytest tests/test_connect_pins_the_ca_not_the_leaf.py
"""
import datetime

import pytest

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import backend.controller as c


def _mk(name, issuer=None, issuer_key=None, ca=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj)
            .issuer_name(issuer.subject if issuer else subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(issuer_key or key, hashes.SHA256()))
    return cert, key


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture(scope="module")
def pki():
    ca, cakey = _mk("Sysible Local CA", ca=True)
    leaf, _ = _mk("controller", issuer=ca, issuer_key=cakey)
    other_ca, other_key = _mk("Sysible Local CA", ca=True)   # SAME NAME, different key
    selfsigned, _ = _mk("controller")
    return {"ca": ca, "ca_key": cakey, "leaf": leaf,
            "other_ca": other_ca, "selfsigned": selfsigned}


class _Resp:
    def __init__(self, status, body=b""):
        self.status_code, self.content = status, body


def _serving(monkeypatch, body, status=200, boom=False):
    calls = []

    def fake(method, url, *, headers=None, json_body=None, verify=None, timeout=20):
        calls.append({"url": url, "headers": headers, "verify": verify})
        if boom:
            raise RuntimeError("no route to host")
        return _Resp(status, body)
    monkeypatch.setattr(c, "_do_request", fake)
    return calls


# ------------------------------------------------- what gets pinned

def test_a_ca_signed_leaf_pins_the_ca(pki, monkeypatch):
    """THE REPORTED BUG."""
    _serving(monkeypatch, _pem(pki["ca"]).encode())
    got = c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert got.strip() == _pem(pki["ca"]).strip(), got[:80]


def test_a_self_signed_leaf_still_pins_itself(pki, monkeypatch):
    """Unchanged behaviour for every Controller that has not migrated, and it
    must not even ask: the certificate IS its own anchor."""
    calls = _serving(monkeypatch, b"should not be fetched")
    got = c._trust_anchor("https://controller:9000", _pem(pki["selfsigned"]))
    assert got == _pem(pki["selfsigned"])
    assert calls == [], calls


def test_the_bundle_is_checked_by_signature_not_by_name(pki, monkeypatch):
    """A different CA with the SAME subject name must not be pinned. The issuer
    name says who CLAIMS to have signed it, and this arrives unverified."""
    _serving(monkeypatch, _pem(pki["other_ca"]).encode())
    got = c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert got == _pem(pki["leaf"]), "pinned a CA that did not sign the leaf"


def test_an_unparseable_leaf_is_not_looked_up(pki, monkeypatch):
    """A cert that will not parse can never be matched against a bundle, so the
    fetch could only cost a round trip and tell us nothing. Found by an existing
    test whose stub counted _do_request calls."""
    calls = _serving(monkeypatch, _pem(pki["ca"]).encode())
    got = c._trust_anchor("https://controller:9000", "-----BEGIN CERTIFICATE-----\n")
    assert got == "-----BEGIN CERTIFICATE-----\n"
    assert calls == [], calls


def test_a_bundle_of_several_picks_the_one_that_signed_it(pki, monkeypatch):
    _serving(monkeypatch, (_pem(pki["other_ca"]) + _pem(pki["ca"])).encode())
    got = c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert got.strip() == _pem(pki["ca"]).strip()


# ---------------------------------------------- when it cannot be had

@pytest.mark.parametrize("kw", [{"status": 404}, {"status": 401}, {"boom": True}])
def test_an_unreachable_bundle_falls_back_to_the_leaf(pki, monkeypatch, kw):
    """An older Controller, or no key for the route. Pinning the leaf is no
    worse than before and the caller's own error reporting says what failed --
    better than pinning something that was never checked."""
    _serving(monkeypatch, b"", **kw)
    got = c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert got == _pem(pki["leaf"])


def test_rubbish_in_the_bundle_is_not_pinned(pki, monkeypatch):
    _serving(monkeypatch, b"-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n")
    got = c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert got == _pem(pki["leaf"])


# --------------------------------------------------------- the wiring

def test_it_asks_the_controller_for_its_trust_bundle(pki, monkeypatch):
    calls = _serving(monkeypatch, _pem(pki["ca"]).encode())
    c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert calls[0]["url"] == "https://controller:9000" + c._TRUST_BUNDLE_PATH


def test_no_credential_is_sent_on_the_bootstrap_hop(pki, monkeypatch):
    """The fetch cannot be verified -- establishing trust is what it is FOR --
    so anything sent with it goes to whoever is actually answering.

    An earlier version of this passed Connect's API key, because the route then
    required one. That put a credential on exactly the hop a man in the middle
    owns. The route is public now, so none is needed and none is sent."""
    calls = _serving(monkeypatch, _pem(pki["ca"]).encode())
    c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert calls[0]["headers"] in (None, {}), calls[0]


def test_the_first_connect_path_pins_the_ca_too(pki, monkeypatch):
    """THE PATH THAT HAD NO KEY. Adding a Controller with username and password
    happens before any API key exists, so this is the one that could not work
    while the anchor sat behind authentication -- and it is onboarding, the
    worst place to leave broken."""
    import requests
    url = "https://controller:9000"

    def fake(method, u, *, headers=None, json_body=None, verify=None, timeout=20):
        if u.endswith(c._TRUST_BUNDLE_PATH):
            return _Resp(200, _pem(pki["ca"]).encode())
        if verify is None:                      # the first, unpinned attempt
            raise requests.exceptions.SSLError("certificate verify failed")
        return _Resp(200, b"{}")

    monkeypatch.setattr(c, "_do_request", fake)
    monkeypatch.setattr(c, "_fetch_server_cert", lambda u: _pem(pki["leaf"]))
    monkeypatch.setattr(c, "_ca_path", lambda pem: "/tmp/pinned.pem")

    result, pem = c._with_tofu(
        url, lambda verify: fake("POST", url + "/auth/api-key", verify=verify))
    assert result.status_code == 200
    assert pem.strip() == _pem(pki["ca"]).strip(), pem[:80]


def test_the_bundle_fetch_is_not_itself_verified(pki, monkeypatch):
    """It cannot be: establishing trust is what it is FOR. Which is exactly why
    the signature check above is the thing that makes it safe."""
    calls = _serving(monkeypatch, _pem(pki["ca"]).encode())
    c._trust_anchor("https://controller:9000", _pem(pki["leaf"]))
    assert calls[0]["verify"] is False, calls[0]


def _with_tofu_src() -> str:
    src = open(c.__file__.replace(".pyc", ".py")).read()
    i = src.index("def _with_tofu(")
    return src[i:src.index("\ndef ", i + 10)]


def test_the_retry_path_pins_the_anchor_not_the_served_cert():
    """The wiring. _with_tofu used to pin _fetch_server_cert()'s result
    directly, which is the whole bug.

    Matched on what is ASSIGNED rather than on one expression, because the two
    calls were a single line when this was written and splitting them to keep the
    served certificate for _same_pki broke the assertion without changing the
    behaviour it is guarding."""
    body = _with_tofu_src()
    assert "_trust_anchor(" in body, body[-600:]
    assert "pem = _trust_anchor(" in body, body[-600:]
    assert "pem = _fetch_server_cert(" not in body, \
        "the served certificate is being pinned directly again"


# ------------------------------------------- a pin, once established, is kept
#
# The second half of the same bug. _with_tofu re-pinned on ANY SSLError, with no
# regard for whether a pin already existed -- which is not trust-on-first-use, it
# is trust-on-every-failure. Serving a certificate Connect cannot verify is what
# an interceptor does by existing, and the response was to go and fetch that
# certificate and trust it. The pin protected nothing it was there to protect.
#
# It cannot simply refuse, either: the install base holds LEAF pins (that is the
# first half of this file), and a Controller rebuilt from scratch is a legitimate
# new identity. So the rule is a signature, not a name -- see _same_pki -- and
# what it cannot prove, the operator decides by reconnecting.

def _attempting(monkeypatch, served_pem, bundle_pem):
    """A Controller that fails verification and serves `served_pem`, whose trust
    bundle holds `bundle_pem`."""
    import requests

    def fake(method, url, *, headers=None, json_body=None, verify=None, timeout=20):
        if url.endswith(c._TRUST_BUNDLE_PATH):
            return _Resp(200, bundle_pem.encode())
        return _Resp(200, b"{}")

    monkeypatch.setattr(c, "_do_request", fake)
    monkeypatch.setattr(c, "_fetch_server_cert", lambda u: served_pem)
    monkeypatch.setattr(c, "_ca_path", lambda pem: "/tmp/pinned.pem")

    def attempt(verify):
        if verify is None:                       # the pinned attempt
            raise requests.exceptions.SSLError("certificate verify failed")
        return _Resp(200, b"{}")
    return attempt


def test_a_stranger_cannot_replace_an_established_pin(pki, monkeypatch):
    """The interception. A different PKI entirely -- and its CA even carries the
    same common name as ours, so anything matching on NAME would wave it past."""
    other_ca, other_key = _mk("Sysible Local CA", ca=True)
    other_leaf, _ = _mk("controller", issuer=other_ca, issuer_key=other_key)
    attempt = _attempting(monkeypatch, _pem(other_leaf), _pem(other_ca))
    with pytest.raises(c.ControllerError) as e:
        c._with_tofu("https://controller:9000", attempt, _pem(pki["ca"]))
    assert "different identity" in str(e.value), str(e.value)


def test_the_refusal_names_the_certificate_and_how_to_accept_it(pki, monkeypatch):
    """An operator who DID rebuild the Controller has to be able to act on this,
    and an operator who did not has to be able to compare what is being offered
    against what the Controller actually holds."""
    other_ca, other_key = _mk("Sysible Local CA", ca=True)
    other_leaf, _ = _mk("controller", issuer=other_ca, issuer_key=other_key)
    attempt = _attempting(monkeypatch, _pem(other_leaf), _pem(other_ca))
    with pytest.raises(c.ControllerError) as e:
        c._with_tofu("https://controller:9000", attempt, _pem(pki["ca"]))
    msg = str(e.value)
    assert c._fingerprint(_pem(other_ca)) in msg, msg
    assert "reconnect" in msg.lower(), msg


def test_the_leaf_to_ca_upgrade_is_accepted(pki, monkeypatch):
    """THE MIGRATION. Every install that hit the original bug is holding a LEAF
    pin. The CA that issued that leaf is not a different identity -- it is the
    thing that issued the identity already trusted -- and refusing it would make
    this fix unreachable for exactly the installs it is for."""
    attempt = _attempting(monkeypatch, _pem(pki["leaf"]), _pem(pki["ca"]))
    result, pem = c._with_tofu("https://controller:9000", attempt, _pem(pki["leaf"]))
    assert result.status_code == 200
    assert pem.strip() == _pem(pki["ca"]).strip(), pem[:80]


def test_a_leaf_reissued_under_the_pinned_ca_is_accepted(pki, monkeypatch):
    """What pinning a CA is FOR. A rotation must not need an operator.

    The served leaf is a NEW one -- a different key and serial from the leaf in
    the fixture -- issued by the CA already pinned."""
    leaf2, _ = _mk("controller", issuer=pki["ca"], issuer_key=pki["ca_key"])
    assert _pem(leaf2) != _pem(pki["leaf"])
    attempt = _attempting(monkeypatch, _pem(leaf2), _pem(pki["ca"]))
    result, pem = c._with_tofu("https://controller:9000", attempt, _pem(pki["ca"]))
    assert result.status_code == 200
    assert pem.strip() == _pem(pki["ca"]).strip()


def test_a_reissued_leaf_is_accepted_even_with_no_bundle_to_fetch(pki, monkeypatch):
    """The same rotation against a Controller whose trust-bundle route cannot be
    reached, so the anchor falls back to the served LEAF. The pin still signed
    it, which is the third thing _same_pki proves and the only one exercised
    here -- without it a rotation would strand every older Controller."""
    import requests
    leaf2, _ = _mk("controller", issuer=pki["ca"], issuer_key=pki["ca_key"])

    def fake(method, url, *, headers=None, json_body=None, verify=None, timeout=20):
        if url.endswith(c._TRUST_BUNDLE_PATH):
            return _Resp(404, b"")
        return _Resp(200, b"{}")

    monkeypatch.setattr(c, "_do_request", fake)
    monkeypatch.setattr(c, "_fetch_server_cert", lambda u: _pem(leaf2))
    monkeypatch.setattr(c, "_ca_path", lambda pem: "/tmp/pinned.pem")

    def attempt(verify):
        if verify is None:
            raise requests.exceptions.SSLError("certificate verify failed")
        return _Resp(200, b"{}")

    result, pem = c._with_tofu("https://controller:9000", attempt, _pem(pki["ca"]))
    assert result.status_code == 200
    assert pem.strip() == _pem(leaf2).strip()


def test_first_contact_still_pins_without_asking(pki, monkeypatch):
    """The one moment trust-on-first-use is for. Both connect paths start from an
    empty pin -- connect() builds `tls_cert: ""` every time -- so reconnecting is
    already the deliberate re-trust action the refusal above tells them to take."""
    other_ca, other_key = _mk("Sysible Local CA", ca=True)
    other_leaf, _ = _mk("controller", issuer=other_ca, issuer_key=other_key)
    attempt = _attempting(monkeypatch, _pem(other_leaf), _pem(other_ca))
    result, pem = c._with_tofu("https://controller:9000", attempt, "")
    assert result.status_code == 200
    assert pem.strip() == _pem(other_ca).strip()


# ------------------------------------------------- _same_pki, on its own

def test_same_pki_accepts_the_anchor_it_already_holds(pki):
    assert c._same_pki(_pem(pki["ca"]), _pem(pki["leaf"]), _pem(pki["ca"])) is True


def test_same_pki_accepts_the_ca_of_the_leaf_it_holds(pki):
    assert c._same_pki(_pem(pki["leaf"]), _pem(pki["leaf"]), _pem(pki["ca"])) is True


def test_same_pki_accepts_a_leaf_signed_by_the_ca_it_holds(pki):
    assert c._same_pki(_pem(pki["ca"]), _pem(pki["leaf"]), _pem(pki["leaf"])) is True


def test_same_pki_refuses_a_different_key_under_the_same_name(pki):
    """By signature, never by name. other_ca's common name is identical."""
    other_ca, other_key = _mk("Sysible Local CA", ca=True)
    other_leaf, _ = _mk("controller", issuer=other_ca, issuer_key=other_key)
    assert c._same_pki(_pem(pki["ca"]), _pem(other_leaf), _pem(other_ca)) is False


def test_same_pki_refuses_rubbish(pki):
    assert c._same_pki("not a certificate", _pem(pki["leaf"]), _pem(pki["ca"])) is False


def test_same_pki_holds_nothing_when_there_is_no_pin(pki):
    """An empty pin must not read as "matches everything" -- the gate treats it
    as "no pin yet" itself, and this makes the helper agree."""
    assert c._same_pki("", _pem(pki["leaf"]), _pem(pki["ca"])) is False
