"""When Connect cannot verify the Controller, it has to say which failure it is.

Two TLS failures look identical from the outside and need opposite responses:

  * THE PIN NO LONGER MATCHES what is served -- a reissued certificate, or a
    first contact. Re-pinning is exactly the fix, and Connect does it.
  * THE NAME DOES NOT MATCH the certificate. Re-pinning cannot touch this:
    requests verifies the hostname against the certificate whatever CA bundle it
    is handed. The certificate has to be reissued to cover the address.

Getting that backwards is not academic. The first Sysible Controller certificate
omitted the compose alias `controller`, Connect could not reach the Controller it
was co-located with, and "certificate is not valid for 'controller'" took DAYS to
find because every probe used `curl -k` -- which skips precisely that check.

And the retry's own failure used to escape as a raw requests SSLError rather than
a ControllerError: a sibling `except RequestException` does not catch what is
raised inside another handler, so it went past every caller's error handling and
reached the screen as a failure with no reason on it.

The verify codes are checked against REAL handshakes here, not from memory. A
wrong-address certificate reports 64 ("IP address mismatch"), not the 62
("hostname mismatch") that a reasonable guess would have used alone -- and
install.sh addresses the Controller by IP, so 64 is the one that fires there.

Run: pytest apps/connect/tests/test_connect_says_why_the_controller_is_unreachable.py
"""
import datetime
import http.server
import os
import ssl
import sys
import threading

import pytest
import requests

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from backend import controller as C  # noqa: E402

cryptography = pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


@pytest.fixture(autouse=True)
def _real_dns(monkeypatch):
    """Opt out of conftest's autouse DNS stub.

    That stub returns ("<addr>", 0) as the sockaddr -- the PORT is hardcoded to
    zero. Harmless for every other test in this suite, which never opens a real
    connection, and fatal for these, which do real handshakes against a local
    server: socket.create_connection takes the port from the sockaddr, so every
    connection went to port 0 and came back "Connection refused". That looked
    exactly like a broken test server and is not.

    _socket.getaddrinfo is the C function socket.py wraps, so this is the real
    resolver rather than a second stub.
    """
    import _socket
    monkeypatch.setattr(C.socket, "getaddrinfo", _socket.getaddrinfo)
    yield


def _mkcert(tmp_path, name, *, expired=False, ip=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    if expired:
        nvb, nva = now - datetime.timedelta(days=60), now - datetime.timedelta(days=30)
    else:
        nvb, nva = now - datetime.timedelta(days=1), now + datetime.timedelta(days=30)
    import ipaddress
    san = x509.IPAddress(ipaddress.ip_address(name)) if ip else x509.DNSName(name)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(nvb).not_valid_after(nva)
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .sign(key, hashes.SHA256()))
    cp = tmp_path / f"{name}-{expired}.crt"
    kp = tmp_path / f"{name}-{expired}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption()))
    return str(cp), str(kp)


class _Quiet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


def _serve(certfile, keyfile):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Quiet)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _real_error(certfile, keyfile, pin):
    """A genuine requests SSLError from a genuine handshake."""
    srv, port = _serve(certfile, keyfile)
    try:
        requests.get(f"https://127.0.0.1:{port}/", verify=pin, timeout=5)
        return None
    except requests.exceptions.SSLError as e:
        return e
    finally:
        srv.shutdown()


# --- the predicate, against real handshakes ----------------------------------
def test_a_wrong_address_certificate_is_recognised_as_a_name_mismatch(tmp_path):
    cp, kp = _mkcert(tmp_path, "not-the-host")
    err = _real_error(cp, kp, cp)   # pinned the very cert being served
    assert err is not None, "the handshake unexpectedly succeeded"
    why = C._name_mismatch(err)
    assert why, f"a name mismatch was not recognised: {err}"
    assert "not valid for" in why or "mismatch" in why.lower(), why


def test_the_structured_verify_code_is_what_identifies_it(tmp_path):
    """Not the message text. The code is the part OpenSSL promises."""
    cp, kp = _mkcert(tmp_path, "not-the-host")
    err = _real_error(cp, kp, cp)
    v = C._tls_verify_error(err)
    assert v is not None, "the ssl error was not found in the cause chain"
    assert v.verify_code in C._NAME_MISMATCH_CODES, \
        f"verify_code {v.verify_code} is not treated as a name mismatch"


def test_an_untrusted_certificate_is_NOT_a_name_mismatch(tmp_path):
    """The case re-pinning is for. Calling this a name mismatch would refuse to
    re-pin a reissued certificate and break every sync after a rotation."""
    served_c, served_k = _mkcert(tmp_path, "127.0.0.1", ip=True)
    other_c, _ = _mkcert(tmp_path, "127.0.0.1", ip=True, expired=True)
    err = _real_error(served_c, served_k, other_c)
    assert err is not None
    assert C._name_mismatch(err) is None, \
        f"an untrusted-but-correctly-named cert was called a name mismatch: {err}"


# --- the control flow ---------------------------------------------------------
def _cfg():
    return {"base_url": "https://controller:9000", "api_key": "k", "tls_cert": ""}


def test_a_name_mismatch_is_reported_and_the_pin_is_not_thrown_away(tmp_path, monkeypatch):
    cp, kp = _mkcert(tmp_path, "not-the-host")
    err = _real_error(cp, kp, cp)
    monkeypatch.setattr(C, "_do_request", lambda *a, **k: (_ for _ in ()).throw(err))
    fetched = []
    monkeypatch.setattr(C, "_fetch_server_cert",
                        lambda u: fetched.append(u) or "-----BEGIN CERTIFICATE-----\n")
    with pytest.raises(C.ControllerError) as ei:
        C._request(_cfg(), "GET", "/agents")
    msg = str(ei.value)
    assert "controller" in msg, msg
    assert "certs --fix" in msg, "the message does not name the command that fixes it"
    assert fetched == [], "it re-pinned for a failure re-pinning cannot fix"


def test_the_retrys_failure_is_a_ControllerError_not_a_raw_SSLError(tmp_path, monkeypatch):
    """The regression. A sibling except-clause does not catch what is raised
    inside another handler, so this escaped _request entirely and reached the
    route as an opaque 500."""
    served_c, served_k = _mkcert(tmp_path, "127.0.0.1", ip=True)
    other_c, _ = _mkcert(tmp_path, "127.0.0.1", ip=True, expired=True)
    err = _real_error(served_c, served_k, other_c)      # untrusted -> it WILL re-pin
    monkeypatch.setattr(C, "_do_request", lambda *a, **k: (_ for _ in ()).throw(err))
    monkeypatch.setattr(C, "_fetch_server_cert", lambda u: "-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setattr(C, "_ca_path", lambda pem: None)
    with pytest.raises(C.ControllerError) as ei:
        C._request(_cfg(), "GET", "/agents")
    assert "could not be verified even after re-pinning" in str(ei.value), str(ei.value)


def test_a_pin_that_simply_went_stale_is_still_re_pinned(tmp_path, monkeypatch):
    """The behaviour that must NOT regress: a reissued certificate re-pins and
    the call goes through."""
    served_c, served_k = _mkcert(tmp_path, "127.0.0.1", ip=True)
    other_c, _ = _mkcert(tmp_path, "127.0.0.1", ip=True, expired=True)
    err = _real_error(served_c, served_k, other_c)
    calls = {"n": 0}

    def once(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise err
        return "ok"

    monkeypatch.setattr(C, "_do_request", once)
    monkeypatch.setattr(C, "_fetch_server_cert", lambda u: "-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setattr(C, "_ca_path", lambda pem: None)
    assert C._request(_cfg(), "GET", "/agents") == "ok"
    assert calls["n"] == 2, "it did not retry after re-pinning"
