import socket
import ssl
import subprocess
import threading
import warnings

import pytest

from webv.checks.ssl_tls import check_ssl


def test_plain_http_reports_no_https():
    (f,) = check_ssl("http://example.test/")
    assert f.type == "No HTTPS" and f.severity == "High"


@pytest.mark.parametrize("url", ["http://localhost:3000/", "http://127.0.0.1/", "http://app.localhost/",
                                 "http://192.168.1.20/", "http://[::1]:8000/"])
def test_plain_http_on_local_dev_hosts_is_info(url):
    (f,) = check_ssl(url)
    assert f.type == "No HTTPS" and f.severity == "Info"


@pytest.fixture
def self_signed_tls_server(tmp_path):
    """A TLS server with a self-signed cert on a random (non-443) port."""
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                        "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                       check=True, capture_output=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("openssl not available")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def serve():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield port
    stop.set()
    sock.close()


def test_self_signed_cert_on_custom_port_detected(self_signed_tls_server):
    findings = check_ssl(f"https://localhost:{self_signed_tls_server}/")
    assert [f.type for f in findings] == ["Invalid SSL Certificate"]


def _tls_server(tmp_path, min_version, max_version):
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                        "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                       check=True, capture_output=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("openssl not available")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = min_version
            ctx.maximum_version = max_version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pytest.skip("local OpenSSL can't serve this TLS version")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    sock.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    return sock.getsockname()[1], stop, sock


def test_modern_only_server_not_flagged(tmp_path):
    from webv.checks.ssl_tls import check_tls_protocols
    port, stop, sock = _tls_server(tmp_path, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
    try:
        assert check_tls_protocols(f"https://localhost:{port}/") == []
    finally:
        stop.set()
        sock.close()


def test_legacy_tls_server_flagged_when_client_can_probe(tmp_path):
    from webv.checks.ssl_tls import _accepts_protocol, check_tls_protocols
    port, stop, sock = _tls_server(tmp_path, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2)
    try:
        if _accepts_protocol("localhost", port, "TLSv1") is None:
            pytest.skip("this OpenSSL build can't negotiate TLS 1.0 at all")
        (f,) = check_tls_protocols(f"https://localhost:{port}/")
        assert "TLS 1.0" in f.detail
    finally:
        stop.set()
        sock.close()
