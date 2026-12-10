import socket
import ssl
import subprocess
import threading

import pytest

from webv.checks.ssl_tls import check_ssl


def test_plain_http_reports_no_https():
    (f,) = check_ssl("http://example.test/")
    assert f.type == "No HTTPS"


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
