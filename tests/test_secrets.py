import httpx

from webv.checks import ScanContext
from webv.checks.secrets import check_secrets, find_secrets, mask
from webv.http_client import WebvClient

# Fake tokens assembled at runtime so the repo never contains a live-looking key.
STRIPE = "sk" + "_live_" + "a" * 8 + "B" * 8 + "1234567890"
GITHUB = "gh" + "p_" + "x" * 36
AWS_ID = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"


def _res(body, ctype="text/html", url="http://app.test/"):
    return httpx.Response(200, headers={"content-type": ctype}, text=body, request=httpx.Request("GET", url))


def test_finds_and_masks_known_formats():
    found = {name: masked for name, masked, *_ in find_secrets(f"{STRIPE} {GITHUB} {AWS_ID} {PEM}")}
    assert set(found) == {"Stripe secret key", "GitHub token", "AWS access key ID", "Private key"}
    assert STRIPE not in found["Stripe secret key"] and found["Stripe secret key"].endswith("7890")


def test_no_false_positives_on_ordinary_code():
    benign = ("const pk = 'pk_live_" + "a" * 24 + "'; // publishable key is fine\n"
              "password = 'hunter2'; token = getToken(); const sk_test = 1; AKIA_PREFIX = 'x';")
    assert find_secrets(benign) == []


def test_mask_never_reveals_the_middle():
    assert mask("abcdefghijklmnopqrstuvwxyz") == "abcdef…wxyz"
    assert mask("short") == "sh…"


def test_inline_and_same_origin_script_secrets(make_server):
    def page(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(f'<script>var k="{GITHUB}"</script><script src="/app.js"></script>'
                      '<script src="https://cdn.other.test/lib.js"></script>'.encode())

    def app_js(h):
        h.send_response(200)
        h.send_header("Content-Type", "application/javascript")
        h.end_headers()
        h.wfile.write(f"const key = '{STRIPE}';".encode())

    base = make_server({"/": page, "/app.js": app_js})
    client = WebvClient()
    res, _ = client.get(base + "/")
    findings = check_secrets(ScanContext(client=client, config=None, payloads={}), res)
    by_key = {f.key.split(":")[0]: f for f in findings}
    assert set(by_key) == {"GitHub token", "Stripe secret key"}
    assert by_key["Stripe secret key"].url == base + "/app.js" and by_key["Stripe secret key"].severity == "Critical"
    assert all(f.transcript is None and STRIPE not in f.detail and GITHUB not in f.detail for f in findings)


def test_non_html_non_js_ignored():
    assert check_secrets(None, _res(STRIPE, ctype="image/png")) == []
