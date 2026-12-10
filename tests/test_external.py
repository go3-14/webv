from webv.external.nikto import parse_nikto, parse_nikto_json
from webv.external.nmap import parse_nmap

NIKTO_TEXT = """- Nikto v2.5.0
---------------------------------------------------------------------------
+ Target IP:          127.0.0.1
+ Target Hostname:    localhost
+ Target Port:        8080
+ Start Time:         2026-12-10 10:00:00 (GMT0)
---------------------------------------------------------------------------
+ Server: Apache/2.4.29
+ /: The anti-clickjacking X-Frame-Options header is not present.
+ [999986] /icons/README: Apache default file found.
+ 8102 requests: 0 error(s) and 2 item(s) reported on remote host
+ End Time:           2026-12-10 10:01:00 (GMT0) (60 seconds)
---------------------------------------------------------------------------
+ 1 host(s) tested
"""


def test_nikto_text_parser_skips_banner_lines():
    findings = parse_nikto(NIKTO_TEXT, "http://localhost:8080/")
    details = [f.detail for f in findings]
    assert len(findings) == 2, details
    assert not any(d.startswith(("Target", "Start Time", "End Time", "Server:")) for d in details)
    readme = next(f for f in findings if "999986" in f.detail)
    assert readme.url == "http://localhost:8080/icons/README"


def test_nikto_json_parser():
    text = ('{"host":"localhost","port":"8080","vulnerabilities":['
            '{"id":"999986","method":"GET","url":"/icons/README","msg":"Apache default file found."}]}')
    (f,) = parse_nikto_json(text, "http://localhost:8080/")
    assert f.url == "http://localhost:8080/icons/README" and "999986" in f.detail


def test_nmap_parser():
    out = "PORT     STATE SERVICE\n22/tcp   open  ssh\n80/tcp   open  http\n443/tcp  closed https\n"
    assert [f.detail for f in parse_nmap(out)] == ["22/tcp   open  ssh", "80/tcp   open  http"]
