"""`webv learn <topic>` and `webv quickstart` — the teaching surface of the tool.

These exist because the HTML report is only useful after you've already run
a scan. New users need somewhere to start before that.
"""

from .knowledge_base import VULN_INFO

_TOPIC_ALIASES = {
    "xss": "XSS",
    "sqli": "SQL Injection",
    "sql": "SQL Injection",
    "cors": "CORS Misconfiguration",
    "redirect": "Open Redirect",
    "ssrf": "Potential SSRF",
    "idor": "Potential IDOR",
    "clickjacking": "Clickjacking",
    "cookies": "Insecure Cookie",
    "headers": "Missing Header",
    "exposed-files": "Exposed Sensitive File",
    "csp": "Weak CSP",
    "hsts": "Weak HSTS",
    "info-disclosure": "Information Disclosure",
    "disclosure": "Information Disclosure",
    "mixed-content": "Mixed Content",
    "sri": "Missing Subresource Integrity",
    "csrf": "Missing CSRF Token",
    "password-forms": "Insecure Password Form",
    "passwords": "Insecure Password Form",
    "tls": "Weak TLS Protocol",
    "ssl": "Invalid SSL Certificate",
    "https-redirect": "No HTTP to HTTPS Redirect",
    "methods": "Risky HTTP Methods",
    "http-methods": "Risky HTTP Methods",
    "security-txt": "Missing security.txt",
    "js": "Vulnerable JavaScript Library",
    "js-libraries": "Vulnerable JavaScript Library",
    "libraries": "Vulnerable JavaScript Library",
    "path-traversal": "Path Traversal",
    "lfi": "Path Traversal",
    "traversal": "Path Traversal",
    "ssti": "Server-Side Template Injection",
    "template-injection": "Server-Side Template Injection",
    "cmdi": "OS Command Injection",
    "command-injection": "OS Command Injection",
    "rce": "OS Command Injection",
    "host-header": "Host Header Injection",
}

QUICKSTART = """
webv quickstart
================

1. Pick a target you're actually allowed to scan. Three good, free, legal
   options to practice on:
     - OWASP Juice Shop (run locally): https://owasp.org/www-project-juice-shop/
     - testphp.vulnweb.com — a permanently-online intentionally vulnerable site
     - PortSwigger Web Security Academy labs (free account): https://portswigger.net/web-security

2. Run a fast scan first — no crawling, no external tools, just the quick
   checks, so you see output in seconds:

       python main.py scan http://testphp.vulnweb.com --fast

3. Open the generated report_<timestamp>.html in a browser. For every
   finding, read the "How this was detected" and "Try it yourself" sections
   before the fix — understanding the attack is what makes the fix make sense.

4. Once that makes sense, run a normal scan (adds Nikto if installed) and
   then a deep scan (crawls the site, tests every discovered form/param, and
   adds Nmap if installed):

       python main.py scan http://testphp.vulnweb.com
       python main.py scan http://testphp.vulnweb.com --deep

5. Try `python main.py learn xss` (or sqli / cors / idor / ...) any time you
   want the short version of a vuln class without running a scan.

6. When you're ready to test pages that need a login, look at the auth.json
   example in README.md and run:

       python main.py login-test --auth auth.json <url>

   before pointing a real scan at an authenticated app.

Always get explicit permission before scanning anything you don't own.
"""


def print_quickstart():
    print(QUICKSTART)


def lab_challenges_for(topic: str) -> list:
    """Lab challenges that teach the same vulnerability class as `topic`."""
    from .lab import CHALLENGES

    key = _TOPIC_ALIASES.get(topic.lower(), topic)
    return [c for c in CHALLENGES if _TOPIC_ALIASES.get(c.topic, c.topic) == key]


def print_try(topic: str, lab_url: str = "http://127.0.0.1:8088") -> bool:
    """Hands-on steps against `webv lab` for this topic. Returns False if the lab has no challenge for it."""
    challenges = lab_challenges_for(topic)
    if not challenges:
        print("The practice lab has no challenge for this topic yet — use the 'Practice here' link above.\n")
        return False
    base = lab_url.rstrip("/")
    print("Try it yourself in the practice lab")
    print("-----------------------------------")
    print("1. In another terminal start the lab:   webv lab")
    for c in challenges:
        print(f"2. Open {base}{c.path}")
        print(f"   {c.try_it}")
        if c.fixed:
            print(f"3. Compare with the fixed version: {base}{c.fixed} — the same input is harmless there.")
    deep = " --deep" if any(c.deep_only for c in challenges) else ""
    print(f"4. Let webv find it:   webv scan {base}/{deep} --i-have-permission")
    print("   Open the report and use the 'Reproduce it yourself (curl)' command on the finding.\n")
    return True


def print_topic(topic: str, try_it: bool = False):
    key = _TOPIC_ALIASES.get(topic.lower(), topic)
    info = VULN_INFO.get(key)
    if not info:
        known = ", ".join(sorted(_TOPIC_ALIASES.keys()))
        print(f"Unknown topic '{topic}'. Try one of: {known}")
        return

    print(f"\n{key}  [{info['owasp_category']}]")
    print("-" * (len(key) + len(info["owasp_category"]) + 3))
    print(f"What it is:    {info['description']}")
    print(f"Why it matters: {info['risk']}")
    print(f"How webv finds it: {info['how_detected']}")
    print(f"How to fix it: {info['fix']}")
    print(f"Practice here: {info['practice_target']}\n")
    if try_it:
        print_try(topic)
