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
    "secrets": "Exposed Secret",
    "api-keys": "Exposed Secret",
    "source-maps": "Exposed Source Map",
    "sourcemaps": "Exposed Source Map",
    "jwt": "Weak JWT",
    "stored-xss": "Stored XSS",
    "persistent-xss": "Stored XSS",
    "dom-xss": "DOM XSS",
    "graphql": "GraphQL Introspection Enabled",
    "bruteforce": "No Login Rate Limiting",
    "rate-limit": "No Login Rate Limiting",
    "nuclei": "Nuclei Finding",
}

QUICKSTART = """
webv quickstart
================

1. Start the built-in practice lab. It's a deliberately vulnerable shop
   that runs only on your machine, so it's always legal to attack:

       webv lab

2. In a second terminal, run a fast scan first (seconds, no crawling):

       webv scan http://127.0.0.1:8088/ --fast --i-have-permission

3. Then a deep scan, which crawls the site and tests every form field and
   parameter it finds:

       webv scan http://127.0.0.1:8088/ --deep --i-have-permission

4. Open the generated report_<timestamp>.html. For every finding, read
   "How webv detected it" before the fix, and paste the "Reproduce it
   yourself (curl)" command into a terminal to see the bug with your own
   eyes. Check the Coverage section: it tells you what webv really tested.

5. Learn one bug class at a time, then exploit it by hand in the lab:

       webv learn xss --try          (or sqli, path-traversal, ssti, csrf ...)

6. Ready for your own app? Check your setup first, then scan it:

       webv doctor http://localhost:3000
       webv scan http://localhost:3000

   For pages behind a login, create auth.json (see auth.json.example) and
   verify it with:  webv login-test --auth auth.json http://localhost:3000

More legal targets once the lab is easy: OWASP Juice Shop (run it locally)
and the free PortSwigger Web Security Academy labs.

Only scan what you own or have explicit permission to test.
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
    deep = (" --deep" if any(c.deep_only for c in challenges) else "") + \
        (" --js" if any(c.needs_js for c in challenges) else "")
    print(f"4. Let webv find it:   webv scan {base}/{deep} --i-have-permission")
    print("   Open the report and use the 'Reproduce it yourself (curl)' command on the finding.\n")
    return True


def print_topics() -> None:
    """`webv learn list`: every lesson, with the names that open it."""
    names: dict[str, list[str]] = {}
    for alias, key in _TOPIC_ALIASES.items():
        names.setdefault(key, []).append(alias)
    print("Lessons (open one with: webv learn <name> [--try])\n")
    for key in sorted(names, key=str.lower):
        print(f"  {', '.join(sorted(names[key])):<38} {key}")
    print()


def print_topic(topic: str, try_it: bool = False):
    if topic.lower() == "list":
        print_topics()
        return
    key = _TOPIC_ALIASES.get(topic.lower(), topic)
    info = VULN_INFO.get(key)
    if not info:
        known = ", ".join(sorted(_TOPIC_ALIASES.keys()))
        print(f"Unknown topic '{topic}'. Try one of: {known}  (or: webv learn list)")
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
