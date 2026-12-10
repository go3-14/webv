"""A deliberately vulnerable web app for practising with webv — safely.

Every bug is *simulated*: nothing here runs a shell, reads real files or
makes outbound requests, and the server only listens on 127.0.0.1. Each
challenge has a vulnerable route and, where it teaches something, a fixed
("safe") twin, so learners can compare and webv's accuracy can be tested
both ways (must find the bug / must stay quiet on the fix).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.server
import json
import posixpath
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
DEFAULT_PORT = 8088
MAX_SLEEP = 10


@dataclass(frozen=True)
class Challenge:
    id: str
    title: str
    topic: str            # `webv learn <topic>`
    path: str             # where to start
    finding: str          # finding type webv reports
    param: str | None     # vulnerable parameter (None for site/page issues)
    try_it: str           # how to exploit it by hand
    fixed: str | None = None   # a safe twin of the route, if any
    deep_only: bool = False
    needs_js: bool = False     # only found with --js (a real browser)


CHALLENGES: list[Challenge] = [
    Challenge("reflected-xss", "Reflected XSS in search", "xss", "/search?q=shoes", "XSS", "q",
              "Search for <script>alert(1)</script> and view the page source: your tag is in the HTML unescaped.",
              fixed="/safe/search?q=shoes"),
    Challenge("stored-xss", "Stored XSS in the guestbook", "stored-xss", "/guestbook", "Stored XSS", "message",
              "Sign the guestbook with <b onmouseover=alert(1)>hi</b>, then reload: everyone who opens the page now "
              "gets your markup.", fixed="/safe/guestbook"),
    Challenge("dom-xss", "DOM XSS in the welcome banner", "dom-xss", "/welcome?name=friend", "DOM XSS", "name",
              "The server never echoes 'name' — the page's JavaScript puts it into innerHTML. Try "
              "name=<img src=x onerror=alert(1)> (webv only sees this with --js).", fixed="/safe/welcome?name=friend",
              needs_js=True),
    Challenge("sqli", "SQL injection in the product page", "sqli", "/product?id=1", "SQL Injection", "id",
              "Try id=1' (a database error leaks) then id=1 OR 1=1 (every product is listed).",
              fixed="/safe/product?id=1"),
    Challenge("path-traversal", "Path traversal in downloads", "path-traversal", "/download?file=report.txt",
              "Path Traversal", "file",
              "Ask for file=../../../../etc/passwd — the app joins your input to its folder without checking.",
              fixed="/safe/download?file=report.txt"),
    Challenge("ssti", "Template injection in the greeting", "ssti", "/greet?name=friend",
              "Server-Side Template Injection", "name",
              "Use name={{7*7}} — the page says 49, so the server evaluated your input as a template."),
    Challenge("open-redirect", "Open redirect after login", "redirect", "/go?next=/", "Open Redirect", "next",
              "Visit /go?next=https://example.com/ — the site sends you anywhere you ask.",
              fixed="/safe/go?next=/"),
    Challenge("cmdi", "Command injection in the ping tool", "cmdi", "/ping?host=127.0.0.1",
              "OS Command Injection", "host",
              "Try host=127.0.0.1;sleep 3 — the response takes 3 extra seconds (simulated; nothing is executed).",
              deep_only=True),
    Challenge("ssrf", "SSRF-prone URL fetcher", "ssrf", "/fetch?url=https://example.com/", "Potential SSRF", "url",
              "A server that fetches any URL you give it could be pointed at internal services "
              "(this lab never fetches anything)."),
    Challenge("csrf", "Email change form without CSRF protection", "csrf", "/account", "Missing CSRF Token", None,
              "Look at the form: there is no hidden token, so another site could submit it for a logged-in user."),
    Challenge("password-form", "Login form over plain HTTP", "password-forms", "/login", "Insecure Password Form",
              None, "The password field is submitted over http:// — anyone on the network can read it."),
    Challenge("exposed-env", "Exposed .env file", "exposed-files", "/.env", "Exposed Sensitive File", None,
              "Open /.env — secrets meant for the server are downloadable by anyone."),
    Challenge("js-library", "Outdated jQuery", "js-libraries", "/", "Vulnerable JavaScript Library", None,
              "The page loads jquery-1.12.4 — look its version up in a vulnerability database."),
    Challenge("insecure-cookie", "Session cookie without flags", "cookies", "/", "Insecure Cookie", None,
              "Inspect the 'session' cookie in your browser's devtools: no HttpOnly, no Secure, no SameSite."),
    Challenge("cors", "CORS reflects any origin", "cors", "/", "CORS Misconfiguration", None,
              "curl -H 'Origin: https://evil.example' -I the site: the origin is echoed back with credentials allowed."),
    Challenge("clickjacking", "Pages can be framed", "clickjacking", "/", "Clickjacking", None,
              "No X-Frame-Options or frame-ancestors: another site can load this one in an invisible iframe."),
    Challenge("info-disclosure", "Version banner", "info-disclosure", "/", "Information Disclosure", None,
              "The X-Powered-By header tells attackers exactly which software version to look up."),
    Challenge("secret-in-js", "Secret key in the JavaScript bundle", "secrets", "/static/app.js", "Exposed Secret",
              None, "Open /static/app.js — a payment provider's *secret* key ships to every visitor's browser."),
    Challenge("source-map", "Source map shipped to production", "source-maps", "/static/app.js.map",
              "Exposed Source Map", None,
              "The bundle ends with a sourceMappingURL comment — open the .map and read the original source."),
    Challenge("jwt", "JWT signed with a guessable secret", "jwt", "/account", "Weak JWT", None,
              "Copy the 'auth' cookie into jwt.io: the payload is readable, there is no 'exp', and the "
              "signature verifies with the secret 'secret' — so you can sign {\"role\": \"admin\"} yourself."),
    Challenge("graphql", "GraphQL schema open to everyone", "graphql", "/graphql", "GraphQL Introspection Enabled",
              None, "POST {\"query\": \"{ __schema { types { name } } }\"} to /graphql — the whole API, including the "
              "internal deleteAllUsers mutation, is listed. Opening /graphql in a browser shows a GraphiQL IDE."),
    Challenge("headers", "Missing security headers", "headers", "/", "Missing Header", None,
              "No Content-Security-Policy, X-Content-Type-Options or Referrer-Policy on any page."),
]

# A fake filesystem for the traversal challenge — no real file is ever read.
_FILES = {
    "/srv/lab/files/report.txt": "Quarterly report: sales are up.\n",
    "/srv/lab/files/readme.txt": "Nothing to see here.\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                   "lab:x:1000:1000:webv lab:/home/lab:/bin/bash\n",
}
_FILES_DIR = "/srv/lab/files"
_SLEEP_RE = re.compile(r"(?:^|[;|&`$(\n'\"]+)\s*sleep\s+(\d+)")
_TEMPLATE_RE = re.compile(r"(\{\{|\$\{|<%=|#\{|@\()\s*(\d+)\s*\*\s*(\d+)\s*(\}\}|\}|%>|\))")

# A fake Stripe-format secret, assembled at runtime so the repository itself
# never contains a string that looks like a live key.
_FAKE_STRIPE_KEY = "sk" + "_live_" + "51LabOnlyNotARealKey0webvPractice"
_APP_JS = ("// shop front-end\nconst config = {\n  apiBase: '/api',\n"
           f"  stripeKey: '{_FAKE_STRIPE_KEY}',  // oops: the secret key, not the publishable one\n}};\n"
           "//# sourceMappingURL=app.js.map\n")
_APP_JS_MAP = ('{"version": 3, "file": "app.js", "sources": ["src/config.ts", "src/admin/internalRoutes.ts"], '
               '"sourcesContent": ["export const config = { apiBase: \'/api\' };", '
               '"// TODO remove before launch: /api/admin/export-all-users"], "names": [], "mappings": "AAAA"}')

def _lab_jwt(payload: dict, secret: str = "secret") -> str:
    """HS256 token signed with a deliberately weak secret (the JWT challenge)."""
    def enc(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    head = enc(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = enc(json.dumps(payload, separators=(",", ":")).encode())
    sig = enc(hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


_ENV_FILE = ("APP_ENV=production\nAPP_KEY=base64:bGFiLW9ubHktbm90LWEtcmVhbC1rZXk=\n"
             "DB_PASSWORD=hunter2-lab-only\nSTRIPE_SECRET=lab-placeholder-not-a-real-key\n")


def _page(title: str, body: str) -> str:
    return (f"<!doctype html><html><head><title>{title} — webv lab</title>"
            '<script src="/static/jquery-1.12.4.min.js"></script><script src="/static/app.js"></script>'
            "</head><body>"
            f'<nav><a href="/">Home</a> · <a href="/challenges">Challenges</a></nav><h1>{title}</h1>{body}'
            "</body></html>")


class _DB:
    GUESTBOOK_MAX = 50

    def __init__(self):
        self.guestbook = {False: deque(maxlen=self.GUESTBOOK_MAX), True: deque(maxlen=self.GUESTBOOK_MAX)}
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.lock = threading.Lock()
        self.conn.execute("create table products(id integer, name text, price real)")
        self.conn.executemany("insert into products values(?,?,?)",
                              [(1, "Running shoes", 89.0), (2, "Rain jacket", 120.0), (3, "Water bottle", 15.0)])

    def query(self, sql: str, args=()):
        with self.lock:
            return self.conn.execute(sql, args).fetchall()


class LabHandler(http.server.BaseHTTPRequestHandler):
    server_version = "LabServer"
    sys_version = ""
    db: _DB

    def log_message(self, *args):  # keep the learner's terminal clean
        pass

    # -- plumbing --------------------------------------------------------
    def _params(self) -> tuple[str, dict]:
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query, keep_blank_values=True)
        self.raw_body = ""
        if self.command == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            self.raw_body = self.rfile.read(length).decode("utf-8", "replace")
            if "json" not in (self.headers.get("Content-Type") or ""):
                qs.update(parse_qs(self.raw_body, keep_blank_values=True))
        return parts.path, {k: v[0] for k, v in qs.items()}

    def _send(self, body: str, status: int = 200, ctype: str = "text/html; charset=utf-8",
              headers: tuple = ()) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/5.6.40")
        origin = self.headers.get("Origin")
        if origin:  # CORS challenge: reflect any origin, with credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        path, p = self._params()
        route = ROUTES.get(path)
        if route is None:
            return self._send(_page("Not found", "<p>No such page.</p>"), 404)
        return route(self, p)

    # -- pages -----------------------------------------------------------
    def home(self, p):
        links = "".join(f'<li><a href="{html.escape(c.path)}">{html.escape(c.title)}</a></li>' for c in CHALLENGES
                        if "?" in c.path or c.path in ("/account", "/login", "/guestbook"))
        self._send(_page("webv practice lab", "<p>A deliberately vulnerable shop. Everything here is simulated "
                         f"and local-only.</p><ul>{links}</ul>"),
                   headers=(("Set-Cookie", f"session={secrets.token_hex(8)}; Path=/"),))

    def challenges(self, p):
        rows = "".join(f"<li><b>{html.escape(c.title)}</b> — <code>{html.escape(c.path)}</code><br>"
                       f"{html.escape(c.try_it)}</li>" for c in CHALLENGES)
        self._send(_page("Challenges", f"<ol>{rows}</ol>"))

    def search(self, p, safe=False):
        q = p.get("q", "")
        shown = html.escape(q) if safe else q
        self._send(_page("Search", f'<form action="{"/safe" if safe else ""}/search"><input name="q" '
                         f'value="{html.escape(q)}"></form><p>Results for {shown}: none.</p>'))

    def guestbook(self, p, safe=False):
        entries = self.db.guestbook[safe]
        if self.command == "POST" and p.get("message"):
            with self.db.lock:
                entries.append((p.get("name", "anonymous")[:200], p["message"][:2000]))
            self.send_response(303)
            self.send_header("Location", "/safe/guestbook" if safe else "/guestbook")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        show = html.escape if safe else (lambda x: x)
        items = "".join(f"<li><b>{show(n)}</b>: {show(m)}</li>" for n, m in reversed(entries)) or "<li>No entries yet.</li>"
        action = "/safe/guestbook" if safe else "/guestbook"
        self._send(_page("Guestbook", f'<form method="post" action="{action}"><input name="name" placeholder="Name">'
                         f'<textarea name="message"></textarea><button>Sign</button></form><ul>{items}</ul>'))

    def welcome(self, p, safe=False):
        sink = "textContent" if safe else "innerHTML"
        self._send(_page("Welcome", '<p id="banner"></p><script>'
                         "var name = new URLSearchParams(location.search).get('name') || 'friend';"
                         f"document.getElementById('banner').{sink} = 'Welcome back, ' + name + '!';</script>"))

    def graphql(self, p):
        if self.command != "POST":
            return self._send("<!doctype html><html><head><title>GraphiQL</title></head><body>"
                              "<div id='graphiql'>GraphiQL — the lab's GraphQL IDE</div></body></html>")
        try:
            query = json.loads(self.raw_body or "{}").get("query", "")
        except (ValueError, AttributeError):
            query = ""
        if "__schema" in query:
            types = [{"name": n, "kind": "OBJECT"} for n in ("Query", "Mutation", "Product", "User", "AdminAuditLog")]
            data = {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
                                 "types": types + [{"name": "__Schema", "kind": "OBJECT"}]}}
        else:
            data = {"products": [{"id": r[0], "name": r[1]} for r in self.db.query("select id, name from products")]}
        self._send(json.dumps({"data": data}), ctype="application/json")

    def product(self, p, safe=False):
        pid = p.get("id", "1")
        try:
            rows = (self.db.query("select name, price from products where id = ?", (pid,)) if safe else
                    self.db.query(f"select name, price from products where id = {pid}"))
        except sqlite3.Error as e:
            return self._send(_page("Error", f"<pre>sqlite3.OperationalError: {html.escape(str(e))}</pre>"), 500)
        items = "".join(f"<li>{html.escape(n)} — ${price:.2f}</li>" for n, price in rows) or "<li>No product.</li>"
        self._send(_page("Product", f"<ul>{items}</ul>"))

    def download(self, p, safe=False):
        name = p.get("file", "report.txt")
        if safe:
            target = posixpath.join(_FILES_DIR, posixpath.basename(name))
        else:
            name = name.replace("....//", "../").replace("\\", "/")
            target = posixpath.normpath(name if name.startswith("/") else posixpath.join(_FILES_DIR, name))
        content = _FILES.get(target)
        if content is None:
            return self._send("File not found.", 404, "text/plain")
        self._send(content, ctype="text/plain")

    def greet(self, p):
        name = p.get("name", "friend")
        rendered = _TEMPLATE_RE.sub(lambda m: str(int(m.group(2)) * int(m.group(3))), name)
        self._send(_page("Hello", f"<p>Hello, {html.escape(rendered)}!</p>"))

    def go(self, p, safe=False):
        nxt = p.get("next", "/").replace("\r", "").replace("\n", "")  # no header injection
        if safe and (not nxt.startswith("/") or nxt.startswith(("//", "/\\"))):
            nxt = "/"
        self.send_response(302)
        self.send_header("Location", nxt)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def ping(self, p):
        host = p.get("host", "127.0.0.1")
        m = _SLEEP_RE.search(host)
        if m:  # simulate a shell honouring an injected `sleep N` — nothing is executed
            time.sleep(min(int(m.group(1)), MAX_SLEEP))
        self._send(_page("Ping", f"<pre>PING {html.escape(host)}: 1 packet transmitted, 1 received</pre>"))

    def fetch(self, p):
        self._send(_page("Link preview", f"<p>Preview of {html.escape(p.get('url', ''))} is not available in the "
                         "lab (it never fetches anything).</p>"))

    def account(self, p):
        msg = f"<p>Email changed to {html.escape(p['email'])}.</p>" if self.command == "POST" and "email" in p else ""
        token = _lab_jwt({"sub": "guest", "role": "user"})
        self._send(_page("Account", msg + '<form method="post" action="/account"><input name="email" '
                         'type="email"><button>Change email</button></form>'),
                   headers=(("Set-Cookie", f"auth={token}; Path=/"),))

    def login(self, p):
        self._send(_page("Log in", '<form method="post" action="/login"><input name="username">'
                         '<input type="password" name="password"><button>Log in</button></form>'))

    def env(self, p):
        self._send(_ENV_FILE, ctype="text/plain")

    def app_js(self, p):
        self._send(_APP_JS, ctype="application/javascript")

    def app_js_map(self, p):
        self._send(_APP_JS_MAP, ctype="application/json")

    def jquery(self, p):
        self._send("/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n", ctype="application/javascript")


ROUTES = {
    "/": LabHandler.home,
    "/challenges": LabHandler.challenges,
    "/search": LabHandler.search,
    "/safe/search": lambda h, p: h.search(p, safe=True),
    "/guestbook": LabHandler.guestbook,
    "/safe/guestbook": lambda h, p: h.guestbook(p, safe=True),
    "/welcome": LabHandler.welcome,
    "/safe/welcome": lambda h, p: h.welcome(p, safe=True),
    "/graphql": LabHandler.graphql,
    "/product": LabHandler.product,
    "/safe/product": lambda h, p: h.product(p, safe=True),
    "/download": LabHandler.download,
    "/safe/download": lambda h, p: h.download(p, safe=True),
    "/greet": LabHandler.greet,
    "/go": LabHandler.go,
    "/safe/go": lambda h, p: h.go(p, safe=True),
    "/ping": LabHandler.ping,
    "/fetch": LabHandler.fetch,
    "/account": LabHandler.account,
    "/login": LabHandler.login,
    "/.env": LabHandler.env,
    "/static/jquery-1.12.4.min.js": LabHandler.jquery,
    "/static/app.js": LabHandler.app_js,
    "/static/app.js.map": LabHandler.app_js_map,
}


def make_lab_server(port: int = DEFAULT_PORT) -> http.server.ThreadingHTTPServer:
    """Create (but don't start) the lab server, bound to 127.0.0.1 only."""
    handler = type("Handler", (LabHandler,), {"db": _DB()})
    server = http.server.ThreadingHTTPServer((HOST, port), handler)
    server.daemon_threads = True
    return server


def serve_lab(port: int = DEFAULT_PORT) -> None:
    server = make_lab_server(port)
    url = f"http://{HOST}:{server.server_address[1]}/"
    print(f"webv practice lab running at {url}  (local only — Ctrl+C to stop)\n")
    print("Challenges:")
    for c in CHALLENGES:
        flags = "".join(f"   [{f}]" for f, on in (("--deep", c.deep_only), ("--js", c.needs_js)) if on)
        print(f"  - {c.title:<45} {url.rstrip('/')}{c.path}{flags}")
    print(f"\nScan it:   webv scan {url} --deep --i-have-permission   (add --js for the browser-only bugs)")
    print("Learn:     webv learn <topic> --try   (e.g. webv learn xss --try)\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLab stopped.")
    finally:
        server.server_close()
