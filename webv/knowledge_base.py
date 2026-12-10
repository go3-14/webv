"""Static knowledge used to turn a bare finding into a lesson.

Each entry backs one "card" in the HTML report: what it is, why it matters,
how the check actually worked, which OWASP Top 10 (2021) category it maps to,
and a safe, legal target where a learner can go practice exploiting (and then
fixing) that exact class of bug.
"""

VULN_INFO = {
    "XSS": {
        "description": "Cross-Site Scripting — attacker-controlled script reflected in the page without sanitization.",
        "risk": "Session hijacking, credential theft, or malicious redirects affecting site users.",
        "fix": "HTML-encode all user-supplied input on output. Use a Content Security Policy header.",
        "how_detected": "A payload like <script>alert(1)</script> was sent as a parameter value, then the "
                         "response was checked to see if that exact string came back unescaped (not turned "
                         "into &lt;script&gt;). If it did, the browser would run it as real HTML/JS.",
        "owasp_category": "A03:2021 — Injection",
        "practice_target": "OWASP Juice Shop (score board XSS challenges) — https://owasp.org/www-project-juice-shop/",
    },
    "SQL Injection": {
        "description": "User input is concatenated into a SQL query without parameterization.",
        "risk": "Full database compromise, authentication bypass, and potential RCE via xp_cmdshell.",
        "fix": "Use parameterized queries / prepared statements. Never concatenate user input into SQL.",
        "how_detected": "A payload such as ' or ' OR 1=1 -- was sent as a parameter value. The response was "
                         "then matched against known database error strings (error-based), compared against a "
                         "logically-true vs logically-false version of the same query (boolean-based), or timed "
                         "against a SLEEP()-style payload (time-based) to infer the query ran unsafely.",
        "owasp_category": "A03:2021 — Injection",
        "practice_target": "PortSwigger Web Security Academy — SQL injection labs (free) — https://portswigger.net/web-security/sql-injection",
    },
    "Missing Header": {
        "description": "One or more recommended HTTP security headers are absent from the response.",
        "risk": "Increased exposure to cross-site scripting (no CSP), MIME-sniffing attacks (no "
                "X-Content-Type-Options), URL leakage via the Referer header, and SSL stripping (no HSTS on HTTPS).",
        "fix": "Send Content-Security-Policy, X-Content-Type-Options: nosniff and Referrer-Policy (e.g. "
               "strict-origin-when-cross-origin) on every response, and Strict-Transport-Security on HTTPS. "
               "Framing protection is covered separately by the clickjacking check.",
        "how_detected": "The headers of every crawled page were compared against a checklist of recommended "
                         "security headers (HSTS only on HTTPS responses); the result is reported once per site.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "securityheaders.com — scan any site you own to see your own header grade.",
    },
    "Insecure Cookie": {
        "description": "A session or other cookie is missing a security flag (Secure, HttpOnly, or SameSite).",
        "risk": "Without HttpOnly, JavaScript (including injected XSS) can read the cookie. Without Secure, "
                "it can be sent over plain HTTP. Without SameSite, it can be sent on cross-site requests, "
                "enabling CSRF.",
        "fix": "Set Secure, HttpOnly, and SameSite=Lax/Strict on every session cookie.",
        "how_detected": "The Set-Cookie response header(s) were parsed and checked for the Secure, HttpOnly, "
                         "and SameSite attributes.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "PortSwigger Web Security Academy — session hijacking labs.",
    },
    "Clickjacking": {
        "description": "The page can be embedded in an <iframe> on another site with no framing protection.",
        "risk": "An attacker can overlay invisible buttons on top of your real UI and trick users into clicking "
                "them (e.g. 'confirm transfer') while believing they're on the attacker's page.",
        "fix": "Send X-Frame-Options: DENY/SAMEORIGIN, or a CSP frame-ancestors directive.",
        "how_detected": "Checked for the absence of both X-Frame-Options and a CSP frame-ancestors directive, "
                         "which together are the only things that stop framing.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "OWASP clickjacking cheat sheet + a self-hosted test page with an <iframe>.",
    },
    "Open Port": {
        "description": "A network port is open and a service is accepting connections.",
        "risk": "Exposed services expand the attack surface — especially if unpatched or misconfigured.",
        "fix": "Close unused ports via firewall rules. Keep all exposed services updated and hardened.",
        "how_detected": "Nmap performed a fast TCP scan of common ports against the target host.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "TryHackMe 'Nmap' room.",
    },
    "Nikto Finding": {
        "description": "Nikto identified a potential server misconfiguration or known vulnerability.",
        "risk": "Varies by finding — may indicate outdated software, dangerous HTTP methods, or info leakage.",
        "fix": "Review each Nikto finding individually and update or reconfigure the affected component.",
        "how_detected": "The external Nikto scanner was run against the host and its findings were parsed.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "n/a — Nikto findings vary per server.",
    },
    "CORS Misconfiguration": {
        "description": "Server allows cross-origin requests from untrusted or arbitrary origins.",
        "risk": "An attacker-controlled site can read authenticated API responses, leading to data theft.",
        "fix": "Set Access-Control-Allow-Origin to specific trusted domains. Never use wildcard with credentials.",
        "how_detected": "A request was sent with Origin: https://evil-attacker.com. The response's "
                         "Access-Control-Allow-Origin / -Allow-Credentials headers were checked for a wildcard "
                         "or a reflected-origin-plus-credentials combination.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "PortSwigger Web Security Academy — CORS labs.",
    },
    "Open Redirect": {
        "description": "Application redirects users to externally supplied URLs without validation.",
        "risk": "Used in phishing attacks — attacker crafts a trusted-looking link redirecting to a malicious site.",
        "fix": "Validate redirect targets server-side. Use a whitelist of allowed destination URLs.",
        "how_detected": "Common redirect parameter names (redirect, url, next, ...) were set to an external URL "
                         "and the Location header of the (non-followed) response was checked.",
        "owasp_category": "A01:2021 — Broken Access Control",
        "practice_target": "PortSwigger Web Security Academy — open redirection labs.",
    },
    "Potential SSRF": {
        "description": "A parameter accepts a URL-shaped value and may cause the server to fetch it.",
        "risk": "If the server fetches attacker-supplied URLs, it can be tricked into reaching internal-only "
                "services (e.g. cloud metadata endpoints) that are otherwise unreachable from outside.",
        "fix": "Validate and allow-list destination hosts server-side; never let user input choose the fetch target.",
        "how_detected": "This is a heuristic, not a confirmed exploit: the parameter's name/value shape looked "
                         "URL-like (e.g. url=, webhook=, callback=). Manual confirmation with a controlled "
                         "listener is needed before treating this as a real finding.",
        "owasp_category": "A10:2021 — Server-Side Request Forgery",
        "practice_target": "PortSwigger Web Security Academy — SSRF labs.",
    },
    "Potential IDOR": {
        "description": "Changing an object's ID in an authenticated request returned another user's data.",
        "risk": "Any authenticated user can read or modify other users' records by guessing/incrementing an ID.",
        "fix": "Check the authenticated user actually owns/can access the requested object server-side, every time.",
        "how_detected": "With an authenticated session, a numeric ID found in a URL/param was swapped for an "
                         "adjacent value and the two authenticated responses were diffed for an unexpected "
                         "200-with-different-content.",
        "owasp_category": "A01:2021 — Broken Access Control",
        "practice_target": "PortSwigger Web Security Academy — access control labs.",
    },
    "Exposed Sensitive File": {
        "description": "A file that should never be publicly served (source control data, env vars, backups) is reachable.",
        "risk": "These files routinely contain credentials, API keys, or source code that materially helps an attacker.",
        "fix": "Remove the file from the web root, or block it at the web server/reverse proxy level.",
        "how_detected": "A direct GET request was sent to a list of well-known sensitive paths (.git/config, "
                         ".env, backups, etc.) and the response was checked for a 200 status with recognizable content.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "git-dumper challenges on TryHackMe/HackTheBox.",
    },
    "Directory Listing": {
        "description": "The web server returns a browsable file index for a directory instead of a page or a 403/404.",
        "risk": "Reveals file/directory names an attacker wouldn't otherwise know about, aiding further recon.",
        "fix": "Disable directory indexing/autoindex in your web server configuration.",
        "how_detected": "The response body matched the standard 'Index of /...' directory-listing pattern.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "n/a — configuration issue, easy to reproduce locally with any dev web server.",
    },
    "No HTTPS": {
        "description": "Site uses plain HTTP with no TLS encryption.",
        "risk": "All traffic including credentials and session tokens is transmitted in plaintext.",
        "fix": "Obtain a TLS certificate (e.g. via Let's Encrypt) and redirect all HTTP traffic to HTTPS.",
        "how_detected": "The target URL's scheme was checked directly.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "n/a — set up Let's Encrypt on a test VM to see the fix.",
    },
    "SSL Certificate Expiring": {
        "description": "The TLS certificate is close to its expiry date.",
        "risk": "Browsers will display security warnings and connections may be refused after expiry.",
        "fix": "Renew the certificate before it expires. Consider automated renewal with certbot.",
        "how_detected": "A raw TLS handshake was performed and the certificate's notAfter date was compared to now.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "n/a — operational hygiene issue.",
    },
    "Invalid SSL Certificate": {
        "description": "The TLS certificate cannot be verified against a trusted Certificate Authority.",
        "risk": "Enables man-in-the-middle attacks — attackers can intercept and read all traffic.",
        "fix": "Replace self-signed certificates with ones issued by a trusted CA.",
        "how_detected": "A raw TLS handshake using the system's default trust store failed verification.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "n/a — operational hygiene issue.",
    },
    "Weak CSP": {
        "description": "A Content-Security-Policy is present but too permissive to stop injected scripts.",
        "risk": "If an XSS bug exists, a weak CSP (unsafe-inline, wildcard sources) won't block the attacker's script, so the policy gives a false sense of safety.",
        "fix": "Use nonces or hashes instead of 'unsafe-inline', drop wildcard/scheme sources from script-src, and add object-src 'none' and base-uri 'none' (or 'self').",
        "how_detected": "The Content-Security-Policy header was parsed directive by directive and checked for sources that allow inline or arbitrary-origin script.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "Google CSP Evaluator — https://csp-evaluator.withgoogle.com/ (paste your policy to see why each part matters)",
    },
    "Weak HSTS": {
        "description": "The Strict-Transport-Security header is present but configured too weakly to reliably force HTTPS.",
        "risk": "A short max-age or missing includeSubDomains leaves windows where an attacker on the network can downgrade a visitor to HTTP (SSL stripping) and read or alter traffic.",
        "fix": "Send Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload once every subdomain serves HTTPS).",
        "how_detected": "The Strict-Transport-Security header on HTTPS responses was parsed and its max-age and includeSubDomains values checked.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "hstspreload.org — check any domain's HSTS configuration and preload eligibility",
    },
    "Information Disclosure": {
        "description": "The application reveals internal details: exact software versions, stack traces or debug pages, or internal network addresses.",
        "risk": "Version numbers let attackers look up known CVEs for exactly what you run; stack traces and debug pages leak file paths, code, queries and sometimes secrets; internal IPs help map the network behind the site.",
        "fix": "Remove version details from Server/X-Powered-By headers, turn off debug mode in production (DEBUG=False, APP_DEBUG=false, customErrors on), and show generic error pages while logging details server-side.",
        "how_detected": "Response headers were checked for version numbers, and page bodies were matched against signatures that only appear in real framework error pages and stack traces (Python tracebacks, Django/Werkzeug debuggers, PHP fatal errors, Java/Node stack frames, ASP.NET error pages) plus private IPv4 ranges.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "PortSwigger Web Security Academy — Information disclosure labs — https://portswigger.net/web-security/information-disclosure",
    },
    "Mixed Content": {
        "description": "An HTTPS page pulls in scripts, styles, frames, forms or media over unencrypted HTTP.",
        "risk": "Anyone on the network can replace an HTTP-loaded script or stylesheet and take over the 'secure' page; browsers block most active mixed content, which also breaks the page for users.",
        "fix": "Load every resource over HTTPS (or protocol-relative to the page); add the CSP directive upgrade-insecure-requests as a safety net.",
        "how_detected": "On HTTPS pages, every script/iframe/stylesheet/form/media URL in the markup was resolved and checked for an http:// scheme.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "MDN — Mixed content — https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
    },
    "Missing Subresource Integrity": {
        "description": "Scripts or stylesheets are loaded from another organisation's server (a CDN) without an integrity hash.",
        "risk": "If that CDN is compromised or serves a tampered file, the attacker's code runs on your page with full access to your users' sessions — a supply-chain attack (e.g. the 2018 British Airways / Magecart breaches).",
        "fix": "Add integrity=\"sha384-…\" and crossorigin=\"anonymous\" to third-party <script>/<link> tags (most CDNs publish the hash), or self-host the files.",
        "how_detected": "Every <script src> and stylesheet <link> pointing at a different domain than the page was checked for an integrity attribute.",
        "owasp_category": "A08:2021 — Software and Data Integrity Failures",
        "practice_target": "srihash.org — generate SRI hashes for any file; MDN Subresource Integrity guide",
    },
    "Missing CSRF Token": {
        "description": "A state-changing form can be submitted from any other website, because nothing in it proves the request came from your own page.",
        "risk": "A malicious page a logged-in user visits can silently submit the form in their name — changing their email or password, making purchases, or deleting data (Cross-Site Request Forgery).",
        "fix": "Use your framework's CSRF protection (a per-session token in a hidden field, verified server-side), and set session cookies to SameSite=Lax or Strict.",
        "how_detected": "Every same-origin <form method=\"post\"> in crawled pages was checked for a hidden input whose name looks like a CSRF token (csrf, xsrf, authenticity_token, __RequestVerificationToken, ...), or a CSRF <meta> tag.",
        "owasp_category": "A01:2021 — Broken Access Control",
        "practice_target": "PortSwigger Web Security Academy — CSRF labs — https://portswigger.net/web-security/csrf",
    },
    "Insecure Password Form": {
        "description": "A login or sign-up form sends the password insecurely: over unencrypted HTTP, or in the URL via a GET request.",
        "risk": "Over HTTP anyone on the same Wi-Fi or network path can capture the password. With GET the password is stored in browser history, server/proxy access logs and Referer headers.",
        "fix": "Serve the page and submit the form over HTTPS only, and always use method=\"post\" for credentials.",
        "how_detected": "Every form containing an <input type=\"password\"> was checked for an http:// page or action URL and for a non-POST method.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "OWASP Juice Shop — inspect its login flow in your browser's network tab to see how credentials should travel",
    },
    "Weak TLS Protocol": {
        "description": "The server still accepts TLS 1.0 or TLS 1.1, protocol versions deprecated by RFC 8996 and disabled in all modern browsers.",
        "risk": "Legacy TLS versions have known cryptographic weaknesses and let an attacker on the network push clients that still support them into weaker, attackable encryption. They also fail PCI-DSS and most compliance baselines.",
        "fix": "Configure the server/load balancer to accept only TLS 1.2 and TLS 1.3 (e.g. nginx: ssl_protocols TLSv1.2 TLSv1.3;).",
        "how_detected": "webv opened TLS connections pinned to exactly TLS 1.0 and then exactly TLS 1.1; a completed handshake means the server still accepts that version.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "SSL Labs Server Test — https://www.ssllabs.com/ssltest/ (grades any public HTTPS server)",
    },
    "No HTTP to HTTPS Redirect": {
        "description": "The site supports HTTPS, but its plain-HTTP address serves content instead of redirecting to HTTPS.",
        "risk": "Users who type the bare domain or follow an old http:// link browse unencrypted, where an attacker on the network can read or rewrite the page (and then keep them off HTTPS entirely).",
        "fix": "Answer every http:// request with a 301 redirect to the same https:// URL, and add an HSTS header so browsers go straight to HTTPS next time.",
        "how_detected": "For an https:// target on the default port, webv requested the same URL over http:// without following redirects and checked that the answer is a redirect to an https:// location.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "Mozilla Observatory — https://developer.mozilla.org/en-US/observatory (checks redirection and HSTS together)",
    },
    "Risky HTTP Methods": {
        "description": "The server enables HTTP methods beyond what a normal website needs: TRACE, or write methods like PUT/DELETE/WebDAV verbs.",
        "risk": "TRACE echoes requests (including cookies and Authorization headers) back, which has been used to bypass HttpOnly (Cross-Site Tracing). Unprotected PUT/DELETE or WebDAV can let anyone upload or delete files.",
        "fix": "Disable TRACE (Apache: TraceEnable off) and only allow the methods each route actually needs; make sure write methods require authentication.",
        "how_detected": "webv sent a TRACE request with a marker header and checked whether it was echoed, then sent OPTIONS and read the Allow / Access-Control-Allow-Methods headers. It never sends PUT or DELETE.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "OWASP WSTG — Test HTTP Methods — https://owasp.org/www-project-web-security-testing-guide/",
    },
    "Missing security.txt": {
        "description": "The site doesn't publish a security.txt file (RFC 9116) saying how to report security problems.",
        "risk": "Not a vulnerability by itself, but people who find a real bug in your site have no clear, safe channel to tell you — so reports get lost, or go public instead.",
        "fix": "Publish /.well-known/security.txt with at least a Contact: line (email or URL) and an Expires: date; securitytxt.org generates one.",
        "how_detected": "webv requested /.well-known/security.txt (and the legacy /security.txt) and looked for a non-HTML response containing a Contact: field, and an Expires: date in the future.",
        "owasp_category": "A09:2021 — Security Logging and Monitoring Failures",
        "practice_target": "securitytxt.org — generator and explanation of every field",
    },
    "Vulnerable JavaScript Library": {
        "description": "The page loads a version of a JavaScript library with publicly known vulnerabilities, or one that is end-of-life.",
        "risk": "Attackers don't need to find a bug in your code: published exploits for the library (XSS through jQuery's .html(), prototype pollution in lodash, template RCE in Handlebars, ...) work against every site that ships the vulnerable version.",
        "fix": "Upgrade the library to a fixed version (or a maintained successor for EOL frameworks), and track front-end dependencies with npm audit / Dependabot so this doesn't recur.",
        "how_detected": "Library versions were read from <script src> URLs (file names, CDN paths, name@version) and, for a limited number of scripts, from the license banner at the top of the file, then compared with a bundled list of vulnerable version ranges.",
        "owasp_category": "A06:2021 — Vulnerable and Outdated Components",
        "practice_target": "retire.js — https://retirejs.github.io/retire.js/ (the project whose approach this check follows)",
    },
    "Path Traversal": {
        "description": "A parameter that names a file is used to read from disk without restricting the path, so ../ sequences reach files outside the intended folder.",
        "risk": "Attackers can read source code, configuration and credential files (/etc/passwd, .env, private keys); with file inclusion it can escalate to running code on the server.",
        "fix": "Never build file paths from user input. Map user choices to an allow-list of known files/IDs, or resolve the path and verify it stays inside the intended base directory (e.g. os.path.realpath + startswith).",
        "how_detected": "Only parameters that look like they name a file (file=, page=, template=, or a value like report.pdf) were tested. webv sent ../ sequences (plain, filter-bypass, URL-encoded, Windows-style) pointing at /etc/passwd and win.ini and reported only if the response contained those files' real content, which wasn't present on the normal page.",
        "owasp_category": "A01:2021 — Broken Access Control",
        "practice_target": "PortSwigger Web Security Academy — Path traversal labs — https://portswigger.net/web-security/file-path-traversal",
    },
    "Server-Side Template Injection": {
        "description": "User input is placed inside a server-side template and evaluated as template code rather than inserted as plain text.",
        "risk": "Template languages can usually reach the host language (Python, Java, Ruby, JS), so SSTI almost always means remote code execution — full compromise of the server.",
        "fix": "Pass user input to templates only as data (render_template('page.html', name=value)), never concatenate it into the template source; use a sandboxed/logic-less engine where user-authored templates are a feature.",
        "how_detected": "webv sent arithmetic in several template syntaxes ({{1337*7331}}, ${...}, <%= ... %>, #{...}) and checked whether the computed result 9801547 appeared in the response (and not on the normal page).",
        "owasp_category": "A03:2021 — Injection",
        "practice_target": "PortSwigger Web Security Academy — Server-side template injection labs — https://portswigger.net/web-security/server-side-template-injection",
    },
    "OS Command Injection": {
        "description": "User input is passed to a system shell (system(), exec(), backticks, subprocess with shell=True), so shell metacharacters let it run extra commands.",
        "risk": "The attacker runs arbitrary commands on the server with the application's privileges — reading data, installing malware, pivoting into the internal network.",
        "fix": "Don't call a shell with user input. Use library APIs instead of shelling out, or pass arguments as a list without a shell (subprocess.run([...], shell=False)) and validate input against an allow-list.",
        "how_detected": "In deep mode webv appended shell separators followed by sleep (;sleep 5;, |sleep 5, $(sleep 5), `sleep 5`, ...) to parameter values. It measured normal latency first, required the response to be ~5s slower, and confirmed that a sleep-0 variant is fast and the sleep payload slow again.",
        "owasp_category": "A03:2021 — Injection",
        "practice_target": "PortSwigger Web Security Academy — OS command injection labs — https://portswigger.net/web-security/os-command-injection",
    },
    "Host Header Injection": {
        "description": "The application builds absolute URLs from a client-supplied host header (Host or X-Forwarded-Host) without validating it.",
        "risk": "Password-reset emails can contain a link to the attacker's domain (leaking the reset token when the victim clicks), and shared caches can be poisoned to serve attacker-controlled links to everyone.",
        "fix": "Build absolute URLs from a configured canonical hostname, not from request headers; only honour X-Forwarded-Host from trusted proxies (e.g. Django ALLOWED_HOSTS, Rails config.hosts).",
        "how_detected": "webv repeated the request with X-Forwarded-Host (and similar) set to an attacker domain and checked whether that domain appeared in the Location header or in absolute URLs in the page, when it wasn't there on the normal response.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "PortSwigger Web Security Academy — HTTP Host header attacks — https://portswigger.net/web-security/host-header",
    },
    "Exposed Secret": {
        "description": "A credential (API key, token, private key) is embedded in a page or JavaScript file that anyone can download.",
        "risk": "Front-end code is public. A leaked secret key lets anyone act as your application: charge cards, read data, send email or run up cloud bills. Bots scan the web for these formats within minutes of publication.",
        "fix": "Revoke and rotate the credential first (removing it from the code is not enough — it may already be copied). Then keep secrets on the server: call the provider from your backend, and only ship public, restricted keys to the browser.",
        "how_detected": "The HTML of every crawled page and every same-origin script it loads was searched for provider-specific credential formats (e.g. sk_live_…, AKIA…, ghp_…, -----BEGIN PRIVATE KEY-----). Values are masked in this report.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "webv lab (the 'secret in JavaScript' challenge); GitHub's secret scanning docs explain each token format.",
    },
    "Exposed Source Map": {
        "description": "The .map file for a production JavaScript bundle is publicly downloadable.",
        "risk": "A source map rebuilds your original, un-minified source tree: comments, internal API routes, feature flags, business logic and sometimes hard-coded secrets. It turns reverse-engineering your front-end from hours into seconds.",
        "fix": "Don't deploy .map files to the public web server (e.g. build with sourcemap: false / 'hidden-source-map', or upload maps only to your error tracker such as Sentry), or block *.map at the CDN.",
        "how_detected": "For each same-origin script, webv followed its sourceMappingURL comment or SourceMap header (or tried <script>.js.map) and confirmed the response is a real source map: JSON with version, sources and mappings. Maps that include sourcesContent are rated higher.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "webv lab (the 'source map' challenge); open DevTools → Sources on any site that ships maps to see the rebuilt tree.",
    },
    "Weak JWT": {
        "description": "A JSON Web Token (a signed, base64-encoded session or API token) is issued or validated insecurely.",
        "risk": "A JWT is only as strong as its signature. With alg=none or a guessable HMAC secret, an attacker can mint a token saying 'I am the admin'. Tokens without an expiry stay valid forever once stolen, and anything in the payload is readable by whoever holds the token.",
        "fix": "Sign with a long random secret (32+ bytes from a CSPRNG) or an asymmetric key (RS256/ES256), and pin the accepted algorithm on the server (never trust the token's own 'alg'). Always set a short 'exp' and keep secrets and personal data out of the payload.",
        "how_detected": "Tokens were collected from Set-Cookie headers, response bodies and the scan's own Authorization header, decoded, and the HMAC signature was checked offline against a small list of well-known weak secrets. With an authenticated JWT session, webv also re-sent the session token with alg=none and no signature and compared the response with a real and a logged-out request.",
        "owasp_category": "A02:2021 — Cryptographic Failures",
        "practice_target": "webv lab (the 'JWT' challenge); PortSwigger Web Security Academy — JWT attacks labs (free): https://portswigger.net/web-security/jwt",
    },
    "Stored XSS": {
        "description": "User input is saved by the server (a comment, profile field, ticket...) and later shown to other users without escaping.",
        "risk": "Unlike reflected XSS, nobody has to click a crafted link: every visitor of the page runs the attacker's script — including admins viewing a support ticket. It is used to steal sessions, act as the victim and spread worms.",
        "fix": "HTML-encode user content when rendering it (use your template engine's auto-escaping and never mark user input 'safe'). If users may post rich text, sanitise it with an allow-list sanitiser (e.g. DOMPurify, bleach). Add a Content-Security-Policy as defence in depth.",
        "how_detected": "webv submitted a unique, inert marker element through each POST form field, then re-loaded the crawled pages and the page each submission landed on, looking for that exact element unescaped. Finding it means arbitrary HTML is stored and served as-is.",
        "owasp_category": "A03:2021 — Injection",
        "practice_target": "webv lab (the guestbook challenge); PortSwigger Web Security Academy — stored XSS labs (free): https://portswigger.net/web-security/cross-site-scripting/stored",
    },
    "DOM XSS": {
        "description": "The page's own JavaScript takes attacker-controlled input (the URL's query string or #fragment, postMessage, storage) and writes it into the page through a dangerous sink such as innerHTML or document.write.",
        "risk": "Same impact as any XSS — session theft, acting as the user — but the server never sees anything suspicious (a #fragment isn't even sent to it), so server-side filters and HTTP-only scanners miss it.",
        "fix": "Write untrusted data with textContent / setAttribute instead of innerHTML, outerHTML, insertAdjacentHTML or document.write; use your framework's safe bindings (avoid dangerouslySetInnerHTML, v-html, [innerHTML]); sanitise with DOMPurify when HTML is really needed; enable Trusted Types via CSP.",
        "how_detected": "With --js, webv loaded each crawled URL in headless Chromium with an <img onerror=alert(token)> payload in every query parameter and in the #fragment, and reported only when that exact alert actually fired — proof the script executed. Hits where the server reflected the payload are left to the reflected-XSS check.",
        "owasp_category": "A03:2021 — Injection",
        "practice_target": "webv lab (the DOM XSS challenge, scan with --js); PortSwigger Web Security Academy — DOM-based XSS labs (free): https://portswigger.net/web-security/cross-site-scripting/dom-based",
    },
    "GraphQL Introspection Enabled": {
        "description": "The GraphQL API answers introspection queries (or serves a GraphiQL/Playground IDE), publishing its complete schema.",
        "risk": "The schema is a map of your whole API: every query, mutation, type and argument — including admin or debug operations the UI never calls. It removes the guesswork from finding authorisation bugs and injection points.",
        "fix": "Disable introspection and the IDE in production (e.g. Apollo: introspection: false; graphene/strawberry/Hot Chocolate have equivalent switches), and still enforce authorisation on every resolver — hiding the schema is not access control.",
        "how_detected": "webv sent a small read-only introspection query ({ __schema { types { name } } }) to common GraphQL paths (/graphql, /api/graphql, ...) and checked for a schema in the response, and looked for a GraphiQL / Playground page on the same paths.",
        "owasp_category": "A05:2021 — Security Misconfiguration",
        "practice_target": "webv lab (the GraphQL challenge); PortSwigger Web Security Academy — GraphQL API vulnerabilities (free): https://portswigger.net/web-security/graphql",
    },
    "No Login Rate Limiting": {
        "description": "The login form accepts an unlimited number of wrong passwords, at full speed, with no CAPTCHA, delay or lockout.",
        "risk": "Attackers can try leaked password lists (credential stuffing) or guess common passwords against real accounts as fast as your server responds — thousands per minute.",
        "fix": "Limit failed logins per account and per IP (e.g. exponential back-off or temporary lockout after 5-10 failures), add a CAPTCHA after repeated failures, alert on spikes, and offer MFA. Rate-limit at the edge (WAF / reverse proxy) as well as in the app.",
        "how_detected": "With --enable-bruteforce-check, webv sent about a dozen logins with a wrong password for the --auth test account (fetching fresh CSRF tokens each time) and looked for any throttling signal: HTTP 429/423/403, CAPTCHA or 'too many attempts' text, a lockout message, or responses slowing down sharply.",
        "owasp_category": "A07:2021 — Identification and Authentication Failures",
        "practice_target": "PortSwigger Web Security Academy — authentication labs (free): https://portswigger.net/web-security/authentication",
    },
    "Nuclei Finding": {
        "description": "A known issue matched by one of Nuclei's community templates — typically a specific CVE in a product you run, an exposed admin panel, or a known misconfiguration.",
        "risk": "These are well-known, often automated attacks: if a template matches, assume attackers' scanners have already found it too.",
        "fix": "Follow the template's reference link: usually upgrade the affected product, remove or protect the exposed panel, or fix the named misconfiguration. Re-run webv to confirm.",
        "how_detected": "webv ran the Nuclei scanner (installed separately) with its medium/high/critical community templates, excluding intrusive and DoS templates, through the same proxy, headers and rate limit as the rest of the scan.",
        "owasp_category": "A06:2021 — Vulnerable and Outdated Components",
        "practice_target": "Nuclei templates are open source — read the matching YAML template to see exactly what was sent and matched: https://github.com/projectdiscovery/nuclei-templates",
    },
}


def get_info(vuln_type: str) -> dict:
    return VULN_INFO.get(vuln_type, {
        "description": "N/A",
        "risk": "N/A",
        "fix": "N/A",
        "how_detected": "N/A",
        "owasp_category": "N/A",
        "practice_target": "N/A",
    })
