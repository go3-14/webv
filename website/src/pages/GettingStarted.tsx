import { DocLayout } from '@/components/doc/DocLayout'
import { DocTable, H2, H3, InLink, Note, Rich } from '@/components/doc/parts'
import { CodeBlock } from '@/components/site/CodeBlock'

const TOC = [
  { id: 'install', label: 'Install' },
  { id: 'first-scan', label: 'Your first scan' },
  { id: 'modes', label: 'Scan modes' },
  { id: 'auth', label: 'Scanning behind a login' },
  { id: 'scope', label: 'Scope and safety' },
  { id: 'http', label: 'HTTP options' },
  { id: 'apis', label: 'APIs and single-page apps' },
  { id: 'config', label: 'Configuration file' },
  { id: 'doctor', label: 'webv doctor' },
]

export default function GettingStarted() {
  return (
    <DocLayout
      title="Getting started"
      side
      toc={TOC}
      intro="Install webv, scan the practice lab, then point it at a site of your own. Ten minutes, start to finish."
    >
      <H2 id="install">Install</H2>
      <p>webv needs Python 3.10 or newer. pipx keeps it in its own environment.</p>
      <div className="block">
        <CodeBlock
          code={`$ pipx install webv              # or: pip install webv
$ webv --version`}
        />
      </div>
      <p>Optional pieces:</p>
      <div className="block">
        <CodeBlock
          code={`# headless Chromium crawling (--js) and DOM XSS detection
$ pipx install 'webv[js]' && playwright install chromium

# the latest unreleased code
$ pip install 'git+https://github.com/go3-14/webv.git'

# Docker, with Nikto and Nmap included
$ docker run --rm -v "$PWD:/work" ghcr.io/go3-14/webv scan https://staging.example.com --i-have-permission`}
        />
      </div>
      <p>
        To scan an app on your own machine from Docker, add <code>--network host</code> and use{' '}
        <code>http://localhost:&lt;port&gt;</code>.
      </p>
      <H3>External tools</H3>
      <p>
        webv uses Nikto, Nmap and Nuclei when they are installed and skips them cleanly when they are not.{' '}
        <code>webv doctor</code> shows which it found.
      </p>
      <div className="block">
        <CodeBlock
          code={`$ sudo apt install nikto nmap
$ go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest   # or: brew install nuclei`}
        />
      </div>

      <H2 id="first-scan">Your first scan</H2>
      <p>
        The safest first target ships with webv: a practice shop that listens on 127.0.0.1 only. Every bug in it is
        simulated.
      </p>
      <ol>
        <li>
          Start the lab in one terminal.
          <div className="mt-2">
            <CodeBlock code={`$ webv lab\n  a vulnerable shop on http://127.0.0.1:8088`} />
          </div>
        </li>
        <li>
          Scan it from another.
          <div className="mt-2">
            <CodeBlock code="$ webv scan http://127.0.0.1:8088/" />
          </div>
        </li>
        <li>
          webv asks you to confirm you are allowed to scan the target. Answer <code>y</code>. In scripts and CI, pass{' '}
          <code>--i-have-permission</code> instead.
        </li>
        <li>
          Read the summary: overall risk, a count per severity, what was covered, and the top findings.
        </li>
        <li>
          Open <code>report_&lt;timestamp&gt;.html</code> in the current folder. Each finding has the request and
          response, a curl command to reproduce it, and a lesson.
        </li>
      </ol>
      <p>
        Not sure what to do next? <code>webv quickstart</code> prints a guided walkthrough. Press Ctrl+C any time: webv
        stops and still writes a partial report, exiting with code 130.
      </p>

      <H2 id="modes">Scan modes</H2>
      <DocTable
        head={['Mode', 'What it does', 'Use it for']}
        rows={[
          [
            '`--fast`',
            'No crawl. Passive checks on the start page, site checks, and probes of guessed `?q=` and `?id=` parameters. No external tools.',
            'A sanity check in seconds',
          ],
          [
            '`normal` (default)',
            'Crawls up to `--max-pages`, runs passive checks on every page, and fuzzes every discovered form field, query, path and JSON parameter. Adds stored XSS, DOM XSS (with `--js`), Nikto and Nuclei.',
            'Everyday scans and CI',
          ],
          [
            '`--deep`',
            'Everything in normal, plus a deeper crawl (`--max-depth`, default 2), time-based SQL injection, OS command injection and Nmap.',
            'Thorough scans of staging',
          ],
        ]}
      />

      <H2 id="auth">Scanning behind a login</H2>
      <p>
        Most bugs hide behind a login. Put the credentials in an <code>auth.json</code> (start from{' '}
        <code>auth.json.example</code>, and never commit it), test it, then scan.
      </p>
      <div className="block">
        <CodeBlock
          code={`$ webv login-test --auth auth.json http://localhost:3000
$ webv scan http://localhost:3000 --auth auth.json --deep`}
        />
      </div>
      <H3>Static credentials</H3>
      <p>Sent with every request. Use exactly one.</p>
      <div className="block">
        <CodeBlock
          code={`{"cookie": "session=abc123"}
{"bearer": "eyJhbGciOi..."}
{"headers": {"X-Api-Key": "..."}}`}
        />
      </div>
      <H3>HTML form login</H3>
      <p>webv loads the login page first and submits its hidden fields too, so CSRF-protected logins work.</p>
      <div className="block">
        <CodeBlock
          code={`{
  "login_url": "http://localhost:8000/accounts/login/",
  "username_field": "username", "password_field": "password",
  "username": "tester", "password": "s3cret",
  "success_indicator": "Log out"
}`}
        />
      </div>
      <H3>JSON API login that returns a token</H3>
      <div className="block">
        <CodeBlock
          code={`{
  "login_url": "http://localhost:3000/rest/user/login",
  "login_format": "json",
  "username_field": "email", "password_field": "password",
  "username": "test@example.com", "password": "test1234",
  "token_path": "authentication.token"
}`}
        />
      </div>
      <p>
        The token at <code>token_path</code> is then sent as <code>Authorization: Bearer &lt;token&gt;</code>. Change
        that with <code>token_header</code> and <code>token_prefix</code>.
      </p>
      <H3>Every auth.json key</H3>
      <DocTable
        head={['Key', 'Meaning']}
        rows={[
          ['`cookie`, `bearer`, `headers`', 'Static credentials'],
          ['`login_url`, `username_field`, `password_field`, `username`, `password`', 'Where and how to log in'],
          ['`login_format`', '`form` (default) or `json`'],
          ['`login_page_url`', "The page holding the form, if it isn't `login_url`"],
          ['`extra_fields`', 'More fields to send with the login'],
          ['`success_indicator`', 'Text that must appear after a successful login'],
          ['`token_path`, `token_header`, `token_prefix`', 'Extract a token from a JSON login response and send it'],
          ['`logged_out_indicator`', 'Text that means the session expired, which triggers a re-login'],
        ]}
      />
      <p>
        If the session expires mid-scan (an HTTP 401, a redirect to the login page, or the{' '}
        <code>logged_out_indicator</code> text), webv logs in again. Unknown keys are rejected so typos do not slip by,
        and keys starting with <code>_</code> are comments.
      </p>
      <Note>
        Credentials stay in scope. webv sends cookies, tokens and auth headers only to in-scope hosts, never over plain
        HTTP when the target is HTTPS, and never follows a redirect off scope with them. Reports replace credentials
        with placeholders.
      </Note>

      <H2 id="scope">Scope and safety</H2>
      <DocTable
        head={['Flag', 'Effect']}
        rows={[
          ['`--include REGEX` / `--exclude REGEX`', 'Limit which URLs are crawled and tested (repeatable)'],
          ['`--scope-subdomains`', 'Also crawl subdomains of the target'],
          ['`--read-only`', 'Never submit POST forms. Only GET parameters are fuzzed. Use it on production.'],
          [
            '`--no-default-excludes`',
            'Also follow logout and delete-style links, which are skipped by default so the scan does not log itself out or delete data',
          ],
          ['`--no-sitemap`', 'Do not seed the crawl from sitemap.xml and robots.txt'],
          ['`--respect-robots`', 'Treat robots.txt Disallow rules as out of scope'],
          ['`--max-depth N` / `--max-pages N`', 'Crawl limits (defaults 2 and 25)'],
        ]}
      />
      <p>webv never sends PUT, PATCH or DELETE requests.</p>

      <H2 id="http">HTTP options</H2>
      <DocTable
        head={['Flag', 'Effect']}
        rows={[
          ["`-H 'Name: value'`", 'Extra header on every request (repeatable)'],
          ["`--cookie 'a=1; b=2'`", 'Cookies on every request'],
          ['`--proxy http://127.0.0.1:8080`', 'Route traffic through Burp Suite or ZAP'],
          ['`-k`, `--insecure`', 'Accept self-signed certificates (local development)'],
          ['`--rate N` or `--delay S`', 'At most N requests per second, or S seconds between requests'],
          ['`--concurrency N`', 'Parallel workers while fuzzing (default 5)'],
          ['`--timeout S`, `--retries N`', 'Per-request timeout (default 10s) and retries (default 2)'],
          ['`--user-agent UA`', 'Override the User-Agent, which identifies webv by default'],
        ]}
      />
      <p>HTTP 429 and 503 responses are retried with backoff, and Retry-After is honoured.</p>

      <H2 id="apis">APIs and single-page apps</H2>
      <ul>
        <li>
          <code>--openapi spec.json</code> (a file or a URL; YAML needs PyYAML) tests every query parameter, path
          parameter and JSON body field in an OpenAPI 3 or Swagger 2 spec. Only GET and POST operations are used.
        </li>
        <li>
          <code>--js</code> renders pages in headless Chromium. It finds links and forms built by JavaScript, turns
          the app's XHR and fetch calls into test targets, and enables DOM XSS detection. Without Playwright, webv
          falls back to the normal crawler and says so.
        </li>
      </ul>
      <p>
        If the start page looks like a JavaScript app and you did not pass <code>--js</code>, webv warns you that it
        probably missed most of the site.
      </p>

      <H2 id="config">Configuration file</H2>
      <p>
        <code>webv init</code> writes a starter <code>webv.toml</code>. webv reads <code>./webv.toml</code>{' '}
        automatically, or another file given with <code>-c</code>. Every scan option can go in its <code>[scan]</code>{' '}
        table, and command-line flags override it.
      </p>
      <div className="block">
        <CodeBlock
          code={`[scan]
target = "http://localhost:3000"
mode = "normal"
format = ["html", "sarif"]
fail_on = "high"
exclude = ["/admin/reset"]
baseline = ".webv-baseline.json"`}
        />
      </div>
      <p>
        The authorization prompt cannot be skipped from the config file, on purpose. Pass{' '}
        <code>--i-have-permission</code> explicitly.
      </p>

      <H2 id="doctor">webv doctor</H2>
      <p>Before you rely on a scan, let webv check the setup.</p>
      <div className="block">
        <CodeBlock code="$ webv doctor http://localhost:3000 --auth auth.json" />
      </div>
      <p>
        It checks the Python version, the optional tools (Nikto, Nmap, Nuclei, Playwright and Chromium), your{' '}
        <code>webv.toml</code> and <code>auth.json</code>, whether the target answers, and whether the login works.
        Each problem comes with the command that fixes it.
      </p>
      <p>
        <Rich text="Every command and flag is listed in the " />
        <InLink to="/docs/reference">command reference</InLink>.
      </p>
    </DocLayout>
  )
}
