import { ArrowDown } from 'lucide-react'
import { DocLayout } from '@/components/doc/DocLayout'
import { Figure, Flow, Timeline } from '@/components/doc/diagrams'
import { DocTable, H2, H3, InLink, Note } from '@/components/doc/parts'
import { CodeBlock } from '@/components/site/CodeBlock'
import { challenges, checks } from '@/lib/data'

const TOC = [
  { id: 'big-picture', label: 'The big picture' },
  { id: 'modules', label: 'Module map' },
  { id: 'phases', label: 'Scan phases' },
  { id: 'registry', label: 'The check registry' },
  { id: 'client', label: 'The HTTP client' },
  { id: 'points', label: 'Injection points' },
  { id: 'findings', label: 'Findings' },
  { id: 'coverage', label: 'Coverage and blind spots' },
  { id: 'reports', label: 'Reports' },
  { id: 'safety', label: 'Safety by design' },
  { id: 'accuracy', label: 'How accuracy is measured' },
  { id: 'stack', label: 'Tech stack' },
]

const count = (k: string) => checks.filter((c) => c.kind === k).length

const MODULES: [string, string, string][] = [
  ['Interface', 'cli.py, settings.py, doctor.py, learn.py, lab/', 'Parse commands, read webv.toml, run the helper commands. main.py is a shim for the webv command.'],
  ['Orchestration', 'scanner.py, scope.py, coverage.py, progress.py', 'Run the phases, decide what is in scope, record what was covered, draw the live status line.'],
  ['Discovery', 'crawler.py, js_crawler.py, discovery.py, params.py, openapi.py', 'Find pages (HTML or Chromium), seed from sitemap and robots, turn pages and specs into injection points.'],
  ['Checks', 'checks/, external/, payloads.py', 'One module per check plus the registry in checks/__init__.py. checks/timing.py is shared by time-based probes. external/ wraps Nikto, Nmap and Nuclei.'],
  ['Transport', 'http_client.py, auth.py, reproduce.py', 'The single shared session, logins, and the redacted curl commands.'],
  ['Output', 'findings.py, results.py, baseline.py, diff.py, reporters/, summary.py, knowledge_base.py', 'The data model, comparisons between scans, report files, the terminal summary and the lessons.'],
]

export default function Architecture() {
  return (
    <DocLayout
      title="Architecture"
      toc={TOC}
      intro="How a scan moves through the code, why the checks are data instead of wiring, and which rules keep it safe to point at a real application."
    >
      <H2 id="big-picture">The big picture</H2>
      <p>
        Every scan takes the same path. The CLI turns flags and <code>webv.toml</code> into one{' '}
        <code>ScanConfig</code>. <code>scanner.execute_scan()</code> runs the phases and returns a{' '}
        <code>ScanResult</code>. <code>run_scan()</code> then applies the baseline and comparison, and the reporters
        write the files.
      </p>
      <Figure caption="One scan, start to finish. The dashed row is what the pipeline leans on along the way.">
        <div className="flex flex-col gap-3">
          <Flow
            label="Scan pipeline, first half"
            nodes={[
              { title: 'CLI', file: 'cli.py', note: 'Parses flags and webv.toml. Asks for permission.' },
              { title: 'ScanConfig', file: 'config.py', note: 'Every setting, plus AuthConfig.' },
              { title: 'execute_scan', file: 'scanner.py', note: 'Runs the six phases.' },
            ]}
          />
          <p aria-hidden className="flex justify-center text-muted-foreground"><ArrowDown className="size-4" /></p>
          <Flow
            label="Scan pipeline, second half"
            nodes={[
              { title: 'ScanResult', file: 'results.py', note: 'Findings and coverage.' },
              { title: 'Baseline and compare', file: 'baseline.py, diff.py', note: 'Suppress accepted findings, mark new ones.' },
              { title: 'Reports', file: 'reporters/', note: 'html, json, sarif, md.' },
            ]}
          />
          <Flow
            dashed
            label="What the pipeline uses"
            nodes={[
              { title: 'Permission prompt', note: 'Only --i-have-permission skips it.' },
              { title: 'WebvClient', file: 'http_client.py', note: 'One shared session for every request.' },
              { title: 'Coverage', file: 'coverage.py', note: 'What the scan really did.' },
              { title: 'Exit code', note: 'Tells scripts how the scan went.' },
            ]}
          />
        </div>
      </Figure>
      <p>
        Exit codes make webv scriptable: <code>0</code> clean, <code>1</code> findings at or above{' '}
        <code>--fail-on</code>, <code>2</code> an error (or blind spots with <code>--strict</code>), and{' '}
        <code>130</code> interrupted, with a partial report still written.
      </p>

      <H2 id="modules">Module map</H2>
      <p>Everything lives in the <code>webv/</code> package, grouped by job.</p>
      <dl className="block mb-6 border-t">
        {MODULES.map(([group, files, what]) => (
          <div key={group} className="grid gap-1 border-b py-4 md:grid-cols-[8rem_1fr] md:gap-6">
            <dt className="font-medium">{group}</dt>
            <dd>
              <p className="!mb-1 font-mono text-[13px] text-muted-foreground">{files}</p>
              <p className="!mb-0 text-[0.95rem]">{what}</p>
            </dd>
          </div>
        ))}
      </dl>
      <p>
        Data files ship inside the package: <code>webv/data/payloads.json</code> (built-in payloads) and{' '}
        <code>webv/data/js_libraries.json</code> (vulnerable JavaScript library versions).
      </p>

      <H2 id="phases">Scan phases</H2>
      <p>
        <code>scanner._run_phases()</code> runs six phases in order. Each feeds the next, and Ctrl+C at any point keeps
        what was already found.
      </p>
      <Figure caption="Normal and deep mode. Fast mode skips phases 2 to 4: it runs passive checks on the start page and fuzzes guessed ?q= and ?id= parameters.">
        <Timeline
          label="Scan phases"
          items={[
            { title: 'Site checks', where: 'once per target', lines: ['TLS, CORS, exposed files, GraphQL, external tools.'] },
            { title: 'Discover pages', where: 'crawler.py, js_crawler.py with --js', lines: ['Seeded from sitemap and robots.', 'Every URL filtered through scope.py.'] },
            { title: 'Passive checks', where: 'every page', lines: ['Every "response" check on every page.', 'No new requests except scripts.'] },
            { title: 'Injection points', where: 'params.py', lines: ['Form, query, path and JSON points, plus XHR calls (--js) and an --openapi spec.', '--read-only drops POST points.'] },
            { title: 'Fuzz', where: 'thread pool, --concurrency', lines: ['Every "point" check on every point.', 'All requests go through send_point().'] },
            { title: 'After checks', where: 'once', lines: ['Stored XSS, DOM XSS (--js), login rate limit (opt-in).', 'Then dedupe() all findings.'] },
          ]}
        />
      </Figure>
      <ul>
        <li>
          <strong>Crawling</strong> follows links and forms up to <code>--max-depth</code> and{' '}
          <code>--max-pages</code>. It skips logout and delete-style links by default and keeps parameter-only URLs
          (redirecting links, non-HTML endpoints) so their query parameters still get fuzzed.
        </li>
        <li>
          <strong>The JS crawler</strong> renders each page in headless Chromium and records the app's XHR and fetch
          calls. GET calls become pages to crawl; JSON POST bodies become injection points. If Playwright is missing,
          webv falls back to the HTML crawler and records that in the coverage.
        </li>
        <li>
          <strong>The fallback.</strong> If no injection points are found at all, webv tests guessed{' '}
          <code>?q=</code> and <code>?id=</code> parameters and flags the scan as a blind spot.
        </li>
        <li>
          <strong>Fuzzing</strong> adds findings as each point finishes, so an interrupted scan keeps everything
          already confirmed.
        </li>
      </ul>

      <H2 id="registry">The check registry</H2>
      <p>
        Checks are not wired into the scanner by hand. Each one is described once, as a <code>CheckSpec</code> in{' '}
        <code>checks/__init__.py</code>, and the scanner loops over the selected specs of each kind.
      </p>
      <div className="block">
        <CodeBlock
          code={`CheckSpec(name, kind, run, description, modes, default_on, topic)

select_checks()   # applies the mode, --checks, --skip-checks and opt-ins
                  # (idor and login_rate_limit are off unless you ask)`}
        />
      </div>
      <DocTable
        head={['Kind', 'Count', 'Runs', 'Signature']}
        rows={[
          ['`response`', String(count('response')), 'On every crawled page. Passive.', '`run(ctx, response)`'],
          ['`site`', String(count('site')), 'Once per target. May send its own requests.', '`run(ctx)`'],
          ['`point`', String(count('point')), 'Once per injection point. Active fuzzing.', '`run(ctx, point)`'],
          ['`after`', String(count('after')), 'Once after fuzzing, with `ctx.pages` and `ctx.points` filled.', '`run(ctx)`'],
        ]}
      />
      <p>
        Every check gets a <code>ScanContext</code>: the shared client, the config, payloads, a per-scan cache (so each
        script is fetched once, through <code>html_utils.fetch_script()</code>), a cancel flag, the coverage record
        and, for after checks, all pages and points. A check that cannot run in some setup calls{' '}
        <code>ctx.coverage.skip(name, reason)</code> instead of failing silently, and a check that crashes is caught
        and reported as a coverage gap rather than ending the scan.
      </p>
      <p>
        Because the registry is data, <code>webv checks</code>, <code>--checks</code> and <code>--skip-checks</code>{' '}
        come for free, and adding a check never touches the scanner. See <InLink to="/checks">all {checks.length} checks</InLink>.
      </p>

      <H2 id="client">The HTTP client</H2>
      <p>
        <code>WebvClient</code> wraps one shared httpx session that every phase and check uses. It returns{' '}
        <code>(response, transcript)</code>, or <code>(None, None)</code> on a network error, so callers always handle
        failure.
      </p>
      <ul>
        <li>
          <strong>Authentication.</strong> Static cookies, bearer tokens and headers, or a form or JSON login. Form
          logins fetch the login page first and carry its hidden CSRF fields. JSON logins can extract a token through{' '}
          <code>token_path</code>.
        </li>
        <li>
          <strong>Automatic re-login.</strong> A 401 on a path that worked before, a redirect to the login page, or the{' '}
          <code>logged_out_indicator</code> text triggers a fresh login and a retry.
        </li>
        <li>
          <strong>Scoped credentials.</strong> <code>limit_client_to_scope()</code> sets three rules: credentials go
          only to in-scope hosts, never over plain HTTP when the target is HTTPS, and redirects are followed by hand
          (at most 10) only to in-scope, non-excluded URLs. <code>send_isolated()</code> sends a request with exactly
          the headers a check chooses, for probes like TRACE and the plain-HTTP redirect test.
        </li>
        <li>
          <strong>Politeness.</strong> Throttling by <code>--rate</code> and <code>--delay</code>, retries with backoff
          for network errors and 429/503, and Retry-After support.
        </li>
        <li>
          <strong>Stats.</strong> Requests, errors and throttled responses are counted for the coverage report.
        </li>
      </ul>

      <H2 id="points">Injection points</H2>
      <p>
        An <code>InjectionPoint</code> (in <code>params.py</code>) is one thing an attacker controls: a URL, a method
        (GET or POST), a parameter name and a location.
      </p>
      <DocTable
        head={['Location', 'Example', 'Comes from']}
        rows={[
          ['`query`', '`/search?q=`', 'Crawled links, guessed fallbacks, OpenAPI'],
          ['`form`', 'A form field', 'Crawled forms'],
          ['`path`', '`/users/{id}`', 'OpenAPI path parameters'],
          ['`json`', 'A top-level JSON body field', 'XHR calls seen with `--js`, OpenAPI request bodies'],
        ]}
      />
      <p>
        Every active check sends through <code>send_point()</code>, which keeps the other parameters and the form's
        real default values, so CSRF tokens stay valid while one field is fuzzed.
      </p>
      <H3>Time-based probes</H3>
      <p>
        SQL injection and command injection share <code>checks/timing.py</code>: measure the baseline latency, require
        a clear delay over a threshold, then confirm with a zero-delay payload and a repeat before reporting.
      </p>

      <H2 id="findings">Findings</H2>
      <p>
        A <code>Finding</code> has a type, a Severity (Critical to Info), a Confidence (High, Medium or Low), detail,
        URL, parameter, evidence, an optional CWE and an optional request and response transcript.
      </p>
      <ul>
        <li>
          <strong>The type is a key.</strong> It indexes <code>knowledge_base.VULN_INFO</code>, which holds the
          description, risk, fix, how it was detected, OWASP category and a practice target. Reports and{' '}
          <code>webv learn</code> read the same entry.
        </li>
        <li>
          <strong>Fingerprints.</strong> A stable 16-character hash of the type, the endpoint (or the origin, for
          site-wide issues), the parameter and a key. It ignores payloads and wording, so the same bug gets the same
          fingerprint scan after scan.
        </li>
        <li>
          <strong>Dedupe.</strong> Site-wide findings, like a missing header, collapse into one finding with an{' '}
          <code>also_seen_on</code> list of pages.
        </li>
        <li>
          <strong>Baselines and diffs</strong> both match by fingerprint: baselined findings are marked suppressed, and{' '}
          <code>--compare</code> marks each finding new or unchanged and lists what was fixed.
        </li>
      </ul>

      <H2 id="coverage">Coverage and blind spots</H2>
      <p>
        A report with no findings means nothing if the scanner never got in. <code>coverage.py</code> records what each
        scan did: pages crawled, forms, injection points by location, whether login worked, requests that failed or
        were throttled, skipped checks with reasons, and crashed checks. <code>Coverage.evaluate()</code> turns gaps
        into warnings:
      </p>
      <ul>
        <li>authentication was configured but did not succeed;</li>
        <li>the crawl reached only one page;</li>
        <li>the start page looks like a JavaScript app but <code>--js</code> was not used;</li>
        <li>no forms or parameters were found, so only guessed ones were tested;</li>
        <li>many requests failed or were rate-limited;</li>
        <li>some checks crashed.</li>
      </ul>
      <p>
        The warnings appear in the terminal summary and in every report format. With <code>--strict</code>, any of them
        makes the scan exit with code 2, so a CI job cannot pass a scan that did not really look.
      </p>

      <H2 id="reports">Reports</H2>
      <p>
        Reporters are registered in <code>reporters.REPORTERS</code>: html, json (with a <code>schema_version</code>),
        sarif (2.1.0) and md. The HTML report is one self-contained file from an inline Jinja2 template with
        autoescaping on, because findings contain attacker payloads. Transcripts carry a curl command from{' '}
        <code>reproduce.py</code> that replaces credential-looking headers with placeholders. Usage is on the{' '}
        <InLink to="/ci">reports and CI</InLink> page.
      </p>

      <H2 id="safety">Safety by design</H2>
      <p>webv runs against real applications, so these rules live in the code instead of being left to the user.</p>
      <dl className="block mb-6 border-t">
        {[
          ['Permission first', 'Every scan asks for confirmation. Only --i-have-permission skips it, and that flag cannot be set from webv.toml.'],
          ['No destructive methods', 'webv never sends PUT, PATCH or DELETE (the OpenAPI import skips them), and it does not follow logout or delete-style links by default.'],
          ['Passive SSRF', 'The SSRF check only looks at parameter names and value shapes. It never tries to reach internal addresses or cloud metadata endpoints.'],
          ['Secrets stay secret', 'Found secrets are masked and get no transcript. curl commands redact credentials. Credentials only go to in-scope hosts, and Nuclei receives them in a private temp file, not on the command line.'],
          ['Inert probes', 'Stored XSS markers are harmless and unique. Command injection uses only sleep-style timing. IDOR is opt-in and reported at low confidence.'],
          ['A safe lab', 'The practice app binds to 127.0.0.1 only and simulates every bug: no shell, no real file reads, no outbound requests.'],
        ].map(([t, d]) => (
          <div key={t} className="grid gap-1 border-b py-4 md:grid-cols-[11rem_1fr] md:gap-6">
            <dt className="font-medium">{t}</dt>
            <dd className="text-[0.95rem] text-muted-foreground">{d}</dd>
          </div>
        ))}
      </dl>

      <H2 id="accuracy">How accuracy is measured</H2>
      <p>
        <code>benchmark/run.py</code> scans known targets and scores each against the findings it must produce and the
        ones it must never produce. It exits non-zero on any missed bug or false positive.
      </p>
      <DocTable
        head={['Target', 'Needs Docker', 'What is expected']}
        rows={[
          ['Practice lab', 'No', `All ${challenges.length} challenges found; nothing on the \`/safe/\` twins. Locally: ${challenges.length} of ${challenges.length}.`],
          ['Clean control site', 'No', 'No false positives. Locally: none.'],
          ['OWASP Juice Shop', 'Yes', 'Its documented findings. Run weekly in CI.'],
          ['DVWA', 'Yes', 'Its documented findings. Run weekly in CI.'],
        ]}
      />
      <Note>
        The lab is a simulation written alongside the checks, so a perfect lab score proves the checks work as
        designed, not that they find everything in the wild. Juice Shop and DVWA are the harder test.
      </Note>

      <H2 id="stack">Tech stack</H2>
      <DocTable
        head={['Part', 'Used for']}
        rows={[
          ['Python 3.10+', 'The whole tool'],
          ['httpx', 'HTTP and HTTPS requests'],
          ['beautifulsoup4', 'Parsing HTML: links, forms, scripts'],
          ['jinja2', 'The HTML report'],
          ['Playwright (optional)', 'Headless Chromium for `--js` and DOM XSS'],
          ['Nikto, Nmap, Nuclei (optional)', 'Extra external scans'],
          ['pytest, ruff', 'Tests and linting'],
          ['GitHub Actions', 'CI, the weekly benchmark, and releases to PyPI and GHCR'],
        ]}
      />
    </DocLayout>
  )
}
