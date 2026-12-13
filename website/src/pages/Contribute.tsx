import { DocLayout } from '@/components/doc/DocLayout'
import { DocTable, H2, InLink } from '@/components/doc/parts'
import { CodeBlock } from '@/components/site/CodeBlock'

const TOC = [
  { id: 'setup', label: 'Development setup' },
  { id: 'layout', label: 'Repository layout' },
  { id: 'tests', label: 'Tests' },
  { id: 'add-a-check', label: 'Adding a check' },
  { id: 'benchmark', label: 'The benchmark' },
  { id: 'ci', label: 'Continuous integration' },
  { id: 'releasing', label: 'Releasing' },
  { id: 'rules', label: 'Project rules' },
  { id: 'website', label: 'This website' },
]

export default function Contribute() {
  return (
    <DocLayout
      title="Contribute"
      toc={TOC}
      intro="Set up a development copy, add a check the right way, measure accuracy, and see how releases reach PyPI and Docker."
    >
      <H2 id="setup">Development setup</H2>
      <div className="block">
        <CodeBlock
          code={`$ git clone https://github.com/go3-14/webv.git && cd webv
$ python3 -m venv venv && source venv/bin/activate
$ pip install -e '.[dev]'          # the webv command, plus pytest and ruff
$ ruff check .
$ pytest`}
        />
      </div>
      <p>
        Run one file or test with <code>pytest tests/test_xss.py</code> or{' '}
        <code>pytest tests/test_sqli.py::test_name -v</code>. For a quick manual run, start <code>webv lab</code> and
        scan it with <code>--fast --i-have-permission</code>.
      </p>

      <H2 id="layout">Repository layout</H2>
      <DocTable
        head={['Path', "What's there"]}
        rows={[
          ['`webv/`', <>The package. See the <InLink to="/architecture#modules">module map</InLink>.</>],
          ['`webv/checks/`', 'One module per check, and the registry in `__init__.py`'],
          ['`webv/lab/`', 'The practice app and its `CHALLENGES` list'],
          ['`webv/data/`', 'Built-in payloads and vulnerable JS library versions'],
          ['`tests/`', 'The pytest suite'],
          ['`benchmark/`', 'Accuracy benchmark: targets, expected findings, Docker Compose file'],
          ['`examples/`', 'GitHub Actions and GitLab CI templates'],
          ['`action.yml`', 'The composite GitHub Action'],
          ['`Dockerfile`', 'The image published to GHCR'],
          ['`website/`', 'This website'],
        ]}
      />

      <H2 id="tests">Tests</H2>
      <p>
        Tests never touch the real network. Use the <code>make_server</code> fixture from{' '}
        <code>tests/conftest.py</code>: give it a <code>{'{path: handler}'}</code> dict and it returns the URL of a
        throwaway local HTTP server.
      </p>
      <div className="block">
        <CodeBlock
          code={`def test_missing_header_is_reported(make_server):
    def home(h):                      # h is the BaseHTTPRequestHandler
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        h.end_headers()
        h.wfile.write(b"hi")
    url = make_server({"/": home})    # "*" works as a catch-all route
    ...                               # fetch url and run the check against it`}
        />
      </div>
      <p>
        Test both directions: that the check fires on a vulnerable response, and that it stays quiet on a safe one.{' '}
        <code>tests/test_lab.py</code> deep-scans the practice lab and fails if any challenge is missed or anything is
        reported on a <code>/safe/</code> route.
      </p>

      <H2 id="add-a-check">Adding a check</H2>
      <ol>
        <li>
          Write the module in <code>webv/checks/</code> and return a list of <code>Finding</code>s. Active checks send
          through <code>params.send_point()</code>. Use <code>html_utils.fetch_script()</code> instead of fetching
          JavaScript yourself, and call <code>ctx.coverage.skip(name, reason)</code> if the check cannot run in some
          setup.
        </li>
        <li>
          Register a <code>CheckSpec</code> in <code>webv/checks/__init__.py</code> with its kind, description, modes,
          and <code>default_on=False</code> if it must be opt-in.
        </li>
        <li>
          Write the lesson: add a <code>knowledge_base.VULN_INFO</code> entry keyed by the finding's type, with
          description, risk, fix, how it was detected, OWASP category and practice target. Optionally add a short name
          to <code>_TOPIC_ALIASES</code> in <code>learn.py</code>.
        </li>
        <li>
          Add a lab challenge to <code>CHALLENGES</code> in <code>webv/lab/app.py</code>, with a vulnerable route and,
          where possible, a fixed <code>/safe/</code> twin. Keep it simulated and bound to 127.0.0.1, and build any
          fake secrets at runtime from pieces.
        </li>
        <li>
          Write tests with <code>make_server</code>, positive and negative. The lab test then checks the new challenge
          automatically.
        </li>
      </ol>
      <p>
        The website's checks and challenges pages are generated from the registry, so the new check appears there after
        the next export (see below).
      </p>

      <H2 id="benchmark">The benchmark</H2>
      <p>
        <code>benchmark/run.py</code> scans known targets and scores them against the findings each must produce and
        the ones it must never produce. It exits non-zero on any missed bug or false positive.
      </p>
      <div className="block">
        <CodeBlock
          code={`$ python benchmark/run.py              # the lab + a clean control site, no Docker needed
$ docker compose -f benchmark/docker-compose.yml up -d
$ python benchmark/run.py --all        # + OWASP Juice Shop and DVWA`}
        />
      </div>
      <p>
        Targets and their expectations live in <code>benchmark/targets.toml</code>, and login files for each target in{' '}
        <code>benchmark/auth/</code>.
      </p>

      <H2 id="ci">Continuous integration</H2>
      <DocTable
        head={['Workflow', 'Runs on', 'Does']}
        rows={[
          ['`ci.yml`', 'Pushes to master and pull requests', 'ruff and pytest on the supported Python versions'],
          ['`benchmark.yml`', 'Weekly, or by hand', 'Starts Juice Shop and DVWA in Docker and runs the full benchmark'],
          ['`release.yml`', 'A pushed `v*` tag', 'Publishes to PyPI and GHCR'],
          ['`pages.yml`', 'Changes to `website/` on master', 'Exports data from the code, builds the site and deploys it to GitHub Pages'],
        ]}
      />

      <H2 id="releasing">Releasing</H2>
      <ol>
        <li>
          Set <code>__version__</code> in <code>webv/__init__.py</code> (for example <code>3.1.0</code>), update the
          pinned <code>@v…</code> in the README and examples, and merge.
        </li>
        <li>
          Tag the merge commit and push the tag.
          <div className="mt-2">
            <CodeBlock code={`$ git switch master && git pull\n$ git tag v3.1.0 && git push origin v3.1.0`} />
          </div>
        </li>
        <li>
          <code>release.yml</code> checks that the tag matches <code>__version__</code>, runs lint and tests, builds
          the wheel and source archive, publishes them to PyPI through trusted publishing (no stored password), and
          pushes <code>ghcr.io/go3-14/webv:&lt;version&gt;</code> and <code>:latest</code>.
        </li>
        <li>Write the release notes on GitHub (Releases, Draft a new release, pick the tag) and publish.</li>
      </ol>
      <p>
        If the PyPI job fails on an outside service (for example a Sigstore signing outage), re-run the failed job once
        that service is back. Do not create a new tag for the same version.
      </p>

      <H2 id="rules">Project rules</H2>
      <ul>
        <li>Keep the teaching angle: every finding type needs a lesson.</li>
        <li>
          Never remove the authorization prompt. <code>--i-have-permission</code> is the only way to skip it, and it
          cannot be set in <code>webv.toml</code>.
        </li>
        <li>
          Never send PUT, PATCH or DELETE, and keep the default excludes for logout and delete-style links.
        </li>
        <li>Keep SSRF passive and IDOR at low confidence.</li>
        <li>
          Keep the HTML report autoescaped. Never put real secrets in a finding: mask them and attach no transcript.
        </li>
        <li>Keep the lab simulated and on 127.0.0.1, and never commit key-like strings.</li>
        <li>Make small, focused commits, and keep ruff and pytest green on each one.</li>
      </ul>

      <H2 id="website">This website</H2>
      <p>
        The site lives in <code>website/</code>: Vite, React, Tailwind and shadcn/ui, with the fonts bundled so it
        makes no requests to other hosts. The checks, challenges, command flags and version come from the code, through
        an export script.
      </p>
      <div className="block">
        <CodeBlock
          code={`$ python website/scripts/export_data.py   # rewrite website/src/data/*.json from the code
$ cd website && npm ci
$ npm run dev                              # http://localhost:5173/webv/
$ npm run build`}
        />
      </div>
      <p>
        <code>tests/test_site.py</code> fails if the exported data is stale, so a new check, flag or challenge cannot
        ship without the site seeing it.
      </p>
    </DocLayout>
  )
}
