import { DocLayout } from '@/components/doc/DocLayout'
import { DocTable, H2, InLink } from '@/components/doc/parts'
import { CodeBlock } from '@/components/site/CodeBlock'
import { version } from '@/lib/data'

const TOC = [
  { id: 'formats', label: 'Report formats' },
  { id: 'html', label: 'The HTML report' },
  { id: 'summary', label: 'Terminal summary' },
  { id: 'exit-codes', label: 'Exit codes' },
  { id: 'strict', label: '--strict' },
  { id: 'baselines', label: 'Baselines' },
  { id: 'compare', label: 'Comparing scans' },
  { id: 'github', label: 'GitHub Actions' },
  { id: 'gitlab', label: 'GitLab CI' },
  { id: 'docker', label: 'Docker' },
  { id: 'tips', label: 'CI tips' },
]

const ACTION = `name: webv
on:
  pull_request:
permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # start your app here, e.g.: docker compose up -d
      - uses: go3-14/webv@v${version}   # pin a release tag
        id: webv
        with:
          target: http://localhost:3000
          i-have-permission: "true"
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.webv.outputs.sarif != ''
        with:
          sarif_file: \${{ steps.webv.outputs.sarif }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: webv-reports
          path: webv-reports/`

const GITLAB = `webv:
  stage: test
  image: python:3.12-slim
  variables:
    TARGET_URL: "http://localhost:3000"     # your review app / staging URL
  script:
    - pip install --quiet webv
    - webv doctor "$TARGET_URL"
    - webv scan "$TARGET_URL" --i-have-permission --strict --fail-on high
        --format html,json,sarif,md --output webv-reports/
  after_script:
    - cat webv-reports/*.md || true
  artifacts:
    when: always
    paths: [webv-reports/]
    expire_in: 30 days`

export default function Ci() {
  return (
    <DocLayout
      title="Reports and CI"
      toc={TOC}
      intro="Four report formats, predictable exit codes, baselines and scan diffs: what you need to run webv on every pull request without drowning in old findings."
    >
      <H2 id="formats">Report formats</H2>
      <div className="block">
        <CodeBlock
          code={`$ webv scan <url> -f html,json,sarif,md -o reports/   # several formats at once
$ webv scan <url> -f json -o - | jq .                 # to stdout`}
        />
      </div>
      <DocTable
        head={['Format', 'For', 'Notes']}
        rows={[
          ['`html` (default)', 'People', 'One self-contained file: severity filter, search, transcripts, a lesson per finding'],
          ['`json`', 'Scripts, `webv diff`, baselines', 'A stable schema with a `schema_version` field'],
          ['`sarif`', 'GitHub code scanning and other SARIF tools', 'SARIF 2.1.0, with rule IDs, CWE and severity'],
          ['`md`', 'PR comments and CI job summaries', 'A compact table of findings and coverage'],
        ]}
      />
      <p>
        Without <code>-o</code>, reports go to <code>report_&lt;timestamp&gt;.&lt;ext&gt;</code> in the current folder.
        With <code>-o</code> you can name a file or a folder.
      </p>

      <H2 id="html">The HTML report</H2>
      <p>Each finding in it includes:</p>
      <ul>
        <li>severity, confidence, the URL and parameter, and every other page it was seen on;</li>
        <li>the evidence, and the request and response that proved it;</li>
        <li>
          a curl command to reproduce it, with credentials replaced by placeholders such as{' '}
          <code>&lt;your Cookie&gt;</code>;
        </li>
        <li>
          the lesson: what the bug is, why it matters, how webv detected it, how to fix it, its OWASP Top 10 category
          and CWE link, and where to practise it;
        </li>
        <li>a coverage section and any blind-spot warnings at the top.</li>
      </ul>
      <p>
        It is autoescaped throughout, because findings contain attacker payloads, and it is safe to share: secrets are
        masked and credentials are redacted.
      </p>

      <H2 id="summary">Terminal summary</H2>
      <p>
        Every scan ends with a summary, even with <code>-q</code>.
      </p>
      <div className="block">
        <CodeBlock
          code={`webv — http://127.0.0.1:8088
Overall risk: Critical  (36 finding(s) in 10.6s, 655 requests)
Critical: 4  High: 10  Medium: 9  Low: 9  Info: 4
Coverage: 13 page(s), 4 form(s), injection points: 6 form, 8 query

  Critical Server-Side Template Injection   http://127.0.0.1:8088/greet?name=friend [name]
  High     SQL Injection                    http://127.0.0.1:8088/product?id=1 [id]
  ...`}
        />
      </div>

      <H2 id="exit-codes">Exit codes</H2>
      <DocTable
        head={['Code', 'Meaning']}
        rows={[
          ['`0`', 'No findings at or above `--fail-on` (the default, `none`, never fails on findings)'],
          ['`1`', 'At least one non-baselined finding at or above `--fail-on`'],
          ['`2`', 'An error: bad usage, unreachable target, permission not confirmed, or blind spots with `--strict`'],
          ['`130`', 'Interrupted with Ctrl+C. A partial report was written.'],
        ]}
      />
      <div className="block">
        <CodeBlock code="$ webv scan <url> --fail-on high --i-have-permission   # fail on High and Critical" />
      </div>

      <H2 id="strict">--strict</H2>
      <p>
        A clean scan that never logged in, or only saw one page, is worse than no scan, because it looks like a pass.
        With <code>--strict</code>, webv exits with code 2 when coverage shows a blind spot: a failed login, a crawl
        that reached one page, an unrendered JavaScript app, only guessed parameters, many failed requests, or crashed
        checks. <InLink to="/architecture#coverage">How coverage works</InLink>.
      </p>

      <H2 id="baselines">Baselines</H2>
      <p>
        On an existing app you will often start with findings you cannot fix today. Accept them in a baseline so CI
        only fails on new ones.
      </p>
      <div className="block">
        <CodeBlock
          code={`# record today's findings as accepted
$ webv scan <url> --write-baseline .webv-baseline.json --i-have-permission
# later scans ignore them
$ webv scan <url> --baseline .webv-baseline.json --fail-on medium --i-have-permission
# or build one from an existing JSON report, with a reason
$ webv baseline create --from report.json --reason "accepted risk, see ticket 42"`}
        />
      </div>
      <p>
        A baseline stores finding fingerprints. Matching findings are marked suppressed: they do not count for{' '}
        <code>--fail-on</code>, and the HTML report hides them and says how many it hid. Commit the file so the whole
        team shares it. Baseline entries that no longer match anything are reported as stale.
      </p>

      <H2 id="compare">Comparing scans</H2>
      <div className="block">
        <CodeBlock
          code={`# mark findings NEW or unchanged against an earlier scan, and list what was fixed
$ webv scan <url> -f json --compare last-week.json --i-have-permission
# compare two saved JSON reports; exit 1 only if a *new* High or Critical appeared
$ webv diff old.json new.json --fail-on high`}
        />
      </div>
      <p>Both match findings by fingerprint, so changes in payloads or wording do not show up as new findings.</p>

      <H2 id="github">GitHub Actions</H2>
      <p>webv ships a composite action. Add it to a workflow that starts or deploys your app.</p>
      <div className="block">
        <CodeBlock code={ACTION} />
      </div>
      <DocTable
        head={['Input', 'Default', 'Meaning']}
        rows={[
          ['`target`', 'required', 'URL to scan. Must be a site you own or may test.'],
          ['`i-have-permission`', 'required', 'Set to "true" to confirm authorization'],
          ['`mode`', '`normal`', '`fast`, `normal` or `deep`'],
          ['`fail-on`', '`high`', 'Fail the step at or above this severity'],
          ['`format`', '`html,sarif,md`', 'Report formats. `md` is also added to the job summary.'],
          ['`output-dir`', '`webv-reports`', 'Where reports are written'],
          ['`baseline`', 'none', 'A baseline file of accepted findings'],
          ['`args`', 'none', 'Extra `webv scan` arguments, e.g. `--strict --checks xss,sqli`'],
          ['`python-version`', '`3.12`', 'Python used to run webv'],
        ]}
      />
      <p>
        Outputs: <code>sarif</code> (the SARIF report's path) and <code>exit-code</code> (webv's exit code). Findings
        then show up in the repository's Security, Code scanning tab and on the pull request.
      </p>

      <H2 id="gitlab">GitLab CI</H2>
      <div className="block">
        <CodeBlock code={GITLAB} />
      </div>
      <p>
        The full template, with baseline support, is in <code>examples/gitlab-ci.yml</code>.
      </p>

      <H2 id="docker">Docker</H2>
      <p>
        The image <code>ghcr.io/go3-14/webv</code> has webv, Nikto and Nmap preinstalled. Its entrypoint is{' '}
        <code>webv</code>, and reports are written to the mounted folder.
      </p>
      <div className="block">
        <CodeBlock
          code={`$ docker run --rm -v "$PWD:/work" ghcr.io/go3-14/webv \\
    scan https://staging.example.com --i-have-permission -f html,sarif`}
        />
      </div>
      <p>
        Tags follow releases (<code>{version}</code>) plus <code>latest</code>.
      </p>

      <H2 id="tips">CI tips</H2>
      <ul>
        <li>
          Scan a preview or staging deploy, never production with active checks. If you must scan production, use{' '}
          <code>--read-only</code> and <code>--rate</code>.
        </li>
        <li>
          Use <code>--strict</code> so a broken login or an empty crawl fails loudly instead of passing quietly.
        </li>
        <li>
          Start with a baseline on existing apps, then tighten <code>--fail-on</code> over time.
        </li>
        <li>Pin a release tag (@v{version}) so new checks do not surprise your pipeline.</li>
        <li>
          Keep <code>auth.json</code> out of the repo. Write it from a CI secret at job start.
        </li>
      </ul>
    </DocLayout>
  )
}
