import { DocLayout } from '@/components/doc/DocLayout'
import { DocTable, H2, Note } from '@/components/doc/parts'
import { Badge } from '@/components/ui/badge'
import { CodeBlock } from '@/components/site/CodeBlock'
import { challenges } from '@/lib/data'

const TOC = [
  { id: 'loop', label: 'The learning loop' },
  { id: 'lessons', label: 'Lessons' },
  { id: 'lab', label: 'The practice lab' },
  { id: 'challenges', label: 'Challenges' },
  { id: 'more', label: 'More practice' },
  { id: 'payloads', label: 'Custom payloads' },
]

export default function Learn() {
  return (
    <DocLayout
      title="Learn"
      toc={TOC}
      intro="webv was built to teach. Read a lesson, break the bug by hand in a safe local lab, then watch webv find it and read exactly how."
    >
      <H2 id="loop">The learning loop</H2>
      <ol>
        <li>
          <strong>Read the lesson.</strong> <code>webv learn sqli</code> explains what SQL injection is, why it
          matters, how webv detects it, how to fix it, and its OWASP category.
        </li>
        <li>
          <strong>Exploit it by hand.</strong> <code>webv learn sqli --try</code> tells you which lab page to open and
          what to type, and points to the fixed version to compare.
        </li>
        <li>
          <strong>Let webv find it.</strong> Scan the lab and open the report. The finding shows the exact request webv
          sent, the response that proved it, and a curl command to replay it.
        </li>
        <li>
          <strong>Fix it.</strong> Every lesson ends with the fix. Compare the vulnerable route with its{' '}
          <code>/safe/</code> twin to see the difference.
        </li>
      </ol>
      <div className="block">
        <CodeBlock
          code={`$ webv lab                       # terminal 1: the practice app on http://127.0.0.1:8088
$ webv learn sqli --try          # terminal 2: lesson + what to try
$ webv scan http://127.0.0.1:8088/ --deep --js --i-have-permission`}
        />
      </div>
      <p>
        New to all of this? <code>webv quickstart</code> prints a guided first-scan walkthrough.
      </p>

      <H2 id="lessons">Lessons</H2>
      <p>
        Every finding type has a lesson in webv's knowledge base, and the same text appears under each finding in the
        HTML report. A lesson has six parts:
      </p>
      <DocTable
        head={['Part', 'What it holds']}
        rows={[
          ['What it is', 'The bug in one or two plain sentences'],
          ['Why it matters', 'What an attacker can do with it'],
          ['How webv finds it', 'The exact technique: payloads sent, what the response was compared against'],
          ['How to fix it', 'The concrete change to make in your code or config'],
          ['Category', 'Its OWASP Top 10 (2021) category, plus a CWE in reports'],
          ['Practice here', 'A free, legal place to practise, such as the PortSwigger Web Security Academy'],
        ]}
      />
      <div className="block">
        <CodeBlock
          code={`$ webv learn list           # every lesson and the names that open it
$ webv learn xss
$ webv learn jwt --try
$ webv scan <url> --explain # narrate each check as it runs`}
        />
      </div>

      <H2 id="lab">The practice lab</H2>
      <p>
        <code>webv lab</code> starts a small, deliberately vulnerable online shop. It is safe to run on your own
        machine:
      </p>
      <ul>
        <li>it listens on 127.0.0.1 only, so nothing else on your network can reach it;</li>
        <li>every bug is simulated: it never runs shell commands, reads real files or makes outbound requests;</li>
        <li>fake secrets are assembled at runtime, so no real-looking key ever exists in the source.</li>
      </ul>
      <div className="block">
        <CodeBlock
          code={`$ webv lab               # http://127.0.0.1:8088
$ webv lab --port 9000
$ webv lab --list        # list the challenges`}
        />
      </div>
      <p>
        Many challenges have a fixed twin under <code>/safe/</code> that takes the same input harmlessly. webv's own
        test suite deep-scans the lab and requires every challenge to be found and nothing to be reported on the safe
        twins, so the lab doubles as an accuracy benchmark. HTTPS-only checks such as TLS and HSTS have no challenge,
        because the lab runs on plain HTTP.
      </p>

      <H2 id="challenges">Challenges</H2>
      <p>
        All {challenges.length}, with the lesson that explains each. Challenges marked <code>--deep</code> or{' '}
        <code>--js</code> are only found with that flag.
      </p>
      <div className="block">
        <DocTable
          head={['Challenge', 'Route', 'Lesson']}
          rows={challenges.map((c) => [
            <div key="t">
              <p className="mb-1 font-medium">{c.title}</p>
              <p className="mb-0 text-sm text-muted-foreground">{c.tryIt}</p>
            </div>,
            <code key="p" className="break-all">{c.path}</code>,
            <div key="l" className="flex flex-col items-start gap-1.5">
              <code>webv learn {c.topic}</code>
              <span className="flex flex-wrap gap-1">
                {c.deepOnly && <Badge variant="outline" className="rounded-xs">--deep</Badge>}
                {c.needsJs && <Badge variant="outline" className="rounded-xs">--js</Badge>}
                {c.fixed && <Badge variant="outline" className="rounded-xs">safe twin</Badge>}
              </span>
            </div>,
          ])}
        />
      </div>

      <H2 id="more">More practice</H2>
      <p>The lab teaches the shape of each bug. For real applications built to be attacked, try:</p>
      <ul>
        <li>
          <a href="https://owasp.org/www-project-juice-shop/">OWASP Juice Shop</a>, a modern single-page app. Run it
          with Docker and scan it with <code>--js</code>.
        </li>
        <li>
          <a href="https://github.com/digininja/DVWA">DVWA</a>, a PHP app with adjustable difficulty.
        </li>
        <li>
          <a href="https://portswigger.net/web-security">PortSwigger Web Security Academy</a>, free labs with
          explanations.
        </li>
      </ul>
      <Note>Practise only on targets built for it, or on systems you own. That is the rule webv's permission prompt exists to enforce.</Note>

      <H2 id="payloads">Custom payloads</H2>
      <p>
        webv ships built-in payloads and lets you add your own for any vulnerability class. They are stored per user
        and merged on top of the built-ins.
      </p>
      <div className="block">
        <CodeBlock
          code={`$ webv add --type xss --payload '"><svg onload=alert(1)>'
$ webv list`}
        />
      </div>
      <p>
        The file is <code>~/.config/webv/payloads.json</code>, or the path in <code>$WEBV_PAYLOADS</code>.
      </p>
    </DocLayout>
  )
}
