import { TerminalBar } from '@/components/site/CodeBlock'

interface Step {
  title: string
  body: string
  term: string[]
}

// Terminal lines come from a real `webv scan --deep` of the bundled lab (trimmed to fit).
const STEPS: Step[] = [
  {
    title: 'Site checks',
    body: 'Things that are true of the whole host, not of one page: TLS, CORS, exposed files, HTTP methods, GraphQL. These run once.',
    term: [
      '$ webv scan http://127.0.0.1:8088 --deep',
      '[INFO] Starting scan (mode=deep)',
      '[INFO] Running ssl check...',
      '[INFO] Running tls_versions check...',
      '[INFO] Running cors check...',
      '[INFO] Running exposed_files check...',
    ],
  },
  {
    title: 'Crawl',
    body: 'webv follows links and forms inside the scope you set, seeded from robots.txt and the sitemap. It skips logout and delete links by default.',
    term: [
      'Coverage: 13 page(s), 4 form(s), ...',
    ],
  },
  {
    title: 'Passive checks',
    body: 'Every crawled page is read, not attacked: security headers, cookie flags, CSRF tokens, scripts, secrets, mixed content.',
    term: [
      'Medium   Clickjacking',
      '         http://127.0.0.1:8088/ (+10 more)',
      'Medium   Insecure Cookie (session)',
      'Medium   Missing CSRF Token (/guestbook)',
    ],
  },
  {
    title: 'Injection points',
    body: 'Every query parameter, form field, path placeholder and JSON body field becomes a point. Other fields, including CSRF tokens, are kept intact when a point is tested.',
    term: [
      'Coverage: 13 page(s), 4 form(s),',
      '          injection points: 6 form, 8 query',
    ],
  },
  {
    title: 'Fuzzing',
    body: 'Points are tested in parallel with small, safe payloads: XSS, SQL injection, open redirect, traversal, template and command injection. Time-based probes are confirmed twice.',
    term: [
      'High     XSS',
      '         http://127.0.0.1:8088/search?q=shoes [q]',
      'High     SQL Injection',
      '         http://127.0.0.1:8088/product?id=1 [id]',
      'Critical OS Command Injection',
      '         http://127.0.0.1:8088/ping?host=127.0.0.1',
    ],
  },
  {
    title: 'After checks',
    body: 'Some bugs only show up afterwards: stored XSS needs a second look at pages you wrote to, and DOM XSS needs the finished page set.',
    term: [
      'High     Stored XSS',
      '         http://127.0.0.1:8088/guestbook [name]',
      '',
      'Overall risk: Critical',
      '36 finding(s) in 10.6s, 655 requests',
    ],
  },
]

function Terminal({ title, lines }: { title: string; lines: string[] }) {
  return (
    <div className="border bg-card">
      <TerminalBar title={title} />
      <pre className="overflow-x-auto p-4 text-[13px] leading-6">
        {lines.map((l, i) => (
          <div key={i} className={l.startsWith('$ ') ? '' : 'text-foreground/80'}>
            {l.startsWith('$ ') ? (
              <>
                <span className="select-none text-primary">$ </span>
                {l.slice(2)}
              </>
            ) : (
              l || ' '
            )}
          </div>
        ))}
      </pre>
    </div>
  )
}

export function ScanSteps() {
  return (
    <ol className="border-t">
      {STEPS.map((s, i) => (
        <li key={s.title} className="grid gap-5 border-b py-8 md:grid-cols-12 md:gap-12">
          <div className="min-w-0 md:col-span-5">
            <h3 className="text-xl">
              <span className="mr-3 text-primary tabular-nums">[{i + 1}]</span>
              {s.title}
            </h3>
            <p className="mt-3 max-w-md text-muted-foreground">{s.body}</p>
          </div>
          <div className="min-w-0 md:col-span-7">
            <Terminal title={`step ${i + 1} of ${STEPS.length}`} lines={s.term} />
          </div>
        </li>
      ))}
    </ol>
  )
}
