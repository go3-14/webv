import { useEffect, useRef, useState } from 'react'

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

function Terminal({ lines }: { lines: string[] }) {
  return (
    <div className="rounded-md border bg-card">
      <div className="border-b px-4 py-2 text-xs text-muted-foreground">trimmed from a real scan of the practice lab</div>
      <pre className="min-h-56 overflow-x-auto p-4 text-[13px] leading-6">
        {lines.map((l, i) => (
          <div key={i} className={l.startsWith('$ ') ? '' : 'text-foreground/80'}>
            {l.startsWith('$ ') ? (
              <>
                <span className="select-none text-muted-foreground">$ </span>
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
  const [active, setActive] = useState(0)
  const refs = useRef<(HTMLLIElement | null)[]>([])

  useEffect(() => {
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) setActive(Number((e.target as HTMLElement).dataset.i))
        }
      },
      { rootMargin: '-45% 0px -45% 0px' },
    )
    refs.current.forEach((el) => el && io.observe(el))
    return () => io.disconnect()
  }, [])

  return (
    <div className="grid gap-10 md:grid-cols-12 md:gap-12">
      <ol className="min-w-0 md:col-span-5">
        {STEPS.map((s, i) => (
          <li
            key={s.title}
            ref={(el) => {
              refs.current[i] = el
            }}
            data-i={i}
            className={`flex min-w-0 flex-col justify-center py-8 transition-opacity duration-300 md:min-h-[55vh] ${
              i === active ? 'md:opacity-100' : 'md:opacity-35'
            }`}
          >
            <h3 className="text-2xl">
              <span className="mr-3 text-muted-foreground tabular-nums">{i + 1}</span>
              {s.title}
            </h3>
            <p className="mt-3 max-w-md text-muted-foreground">{s.body}</p>
            <div className="mt-5 md:hidden">
              <Terminal lines={s.term} />
            </div>
          </li>
        ))}
      </ol>
      <div className="hidden md:col-span-7 md:block">
        <div className="sticky top-28 pt-6">
          <Terminal lines={STEPS[active].term} />
        </div>
      </div>
    </div>
  )
}
