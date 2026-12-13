import { Link } from 'react-router'
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from '@/components/ui/accordion'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EvidenceLab } from '@/components/lab/EvidenceLab'
import { ScanSteps } from '@/components/home/ScanSteps'
import { CodeBlock } from '@/components/site/CodeBlock'
import { JumpRail } from '@/components/site/JumpRail'
import { Container, Section } from '@/components/site/Section'
import { challenges, checks } from '@/lib/data'
import { usePageTitle } from '@/lib/usePageTitle'

const FINDING_FIELDS: [string, string][] = [
  ['Severity and confidence', 'Critical to Info, plus how sure webv is. IDOR and SSRF hints are always Low confidence.'],
  ['Evidence', 'The exact string or header that proved the bug, with secrets masked.'],
  ['Reproduce', 'A curl command for the request. Credential headers are replaced with placeholders.'],
  ['How it was detected', 'The reasoning in plain words, so you can repeat it by hand.'],
  ['Classification', 'An OWASP Top 10 (2021) category and, where one fits, a CWE number.'],
  ['Fix', 'What to change in the code or configuration.'],
  ['Where to practise', 'A legal target for the same bug: PortSwigger labs, Juice Shop, DVWA or the built-in lab.'],
]

const FAQ: [string, string][] = [
  [
    'Is it safe to run against any site?',
    "Only run it against sites you own or have written permission to test. webv asks you to confirm that before every scan. The --i-have-permission flag skips the question, and it can't be set in webv.toml on purpose.",
  ],
  [
    'Does it send exploits?',
    "No. It sends small probes (a quote, an HTML tag, a short delay) and reads what comes back. The SSRF check never tries to reach internal addresses: it only looks at parameter names and value shapes.",
  ],
  [
    'Can it change data on my site?',
    'It never sends PUT, PATCH or DELETE, and it skips logout and delete-style links. It does submit forms with POST, which can create records. Add --read-only to leave POST forms alone.',
  ],
  [
    'How accurate is it?',
    'On the bundled lab it finds all 22 planted bugs and reports nothing on their fixed twins. On a clean control site it reports nothing. The same benchmark can run against Juice Shop and DVWA.',
  ],
  [
    'Does it replace ZAP or Burp?',
    "No. It has fewer checks and no proxy or manual tools. It is built to be read: use it to learn, to catch obvious regressions in a pipeline, and next to bigger tools.",
  ],
  [
    'Do I need a browser installed?',
    'Not by default. The optional --js mode crawls with Playwright for single-page apps, and falls back to the normal crawler if it is missing.',
  ],
]

const INSTALL = {
  pipx: '$ pipx install webv\n$ webv --version',
  pip: '$ pip install webv\n$ pip install "webv[js]" && playwright install chromium   # optional: --js crawling',
  docker: '$ docker run --rm -v "$PWD:/work" ghcr.io/go3-14/webv scan https://staging.example.com --i-have-permission',
  action: '- uses: go3-14/webv@v3.0.1\n  with:\n    target: https://staging.example.com\n    i-have-permission: "true"\n    fail-on: high',
}

const TAB = 'data-active:bg-foreground data-active:text-background dark:data-active:bg-foreground dark:data-active:text-background'

const JUMPS = [
  { id: 'top', label: 'Top' },
  { id: 'how', label: 'How it scans' },
  { id: 'finding', label: 'Findings' },
  { id: 'lab', label: 'Practice lab' },
  { id: 'install', label: 'Install' },
  { id: 'faq', label: 'FAQ' },
]

const SHOWN = ['reflected-xss', 'sqli', 'open-redirect', 'path-traversal', 'ssti', 'jwt']

export default function Home() {
  usePageTitle()
  const lab = SHOWN.map((id) => challenges.find((c) => c.id === id)!)

  return (
    <>
      <JumpRail items={JUMPS} />
      <div id="top" />
      <Container className="pt-14 md:pt-20">
        <div className="grid items-start gap-12 lg:grid-cols-12 lg:gap-14">
          <div className="lg:col-span-5 lg:pt-6">
            <h1 className="prompt-title text-[2rem] md:text-5xl lg:text-[2.6rem]">Finds the bug, then shows you why it is one.</h1>
            <p className="mt-6 max-w-md text-lg text-muted-foreground">
              webv is a command-line scanner for sites you are allowed to test. Every finding comes with the
              request, the response that proves it, the fix, and a legal place to practise it.
            </p>
            <div className="mt-8 max-w-md">
              <CodeBlock code="$ pipx install webv" label="Install command" />
              <p className="mt-3 text-sm text-muted-foreground">
                Python 3.10 or newer. Then run <code className="text-foreground">webv lab</code> and scan it.
              </p>
            </div>
            <div className="mt-8 flex flex-wrap gap-3">
              <Button asChild size="lg">
                <Link to="/docs/getting-started">Run your first scan</Link>
              </Button>
              <Button asChild size="lg" variant="outline">
                <Link to="/checks">Browse {checks.length} checks</Link>
              </Button>
            </div>
          </div>
          <div className="lg:col-span-7">
            <EvidenceLab />
            <p className="mt-3 text-sm text-muted-foreground">
              A model that runs in your browser. Edit the value, or switch to the fixed version, and watch what
              webv would conclude.
            </p>
          </div>
        </div>
      </Container>

      <Section
        id="how"
        title="What happens when you scan"
        lead="Six steps, always in this order. The terminal output is trimmed from a real scan of the practice lab."
      >
        <ScanSteps />
      </Section>

      <Section
        id="finding"
        title="Every finding explains itself"
        lead="The report is meant to be read like a lesson, not filed like a ticket."
      >
        <dl className="grid gap-x-12 border-t md:grid-cols-12">
          {FINDING_FIELDS.map(([term, desc]) => (
            <div key={term} className="grid gap-1 border-b py-5 md:col-span-12 md:grid-cols-12 md:gap-8">
              <dt className="font-medium md:col-span-4">{term}</dt>
              <dd className="text-muted-foreground md:col-span-8">{desc}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-6 max-w-2xl text-muted-foreground">
          The same text powers <code className="text-foreground">webv learn xss</code>, which prints a short lesson
          without scanning anything.
        </p>
      </Section>

      <Section
        id="lab"
        title="Practise on something that is yours to break"
        lead="webv ships a deliberately vulnerable app. It is simulated, listens on 127.0.0.1 only, and every bug has a fixed twin."
      >
        <div className="grid items-start gap-10 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <CodeBlock
              code={'$ webv lab\n$ webv scan http://127.0.0.1:8088 --deep --i-have-permission'}
              label="Run the lab"
            />
            <p className="mt-4 text-muted-foreground">
              The lab holds {challenges.length} challenges. Each one lists the finding webv should report and a hint
              for trying it by hand.
            </p>
            <Button asChild variant="link" className="mt-2 h-auto px-0">
              <Link to="/learn">See all {challenges.length} challenges</Link>
            </Button>
          </div>
          <div className="lg:col-span-7">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Challenge</TableHead>
                  <TableHead>Route</TableHead>
                  <TableHead>webv should report</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {lab.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell className="font-medium">{c.title}</TableCell>
                    <TableCell className="font-mono text-[13px]">{c.path}</TableCell>
                    <TableCell>{c.finding}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      </Section>

      <Section id="install" title="Install" lead="It is a normal Python package. Pick whichever fits where you will run it.">
        <Tabs defaultValue="pipx" className="max-w-3xl">
          <TabsList>
            <TabsTrigger className={TAB} value="pipx">pipx</TabsTrigger>
            <TabsTrigger className={TAB} value="pip">pip</TabsTrigger>
            <TabsTrigger className={TAB} value="docker">Docker</TabsTrigger>
            <TabsTrigger className={TAB} value="action">GitHub Action</TabsTrigger>
          </TabsList>
          {Object.entries(INSTALL).map(([k, code]) => (
            <TabsContent key={k} value={k} className="mt-3">
              <CodeBlock code={code} label={`Install with ${k}`} />
            </TabsContent>
          ))}
        </Tabs>
      </Section>

      <Section id="faq" title="Questions people ask first">
        <Accordion type="single" collapsible className="max-w-3xl border-t">
          {FAQ.map(([q, a]) => (
            <AccordionItem key={q} value={q}>
              <AccordionTrigger className="text-base font-medium">{q}</AccordionTrigger>
              <AccordionContent className="text-base text-muted-foreground">{a}</AccordionContent>
            </AccordionItem>
          ))}
        </Accordion>
      </Section>
    </>
  )
}
