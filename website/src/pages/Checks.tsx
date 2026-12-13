import { useEffect, useMemo, useState } from 'react'
import { useLocation } from 'react-router'
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from '@/components/ui/accordion'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { Container } from '@/components/site/Section'
import { splitPractice, checks, type CheckKind } from '@/lib/data'
import { usePageTitle } from '@/lib/usePageTitle'

const KINDS: { id: 'all' | CheckKind; label: string; blurb: string }[] = [
  { id: 'all', label: 'All', blurb: '' },
  { id: 'response', label: 'Every page', blurb: 'Passive: reads each crawled page and sends nothing extra.' },
  { id: 'site', label: 'Once per site', blurb: 'Looks at the host as a whole: TLS, CORS, exposed files, methods.' },
  { id: 'point', label: 'Per parameter', blurb: 'Active: sends probes through each query, form, path and JSON field.' },
  { id: 'after', label: 'After fuzzing', blurb: 'Runs once the scan has written and read everything it will.' },
]
const KIND_LABEL = Object.fromEntries(KINDS.map((k) => [k.id, k.label]))

const ON = 'data-[state=on]:bg-primary data-[state=on]:text-primary-foreground data-[state=on]:border-primary'

function Field({ term, children }: { term: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1 sm:grid-cols-[9rem_1fr] sm:gap-6">
      <dt className="text-sm font-medium">{term}</dt>
      <dd className="text-[0.95rem] text-muted-foreground">{children}</dd>
    </div>
  )
}

export default function Checks() {
  usePageTitle('Checks')
  const { hash } = useLocation()
  const [q, setQ] = useState('')
  const [kind, setKind] = useState<'all' | CheckKind>('all')
  const [open, setOpen] = useState<string[]>(() => (hash.startsWith('#check-') ? [hash.slice(7)] : []))

  useEffect(() => {
    if (!hash.startsWith('#check-')) return
    const name = hash.slice(7)
    setKind('all')
    setQ('')
    setOpen((o) => (o.includes(name) ? o : [...o, name]))
  }, [hash])

  const shown = useMemo(() => {
    const n = q.trim().toLowerCase()
    return checks.filter(
      (c) =>
        (kind === 'all' || c.kind === kind) &&
        (!n ||
          [c.name, c.title, c.topic ?? '', c.owasp ?? '', c.about ?? ''].some((s) => s.toLowerCase().includes(n))),
    )
  }, [q, kind])

  const blurb = KINDS.find((k) => k.id === kind)?.blurb

  return (
    <Container className="pt-12 md:pt-16">
      <header className="max-w-2xl">
        <h1 className="prompt-title text-3xl md:text-4xl">{checks.length} checks</h1>
        <p className="mt-4 text-lg text-muted-foreground">
          What each one looks for, how it decides, and what to change. This list is generated from the code, so a check
          that ships is a check that appears here.
        </p>
      </header>

      <div className="mt-10 flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={kind}
          onValueChange={(v) => v && setKind(v as typeof kind)}
          className="flex-wrap"
          aria-label="Filter by when the check runs"
        >
          {KINDS.map((k) => (
            <ToggleGroupItem key={k.id} value={k.id} className={ON}>
              {k.label}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <Input
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search, for example injection or A05"
          aria-label="Search checks"
          className="md:max-w-xs"
        />
      </div>
      <p className="mt-3 min-h-6 text-sm text-muted-foreground" aria-live="polite">
        {blurb ? `${blurb} ` : ''}
        Showing {shown.length} of {checks.length}.
      </p>

      <Accordion type="multiple" value={open} onValueChange={setOpen} className="mt-4 border-t">
        {shown.map((c) => {
          const practice = splitPractice(c.practice)
          return (
            <AccordionItem key={c.name} value={c.name} id={`check-${c.name}`} className="scroll-mt-24">
              <AccordionTrigger className="gap-4 py-4 hover:no-underline">
                <span className="flex min-w-0 flex-1 flex-col gap-0.5 text-left sm:flex-row sm:items-baseline sm:gap-4">
                  <code className="w-40 shrink-0 text-[0.95rem] font-medium">{c.name}</code>
                  <span className="font-sans text-[0.95rem] font-normal text-muted-foreground">{c.title}</span>
                </span>
                <span className="mr-2 hidden shrink-0 items-center gap-2 text-sm font-normal text-muted-foreground sm:flex">
                  {!c.defaultOn && (
                    <Badge variant="outline" className="rounded-xs">
                      opt-in
                    </Badge>
                  )}
                  {KIND_LABEL[c.kind]}
                </span>
              </AccordionTrigger>
              <AccordionContent>
                <dl className="flex flex-col gap-4 pb-2">
                  {c.about ? (
                    <Field term="What it is">{c.about}</Field>
                  ) : (
                    <Field term="What it does">
                      Runs an external tool when it is installed and skips cleanly when it is not.
                    </Field>
                  )}
                  {c.howDetected && <Field term="How it is detected">{c.howDetected}</Field>}
                  {c.risk && <Field term="Why it matters">{c.risk}</Field>}
                  {c.fix && <Field term="Fix">{c.fix}</Field>}
                  {c.owasp && <Field term="OWASP">{c.owasp}</Field>}
                  {practice && (
                    <Field term="Practise it">
                      {practice.url ? (
                        <a className="underline underline-offset-4" href={practice.url}>
                          {practice.label}
                        </a>
                      ) : (
                        practice.label
                      )}
                    </Field>
                  )}
                  <Field term="Runs in">
                    {c.modes.length === 3 ? 'fast, normal and deep' : c.modes.join(', ')}
                    {!c.defaultOn && ' only when you turn it on with its flag'}
                  </Field>
                </dl>
              </AccordionContent>
            </AccordionItem>
          )
        })}
      </Accordion>
      {shown.length === 0 && (
        <p className="mt-8 text-muted-foreground">
          No check matches. Try a vulnerability name such as XSS, or an OWASP code such as A03.
        </p>
      )}
    </Container>
  )
}
