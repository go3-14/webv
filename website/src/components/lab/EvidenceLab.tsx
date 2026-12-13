import { useMemo, useState } from 'react'
import { TerminalBar } from '@/components/site/CodeBlock'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'
import { checkByTopic, splitPractice } from '@/lib/data'
import {
  DEFAULT_PAYLOAD,
  SCENARIOS,
  simulate,
  type Line,
  type Mode,
  type ScenarioId,
} from './simulate'

const ON = 'data-[state=on]:bg-primary data-[state=on]:text-primary-foreground data-[state=on]:border-primary'

function Code({ lines, runKey }: { lines: Line[]; runKey: number }) {
  return (
    <div className="font-mono text-[13px] leading-6">
      {lines.map((l, i) => (
        <div key={i} className={`break-all whitespace-pre-wrap ${l.dim ? 'text-muted-foreground' : ''}`}>
          {l.segs.map((s, j) =>
            s.hit ? (
              <mark key={`${runKey}-${j}`} className="hit-live">
                {s.text}
              </mark>
            ) : (
              <span key={j}>{s.text}</span>
            ),
          )}
        </div>
      ))}
    </div>
  )
}

function Label({ children }: { children: React.ReactNode }) {
  return <h3 className="mb-1.5 text-sm font-medium tracking-normal text-muted-foreground">{children}</h3>
}

export function EvidenceLab() {
  const [scenarioId, setScenarioId] = useState<ScenarioId>('xss')
  const [mode, setMode] = useState<Mode>('vulnerable')
  const [payload, setPayload] = useState(DEFAULT_PAYLOAD.xss)
  const [runKey, setRunKey] = useState(0)

  const scenario = SCENARIOS.find((s) => s.id === scenarioId)!
  const run = useMemo(() => simulate(scenario, mode, payload), [scenario, mode, payload])
  const info = checkByTopic(scenario.topic)
  const practice = splitPractice(info.practice)

  const replay = () => setRunKey((k) => k + 1)
  const pick = (id: ScenarioId) => {
    setScenarioId(id)
    setPayload(DEFAULT_PAYLOAD[id])
    replay()
  }

  return (
    <section aria-label="Try webv's evidence view" className="border bg-card">
      <TerminalBar title="try the evidence view" />
      <div className="flex flex-wrap items-center justify-between gap-3 border-b p-3">
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={scenarioId}
          onValueChange={(v) => v && pick(v as ScenarioId)}
          aria-label="Endpoint"
          className="flex-wrap"
        >
          {SCENARIOS.map((s) => (
            <ToggleGroupItem key={s.id} value={s.id} className={ON}>
              {s.label}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={mode}
          onValueChange={(v) => {
            if (v) {
              setMode(v as Mode)
              replay()
            }
          }}
          aria-label="Server version"
        >
          <ToggleGroupItem value="vulnerable" className={ON}>Vulnerable</ToggleGroupItem>
          <ToggleGroupItem value="fixed" className={ON}>Fixed</ToggleGroupItem>
        </ToggleGroup>
      </div>

      <div className="flex flex-col gap-5 p-4 md:p-5">
        <div>
          <Label>Request</Label>
          <div className="flex items-center gap-2 font-mono text-[13px]">
            <span className="shrink-0 text-muted-foreground">GET {scenario.route}?{scenario.param}=</span>
            <Input
              value={payload}
              onChange={(e) => setPayload(e.target.value)}
              aria-label={`Value for ${scenario.param}`}
              spellCheck={false}
              autoComplete="off"
              className="h-8 min-w-0 flex-1 font-mono text-[13px]"
            />
          </div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {scenario.presets.map((p) => (
              <Button
                key={p}
                variant={p === payload ? 'secondary' : 'ghost'}
                size="xs"
                className="font-mono"
                onClick={() => {
                  setPayload(p)
                  replay()
                }}
              >
                {p}
              </Button>
            ))}
          </div>
        </div>

        <div>
          <Label>What the server ran</Label>
          <Code lines={[run.server]} runKey={runKey} />
        </div>

        <div>
          <Label>Response</Label>
          <div className="rounded-sm border bg-muted/60 p-3">
            <div className="mb-1 font-mono text-[13px] leading-6 text-muted-foreground">HTTP/1.1 {run.status}</div>
            <Code lines={run.headers} runKey={runKey} />
            {run.body.length > 0 && <div className="my-2 border-t" />}
            <Code lines={run.body} runKey={runKey} />
          </div>
        </div>

        <div
          className={`border-l-2 pl-4 ${run.finding ? 'border-vuln' : 'border-fixed'}`}
          aria-live="polite"
        >
          <Label>What webv says</Label>
          <div className="mb-2 flex flex-wrap items-center gap-2">
            {run.finding ? (
              <Badge className="rounded-xs bg-vuln text-white">Finding</Badge>
            ) : (
              <Badge variant="outline" className="rounded-xs border-fixed text-fixed">
                No finding
              </Badge>
            )}
            {run.finding && <span className="font-medium">{scenario.severity}: {info.topic}</span>}
            {run.finding && info.owasp && <span className="text-sm text-muted-foreground">{info.owasp}</span>}
          </div>
          <p className="text-[0.95rem]">{run.verdict}</p>
          {run.finding && (
            <dl className="mt-3 grid gap-3 text-[0.95rem]">
              <div>
                <dt className="font-medium">How it was detected</dt>
                <dd className="text-muted-foreground">{info.howDetected}</dd>
              </div>
              <div>
                <dt className="font-medium">Fix</dt>
                <dd className="text-muted-foreground">{info.fix}</dd>
              </div>
              {practice && (
                <div>
                  <dt className="font-medium">Practise it legally</dt>
                  <dd className="text-muted-foreground">
                    {practice.url ? (
                      <a className="underline underline-offset-4" href={practice.url}>
                        {practice.label}
                      </a>
                    ) : (
                      practice.label
                    )}
                  </dd>
                </div>
              )}
            </dl>
          )}
        </div>
      </div>
    </section>
  )
}
