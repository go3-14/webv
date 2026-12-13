import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'

/** The title bar on anything that stands in for a terminal window. */
export function TerminalBar({ title }: { title: string }) {
  return (
    <div className="flex items-baseline gap-2 border-b bg-muted px-4 py-2 font-mono text-xs">
      <span aria-hidden className="text-primary">webv@lab:~$</span>
      <span className="text-muted-foreground">{title}</span>
    </div>
  )
}

/** Lines starting with "$ " are commands: the prompt isn't selectable or copied. */
export function CodeBlock({ code, label }: { code: string; label?: string }) {
  const [done, setDone] = useState(false)
  const lines = code.replace(/\n$/, '').split('\n')
  const hasCommands = lines.some((l) => l.startsWith('$ '))
  const copyText = (hasCommands ? lines.filter((l) => l.startsWith('$ ')).map((l) => l.slice(2)) : lines).join('\n')

  return (
    <div className="group relative border bg-muted/60">
      <pre aria-label={label} className="overflow-x-auto p-4 pr-14 text-[13px] leading-6">
        <code>
          {lines.map((l, i) =>
            l.startsWith('$ ') ? (
              <div key={i}>
                <span className="select-none text-primary">$ </span>
                {l.slice(2)}
              </div>
            ) : (
              <div key={i} className={hasCommands ? 'text-muted-foreground' : ''}>
                {l || ' '}
              </div>
            ),
          )}
        </code>
      </pre>
      <Button
        variant="ghost"
        size="icon-xs"
        className="absolute right-2 top-2"
        aria-label={done ? 'Copied' : 'Copy to clipboard'}
        onClick={() => {
          navigator.clipboard?.writeText(copyText).then(() => {
            setDone(true)
            setTimeout(() => setDone(false), 1600)
          })
        }}
      >
        {done ? <Check /> : <Copy />}
      </Button>
    </div>
  )
}
