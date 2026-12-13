import { useState } from 'react'
import { DocLayout } from '@/components/doc/DocLayout'
import { H2 } from '@/components/doc/parts'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { commands } from '@/lib/data'

const ORDER = ['scan', 'doctor', 'login-test', 'checks', 'lab', 'learn', 'quickstart', 'diff', 'baseline', 'init', 'add', 'list']
const sorted = [...commands].sort((a, b) => ORDER.indexOf(a.name) - ORDER.indexOf(b.name))

const TOC = sorted.map((c) => ({ id: `cmd-${c.name}`, label: `webv ${c.name}` }))

export default function Reference() {
  const [q, setQ] = useState('')
  const needle = q.trim().toLowerCase()

  return (
    <DocLayout
      title="Command reference"
      side
      toc={TOC}
      intro="Every command and flag, read from the program itself, so this page matches the version you install."
    >
      <div className="block mb-8 max-w-sm">
        <Input
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Filter flags, for example proxy"
          aria-label="Filter flags"
        />
      </div>
      {sorted.map((cmd) => {
        const args = cmd.args.filter(
          (a) => !needle || a.flags.join(' ').toLowerCase().includes(needle) || a.help.toLowerCase().includes(needle),
        )
        if (needle && args.length === 0) return null
        return (
          <div key={cmd.name}>
            <H2 id={`cmd-${cmd.name}`}>
              <code className="!bg-transparent !p-0 !text-[0.9em]">webv {cmd.name}</code>
            </H2>
            <p>{cmd.help}.</p>
            {args.length > 0 && (
              <div className="block">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Flag</TableHead>
                      <TableHead>What it does</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {args.map((a) => (
                      <TableRow key={a.flags.join()}>
                        <TableCell className="align-top font-mono text-[13px] whitespace-normal">
                          {a.flags.join(', ')}
                          {a.metavar && !a.positional ? ` ${a.metavar}` : ''}
                        </TableCell>
                        <TableCell className="align-top whitespace-normal">
                          {a.help}
                          {a.default !== null && (
                            <span className="text-muted-foreground"> Default: <code>{String(a.default)}</code>.</span>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </div>
        )
      })}
    </DocLayout>
  )
}
