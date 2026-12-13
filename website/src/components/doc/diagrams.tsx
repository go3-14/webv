import { Fragment, type ReactNode } from 'react'
import { ArrowDown, ArrowRight } from 'lucide-react'

export interface FlowNode {
  title: string
  file?: string
  note: string
}

function Node({ n, dashed }: { n: FlowNode; dashed?: boolean }) {
  return (
    <div
      className={`min-w-0 flex-1 rounded-sm border bg-card px-3.5 py-3 ${dashed ? 'border-dashed bg-transparent' : ''}`}
    >
      <p className="font-medium leading-snug [overflow-wrap:anywhere]">{n.title}</p>
      {n.file && <p className="mt-0.5 font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]">{n.file}</p>}
      <p className="mt-1.5 text-sm text-muted-foreground">{n.note}</p>
    </div>
  )
}

/** Boxes joined by arrows: a row on wide screens, a column on narrow ones. */
export function Flow({ nodes, dashed, label }: { nodes: FlowNode[]; dashed?: boolean; label: string }) {
  return (
    <ol aria-label={label} className="!mb-0 !list-none !pl-0 flex flex-col items-stretch gap-1 md:flex-row md:items-stretch md:gap-1.5">
      {nodes.map((n, i) => (
        <Fragment key={n.title}>
          <li className="!mb-0 !pl-0 flex min-w-0 flex-1">
            <Node n={n} dashed={dashed} />
          </li>
          {i < nodes.length - 1 && (
            <li aria-hidden className="!mb-0 !pl-0 flex items-center justify-center text-muted-foreground">
              <ArrowRight className="hidden size-4 md:block" />
              <ArrowDown className="size-4 md:hidden" />
            </li>
          )}
        </Fragment>
      ))}
    </ol>
  )
}

export interface TimelineItem {
  title: string
  where: string
  lines: string[]
}

/** A real sequence, so it is numbered: the vertical rule is the order of events. */
export function Timeline({ items, label }: { items: TimelineItem[]; label: string }) {
  return (
    <ol aria-label={label} className="!mb-0 !list-none !pl-0 relative ml-3 border-l">
      {items.map((it, i) => (
        <li key={it.title} className="relative !mb-0 !pl-8 pb-8 last:pb-0">
          <span
            aria-hidden
            className="absolute -left-[0.8rem] top-0 flex size-6 items-center justify-center rounded-full border bg-background text-xs font-medium tabular-nums"
          >
            {i + 1}
          </span>
          <p className="!mb-0 font-semibold leading-6">
            {it.title} <span className="ml-2 font-mono text-xs font-normal text-muted-foreground">{it.where}</span>
          </p>
          <ul className="!mb-0 mt-1.5 !list-none !pl-0 text-[0.95rem] text-muted-foreground">
            {it.lines.map((l) => (
              <li key={l} className="!mb-0.5 !pl-0">
                {l}
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ol>
  )
}

export function Figure({ children, caption }: { children: ReactNode; caption: string }) {
  return (
    <figure className="block my-6">
      {children}
      <figcaption className="mt-3 text-sm text-muted-foreground">{caption}</figcaption>
    </figure>
  )
}
