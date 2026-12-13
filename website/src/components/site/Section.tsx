import type { ReactNode } from 'react'

export function Container({ children, className = '' }: { children: ReactNode; className?: string }) {
  return <div className={`mx-auto max-w-6xl px-5 md:px-8 ${className}`}>{children}</div>
}

/** A section with a split head: the title on the left, one plain sentence on the right. */
export function Section({
  id,
  title,
  lead,
  children,
}: {
  id?: string
  title: string
  lead?: ReactNode
  children: ReactNode
}) {
  return (
    <section id={id} className="mt-28 md:mt-36">
      <Container>
        <div className="mb-10 grid items-end gap-4 md:mb-14 md:grid-cols-12 md:gap-8">
          <h2 className="prompt-h2 text-2xl md:col-span-7 md:text-4xl">{title}</h2>
          {lead && <p className="max-w-md text-muted-foreground md:col-span-5">{lead}</p>}
        </div>
        {children}
      </Container>
    </section>
  )
}
