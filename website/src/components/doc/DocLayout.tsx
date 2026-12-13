import type { ReactNode } from 'react'
import { NavLink } from 'react-router'
import { Container } from '@/components/site/Section'
import { usePageTitle } from '@/lib/usePageTitle'

export interface TocItem {
  id: string
  label: string
}

const SIDE = [
  { to: '/docs/getting-started', label: 'Getting started' },
  { to: '/docs/reference', label: 'Command reference' },
]

export function DocLayout({
  title,
  intro,
  toc,
  side,
  children,
}: {
  title: string
  intro: ReactNode
  toc: TocItem[]
  side?: boolean
  children: ReactNode
}) {
  usePageTitle(title)
  return (
    <Container className="pt-12 md:pt-16">
      <div className={`grid gap-10 ${side ? 'lg:grid-cols-[11rem_minmax(0,1fr)] xl:grid-cols-[11rem_minmax(0,1fr)_13rem]' : 'xl:grid-cols-[minmax(0,1fr)_13rem]'} lg:gap-14`}>
        {side && (
          <nav aria-label="Docs" className="hidden lg:block">
            <ul className="sticky top-24 flex flex-col gap-1 text-[0.95rem]">
              {SIDE.map((s) => (
                <li key={s.to}>
                  <NavLink
                    to={s.to}
                    className={({ isActive }) =>
                      `block rounded-sm px-2.5 py-1.5 ${isActive ? 'bg-foreground text-background font-medium' : 'text-muted-foreground hover:text-foreground'}`
                    }
                  >
                    {s.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </nav>
        )}
        <article className="min-w-0">
          <header className="max-w-2xl">
            <h1 className="prompt-title text-3xl md:text-4xl">{title}</h1>
            <p className="mt-4 text-lg text-muted-foreground">{intro}</p>
          </header>
          <div className="doc mt-10">{children}</div>
        </article>
        <aside aria-label="On this page" className="hidden xl:block">
          <div className="sticky top-24">
            <p className="mb-2 text-sm font-medium">On this page</p>
            <ul className="flex flex-col gap-1.5 border-l pl-3 text-sm text-muted-foreground">
              {toc.map((t) => (
                <li key={t.id}>
                  <a href={`#${t.id}`} className="hover:text-foreground">
                    {t.label}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        </aside>
      </div>
    </Container>
  )
}
