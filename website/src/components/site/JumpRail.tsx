import { useEffect, useState } from 'react'

export interface JumpItem {
  id: string
  label: string
}

/** The section being read: the last one that starts in the top third of the window. */
function useCurrent(items: JumpItem[]) {
  const [current, setCurrent] = useState<string | undefined>(items[0]?.id)

  useEffect(() => {
    const update = () => {
      const atEnd = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2
      const passed = items.filter((it) => {
        const el = document.getElementById(it.id)
        return el && el.getBoundingClientRect().top <= window.innerHeight / 3
      })
      setCurrent((atEnd ? items.at(-1) : (passed.at(-1) ?? items[0]))?.id)
    }
    update()
    window.addEventListener('scroll', update, { passive: true })
    window.addEventListener('resize', update)
    return () => {
      window.removeEventListener('scroll', update)
      window.removeEventListener('resize', update)
    }
  }, [items])

  return current
}

/** One short line per section on the right edge. Hover to read the names, click to jump. */
export function JumpRail({ items }: { items: JumpItem[] }) {
  const current = useCurrent(items)

  return (
    <nav aria-label="On this page" className="fixed right-2 top-1/2 z-30 hidden -translate-y-1/2 md:block">
      <ul className="glass group rounded-[14px] p-1 transition-[background-color,box-shadow,border-radius] duration-300 ease-glide hover:rounded-[18px] has-focus-visible:rounded-[18px]">
        {items.map((it) => {
          const active = it.id === current
          return (
            <li key={it.id}>
              <a
                href={`#${it.id}`}
                aria-current={active ? 'location' : undefined}
                className={`group/row flex h-6 items-center justify-end rounded-full px-1 text-xs transition-all duration-300 ease-glide group-hover:px-3 group-has-focus-visible:px-3 hover:bg-foreground/10 hover:text-foreground ${active ? 'text-foreground' : 'text-muted-foreground'}`}
              >
                <span className="max-w-0 overflow-hidden whitespace-nowrap opacity-0 transition-all duration-300 ease-glide group-hover:mr-3 group-hover:max-w-40 group-hover:opacity-100 group-has-focus-visible:mr-3 group-has-focus-visible:max-w-40 group-has-focus-visible:opacity-100">
                  {it.label}
                </span>
                <span className="flex w-4 shrink-0 justify-end">
                  <span
                    aria-hidden
                    className={`h-[3px] rounded-full transition-all duration-300 ease-glide ${active ? 'w-4 bg-primary' : 'w-2.5 bg-muted-foreground/50 group-hover/row:w-4 group-hover/row:bg-foreground'}`}
                  />
                </span>
              </a>
            </li>
          )
        })}
      </ul>
    </nav>
  )
}
