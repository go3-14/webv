import { useState } from 'react'
import { Link, NavLink } from 'react-router'
import { Menu, Moon, Sun } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from '@/components/ui/sheet'
import { isDark, setTheme } from '@/lib/theme'
import { NAV, REPO } from './nav'

function Wordmark() {
  return (
    <Link to="/" aria-label="webv home" className="inline-flex items-center gap-1 font-mono text-lg font-semibold tracking-tight">
      <span aria-hidden className="text-primary">~/</span>webv
      <span aria-hidden className="cursor" />
    </Link>
  )
}

function ThemeButton() {
  const [dark, setDark] = useState(isDark)
  return (
    <Button
      variant="ghost"
      size="icon"
      aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'}
      onClick={() => {
        setTheme(!dark)
        setDark(!dark)
      }}
    >
      {dark ? <Sun /> : <Moon />}
    </Button>
  )
}

const linkClass = ({ isActive }: { isActive: boolean }) =>
  `px-2.5 py-1 text-[0.85rem] transition-colors ${
    isActive ? 'bg-foreground text-background' : 'text-muted-foreground hover:text-foreground'
  }`

export function Header() {
  const [open, setOpen] = useState(false)
  return (
    <header className="sticky top-0 z-40 border-b bg-background">
      <div className="mx-auto flex h-16 max-w-6xl items-center gap-6 px-5 md:px-8">
        <Wordmark />
        <nav aria-label="Main" className="ml-4 hidden items-center gap-1 lg:flex">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} className={linkClass}>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-1">
          <ThemeButton />
          <Button variant="outline" size="sm" asChild className="hidden sm:inline-flex">
            <a href={REPO}>GitHub</a>
          </Button>
          <Sheet open={open} onOpenChange={setOpen}>
            <SheetTrigger asChild>
              <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Open menu">
                <Menu />
              </Button>
            </SheetTrigger>
            <SheetContent side="right" className="w-72">
              <SheetHeader>
                <SheetTitle>Menu</SheetTitle>
              </SheetHeader>
              <nav aria-label="Mobile" className="flex flex-col gap-1 px-4">
                {NAV.map((n) => (
                  <NavLink key={n.to} to={n.to} className={linkClass} onClick={() => setOpen(false)}>
                    {n.label}
                  </NavLink>
                ))}
                <a href={REPO} className="px-2.5 py-1.5 text-muted-foreground hover:text-foreground">
                  GitHub
                </a>
              </nav>
            </SheetContent>
          </Sheet>
        </div>
      </div>
    </header>
  )
}
