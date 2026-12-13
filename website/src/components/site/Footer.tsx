import { Link } from 'react-router'
import { REPO } from './nav'

const PYPI = 'https://pypi.org/project/webv/'

export function Footer() {
  return (
    <footer className="mt-32 border-t">
      <div className="mx-auto grid max-w-6xl gap-10 px-5 py-14 md:grid-cols-12 md:px-8">
        <div className="md:col-span-5">
          <p className="font-mono text-lg font-semibold tracking-tight">
            <span aria-hidden className="text-primary">~/</span>webv
          </p>
          <p className="mt-2 max-w-sm text-muted-foreground">
            A scanner for sites you own or have written permission to test. MIT licensed.
          </p>
        </div>
        <nav aria-label="Footer" className="grid grid-cols-2 gap-8 md:col-span-7 md:grid-cols-3">
          <ul className="flex flex-col gap-2 text-[0.95rem]">
            <li><Link to="/docs/getting-started" className="hover:underline">Getting started</Link></li>
            <li><Link to="/docs/reference" className="hover:underline">Command reference</Link></li>
            <li><Link to="/checks" className="hover:underline">All checks</Link></li>
          </ul>
          <ul className="flex flex-col gap-2 text-[0.95rem]">
            <li><Link to="/architecture" className="hover:underline">Architecture</Link></li>
            <li><Link to="/ci" className="hover:underline">Reports and CI</Link></li>
            <li><Link to="/learn" className="hover:underline">Practice lab</Link></li>
          </ul>
          <ul className="flex flex-col gap-2 text-[0.95rem]">
            <li><a href={REPO} className="hover:underline">Source on GitHub</a></li>
            <li><a href={PYPI} className="hover:underline">Package on PyPI</a></li>
            <li><a href={`${REPO}/issues`} className="hover:underline">Report an issue</a></li>
          </ul>
        </nav>
      </div>
    </footer>
  )
}
