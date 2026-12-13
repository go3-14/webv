/*
 * A tiny, fully local model of three vulnerable endpoints and their fixed twins.
 * Nothing here talks to a network: it exists so the page can show what webv sees.
 */

export type ScenarioId = 'xss' | 'sqli' | 'redirect'
export type Mode = 'vulnerable' | 'fixed'

export interface Seg {
  text: string
  hit?: boolean
}
export interface Line {
  segs: Seg[]
  dim?: boolean
}
export interface Run {
  path: string
  server: Line
  status: string
  headers: Line[]
  body: Line[]
  finding: boolean
  verdict: string
}

export interface Scenario {
  id: ScenarioId
  label: string
  route: string
  param: string
  topic: string
  severity: string
  presets: string[]
}

export const SCENARIOS: Scenario[] = [
  {
    id: 'xss',
    label: 'Search box',
    route: '/search',
    param: 'q',
    topic: 'XSS',
    severity: 'High',
    presets: ['shoes', '<img src=x onerror=alert(1)>', '<script>alert(1)</script>'],
  },
  {
    id: 'sqli',
    label: 'Product page',
    route: '/product',
    param: 'id',
    topic: 'SQL Injection',
    severity: 'High',
    presets: ['1', "1'", "1' OR '1'='1"],
  },
  {
    id: 'redirect',
    label: 'Login redirect',
    route: '/go',
    param: 'next',
    topic: 'Open Redirect',
    severity: 'Medium',
    presets: ['/account', 'https://evil.example/login', '//evil.example'],
  },
]

export const DEFAULT_PAYLOAD: Record<ScenarioId, string> = {
  xss: '<img src=x onerror=alert(1)>',
  sqli: "1'",
  redirect: 'https://evil.example/login',
}

const t = (text: string, hit = false): Seg => ({ text, hit })
const line = (...segs: Seg[]): Line => ({ segs })
const dim = (...segs: Seg[]): Line => ({ segs, dim: true })

export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

export function pathFor(s: Scenario, payload: string): string {
  return `${s.route}?${s.param}=${encodeURIComponent(payload)}`
}

function xss(payload: string, mode: Mode): Omit<Run, 'path'> {
  const live = /<[a-z!/]/i.test(payload)
  if (mode === 'vulnerable') {
    return {
      server: dim(t('html = "<p>Results for " + q + "</p>"')),
      status: '200 OK',
      headers: [line(t('Content-Type: text/html'))],
      body: [line(t('<h1>Search</h1>')), line(t('<p>Results for '), t(payload, true), t('</p>'))],
      finding: live,
      verdict: live
        ? 'The input came back as live HTML. A browser would run it, so webv reports cross-site scripting.'
        : 'The input is reflected, but it holds no HTML. A browser shows it as text, so webv reports nothing.',
    }
  }
  return {
    server: dim(t('html = "<p>Results for " + escape(q) + "</p>"')),
    status: '200 OK',
    headers: [line(t('Content-Type: text/html'))],
    body: [line(t('<h1>Search</h1>')), line(t('<p>Results for '), t(escapeHtml(payload), true), t('</p>'))],
    finding: false,
    verdict:
      'Same input, but < and > came back as &lt; and &gt;. The browser draws them as text, so webv reports nothing.',
  }
}

function sqli(payload: string, mode: Mode): Omit<Run, 'path'> {
  const quotes = (payload.match(/'/g) ?? []).length
  const broken = quotes % 2 === 1
  if (mode === 'vulnerable') {
    return {
      server: dim(t('SELECT name, price FROM products WHERE id = '), t(payload, true)),
      status: broken ? '500 Internal Server Error' : '200 OK',
      headers: [line(t('Content-Type: text/html'))],
      body: broken
        ? [
            line(t('<p class="error">You have an error in your SQL syntax; check the manual')),
            line(t("that corresponds to your server version for the right syntax to use near '")),
            line(t(payload, true), t("' at line 1</p>")),
          ]
        : [line(t(/^\d+$/.test(payload.trim()) ? '<p>1 result</p>' : '<p>0 results</p>'))],
      finding: broken,
      verdict: broken
        ? 'A lone quote broke the query and the database error came back. That is how webv spots SQL injection.'
        : 'The query ran cleanly, so there is no error to read and webv reports nothing from this input.',
    }
  }
  return {
    server: dim(t('SELECT name, price FROM products WHERE id = ?   -- bound: '), t(payload, true)),
    status: '200 OK',
    headers: [line(t('Content-Type: text/html'))],
    body: [line(t(/^\d+$/.test(payload.trim()) ? '<p>1 result</p>' : '<p>0 results</p>'))],
    finding: false,
    verdict:
      'The value travels as data, not as SQL, so a quote is just a character. No error, nothing for webv to report.',
  }
}

function redirect(payload: string, mode: Mode): Omit<Run, 'path'> {
  const external = /^\s*(https?:)?\/\//i.test(payload)
  if (mode === 'vulnerable') {
    return {
      server: dim(t('redirect(next)')),
      status: '302 Found',
      headers: [line(t('Location: '), t(payload, true))],
      body: [],
      finding: external,
      verdict: external
        ? 'The server sent visitors to an address the attacker chose. webv reports an open redirect.'
        : 'The redirect stays on this site, so webv reports nothing.',
    }
  }
  if (external) {
    return {
      server: dim(t('redirect(next if next.startswith("/") and not next.startswith("//") else "/")')),
      status: '400 Bad Request',
      headers: [line(t('Content-Type: text/plain'))],
      body: [line(t('next must be a path on this site'))],
      finding: false,
      verdict: 'The server refuses addresses off this site, so there is no redirect for webv to report.',
    }
  }
  return {
    server: dim(t('redirect(next if next.startswith("/") and not next.startswith("//") else "/")')),
    status: '302 Found',
    headers: [line(t('Location: '), t(payload, true))],
    body: [],
    finding: false,
    verdict: 'The redirect stays on this site, so webv reports nothing.',
  }
}

export function simulate(s: Scenario, mode: Mode, payload: string): Run {
  const part = s.id === 'xss' ? xss(payload, mode) : s.id === 'sqli' ? sqli(payload, mode) : redirect(payload, mode)
  return { path: pathFor(s, payload), ...part }
}
