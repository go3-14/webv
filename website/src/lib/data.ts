import checksJson from '@/data/checks.json'
import challengesJson from '@/data/challenges.json'
import commandsJson from '@/data/commands.json'
import versionJson from '@/data/version.json'

export type CheckKind = 'response' | 'site' | 'point' | 'after'

export interface CheckInfo {
  name: string
  kind: CheckKind
  title: string
  modes: string[]
  defaultOn: boolean
  topic: string | null
  about: string | null
  risk: string | null
  fix: string | null
  howDetected: string | null
  owasp: string | null
  practice: string | null
}

export interface Challenge {
  id: string
  title: string
  topic: string
  path: string
  finding: string
  param: string | null
  tryIt: string
  fixed: string | null
  deepOnly: boolean
  needsJs: boolean
}

export interface CommandArg {
  flags: string[]
  metavar: string | null
  help: string
  default: string | number | null
  positional: boolean
}

export interface Command {
  name: string
  help: string
  args: CommandArg[]
}

export const checks = checksJson as CheckInfo[]
export const challenges = challengesJson as Challenge[]
export const commands = commandsJson as Command[]
export const version = versionJson.version

export function checkByTopic(topic: string): CheckInfo {
  const found = checks.find((c) => c.topic === topic)
  if (!found) throw new Error(`no check for topic ${topic}`)
  return found
}

/** "PortSwigger labs -- https://..." -> { label, url } */
export function splitPractice(text: string | null): { label: string; url: string | null } | null {
  if (!text) return null
  const m = text.match(/^(.*?)\s*[—-]\s*(https?:\/\/\S+)\s*$/)
  return m ? { label: m[1].trim(), url: m[2] } : { label: text, url: null }
}
