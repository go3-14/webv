import { usePageTitle } from '@/lib/usePageTitle'

export function Placeholder({ title }: { title: string }) {
  usePageTitle(title)
  return (
    <div className="mx-auto max-w-6xl px-5 py-20 md:px-8">
      <h1 className="text-4xl">{title}</h1>
    </div>
  )
}
