import { useEffect } from 'react'

export function usePageTitle(title?: string) {
  useEffect(() => {
    document.title = title ? `${title} - webv` : 'webv: a web vulnerability scanner that teaches'
  }, [title])
}
