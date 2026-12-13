import { Link } from 'react-router'
import { Button } from '@/components/ui/button'
import { Container } from '@/components/site/Section'
import { usePageTitle } from '@/lib/usePageTitle'

export default function NotFound() {
  usePageTitle('Page not found')
  return (
    <Container className="pt-24 pb-10">
      <h1 className="prompt-title text-3xl md:text-4xl">That page does not exist.</h1>
      <p className="mt-4 max-w-md text-lg text-muted-foreground">
        The link may be old, or the page may have moved. Start from the docs or the list of checks.
      </p>
      <div className="mt-8 flex gap-3">
        <Button asChild>
          <Link to="/docs/getting-started">Open the docs</Link>
        </Button>
        <Button asChild variant="outline">
          <Link to="/">Go to the home page</Link>
        </Button>
      </div>
    </Container>
  )
}
