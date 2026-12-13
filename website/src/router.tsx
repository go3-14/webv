import { createBrowserRouter } from 'react-router'
import { Layout } from '@/components/site/Layout'
import Home from '@/pages/Home'
import { Placeholder } from '@/pages/Placeholder'

export const routes = [
  {
    element: <Layout />,
    children: [
      { path: '/', element: <Home /> },
      { path: '/docs/getting-started', element: <Placeholder title="Getting started" /> },
      { path: '/docs/reference', element: <Placeholder title="Command reference" /> },
      { path: '/checks', element: <Placeholder title="Checks" /> },
      { path: '/architecture', element: <Placeholder title="Architecture" /> },
      { path: '/ci', element: <Placeholder title="Reports and CI" /> },
      { path: '/learn', element: <Placeholder title="Learn" /> },
      { path: '/contribute', element: <Placeholder title="Contribute" /> },
      { path: '*', element: <Placeholder title="Page not found" /> },
    ],
  },
]

export const router = createBrowserRouter(routes, { basename: import.meta.env.BASE_URL })
