import { createBrowserRouter } from 'react-router'
import { Layout } from '@/components/site/Layout'
import Architecture from '@/pages/Architecture'
import Checks from '@/pages/Checks'
import GettingStarted from '@/pages/GettingStarted'
import Home from '@/pages/Home'
import Reference from '@/pages/Reference'
import { Placeholder } from '@/pages/Placeholder'

export const routes = [
  {
    element: <Layout />,
    children: [
      { path: '/', element: <Home /> },
      { path: '/docs/getting-started', element: <GettingStarted /> },
      { path: '/docs/reference', element: <Reference /> },
      { path: '/checks', element: <Checks /> },
      { path: '/architecture', element: <Architecture /> },
      { path: '/ci', element: <Placeholder title="Reports and CI" /> },
      { path: '/learn', element: <Placeholder title="Learn" /> },
      { path: '/contribute', element: <Placeholder title="Contribute" /> },
      { path: '*', element: <Placeholder title="Page not found" /> },
    ],
  },
]

export const router = createBrowserRouter(routes, { basename: import.meta.env.BASE_URL })
