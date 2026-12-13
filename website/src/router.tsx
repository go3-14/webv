import { createBrowserRouter } from 'react-router'
import { Layout } from '@/components/site/Layout'
import Architecture from '@/pages/Architecture'
import Ci from '@/pages/Ci'
import Contribute from '@/pages/Contribute'
import Learn from '@/pages/Learn'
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
      { path: '/ci', element: <Ci /> },
      { path: '/learn', element: <Learn /> },
      { path: '/contribute', element: <Contribute /> },
      { path: '*', element: <Placeholder title="Page not found" /> },
    ],
  },
]

export const router = createBrowserRouter(routes, { basename: import.meta.env.BASE_URL })
