// App.jsx: the map of the website. Which address shows which page.
import { lazy, Suspense } from 'react'
import { Route, Routes } from 'react-router-dom'
import ProtectedRoute from './auth/ProtectedRoute'
import DesignPreview from './pages/DesignPreview'
import Login from './pages/Login'
import NewScan from './pages/NewScan'
import Register from './pages/Register'

// The Results page carries the chart library, so it is downloaded only when first needed.
const Results = lazy(() => import('./pages/Results'))

export default function App() {
  return (
    <Routes>
      {/* Review page for the redesign (open /design). Removed once the redesign is approved. */}
      <Route path="/design" element={<DesignPreview />} />
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route path="/" element={<ProtectedRoute><NewScan /></ProtectedRoute>} />
      <Route path="/scan/:scanId" element={<ProtectedRoute><Suspense fallback={<p className="page-message">Loading…</p>}><Results /></Suspense></ProtectedRoute>} />
      <Route path="*" element={<p className="page-message">Page not found. <a href="/">Go home</a></p>} />
    </Routes>
  )
}
