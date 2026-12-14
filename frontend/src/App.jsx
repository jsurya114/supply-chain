// App.jsx: the map of the website. Which address shows which page.
import { Route, Routes } from 'react-router-dom'
import ProtectedRoute from './auth/ProtectedRoute'
import Login from './pages/Login'
import NewScan from './pages/NewScan'
import Register from './pages/Register'
import Results from './pages/Results'
import ScanHistory from './pages/ScanHistory'

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route path="/" element={<ProtectedRoute><NewScan /></ProtectedRoute>} />
      <Route path="/history" element={<ProtectedRoute><ScanHistory /></ProtectedRoute>} />
      <Route path="/scan/:scanId" element={<ProtectedRoute><Results /></ProtectedRoute>} />
      <Route path="*" element={<main className="page-message"><p>Page not found. <a href="/">Go home</a></p></main>} />
    </Routes>
  )
}
