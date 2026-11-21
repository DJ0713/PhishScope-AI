import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import Layout from './components/Layout'
import InvestigatePage from './pages/InvestigatePage'
import HistoryPage from './pages/HistoryPage'
import ReportPage from './pages/ReportPage'

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<InvestigatePage />} />
          <Route path="history" element={<HistoryPage />} />
          <Route path="history/:id" element={<ReportPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}

export default App
