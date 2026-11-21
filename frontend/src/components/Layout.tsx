import React from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { Shield, Search, History, Terminal } from 'lucide-react'

export const Layout: React.FC = () => {
  return (
    <div className="min-h-screen bg-[#0b0f19] text-gray-100 flex flex-col font-sans selection:bg-cyan-500/20 selection:text-cyan-300">
      {/* Top Header / Navigation Bar */}
      <header className="border-b border-gray-800 bg-[#0f172a]/80 backdrop-blur sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <div className="flex items-center space-x-8">
            <NavLink
              to="/"
              className="flex items-center space-x-3 text-white font-semibold tracking-wide hover:opacity-90 transition-opacity"
            >
              <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
                <Shield className="w-5 h-5" />
              </div>
              <div className="flex flex-col">
                <span className="text-base font-bold tracking-tight text-white flex items-center gap-1.5">
                  PhishScope <span className="text-cyan-400 text-xs px-1.5 py-0.5 rounded bg-cyan-950/70 border border-cyan-800">AI</span>
                </span>
                <span className="text-[10px] text-gray-400 font-mono uppercase tracking-wider">
                  Automated SOC Phishing Triage
                </span>
              </div>
            </NavLink>

            {/* Navigation Links */}
            <nav className="hidden sm:flex items-center space-x-1">
              <NavLink
                to="/"
                end
                className={({ isActive }) =>
                  `px-3.5 py-2 rounded-md text-sm font-medium transition-colors flex items-center space-x-2 ${
                    isActive
                      ? 'bg-cyan-950/60 text-cyan-400 border border-cyan-800/60'
                      : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800/50'
                  }`
                }
              >
                <Search className="w-4 h-4" />
                <span>Investigate</span>
              </NavLink>
              <NavLink
                to="/history"
                className={({ isActive }) =>
                  `px-3.5 py-2 rounded-md text-sm font-medium transition-colors flex items-center space-x-2 ${
                    isActive
                      ? 'bg-cyan-950/60 text-cyan-400 border border-cyan-800/60'
                      : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800/50'
                  }`
                }
              >
                <History className="w-4 h-4" />
                <span>History</span>
              </NavLink>
            </nav>
          </div>

          <div className="flex items-center space-x-4">
            <div className="hidden md:flex items-center space-x-2 text-xs font-mono text-gray-400 bg-gray-900/80 px-3 py-1.5 rounded-md border border-gray-800">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
              <span>SYSTEM READY</span>
            </div>
            <div className="text-xs font-mono text-gray-500">v0.1.0</div>
          </div>
        </div>

        {/* Mobile Navigation bar */}
        <div className="sm:hidden border-t border-gray-800/60 px-4 py-2 flex space-x-2 bg-gray-900/50">
          <NavLink
            to="/"
            end
            className={({ isActive }) =>
              `flex-1 py-1.5 px-3 rounded text-center text-xs font-medium flex items-center justify-center space-x-1.5 ${
                isActive
                  ? 'bg-cyan-950/80 text-cyan-400 border border-cyan-800/60'
                  : 'text-gray-400 hover:text-gray-200'
              }`
            }
          >
            <Search className="w-3.5 h-3.5" />
            <span>Investigate</span>
          </NavLink>
          <NavLink
            to="/history"
            className={({ isActive }) =>
              `flex-1 py-1.5 px-3 rounded text-center text-xs font-medium flex items-center justify-center space-x-1.5 ${
                isActive
                  ? 'bg-cyan-950/80 text-cyan-400 border border-cyan-800/60'
                  : 'text-gray-400 hover:text-gray-200'
              }`
            }
          >
            <History className="w-3.5 h-3.5" />
            <span>History</span>
          </NavLink>
        </div>
      </header>

      {/* Main Page Body */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <Outlet />
      </main>

      {/* Footer */}
      <footer className="border-t border-gray-800/80 bg-[#0c101c] py-4 text-xs text-gray-500 text-center font-mono">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <div className="flex items-center space-x-2">
            <Terminal className="w-3.5 h-3.5 text-cyan-500" />
            <span>PhishScope AI — Multi-Agent Evidence-Backed Threat Intelligence</span>
          </div>
          <div>MITRE ATT&CK Enterprise Aligned</div>
        </div>
      </footer>
    </div>
  )
}

export default Layout
