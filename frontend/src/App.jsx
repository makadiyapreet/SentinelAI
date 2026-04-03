import { useState, useEffect } from 'react'
import { BrowserRouter as Router, Routes, Route, Link, useLocation } from 'react-router-dom'
import {
  ShieldCheckIcon,
  ChartBarIcon,
  TableCellsIcon,
  BellAlertIcon,
  CogIcon,
  DocumentTextIcon,
  GlobeAltIcon,
  CodeBracketIcon,
  Bars3Icon,
  XMarkIcon,
  MoonIcon,
  SignalIcon
} from '@heroicons/react/24/outline'
import { ShieldCheckIcon as ShieldSolid } from '@heroicons/react/24/solid'
import Dashboard from './pages/Dashboard'
import Logs from './pages/Logs'
import Rules from './pages/Rules'
import Alerts from './pages/Alerts'
import Reports from './pages/Reports'
import ThreatIntel from './pages/ThreatIntel'
import Settings from './pages/Settings'

const navigation = [
  { name: 'Dashboard', href: '/', icon: ChartBarIcon },
  { name: 'Attack Logs', href: '/logs', icon: TableCellsIcon },
  { name: 'Rules', href: '/rules', icon: CodeBracketIcon },
  { name: 'Alerts', href: '/alerts', icon: BellAlertIcon },
  { name: 'Threat Intel', href: '/threat-intel', icon: GlobeAltIcon },
  { name: 'Reports', href: '/reports', icon: DocumentTextIcon },
  { name: 'Settings', href: '/settings', icon: CogIcon },
]

function Sidebar({ isOpen, setIsOpen }) {
  const location = useLocation()

  return (
    <>
      {/* Mobile overlay */}
      {isOpen && (
        <div
          className="fixed inset-0 bg-black/50 backdrop-blur-sm z-40 lg:hidden"
          onClick={() => setIsOpen(false)}
        />
      )}

      <div className={`fixed inset-y-0 left-0 w-72 glass-dark z-50 transform transition-transform duration-300 ease-in-out ${
        isOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
      }`}>
        {/* Logo */}
        <div className="flex items-center justify-between h-20 px-6 border-b border-white/5">
          <div className="flex items-center">
            <div className="relative">
              <div className="absolute inset-0 bg-blue-500 blur-lg opacity-50 rounded-full"></div>
              <ShieldSolid className="h-10 w-10 text-blue-400 relative animate-float" />
            </div>
            <div className="ml-3">
              <span className="text-xl font-bold gradient-text">SentinelAI</span>
              <p className="text-xs text-gray-500">Security Operations</p>
            </div>
          </div>
          <button
            className="lg:hidden text-gray-400 hover:text-white"
            onClick={() => setIsOpen(false)}
          >
            <XMarkIcon className="h-6 w-6" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="mt-8 px-4">
          <p className="px-4 text-xs font-semibold text-gray-500 uppercase tracking-wider mb-4">
            Main Menu
          </p>
          {navigation.map((item, index) => {
            const isActive = location.pathname === item.href
            return (
              <Link
                key={item.name}
                to={item.href}
                onClick={() => setIsOpen(false)}
                className={`group flex items-center px-4 py-3 mb-1 rounded-xl transition-all duration-200 ${
                  isActive
                    ? 'bg-gradient-to-r from-blue-600/20 to-purple-600/20 text-white border border-blue-500/30'
                    : 'text-gray-400 hover:bg-white/5 hover:text-white'
                }`}
                style={{ animationDelay: `${index * 50}ms` }}
              >
                <div className={`p-2 rounded-lg mr-3 transition-all duration-200 ${
                  isActive
                    ? 'bg-gradient-to-br from-blue-500 to-purple-600 shadow-lg shadow-blue-500/30'
                    : 'bg-gray-800 group-hover:bg-gray-700'
                }`}>
                  <item.icon className="h-5 w-5" />
                </div>
                <span className="font-medium">{item.name}</span>
                {isActive && (
                  <div className="ml-auto w-1.5 h-1.5 rounded-full bg-blue-400 animate-pulse"></div>
                )}
              </Link>
            )
          })}
        </nav>

        {/* Status indicator */}
        <div className="absolute bottom-0 left-0 right-0 p-6">
          <div className="p-4 rounded-xl bg-gradient-to-r from-emerald-500/10 to-teal-500/10 border border-emerald-500/20">
            <div className="flex items-center justify-between">
              <div className="flex items-center">
                <div className="relative">
                  <div className="w-3 h-3 bg-emerald-500 rounded-full"></div>
                  <div className="absolute inset-0 w-3 h-3 bg-emerald-400 rounded-full animate-ping"></div>
                </div>
                <div className="ml-3">
                  <p className="text-sm font-medium text-white">WAF Active</p>
                  <p className="text-xs text-emerald-400">BLOCK Mode</p>
                </div>
              </div>
              <ShieldCheckIcon className="h-8 w-8 text-emerald-500/50" />
            </div>
          </div>
        </div>
      </div>
    </>
  )
}

function LiveIndicator({ count }) {
  return (
    <div className="flex items-center px-4 py-2 rounded-xl bg-gradient-to-r from-rose-500/10 to-orange-500/10 border border-rose-500/20">
      <div className="relative mr-3">
        <div className="w-2.5 h-2.5 bg-rose-500 rounded-full"></div>
        <div className="absolute inset-0 w-2.5 h-2.5 bg-rose-500 rounded-full animate-ping"></div>
      </div>
      <div>
        <p className="text-xs text-gray-400">Live Events</p>
        <p className="text-sm font-semibold text-white">{count}/min</p>
      </div>
    </div>
  )
}

function App() {
  const [wafStatus, setWafStatus] = useState('healthy')
  const [eventsPerMin, setEventsPerMin] = useState(0)
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [currentTime, setCurrentTime] = useState(new Date())

  useEffect(() => {
    const timer = setInterval(() => setCurrentTime(new Date()), 1000)
    return () => clearInterval(timer)
  }, [])

  useEffect(() => {
    const ws = new WebSocket(`ws://${window.location.hostname}:8000/ws/events`)

    ws.onmessage = (event) => {
      const data = JSON.parse(event.data)
      if (data.type === 'stats') {
        setEventsPerMin(data.events_per_min)
      }
    }

    ws.onerror = () => {
      setWafStatus('disconnected')
    }

    return () => ws.close()
  }, [])

  return (
    <Router>
      <div className="min-h-screen">
        <Sidebar isOpen={sidebarOpen} setIsOpen={setSidebarOpen} />

        {/* Main content */}
        <div className="lg:pl-72">
          {/* Top bar */}
          <header className="sticky top-0 z-30 h-20 glass border-b border-white/5 flex items-center justify-between px-6">
            <div className="flex items-center">
              <button
                className="lg:hidden p-2 rounded-lg bg-gray-800 text-gray-400 hover:text-white mr-4"
                onClick={() => setSidebarOpen(true)}
              >
                <Bars3Icon className="h-6 w-6" />
              </button>
              <div>
                <h1 className="text-lg font-bold text-white">
                  Security Operations Center
                </h1>
                <p className="text-xs text-gray-500">
                  {currentTime.toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })}
                </p>
              </div>
            </div>

            <div className="flex items-center space-x-4">
              <LiveIndicator count={eventsPerMin} />

              <div className={`flex items-center px-4 py-2 rounded-xl transition-all duration-300 ${
                wafStatus === 'healthy'
                  ? 'bg-gradient-to-r from-emerald-500/10 to-green-500/10 border border-emerald-500/20'
                  : 'bg-gradient-to-r from-rose-500/10 to-red-500/10 border border-rose-500/20'
              }`}>
                <SignalIcon className={`h-5 w-5 mr-2 ${
                  wafStatus === 'healthy' ? 'text-emerald-400' : 'text-rose-400'
                }`} />
                <div>
                  <p className="text-xs text-gray-400">System</p>
                  <p className={`text-sm font-semibold ${
                    wafStatus === 'healthy' ? 'text-emerald-400' : 'text-rose-400'
                  }`}>
                    {wafStatus === 'healthy' ? 'Healthy' : 'Offline'}
                  </p>
                </div>
              </div>

              <div className="hidden md:flex items-center px-4 py-2 rounded-xl bg-gray-800/50 border border-gray-700">
                <MoonIcon className="h-5 w-5 text-gray-400 mr-2" />
                <span className="text-sm font-mono text-white">
                  {currentTime.toLocaleTimeString()}
                </span>
              </div>
            </div>
          </header>

          {/* Page content */}
          <main className="p-6 animate-fadeIn">
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/logs" element={<Logs />} />
              <Route path="/rules" element={<Rules />} />
              <Route path="/alerts" element={<Alerts />} />
              <Route path="/threat-intel" element={<ThreatIntel />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/settings" element={<Settings />} />
            </Routes>
          </main>
        </div>
      </div>
    </Router>
  )
}

export default App
