import { useState, useEffect } from 'react'
import {
  ShieldExclamationIcon,
  ExclamationTriangleIcon,
  GlobeAltIcon,
  ArrowRightIcon
} from '@heroicons/react/24/outline'

const SEVERITY_CONFIG = {
  CRITICAL: {
    bg: 'bg-gradient-to-r from-rose-500/20 to-rose-500/5',
    border: 'border-l-rose-500',
    badge: 'bg-rose-500/20 text-rose-300 border-rose-500/30',
    icon: 'text-rose-400'
  },
  HIGH: {
    bg: 'bg-gradient-to-r from-orange-500/20 to-orange-500/5',
    border: 'border-l-orange-500',
    badge: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
    icon: 'text-orange-400'
  },
  MEDIUM: {
    bg: 'bg-gradient-to-r from-amber-500/20 to-amber-500/5',
    border: 'border-l-amber-500',
    badge: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
    icon: 'text-amber-400'
  },
  LOW: {
    bg: 'bg-gradient-to-r from-emerald-500/20 to-emerald-500/5',
    border: 'border-l-emerald-500',
    badge: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
    icon: 'text-emerald-400'
  },
}

const COUNTRY_FLAGS = {
  'CN': '🇨🇳',
  'RU': '🇷🇺',
  'US': '🇺🇸',
  'DE': '🇩🇪',
  'BR': '🇧🇷',
  'IN': '🇮🇳',
  'KR': '🇰🇷',
  'JP': '🇯🇵',
  'GB': '🇬🇧',
  'FR': '🇫🇷',
}

function LiveFeed() {
  const [events, setEvents] = useState([])
  const [connected, setConnected] = useState(false)

  useEffect(() => {
    const ws = new WebSocket(`ws://${window.location.hostname}:8000/ws/events`)

    ws.onopen = () => setConnected(true)
    ws.onclose = () => setConnected(false)
    ws.onerror = () => setConnected(false)

    ws.onmessage = (event) => {
      const data = JSON.parse(event.data)
      if (data.type === 'attack') {
        setEvents(prev => [data, ...prev].slice(0, 15))
      }
    }

    const mockInterval = setInterval(() => {
      const mockEvent = {
        id: `evt-${Date.now()}`,
        timestamp: new Date().toISOString(),
        type: 'attack',
        attack_type: ['SQL_INJECTION', 'XSS', 'PATH_TRAVERSAL', 'SSRF', 'COMMAND_INJECTION'][Math.floor(Math.random() * 5)],
        severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'][Math.floor(Math.random() * 4)],
        ip: `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
        country: ['CN', 'RU', 'US', 'DE', 'BR'][Math.floor(Math.random() * 5)],
        endpoint: ['/api/login', '/api/search', '/admin', '/api/users', '/api/upload'][Math.floor(Math.random() * 5)],
        blocked: Math.random() > 0.1,
      }
      setEvents(prev => [mockEvent, ...prev].slice(0, 15))
    }, 3000)

    return () => {
      ws.close()
      clearInterval(mockInterval)
    }
  }, [])

  return (
    <div className="space-y-3 max-h-[400px] overflow-y-auto pr-2">
      {events.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-12 text-center">
          <div className="relative mb-4">
            <div className="w-16 h-16 rounded-full bg-gray-800 flex items-center justify-center">
              <ShieldExclamationIcon className="h-8 w-8 text-gray-600" />
            </div>
            {!connected && (
              <div className="absolute -bottom-1 -right-1 w-5 h-5 rounded-full bg-amber-500 flex items-center justify-center">
                <span className="text-xs">!</span>
              </div>
            )}
          </div>
          <p className="text-gray-400 font-medium">Waiting for events...</p>
          <p className="text-sm text-gray-500 mt-1">
            {connected ? (
              <span className="flex items-center">
                <span className="w-2 h-2 bg-emerald-400 rounded-full mr-2 animate-pulse"></span>
                Connected and monitoring
              </span>
            ) : (
              <span className="flex items-center">
                <span className="w-2 h-2 bg-amber-400 rounded-full mr-2 animate-pulse"></span>
                Establishing connection...
              </span>
            )}
          </p>
        </div>
      ) : (
        events.map((event, index) => {
          const config = SEVERITY_CONFIG[event.severity]
          return (
            <div
              key={event.id}
              className={`relative border-l-4 ${config.border} rounded-lg ${config.bg} p-4 transition-all duration-300 hover:scale-[1.01]`}
              style={{ animationDelay: `${index * 50}ms` }}
            >
              <div className="flex items-start justify-between">
                <div className="flex items-start space-x-3">
                  <div className={`p-2 rounded-lg bg-gray-800/50 ${config.icon}`}>
                    <ExclamationTriangleIcon className="h-5 w-5" />
                  </div>
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className={`px-2 py-0.5 text-xs font-medium rounded-full border ${config.badge}`}>
                        {event.severity}
                      </span>
                      <span className="text-sm font-semibold text-white">
                        {event.attack_type.replace(/_/g, ' ')}
                      </span>
                    </div>
                    <div className="flex items-center mt-2 text-sm text-gray-400">
                      <span className="mr-1">{COUNTRY_FLAGS[event.country] || '🌍'}</span>
                      <span className="font-mono text-gray-300">{event.ip}</span>
                      <ArrowRightIcon className="h-3 w-3 mx-2 text-gray-600" />
                      <span className="text-blue-400">{event.endpoint}</span>
                    </div>
                  </div>
                </div>
                <div className="flex flex-col items-end">
                  <span className="text-xs text-gray-500">
                    {new Date(event.timestamp).toLocaleTimeString()}
                  </span>
                  <span className={`mt-2 px-2 py-0.5 text-xs font-medium rounded-full ${
                    event.blocked
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                      : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                  }`}>
                    {event.blocked ? 'BLOCKED' : 'LOGGED'}
                  </span>
                </div>
              </div>
            </div>
          )
        })
      )}
    </div>
  )
}

export default LiveFeed
